//! Shared ordinary owner configuration syntax and validation.

use std::collections::BTreeSet;
use std::path::PathBuf;

pub(crate) const MAX_CONFIG_BYTES: u64 = 16 * 1024;

/// Safe parse and validation details. Keys preserve existing diagnostics; values
/// and the upstream TOML error (which can include input excerpts) are discarded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfigValidationError {
    TablesUnsupported,
    ExpectedAssignment,
    DuplicateKey(String),
    ExpectedQuotedString,
    InvalidToml,
    EmptyValue(String),
    ControlCharacters(String),
    UnknownKey,
    InvalidRoutingMode,
    InvalidCrossProviderTransfer,
    InvalidFallbackBudget,
    InvalidWindowsSandbox,
    InvalidWindowsMxcAllowed,
    InvalidProjectTrustPath,
    InvalidProjectTrustLevel,
    InvalidProjectRootMarkers,
    ProviderRequiresModel,
    RoutingRequiresModel,
    AutomaticRoutingRequired,
}

impl std::fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TablesUnsupported => f.write_str("tables are not supported"),
            Self::ExpectedAssignment => f.write_str("expected key = \"value\""),
            Self::DuplicateKey(key) => write!(f, "duplicate key '{key}'"),
            Self::ExpectedQuotedString => f.write_str("values must be single-line, double-quoted or single-quoted strings"),
            Self::InvalidToml => f.write_str("invalid TOML syntax; values must be quoted strings"),
            Self::EmptyValue(key) => write!(f, "{key} must not be empty"),
            Self::ControlCharacters(key) => write!(f, "{key} must not contain control characters"),
            Self::UnknownKey => f.write_str("unknown key (supported keys: provider, model, routing_mode, allow_cross_provider_data_transfer, fallback_budget_micro_usd, project_root_markers, windows.sandbox, windows.allow_mxc, projects.<path>.trust_level)"),
            Self::InvalidRoutingMode => f.write_str("routing_mode must be manual or automatic"),
            Self::InvalidCrossProviderTransfer => f.write_str("allow_cross_provider_data_transfer must be true or false"),
            Self::InvalidFallbackBudget => write!(f, "fallback budget must be between 1 and {MAX_FALLBACK_BUDGET_MICRO_USD} micro-USD"),
            Self::InvalidWindowsSandbox => f.write_str("windows.sandbox must be elevated, unelevated, or mxc"),
            Self::InvalidWindowsMxcAllowed => f.write_str("windows.allow_mxc must be true or false"),
            Self::InvalidProjectTrustPath => f.write_str("project trust keys must be absolute native paths"),
            Self::InvalidProjectTrustLevel => f.write_str("project trust_level must be trusted or untrusted"),
            Self::InvalidProjectRootMarkers => f.write_str("project_root_markers must be an array of strings"),
            Self::ProviderRequiresModel => f.write_str("provider requires model"),
            Self::RoutingRequiresModel => f.write_str("routing settings require a model default"),
            Self::AutomaticRoutingRequired => f.write_str("cross-provider routing and fallback require automatic routing"),
        }
    }
}

impl std::error::Error for ConfigValidationError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RoutingMode {
    Manual,
    Automatic,
}

impl RoutingMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Automatic => "automatic",
        }
    }
}

pub(crate) fn validate_route_settings(
    routing_mode: RoutingMode,
    allow_cross_provider_data_transfer: bool,
    fallback_budget_micro_usd: Option<u64>,
) -> Result<(), &'static str> {
    if routing_mode == RoutingMode::Manual
        && (allow_cross_provider_data_transfer || fallback_budget_micro_usd.is_some())
    {
        Err("cross-provider routing and fallback require automatic routing")
    } else {
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedConfig {
    pub(crate) provider: Option<String>,
    pub(crate) model: Option<String>,
    pub(crate) routing_mode: Option<RoutingMode>,
    pub(crate) allow_cross_provider_data_transfer: Option<bool>,
    pub(crate) fallback_budget_micro_usd: Option<u64>,
    pub(crate) windows_sandbox: Option<String>,
    pub(crate) windows_allow_mxc: Option<bool>,
    pub(crate) project_root_markers: Option<Vec<String>>,
    /// `Some(true)` is an explicit user trust decision. An entry without a
    /// trust level is retained because Codex gives an exact cwd entry
    /// precedence over a repository-root entry.
    pub(crate) project_trust: std::collections::BTreeMap<PathBuf, Option<bool>>,
}

pub(crate) fn parse_config(text: &str) -> Result<ParsedConfig, ConfigValidationError> {
    let mut seen = BTreeSet::new();
    let mut section = None::<String>;
    let mut project_root_markers_continues = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if project_root_markers_continues {
            project_root_markers_continues = !toml_array_closes_on_line(line);
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let header = line
                .split_once('#')
                .map_or(line, |(header, _)| header)
                .trim();
            if header == "[windows]" {
                if !seen.insert(header.to_owned()) {
                    return Err(ConfigValidationError::TablesUnsupported);
                }
                section = Some("windows".to_owned());
                continue;
            }
            if header.starts_with("[projects.")
                && header.ends_with(']')
                && !header.starts_with("[[")
            {
                if !seen.insert(header.to_owned()) {
                    return Err(ConfigValidationError::TablesUnsupported);
                }
                // TOML parses and validates the quoted project key below. Keep
                // its full spelling here so duplicate assignments in distinct
                // project tables do not collide.
                section = Some(header[1..header.len() - 1].to_owned());
                continue;
            }
            if !seen.insert(header.to_owned()) {
                return Err(ConfigValidationError::TablesUnsupported);
            }
            return Err(ConfigValidationError::TablesUnsupported);
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(ConfigValidationError::ExpectedAssignment);
        };
        let key = key.trim();
        let full_key = match section.as_deref() {
            Some("windows") => format!("windows.{key}"),
            Some(project) if project.starts_with("projects.") => format!("{project}.{key}"),
            _ => key.to_owned(),
        };
        if !seen.insert(full_key.clone()) {
            return Err(ConfigValidationError::DuplicateKey(full_key));
        }
        if full_key == "windows.allow_mxc"
            && !matches!(
                value.split_once('#').map_or(value, |(v, _)| v).trim(),
                "true" | "false"
            )
        {
            return Err(ConfigValidationError::InvalidWindowsMxcAllowed);
        }
        let value_is_valid =
            if full_key == "windows.allow_mxc" || full_key == "project_root_markers" {
                true
            } else {
                is_single_line_quoted_string(value)
            };
        if !value_is_valid {
            return Err(ConfigValidationError::ExpectedQuotedString);
        }
        if full_key == "project_root_markers" {
            project_root_markers_continues = !toml_array_closes_on_line(value);
        }
    }
    let values =
        toml::from_str::<toml::Value>(text).map_err(|_| ConfigValidationError::InvalidToml)?;
    let values = values
        .as_table()
        .ok_or(ConfigValidationError::InvalidToml)?;
    let mut parsed = ParsedConfig::default();
    for (key, value) in values {
        if key == "windows" {
            let windows = value.as_table().ok_or(ConfigValidationError::InvalidToml)?;
            for (windows_key, windows_value) in windows {
                match windows_key.as_str() {
                    "sandbox" => {
                        let sandbox = windows_value
                            .as_str()
                            .ok_or(ConfigValidationError::ExpectedQuotedString)?;
                        if !matches!(sandbox, "elevated" | "unelevated" | "mxc") {
                            return Err(ConfigValidationError::InvalidWindowsSandbox);
                        }
                        parsed.windows_sandbox = Some(sandbox.to_owned());
                    }
                    "allow_mxc" => {
                        parsed.windows_allow_mxc = Some(
                            windows_value
                                .as_bool()
                                .ok_or(ConfigValidationError::InvalidWindowsMxcAllowed)?,
                        );
                    }
                    _ => return Err(ConfigValidationError::UnknownKey),
                }
            }
            continue;
        }
        if key == "projects" {
            let projects = value.as_table().ok_or(ConfigValidationError::InvalidToml)?;
            for (project_path, project_value) in projects {
                let path = PathBuf::from(project_path);
                if !path.is_absolute() {
                    return Err(ConfigValidationError::InvalidProjectTrustPath);
                }
                let project = project_value
                    .as_table()
                    .ok_or(ConfigValidationError::InvalidToml)?;
                let mut trust_level = None;
                for (project_key, project_value) in project {
                    if project_key != "trust_level" {
                        return Err(ConfigValidationError::UnknownKey);
                    }
                    let value = project_value
                        .as_str()
                        .ok_or(ConfigValidationError::InvalidProjectTrustLevel)?;
                    trust_level = Some(match value {
                        "trusted" => true,
                        "untrusted" => false,
                        _ => return Err(ConfigValidationError::InvalidProjectTrustLevel),
                    });
                }
                parsed.project_trust.insert(path, trust_level);
            }
            continue;
        }
        if key == "project_root_markers" {
            let markers = value
                .as_array()
                .ok_or(ConfigValidationError::InvalidProjectRootMarkers)?;
            let mut parsed_markers = Vec::with_capacity(markers.len());
            for marker in markers {
                let marker = marker
                    .as_str()
                    .ok_or(ConfigValidationError::InvalidProjectRootMarkers)?;
                parsed_markers.push(marker.to_owned());
            }
            parsed.project_root_markers = Some(parsed_markers);
            continue;
        }
        let value = value
            .as_str()
            .ok_or(ConfigValidationError::ExpectedQuotedString)?
            .to_owned();
        if value.is_empty() {
            return Err(ConfigValidationError::EmptyValue(key.to_owned()));
        }
        if value.chars().any(char::is_control) {
            return Err(ConfigValidationError::ControlCharacters(key.to_owned()));
        }
        match key.as_str() {
            "provider" => parsed.provider = Some(value),
            "model" => parsed.model = Some(value),
            "routing_mode" => {
                let mode = match value.as_str() {
                    "manual" => RoutingMode::Manual,
                    "automatic" => RoutingMode::Automatic,
                    _ => return Err(ConfigValidationError::InvalidRoutingMode),
                };
                parsed.routing_mode = Some(mode);
            }
            "allow_cross_provider_data_transfer" => {
                let enabled = match value.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(ConfigValidationError::InvalidCrossProviderTransfer),
                };
                parsed.allow_cross_provider_data_transfer = Some(enabled);
            }
            "fallback_budget_micro_usd" => {
                let budget = value
                    .parse::<u64>()
                    .ok()
                    .filter(|budget| *budget > 0 && *budget <= MAX_FALLBACK_BUDGET_MICRO_USD)
                    .ok_or(ConfigValidationError::InvalidFallbackBudget)?;
                parsed.fallback_budget_micro_usd = Some(budget);
            }
            _ => {
                return Err(ConfigValidationError::UnknownKey);
            }
        }
    }
    Ok(parsed)
}

fn toml_array_closes_on_line(value: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for character in value.chars() {
        if quote == Some('"') && escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && character == '\\' {
            escaped = true;
            continue;
        }
        if let Some(active_quote) = quote {
            if character == active_quote {
                quote = None;
            }
            continue;
        }
        match character {
            '"' | '\'' => quote = Some(character),
            '#' => return false,
            ']' => return true,
            _ => {}
        }
    }
    false
}

fn is_single_line_quoted_string(value: &str) -> bool {
    let value = value.trim_start();
    let Some(quote) = value
        .chars()
        .next()
        .filter(|quote| matches!(quote, '"' | '\''))
    else {
        return false;
    };
    if value.starts_with(&quote.to_string().repeat(3)) {
        return false;
    }

    let mut escaped = false;
    let mut closing_quote = None;
    for (index, character) in value[1..].char_indices() {
        if quote == '"' && escaped {
            escaped = false;
        } else if quote == '"' && character == '\\' {
            escaped = true;
        } else if character == quote {
            closing_quote = Some(index);
            break;
        }
    }
    let Some(closing_quote) = closing_quote else {
        return false;
    };
    let trailing = value[closing_quote + 2..].trim();
    trailing.is_empty() || trailing.starts_with('#')
}

pub(crate) const MAX_FALLBACK_BUDGET_MICRO_USD: u64 = 1_000_000_000;

/// Qualification-only owner controller: the pinned Codex legacy feature table,
/// restricted to arguments the explicit native proxy can actually enforce.
/// This does not change the ordinary config parser or activate a route.
#[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(crate) fn parse_qualified_network_controller(
    text: &str,
) -> Result<
    (
        ParsedConfig,
        Option<rejentt_network_proxy::NetworkProxyConfig>,
    ),
    ConfigValidationError,
> {
    use rejentt_network_proxy::{NetworkDomainPermissions, NetworkProxyConfig};

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Controller {
        enabled: bool,
        #[serde(default)]
        allow_upstream_proxy: bool,
        #[serde(default)]
        domains: Option<NetworkDomainPermissions>,
    }

    // The full TOML parser rejects duplicate tables, keys and domain entries.
    // Retain the original text for the existing restrictive non-network parser.
    let mut values =
        toml::from_str::<toml::Table>(text).map_err(|_| ConfigValidationError::InvalidToml)?;
    let mut ordinary = String::new();
    let mut in_controller = false;
    let mut saw_controller = false;
    for line in text.lines() {
        let header = line
            .trim()
            .split_once('#')
            .map_or(line.trim(), |(h, _)| h.trim());
        if header.starts_with('[') {
            in_controller = header == "[features.network_proxy]";
            saw_controller |= in_controller;
        }
        if !in_controller {
            ordinary.push_str(line);
            ordinary.push('\n');
        }
    }
    let parsed = parse_config(&ordinary)?;
    let Some(features) = values.remove("features") else {
        return Ok((parsed, None));
    };
    let mut features = features
        .try_into::<toml::Table>()
        .map_err(|_| ConfigValidationError::InvalidToml)?;
    let entry = features
        .remove("network_proxy")
        .ok_or(ConfigValidationError::UnknownKey)?;
    if !saw_controller || !features.is_empty() {
        return Err(ConfigValidationError::UnknownKey);
    }
    let controller: Controller = entry
        .try_into()
        .map_err(|_| ConfigValidationError::InvalidToml)?;
    if controller.allow_upstream_proxy {
        return Err(ConfigValidationError::UnknownKey);
    }
    Ok((
        parsed,
        Some(NetworkProxyConfig {
            enabled: controller.enabled,
            domains: controller.domains,
            enable_socks5: true,
            enable_socks5_udp: false,
            allow_upstream_proxy: false,
            ..NetworkProxyConfig::default()
        }),
    ))
}
