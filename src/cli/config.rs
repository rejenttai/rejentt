//! Optional user-level defaults for `rejentt task`.
//!
//! The file contains optional model defaults and Codex-compatible Windows
//! backend preferences. Credentials are kept in a separate per-user credential
//! store; environment variables override the stored values.
//!
//! Rejentt reads the file only from the user's own configuration location, never
//! from a task workspace, so repository contents cannot change which service
//! receives task data.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub(super) const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const CONFIG_DIRECTORY: &str = "rejentt";
const CONFIG_FILE: &str = "config.toml";

/// Configuration failures retain I/O causes, but never retain TOML input or values.
#[derive(Debug)]
pub(super) enum ConfigLoadError {
    RelativeExplicitPath,
    Io {
        path: PathBuf,
        source: io::Error,
    },
    NotRegularFile {
        path: PathBuf,
    },
    TooLarge {
        path: PathBuf,
    },
    InvalidUtf8 {
        path: PathBuf,
    },
    Invalid {
        path: PathBuf,
        problem: ConfigValidationError,
    },
}

impl std::fmt::Display for ConfigLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RelativeExplicitPath => f.write_str("REJENTT_CONFIG must be an absolute path"),
            Self::Io { path, source } => write!(
                f,
                "cannot read config file '{}': {}",
                path.display(),
                source.kind()
            ),
            Self::NotRegularFile { path } => {
                write!(f, "config file '{}' is not a regular file", path.display())
            }
            Self::TooLarge { path } => write!(
                f,
                "config file '{}' is larger than {MAX_CONFIG_BYTES} bytes",
                path.display()
            ),
            Self::InvalidUtf8 { path } => {
                write!(f, "config file '{}' is not valid UTF-8", path.display())
            }
            Self::Invalid { path, problem } => {
                write!(f, "invalid config file '{}': {problem}", path.display())
            }
        }
    }
}

impl std::error::Error for ConfigLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Invalid { problem, .. } => Some(problem),
            _ => None,
        }
    }
}

/// Safe parse and validation details. Keys preserve existing diagnostics; values
/// and the upstream TOML error (which can include input excerpts) are discarded.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfigValidationError {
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

/// Model selection defaults loaded from a configuration file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ModelDefaults {
    pub(crate) model: String,
    pub(crate) provider: Option<String>,
    pub(crate) routing_mode: RoutingMode,
    pub(crate) allow_cross_provider_data_transfer: bool,
    /// A configured ceiling enables bounded fallback; `None` keeps it disabled.
    pub(crate) fallback_budget_micro_usd: Option<u64>,
    pub(crate) path: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum RoutingMode {
    #[default]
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

pub(super) fn validate_route_settings(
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
pub(super) struct ParsedConfig {
    pub(super) provider: Option<String>,
    pub(super) model: Option<String>,
    pub(super) routing_mode: Option<RoutingMode>,
    pub(super) allow_cross_provider_data_transfer: Option<bool>,
    pub(super) fallback_budget_micro_usd: Option<u64>,
    pub(super) windows_sandbox: Option<String>,
    pub(super) windows_allow_mxc: Option<bool>,
    pub(super) project_root_markers: Option<Vec<String>>,
    /// `Some(true)` is an explicit user trust decision. An entry without a
    /// trust level is retained because Codex gives an exact cwd entry
    /// precedence over a repository-root entry.
    pub(super) project_trust: std::collections::BTreeMap<PathBuf, Option<bool>>,
}

/// Windows backend defaults from the trusted user configuration file.
#[derive(Debug, Default, PartialEq, Eq)]
#[cfg(any(windows, test))]
pub(crate) struct WindowsSandboxDefaults {
    pub(crate) sandbox: Option<String>,
    pub(crate) allow_mxc: Option<bool>,
}

/// Chooses the configuration file location.
///
/// `REJENTT_CONFIG` wins, then `XDG_CONFIG_HOME`, then `HOME/.config`. Every
/// location must be an absolute path; empty values are treated as unset, and a
/// relative `XDG_CONFIG_HOME` or `HOME` is ignored as the XDG specification
/// requires. A relative explicit config path is rejected so a typo cannot silently
/// select a different file.
pub(super) fn config_path(
    explicit: Option<OsString>,
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<Option<PathBuf>, ConfigLoadError> {
    if let Some(explicit) = explicit.filter(|value| !value.is_empty()) {
        let path = PathBuf::from(explicit);
        if !path.is_absolute() {
            return Err(ConfigLoadError::RelativeExplicitPath);
        }
        return Ok(Some(path));
    }
    Ok(ordinary_config_path(xdg_config_home, home))
}

pub(super) fn ordinary_config_path(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(base) = absolute_directory(xdg_config_home) {
        return Some(base.join(CONFIG_DIRECTORY).join(CONFIG_FILE));
    }
    absolute_directory(home).map(|base| {
        base.join(".config")
            .join(CONFIG_DIRECTORY)
            .join(CONFIG_FILE)
    })
}

fn absolute_directory(value: Option<OsString>) -> Option<PathBuf> {
    value
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Loads model defaults from `path`.
///
/// Returns `Ok(None)` when the file does not exist or sets neither key. Any
/// other problem is reported so a broken file never silently changes where task
/// data goes.
pub(super) fn load_model_defaults(path: &Path) -> Result<Option<ModelDefaults>, ConfigLoadError> {
    let Some(text) = read_config_text(path)? else {
        return Ok(None);
    };
    let parsed = parse_config(&text).map_err(|problem| ConfigLoadError::Invalid {
        path: path.to_path_buf(),
        problem,
    })?;
    let has_routing_settings = parsed.routing_mode.is_some()
        || parsed.allow_cross_provider_data_transfer.is_some()
        || parsed.fallback_budget_micro_usd.is_some();
    let Some(model) = parsed.model else {
        if parsed.provider.is_some() {
            return Err(ConfigLoadError::Invalid {
                path: path.to_path_buf(),
                problem: ConfigValidationError::ProviderRequiresModel,
            });
        }
        if has_routing_settings {
            return Err(ConfigLoadError::Invalid {
                path: path.to_path_buf(),
                problem: ConfigValidationError::RoutingRequiresModel,
            });
        }
        return Ok(None);
    };
    let routing_mode = parsed.routing_mode.unwrap_or_default();
    let allow_cross_provider_data_transfer =
        parsed.allow_cross_provider_data_transfer.unwrap_or(false);
    let fallback_budget_micro_usd = parsed.fallback_budget_micro_usd;
    validate_route_settings(
        routing_mode,
        allow_cross_provider_data_transfer,
        fallback_budget_micro_usd,
    )
    .map_err(|_| ConfigLoadError::Invalid {
        path: path.to_path_buf(),
        problem: ConfigValidationError::AutomaticRoutingRequired,
    })?;
    Ok(Some(ModelDefaults {
        model,
        provider: parsed.provider,
        routing_mode,
        allow_cross_provider_data_transfer,
        fallback_budget_micro_usd,
        path: path.to_path_buf(),
    }))
}

/// Loads Codex-compatible `[windows]` backend selection defaults.
///
/// Callers choose a host-owned configuration path. This function only parses
/// the same strict file format used for model defaults and never reads project
/// configuration on its own.
#[cfg(any(windows, test))]
pub(super) fn load_windows_sandbox_defaults(
    path: &Path,
) -> Result<Option<WindowsSandboxDefaults>, ConfigLoadError> {
    let Some(text) = read_config_text(path)? else {
        return Ok(None);
    };
    let parsed = parse_config(&text).map_err(|problem| ConfigLoadError::Invalid {
        path: path.to_path_buf(),
        problem,
    })?;
    if parsed.windows_sandbox.is_none() && parsed.windows_allow_mxc.is_none() {
        return Ok(None);
    }
    Ok(Some(WindowsSandboxDefaults {
        sandbox: parsed.windows_sandbox,
        allow_mxc: parsed.windows_allow_mxc,
    }))
}

fn read_config_text(path: &Path) -> Result<Option<String>, ConfigLoadError> {
    let io_error = |source| ConfigLoadError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(io_error(cause)),
    };
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(ConfigLoadError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigLoadError::TooLarge {
            path: path.to_path_buf(),
        });
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| ConfigLoadError::InvalidUtf8 {
            path: path.to_path_buf(),
        })
}

pub(super) fn parse_config(text: &str) -> Result<ParsedConfig, ConfigValidationError> {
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

/// Qualification-only owner controller: the pinned Codex legacy feature table,
/// restricted to arguments the explicit native proxy can actually enforce.
/// This does not change the ordinary config parser or activate a route.
#[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(super) fn parse_qualified_network_controller(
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

pub(super) const MAX_FALLBACK_BUDGET_MICRO_USD: u64 = 1_000_000_000;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn os(value: &str) -> Option<OsString> {
        Some(OsString::from(value))
    }

    #[test]
    fn validation_categories_preserve_exact_diagnostics() {
        use ConfigValidationError::*;
        for (text, expected, message) in [
            ("[model]", TablesUnsupported, "tables are not supported"),
            ("model", ExpectedAssignment, "expected key = \"value\""),
            ("model = 'a'\nmodel = 'b'", DuplicateKey("model".into()), "duplicate key 'model'"),
            ("model = unquoted", ExpectedQuotedString, "values must be single-line, double-quoted or single-quoted strings"),
            (r#"model = "bad\q""#, InvalidToml, "invalid TOML syntax; values must be quoted strings"),
            ("model = ''", EmptyValue("model".into()), "model must not be empty"),
            (r#"model = "a\nb""#, ControlCharacters("model".into()), "model must not contain control characters"),
            ("unsupported = 'value'", UnknownKey, "unknown key (supported keys: provider, model, routing_mode, allow_cross_provider_data_transfer, fallback_budget_micro_usd, project_root_markers, windows.sandbox, windows.allow_mxc, projects.<path>.trust_level)"),
            ("routing_mode = 'other'", InvalidRoutingMode, "routing_mode must be manual or automatic"),
            ("allow_cross_provider_data_transfer = 'other'", InvalidCrossProviderTransfer, "allow_cross_provider_data_transfer must be true or false"),
            ("fallback_budget_micro_usd = '0'", InvalidFallbackBudget, "fallback budget must be between 1 and 1000000000 micro-USD"),
            ("fallback_budget_micro_usd = '1000000001'", InvalidFallbackBudget, "fallback budget must be between 1 and 1000000000 micro-USD"),
            ("fallback_budget_micro_usd = 'invalid'", InvalidFallbackBudget, "fallback budget must be between 1 and 1000000000 micro-USD"),
            ("[windows]\nsandbox = 'automatic'", InvalidWindowsSandbox, "windows.sandbox must be elevated, unelevated, or mxc"),
            ("[windows]\nallow_mxc = 'false'", InvalidWindowsMxcAllowed, "windows.allow_mxc must be true or false"),
        ] {
            let actual = parse_config(text).unwrap_err();
            assert_eq!(actual, expected);
            assert_eq!(actual.to_string(), message);
        }
    }

    #[test]
    fn missing_model_and_routing_conflicts_remain_distinct() {
        use ConfigValidationError::*;
        let directory = TempDir::new();
        for (text, expected, message) in [
            (
                "provider = 'openai'",
                ProviderRequiresModel,
                "provider requires model",
            ),
            (
                "routing_mode = 'manual'",
                RoutingRequiresModel,
                "routing settings require a model default",
            ),
            (
                "model = 'm'\nallow_cross_provider_data_transfer = 'true'",
                AutomaticRoutingRequired,
                "cross-provider routing and fallback require automatic routing",
            ),
        ] {
            let path = directory.write_file("config.toml", text.as_bytes());
            let actual = load_model_defaults(&path).unwrap_err();
            assert_eq!(
                actual.to_string(),
                format!("invalid config file '{}': {message}", path.display())
            );
            assert!(
                matches!(actual, ConfigLoadError::Invalid { path: actual_path, problem } if actual_path == path && problem == expected)
            );
        }
    }

    #[test]
    fn file_failures_have_typed_categories_and_preserve_messages() {
        let directory = TempDir::new();
        let path = directory.write_file("config.toml", &vec![b'#'; MAX_CONFIG_BYTES as usize + 1]);
        let actual = read_config_text(&path).unwrap_err();
        assert_eq!(
            actual.to_string(),
            format!(
                "config file '{}' is larger than 16384 bytes",
                path.display()
            )
        );
        assert!(matches!(actual, ConfigLoadError::TooLarge { .. }));
        let path = directory.write_file("config.toml", &[0xff]);
        let actual = read_config_text(&path).unwrap_err();
        assert_eq!(
            actual.to_string(),
            format!("config file '{}' is not valid UTF-8", path.display())
        );
        assert!(matches!(actual, ConfigLoadError::InvalidUtf8 { .. }));
        // Unix permits opening a directory before metadata rejects its type.
        #[cfg(unix)]
        {
            let actual = read_config_text(directory.path()).unwrap_err();
            assert_eq!(
                actual.to_string(),
                format!(
                    "config file '{}' is not a regular file",
                    directory.path().display()
                )
            );
            assert!(matches!(actual, ConfigLoadError::NotRegularFile { .. }));
        }
        let actual = config_path(os("relative.toml"), None, None).unwrap_err();
        assert!(matches!(actual, ConfigLoadError::RelativeExplicitPath));
        assert_eq!(
            actual.to_string(),
            "REJENTT_CONFIG must be an absolute path"
        );
    }

    #[test]
    fn io_failure_preserves_original_source_and_kind() {
        use std::error::Error;
        let directory = TempDir::new();
        let parent = directory.write_file("ordinary-file", b"not a directory");
        let path = parent.join("config.toml");
        let expected = File::open(&path).unwrap_err();
        assert_ne!(expected.kind(), io::ErrorKind::NotFound);
        let actual = read_config_text(&path).unwrap_err();
        let source = actual
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(source.kind(), expected.kind());
        assert_eq!(source.raw_os_error(), expected.raw_os_error());
        assert_eq!(
            actual.to_string(),
            format!(
                "cannot read config file '{}': {}",
                path.display(),
                expected.kind()
            )
        );
        assert!(matches!(actual, ConfigLoadError::Io { .. }));
    }

    #[test]
    fn errors_discard_values_and_toml_input_through_the_source_chain() {
        use std::error::Error;
        let directory = TempDir::new();
        for text in [
            r#"model = "private-value\q""#,
            "api_key = 'private-value'",
            "routing_mode = 'private-value'",
            "allow_cross_provider_data_transfer = 'private-value'",
            "fallback_budget_micro_usd = 'private-value'",
            r#"model = "private-value\n""#,
            "model = 'private-value'\nmodel = 'private-value'",
        ] {
            let path = directory.write_file("config.toml", text.as_bytes());
            let actual = load_model_defaults(&path).unwrap_err();
            let mut current: Option<&(dyn Error + 'static)> = Some(&actual);
            while let Some(error) = current {
                for rendered in [error.to_string(), format!("{error:?}")] {
                    assert!(!rendered.contains("private-value"), "{rendered}");
                    assert!(!rendered.contains(text), "{rendered}");
                }
                assert!(!error.is::<toml::de::Error>());
                current = error.source();
            }
        }
    }

    #[test]
    fn path_prefers_explicit_then_xdg_then_home() {
        assert_eq!(
            config_path(os("/etc/k.toml"), os("/xdg"), os("/home/u")).unwrap(),
            Some(PathBuf::from("/etc/k.toml"))
        );
        assert_eq!(
            config_path(None, os("/xdg"), os("/home/u")).unwrap(),
            Some(PathBuf::from("/xdg/rejentt/config.toml"))
        );
        assert_eq!(
            config_path(None, None, os("/home/u")).unwrap(),
            Some(PathBuf::from("/home/u/.config/rejentt/config.toml"))
        );
    }

    #[test]
    fn path_ignores_empty_and_relative_base_directories() {
        assert_eq!(
            config_path(os(""), os(""), os("/home/u")).unwrap(),
            Some(PathBuf::from("/home/u/.config/rejentt/config.toml"))
        );
        assert_eq!(
            config_path(None, os("relative"), os("/home/u")).unwrap(),
            Some(PathBuf::from("/home/u/.config/rejentt/config.toml"))
        );
        assert_eq!(
            config_path(None, os("relative"), os("also/relative")).unwrap(),
            None
        );
        assert_eq!(config_path(None, None, None).unwrap(), None);
    }

    #[test]
    fn path_rejects_a_relative_explicit_override() {
        assert!(config_path(os("config.toml"), None, os("/home/u")).is_err());
    }

    #[test]
    fn parses_quoted_values_comments_and_blank_lines() {
        let parsed = parse_config(
            "# defaults\n\nprovider = \"gemini\" # hosted\n  model=\"gemini-2.5-flash\"\n",
        )
        .unwrap();
        assert_eq!(parsed.provider.as_deref(), Some("gemini"));
        assert_eq!(parsed.model.as_deref(), Some("gemini-2.5-flash"));
    }

    #[test]
    fn accepts_single_quoted_toml_strings() {
        let parsed = parse_config("model = 'qwen3'\n").unwrap();

        assert_eq!(parsed.model.as_deref(), Some("qwen3"));
    }

    #[test]
    fn parses_codex_windows_sandbox_settings_in_table_and_dotted_forms() {
        for text in [
            "[windows]\nsandbox = 'mxc'\nallow_mxc = false\n",
            "windows.sandbox = 'mxc'\nwindows.allow_mxc = false\n",
        ] {
            let parsed = parse_config(text).unwrap();
            assert_eq!(parsed.windows_sandbox.as_deref(), Some("mxc"));
            assert_eq!(parsed.windows_allow_mxc, Some(false));
        }
    }

    #[test]
    fn parses_only_explicit_native_project_trust_levels() {
        let trusted = std::env::temp_dir().join("rejentt-trusted-project");
        let untrusted = std::env::temp_dir().join("rejentt-untrusted-project");
        let unknown = std::env::temp_dir().join("rejentt-unknown-project");
        let key =
            |path: &Path| toml::Value::String(path.to_string_lossy().into_owned()).to_string();
        let text = format!(
            "[projects.{}]\ntrust_level = 'trusted'\n[projects.{}]\ntrust_level = \"untrusted\"\n[projects.{}]\n",
            key(&trusted),
            key(&untrusted),
            key(&unknown)
        );
        let parsed = parse_config(&text).unwrap();
        assert_eq!(parsed.project_trust.get(&trusted), Some(&Some(true)));
        assert_eq!(parsed.project_trust.get(&untrusted), Some(&Some(false)));
        assert_eq!(parsed.project_trust.get(&unknown), Some(&None));
    }

    #[test]
    fn rejects_relative_or_unknown_project_trust_settings() {
        for text in [
            "[projects.\"relative\"]\ntrust_level = \"trusted\"\n",
            "[projects.\"/work/project\"]\ntrust_level = \"maybe\"\n",
            "[projects.\"/work/project\"]\nmodel = \"untrusted-value\"\n",
        ] {
            assert!(parse_config(text).is_err(), "accepted {text:?}");
        }
    }

    #[test]
    fn parses_codex_project_root_markers_including_disabled_detection() {
        assert_eq!(
            parse_config("project_root_markers = [\".git\", \".hg\"]\n")
                .unwrap()
                .project_root_markers,
            Some(vec![".git".to_owned(), ".hg".to_owned()])
        );
        assert_eq!(
            parse_config("project_root_markers = []\n")
                .unwrap()
                .project_root_markers,
            Some(Vec::new())
        );
        assert!(parse_config("project_root_markers = [\".git\", 3]\n").is_err());
        assert_eq!(
            parse_config(
                "project_root_markers = [\n  \".git\", # repository root\n  \".hg\",\n]\n"
            )
            .unwrap()
            .project_root_markers,
            Some(vec![".git".to_owned(), ".hg".to_owned()])
        );
    }

    #[test]
    fn windows_settings_can_share_the_user_model_config_without_changing_model_defaults() {
        let directory = TempDir::new();
        let path = directory.write_file(
            "config.toml",
            b"model = 'qwen3'\n[windows]\nsandbox = 'unelevated'\nallow_mxc = false\n",
        );

        let model = load_model_defaults(&path).unwrap().unwrap();
        assert_eq!(model.model, "qwen3");
        let windows = load_windows_sandbox_defaults(&path).unwrap().unwrap();
        assert_eq!(windows.sandbox.as_deref(), Some("unelevated"));
        assert_eq!(windows.allow_mxc, Some(false));
    }

    #[test]
    fn rejects_unsupported_or_malformed_lines() {
        for (text, fragment) in [
            ("[model]\n", "tables"),
            ("model\n", "expected key"),
            ("model = qwen3\n", "double-quoted"),
            ("model = \"\"\"qwen3\"\"\"\n", "double-quoted"),
            ("model = \"qwen3\n", "double-quoted"),
            ("model = \"qwen3\" extra\n", "double-quoted"),
            ("model = \"\"\n", "must not be empty"),
            ("model = \"a\\nb\"\n", "control characters"),
            ("api_key = \"secret\"\n", "unknown key"),
            ("model = \"a\"\nmodel = \"b\"\n", "duplicate"),
        ] {
            let error = parse_config(text).unwrap_err();
            assert!(error.to_string().contains(fragment), "{text:?} -> {error}");
        }
    }

    #[test]
    fn errors_never_echo_secret_looking_values() {
        let error = parse_config("api_key = \"sk-very-secret\"\n").unwrap_err();
        assert!(!error.to_string().contains("sk-very-secret"), "{error}");
    }

    #[test]
    fn missing_file_and_empty_file_yield_no_defaults() {
        let directory = TempDir::new();
        assert_eq!(
            load_model_defaults(&directory.path().join("absent.toml")).unwrap(),
            None
        );
        let path = directory.write_file("config.toml", b"# nothing here\n");
        assert_eq!(load_model_defaults(&path).unwrap(), None);
    }

    #[test]
    fn loads_model_with_optional_provider() {
        let directory = TempDir::new();
        let path = directory.write_file("config.toml", b"model = \"qwen3\"\n");
        let defaults = load_model_defaults(&path).unwrap().unwrap();
        assert_eq!(defaults.model, "qwen3");
        assert_eq!(defaults.provider, None);
        assert_eq!(defaults.path, path);

        let path = directory.write_file("config.toml", b"provider = \"openai\"\nmodel = \"m\"\n");
        let defaults = load_model_defaults(&path).unwrap().unwrap();
        assert_eq!(defaults.provider.as_deref(), Some("openai"));
    }

    #[test]
    fn loads_automatic_routing_preferences_without_changing_manual_defaults() {
        let directory = TempDir::new();
        let path = directory.write_file(
            "config.toml",
            b"provider = \"openai\"\nmodel = \"gpt-4.1\"\nrouting_mode = \"automatic\"\nallow_cross_provider_data_transfer = \"true\"\nfallback_budget_micro_usd = \"2500000\"\n",
        );
        let defaults = load_model_defaults(&path).unwrap().unwrap();
        assert_eq!(defaults.routing_mode, RoutingMode::Automatic);
        assert!(defaults.allow_cross_provider_data_transfer);
        assert_eq!(defaults.fallback_budget_micro_usd, Some(2_500_000));

        let path = directory.write_file(
            "config.toml",
            b"provider = \"openai\"\nmodel = \"gpt-4.1\"\n",
        );
        let defaults = load_model_defaults(&path).unwrap().unwrap();
        assert_eq!(defaults.routing_mode, RoutingMode::Manual);
        assert!(!defaults.allow_cross_provider_data_transfer);
        assert_eq!(defaults.fallback_budget_micro_usd, None);
    }

    #[test]
    fn rejects_fallback_settings_without_automatic_routing() {
        let directory = TempDir::new();
        let path = directory.write_file(
            "config.toml",
            b"provider = \"openai\"\nmodel = \"gpt-4.1\"\nfallback_budget_micro_usd = \"1000000\"\n",
        );
        assert!(load_model_defaults(&path)
            .unwrap_err()
            .to_string()
            .contains("require automatic routing"));
    }

    #[test]
    fn provider_without_model_is_rejected() {
        let directory = TempDir::new();
        let path = directory.write_file("config.toml", b"provider = \"openai\"\n");
        let error = load_model_defaults(&path).unwrap_err();
        assert!(
            error.to_string().contains("provider requires model"),
            "{error}"
        );
    }

    #[test]
    fn rejects_oversized_non_utf8_and_non_regular_files() {
        let directory = TempDir::new();
        let oversized =
            directory.write_file("config.toml", &vec![b'#'; MAX_CONFIG_BYTES as usize + 1]);
        assert!(load_model_defaults(&oversized)
            .unwrap_err()
            .to_string()
            .contains("larger than"));

        let invalid = directory.write_file("config.toml", &[0xff, 0xfe, b'\n']);
        assert!(load_model_defaults(&invalid)
            .unwrap_err()
            .to_string()
            .contains("UTF-8"));

        assert!(load_model_defaults(directory.path())
            .unwrap_err()
            .to_string()
            .contains("not a regular file"));
    }

    #[test]
    fn accepts_a_file_exactly_at_the_size_limit() {
        let directory = TempDir::new();
        let path = directory.write_file("config.toml", &vec![b'#'; MAX_CONFIG_BYTES as usize]);
        assert_eq!(load_model_defaults(&path).unwrap(), None);
    }
}
