//! Shared CLI route resolution over catalog metadata and per-user evidence.

use super::config::load_model_defaults;
use super::model_catalog::{cache_path_for_user_settings, load_catalog, LoadedCatalog};
use super::model_evidence::records;
use super::provider_profiles::{load_provider_profiles, selected_profile};
use super::settings::{
    effective_credential_value, load_credentials, load_credentials_for_browse, user_settings_paths,
    valid_credential, CredentialStore, EffectiveCredentialValue, UserSettingsPaths,
    NVIDIA_NIM_API_KEY,
};
use super::setup_probe::{
    configuration_revision_for_provider, existing_provider_configuration_revision,
};
use super::{ModelDefaults, RoutingMode};
use crate::brain::capability_evidence::{
    now_unix_secs, resolve_provider_readiness, CapabilityFreshness,
};
use crate::brain::{
    provider_catalog_matches, provider_descriptors, AdapterId, ProviderDecisionSourceRegistry,
};
use crate::routing::{
    AutomaticRoutingRequest, CapabilityAssertion, CapabilityEvidenceFreshness, CapabilityName,
    CapabilityProvenance, CapabilitySupport, DeterministicModelRouter, ModelRouter,
    RoutingCandidate, RoutingDecision, RoutingRequest, RoutingSelection, SelectionPreference,
};

#[derive(Debug)]
pub(super) enum ModelRoutingError {
    Catalog(super::model_catalog::ModelCatalogError),
    Credentials(super::settings::CredentialStoreError),
    Profiles(super::provider_profiles::ProviderProfilesLoadError),
    Evidence(super::model_evidence::ModelEvidenceError),
    NoCandidate {
        decision: crate::routing::NoCandidate,
        origin: super::model_catalog::CatalogOrigin,
        stale: bool,
    },
}

impl std::fmt::Display for ModelRoutingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Catalog(cause) => std::fmt::Display::fmt(cause, formatter),
            Self::Credentials(cause) => std::fmt::Display::fmt(cause, formatter),
            Self::Profiles(cause) => std::fmt::Display::fmt(cause, formatter),
            Self::Evidence(cause) => std::fmt::Display::fmt(cause, formatter),
            Self::NoCandidate {
                decision,
                origin,
                stale,
            } => formatter.write_str(&format_no_candidate(decision, origin, *stale)),
        }
    }
}

impl std::error::Error for ModelRoutingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Catalog(cause) => Some(cause),
            Self::Credentials(cause) => Some(cause),
            Self::Profiles(cause) => Some(cause),
            Self::Evidence(cause) => Some(cause),
            Self::NoCandidate { .. } => None,
        }
    }
}

pub(super) struct RouteResolution {
    pub(super) selection: RoutingSelection,
    pub(super) request: AutomaticRoutingRequest,
    pub(super) candidates: Vec<RoutingCandidate>,
}

// Status must never recover interrupted writes, including when calculating
// automatic candidates in the separately stored NVIDIA credential namespace.
type CredentialReader =
    fn(&std::path::Path) -> Result<Option<CredentialStore>, super::settings::CredentialStoreError>;

struct CandidateBuildOptions<'a> {
    read_credentials: CredentialReader,
    paths: &'a UserSettingsPaths,
    credentials: &'a CredentialStore,
    evidence_records: &'a [crate::brain::capability_evidence::ProviderEvidenceRecord],
    anchor_provider: &'a str,
    allow_cross_provider_data_transfer: bool,
    compatible_only: bool,
    create_revision_key: bool,
}

/// Shared per-user model selection for command and terminal frontends.
///
/// The implementation owns catalog, credential, and probe-evidence lookup.
/// Callers can load non-secret model defaults and request a route, but never
/// receive credential-store access or implement provider readiness themselves.
pub(crate) struct ModelRoutingService {
    paths: UserSettingsPaths,
}

/// Entries with missing descriptions stay advisory. An explicit mismatch
/// cannot satisfy the text and function-tool contract of a session turn.
#[cfg(feature = "interactive-host")]
pub(super) fn session_model_supported(model: &crate::catalog_data::ModelSpec) -> bool {
    model.status.as_deref() != Some("deprecated")
        && model.tool_calling != Some(false)
        && ["input", "output"].iter().all(|kind| {
            model
                .modalities
                .as_ref()
                .and_then(|m| m.get(*kind))
                .and_then(serde_json::Value::as_array)
                .is_none_or(|values| values.iter().any(|value| value == "text"))
        })
}

/// Resolve the same bounded key for picker readiness and native admission.
/// The browse copy is wiped on drop and an invalid override never falls back.
#[cfg(feature = "interactive-host")]
pub(super) fn session_profile_key(
    name: &str,
    saved: impl FnOnce() -> Option<String>,
) -> Option<zeroize::Zeroizing<String>> {
    let value = match std::env::var(name) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => saved()?,
        Err(std::env::VarError::NotUnicode(_)) => return None,
    };
    let key = zeroize::Zeroizing::new(value);
    valid_credential(&key).then_some(key)
}

impl ModelRoutingService {
    /// Opens the ordinary settings location for the current user.
    pub(crate) fn for_current_user() -> Option<Self> {
        user_settings_paths().map(|paths| Self { paths })
    }

    pub(super) fn for_user_settings(paths: &UserSettingsPaths) -> Self {
        Self {
            paths: paths.clone(),
        }
    }

    /// Reads the user's non-secret model and routing preferences.
    pub(super) fn load_user_defaults(
        &self,
    ) -> Result<Option<ModelDefaults>, super::config::ConfigLoadError> {
        load_model_defaults(&self.paths.model)
    }

    /// Resolves the route shown by setup/status and future frontends.
    pub(super) fn configured_route(
        &self,
        defaults: &ModelDefaults,
    ) -> Result<RoutingSelection, ModelRoutingError> {
        if defaults.routing_mode == RoutingMode::Manual {
            return Ok(manual_route(defaults));
        }
        resolve_automatic_route(
            defaults,
            &self.paths,
            false,
            false,
            load_credentials_for_browse,
        )
        .map(|resolution| resolution.selection)
    }

    /// A display-only catalog snapshot. Deliberately avoids evidence stores,
    /// task routing, and any credential transaction recovery.
    #[cfg(feature = "interactive-host")]
    pub(super) fn configured_model_groups(
        &self,
    ) -> std::io::Result<Vec<crate::frontend::configured_models::ConfiguredModelGroup<'static>>>
    {
        self.configured_model_groups_with_policy(true)
    }

    #[cfg(feature = "interactive-host")]
    fn configured_model_groups_with_policy(
        &self,
        strict: bool,
    ) -> std::io::Result<Vec<crate::frontend::configured_models::ConfiguredModelGroup<'static>>>
    {
        use super::setup_probe::{provider_auth_values, provider_is_configured};
        use std::collections::BTreeMap;
        use zeroize::Zeroize;

        let shared = std::cell::OnceCell::new();
        let isolated = std::cell::OnceCell::new();
        let load_shared =
            || shared.get_or_init(|| load_credentials_for_browse(&self.paths.credentials));
        if strict {
            load_shared()
                .as_ref()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        let empty = CredentialStore::empty();
        let registry = ProviderDecisionSourceRegistry::with_builtins();
        let mut readiness = BTreeMap::new();
        for descriptor in provider_descriptors().iter().copied() {
            if descriptor.catalog_provider_ids.is_empty()
                || !registry.contains(descriptor.adapter_id)
            {
                continue;
            }
            let credentials = if !descriptor
                .auth_fields
                .iter()
                .any(|field| std::env::var_os(field.name).is_none())
            {
                &empty
            } else {
                let result = if descriptor
                    .auth_fields
                    .iter()
                    .any(|field| field.name == NVIDIA_NIM_API_KEY)
                {
                    isolated.get_or_init(|| {
                        load_credentials_for_browse(&self.paths.nvidia_nim_credentials())
                    })
                } else {
                    load_shared()
                };
                result
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .unwrap_or(&empty)
            };
            let mut fields: Vec<_> = provider_auth_values(descriptor, credentials).collect();
            let configured = provider_is_configured(descriptor, &fields);
            for (_, value) in &mut fields {
                value.zeroize();
            }
            readiness.insert(
                descriptor.selector,
                resolve_provider_readiness(
                    true,
                    true,
                    configured,
                    CapabilityFreshness::Missing,
                    None,
                ),
            );
        }
        crate::frontend::configured_models::browse(&readiness).map_err(std::io::Error::other)
    }

    /// Native picker snapshot including configured, catalog-linked profiles.
    /// Catalog metadata cannot supply credentials, protocol, or destinations.
    #[cfg(feature = "interactive-host")]
    pub(super) fn session_model_groups(
        &self,
    ) -> std::io::Result<Vec<crate::frontend::configured_models::SessionModelGroup<'static>>> {
        use crate::frontend::configured_models::SessionModelGroup;

        let mut groups: Vec<_> = self
            .configured_model_groups_with_policy(false)?
            .into_iter()
            .map(SessionModelGroup::from)
            .collect();
        let Ok(profiles) = load_provider_profiles(&self.paths.provider_profiles) else {
            // Invalid custom settings cannot admit custom routes and must not
            // withhold independent built-in choices.
            groups.sort_unstable_by(|a, b| a.provider_id.cmp(&b.provider_id));
            return Ok(groups);
        };
        let credentials = std::cell::OnceCell::new();
        let index = crate::catalog_data::embedded_model_index().map_err(std::io::Error::other)?;
        let registry = ProviderDecisionSourceRegistry::with_builtins();
        for profile in &profiles {
            let Some(catalog_id) = profile.catalog_provider_id.as_deref() else {
                continue;
            };
            if !profile.enabled
                || !registry.contains(profile.protocol.decision_protocol().adapter_id())
            {
                continue;
            }
            let Some((binding, deployment)) = super::provider_profiles::session_connection(
                &self.paths.provider_profiles,
                profile,
            ) else {
                continue;
            };
            let models: Vec<_> = index
                .for_catalog_provider(catalog_id)
                .iter()
                .filter(|model| session_model_supported(model))
                .filter(|model| {
                    deployment
                        .as_ref()
                        .is_none_or(|mapping| mapping.catalog_model == model.id)
                })
                .filter(|model| {
                    super::provider_profiles::selected_session_profile(
                        &profiles,
                        &profile.id,
                        model.id.as_str(),
                    )
                    .is_ok()
                })
                .collect();
            let Some(first) = models.first() else {
                continue;
            };
            let Ok(route) = super::provider_profiles::selected_session_profile(
                &profiles,
                &profile.id,
                first.id.as_str(),
            ) else {
                continue;
            };
            let configured = route.credential_name().is_none_or(|name| {
                session_profile_key(&name, || {
                    credentials
                        .get_or_init(|| {
                            load_credentials_for_browse(&self.paths.credentials)
                                .ok()
                                .flatten()
                        })
                        .as_ref()?
                        .get(&name)
                        .map(str::to_owned)
                })
                .is_some()
            });
            if configured {
                groups.push(SessionModelGroup {
                    provider_id: profile.id.clone(),
                    label: profile.label.clone(),
                    catalog_provider_id: Some(catalog_id.to_owned()),
                    connection_binding: Some(binding),
                    models,
                });
            }
        }
        groups.sort_unstable_by(|a, b| a.provider_id.cmp(&b.provider_id));
        Ok(groups)
    }

    pub(super) fn provider_readiness_for_default(
        &self,
        defaults: &ModelDefaults,
    ) -> Result<Option<crate::routing::ProviderReadiness>, ModelRoutingError> {
        provider_readiness_for_default(&self.paths, defaults)
    }

    pub(super) fn resolve_for_task(
        &self,
        defaults: &ModelDefaults,
        compatible_only: bool,
        create_revision_key: bool,
    ) -> Result<RouteResolution, ModelRoutingError> {
        self.resolve(defaults, compatible_only, create_revision_key)
    }

    fn resolve(
        &self,
        defaults: &ModelDefaults,
        compatible_only: bool,
        create_revision_key: bool,
    ) -> Result<RouteResolution, ModelRoutingError> {
        resolve_automatic_route(
            defaults,
            &self.paths,
            compatible_only,
            create_revision_key,
            load_credentials,
        )
    }
}

fn manual_route(defaults: &ModelDefaults) -> RoutingSelection {
    RoutingSelection {
        provider: Some(defaults.provider.as_deref().unwrap_or("ollama").to_owned()),
        model: defaults.model.clone(),
        reason: crate::routing::SelectionReasonCode::ManualOverride,
    }
}

fn resolve_automatic_route(
    defaults: &ModelDefaults,
    paths: &UserSettingsPaths,
    compatible_only: bool,
    create_revision_key: bool,
    read_credentials: CredentialReader,
) -> Result<RouteResolution, ModelRoutingError> {
    let catalog = load_catalog(Some(&cache_path_for_user_settings(&paths.model)))
        .map_err(ModelRoutingError::Catalog)?;
    let credentials = read_credentials(&paths.credentials)
        .map_err(ModelRoutingError::Credentials)?
        .unwrap_or_else(CredentialStore::empty);
    let evidence_records = records(&paths.model_evidence).map_err(ModelRoutingError::Evidence)?;
    let request = AutomaticRoutingRequest {
        required_capabilities: vec![CapabilityName::DecisionRequest, CapabilityName::ToolCalling],
        minimum_context_window_tokens: Some(1),
        minimum_output_tokens: Some(1),
        maximum_estimated_cost_micro_usd: defaults.fallback_budget_micro_usd,
        preferences: vec![SelectionPreference::LowestLatency],
    };
    let candidates = build_candidates(
        &catalog,
        CandidateBuildOptions {
            read_credentials,
            paths,
            credentials: &credentials,
            evidence_records: &evidence_records,
            anchor_provider: defaults.provider.as_deref().unwrap_or("ollama"),
            allow_cross_provider_data_transfer: defaults.allow_cross_provider_data_transfer,
            compatible_only,
            create_revision_key,
        },
    )?;
    let decision =
        DeterministicModelRouter.route(&RoutingRequest::Automatic(request.clone()), &candidates);
    let selection = match decision {
        RoutingDecision::Selected(selection) => selection,
        RoutingDecision::NoCandidate(reason) => {
            return Err(ModelRoutingError::NoCandidate {
                decision: reason,
                origin: catalog.origin,
                stale: catalog.stale,
            });
        }
    };
    Ok(RouteResolution {
        selection,
        request,
        candidates,
    })
}

fn provider_readiness_for_default(
    paths: &UserSettingsPaths,
    defaults: &ModelDefaults,
) -> Result<Option<crate::routing::ProviderReadiness>, ModelRoutingError> {
    let provider = defaults.provider.as_deref().unwrap_or("ollama");
    let credentials = load_credentials_for_browse(&paths.credentials)
        .map_err(ModelRoutingError::Credentials)?
        .unwrap_or_else(CredentialStore::empty);
    let Some(descriptor) = crate::brain::provider_descriptor_by_selector(provider) else {
        let profiles = load_provider_profiles(&paths.provider_profiles)
            .map_err(ModelRoutingError::Profiles)?;
        let Some(profile) = profiles.iter().find(|profile| profile.id == provider) else {
            return Ok(None);
        };
        let selected = selected_profile(std::slice::from_ref(profile), provider, &defaults.model);
        let (adapter_id, configured) = match selected {
            Ok(route) => {
                let configured = route.credential_name().is_none_or(|name| {
                    match effective_credential_value(std::env::var(&name), credentials.get(&name)) {
                        EffectiveCredentialValue::Configured(value) => valid_credential(&value),
                        EffectiveCredentialValue::Missing
                        | EffectiveCredentialValue::InvalidEnvironment => false,
                    }
                });
                (route.protocol().adapter_id(), configured)
            }
            Err(_) => (profile.protocol.decision_protocol().adapter_id(), false),
        };
        return Ok(Some(resolve_provider_readiness(
            true,
            ProviderDecisionSourceRegistry::with_builtins().contains(adapter_id),
            configured,
            CapabilityFreshness::Missing,
            None,
        )));
    };
    let isolated;
    let selected_credentials = if descriptor
        .auth_fields
        .iter()
        .any(|field| field.name == NVIDIA_NIM_API_KEY)
    {
        isolated = nvidia_nim_credentials_for_routing(paths, load_credentials_for_browse);
        &isolated
    } else {
        &credentials
    };
    let (revision, configured) = existing_provider_configuration_revision(
        paths,
        *descriptor,
        &defaults.model,
        selected_credentials,
    )
    .map_err(ModelRoutingError::Evidence)?;
    let store_records = records(&paths.model_evidence).map_err(ModelRoutingError::Evidence)?;
    let evidence = revision.as_ref().and_then(|revision| {
        store_records.iter().rev().find(|record| {
            record.provider == provider
                && record.model == defaults.model
                && &record.configuration_revision == revision
        })
    });
    let freshness = evidence.map_or(CapabilityFreshness::Missing, |record| match now_unix_secs()
        .checked_sub(record.observed_at_unix_secs)
    {
        Some(age) if age <= 60 * 60 => CapabilityFreshness::Fresh,
        _ => CapabilityFreshness::Stale,
    });
    let executable =
        ProviderDecisionSourceRegistry::with_builtins().contains(descriptor.adapter_id);
    Ok(Some(resolve_provider_readiness(
        true,
        executable,
        configured,
        freshness,
        evidence.map(|record| record.health),
    )))
}

// Routing/status discovery treats an unreadable optional store as having no
// saved key, without poisoning other providers. An explicit NVIDIA request
// still reports the read error if it has no environment override.
fn nvidia_nim_credentials_for_routing(
    paths: &UserSettingsPaths,
    read_credentials: CredentialReader,
) -> CredentialStore {
    read_credentials(&paths.nvidia_nim_credentials())
        .ok()
        .flatten()
        .unwrap_or_else(CredentialStore::empty)
}

fn build_candidates(
    catalog: &LoadedCatalog,
    options: CandidateBuildOptions<'_>,
) -> Result<Vec<RoutingCandidate>, ModelRoutingError> {
    let CandidateBuildOptions {
        read_credentials,
        paths,
        credentials,
        evidence_records,
        anchor_provider,
        allow_cross_provider_data_transfer,
        compatible_only,
        create_revision_key,
    } = options;
    let now = now_unix_secs();
    let adapter_registry = ProviderDecisionSourceRegistry::with_builtins();
    let mut candidates = Vec::new();
    let mut isolated = None;
    for entry in &catalog.view.models {
        let Some(descriptor) = provider_descriptors()
            .iter()
            .find(|provider| provider_catalog_matches(provider.selector, &entry.model.provider))
            .copied()
        else {
            continue;
        };
        if compatible_only && descriptor.adapter_id != AdapterId::OPENAI_COMPATIBLE {
            continue;
        }
        if !allow_cross_provider_data_transfer && descriptor.selector != anchor_provider {
            continue;
        }
        let credentials = if descriptor
            .auth_fields
            .iter()
            .any(|field| field.name == NVIDIA_NIM_API_KEY)
        {
            if isolated.is_none() {
                isolated = Some(nvidia_nim_credentials_for_routing(paths, read_credentials));
            }
            isolated.as_ref().expect("isolated credential store loaded")
        } else {
            credentials
        };
        let (revision, configured) = if create_revision_key {
            let (revision, configured) = configuration_revision_for_provider(
                paths,
                descriptor,
                &entry.model.id,
                credentials,
            )
            .map_err(ModelRoutingError::Evidence)?;
            (Some(revision), configured)
        } else {
            existing_provider_configuration_revision(
                paths,
                descriptor,
                &entry.model.id,
                credentials,
            )
            .map_err(ModelRoutingError::Evidence)?
        };
        let Some(revision) = revision else {
            continue;
        };
        let Some(evidence) = evidence_records.iter().rev().find(|record| {
            record.provider == descriptor.selector
                && record.model == entry.model.id
                && record.configuration_revision == revision
        }) else {
            continue;
        };
        let freshness = match now.checked_sub(evidence.observed_at_unix_secs) {
            Some(age) if age <= 60 * 60 => CapabilityFreshness::Fresh,
            _ => CapabilityFreshness::Stale,
        };
        let readiness = resolve_provider_readiness(
            true,
            adapter_registry.contains(descriptor.adapter_id),
            configured,
            freshness,
            Some(evidence.health),
        );
        let decision_request = evidence
            .capabilities
            .iter()
            .rev()
            .find(|fact| fact.name == CapabilityName::DecisionRequest)
            .map_or(
                CapabilityAssertion::new(
                    CapabilityName::DecisionRequest,
                    CapabilitySupport::Unknown,
                    CapabilityProvenance::Observed,
                ),
                |fact| {
                    CapabilityAssertion::new(
                        CapabilityName::DecisionRequest,
                        fact.support,
                        fact.provenance,
                    )
                },
            );
        let tool_calling = CapabilityAssertion::new(
            CapabilityName::ToolCalling,
            match entry.model.tool_calling {
                Some(true) => CapabilitySupport::Supported,
                Some(false) => CapabilitySupport::Unsupported,
                None => CapabilitySupport::Unknown,
            },
            CapabilityProvenance::Declared,
        );
        candidates.push(RoutingCandidate {
            provider: descriptor.selector.to_owned(),
            model: entry.model.clone(),
            readiness,
            capabilities: vec![decision_request, tool_calling],
            capability_evidence_freshness: if catalog.stale {
                CapabilityEvidenceFreshness::Stale
            } else {
                CapabilityEvidenceFreshness::Fresh
            },
            estimated_cost_micro_usd: conservative_request_cost(entry),
            observed_latency_ms: (freshness == CapabilityFreshness::Fresh)
                .then_some(evidence.latency_ms),
            quality_score_basis_points: None,
        });
    }
    candidates.sort_by(|left, right| {
        (&left.provider, &left.model.id).cmp(&(&right.provider, &right.model.id))
    });
    Ok(candidates)
}

fn conservative_request_cost(entry: &crate::catalog_sources::CatalogModel) -> Option<u64> {
    let pricing = entry.pricing.as_ref()?;
    let input = entry.model.context_window?;
    let output = entry.model.max_output_tokens?;
    let input_rate = pricing.input_usd_per_million_tokens.as_ref()?.as_f64()?;
    let output_rate = pricing.output_usd_per_million_tokens.as_ref()?.as_f64()?;
    let micro_usd = input_rate * input as f64 + output_rate * output as f64;
    (micro_usd.is_finite() && micro_usd >= 0.0 && micro_usd <= u64::MAX as f64)
        .then(|| micro_usd.ceil() as u64)
}

fn format_no_candidate(
    reason: &crate::routing::NoCandidate,
    origin: &super::model_catalog::CatalogOrigin,
    stale: bool,
) -> String {
    let details = if reason.rejected.is_empty() {
        "no model has a current successful provider probe for this configuration".to_owned()
    } else {
        reason
            .rejected
            .iter()
            .take(5)
            .map(|candidate| {
                format!(
                    "{}:{} ({:?})",
                    candidate.provider, candidate.model, candidate.reasons
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "automatic routing found no eligible model: {details}; catalog {}{}; run `rejentt setup` and accept its connection-test prompt for the model you want Rejentt to verify",
        match origin {
            super::model_catalog::CatalogOrigin::Embedded => "embedded",
            super::model_catalog::CatalogOrigin::RefreshedCache => "refreshed",
        },
        if stale { " (stale)" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::capability_evidence::{
        now_unix_secs, EvidenceHealth, ProviderEvidenceObservation, ProviderEvidenceRecord,
    };
    use crate::routing::{
        CapabilitySupport, CapabilityVerification, NoCandidate, NoCandidateReasonCode,
        RoutingDecision, RoutingRequest,
    };
    use crate::test_support::TempDir;

    fn paths(directory: &TempDir) -> UserSettingsPaths {
        UserSettingsPaths {
            model: directory.path().join("config.toml"),
            credentials: directory.path().join("credentials.json"),
            permission_mode: directory.path().join("permission-mode"),
            provider_profiles: directory.path().join("provider-profiles.json"),
            model_evidence: directory.path().join("model-evidence.json"),
            model_evidence_key: directory.path().join("model-evidence.key"),
            offline_process: directory.path().join("offline-process.json"),
        }
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn model_browser_uses_explicit_configuration_without_reading_probe_evidence() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};

        let _environment = lock_environment();
        let directory = TempDir::new();
        let paths = paths(&directory);
        let marker = b"not a valid probe revision";
        std::fs::write(&paths.model_evidence_key, marker).unwrap();
        let routing = ModelRoutingService::for_user_settings(&paths);

        {
            let _key = RestoreEnvironmentVariable::set("OPENAI_API_KEY", "fixture-not-sent");
            let groups = routing.configured_model_groups().unwrap();
            assert!(groups.iter().any(|group| group.provider_id == "openai"));
            assert!(!format!("{groups:?}").contains("fixture-not-sent"));
        }
        {
            let _key = RestoreEnvironmentVariable::remove("OPENAI_API_KEY");
            let groups = routing.configured_model_groups().unwrap();
            assert!(groups.iter().all(|group| group.provider_id != "openai"));
        }
        assert_eq!(std::fs::read(&paths.model_evidence_key).unwrap(), marker);
        assert!(!paths.credentials.exists());
        assert!(!paths.model_evidence.exists());
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn session_eligibility_excludes_known_non_text_and_incompatible_rows() {
        let index = crate::catalog_data::embedded_model_index().unwrap();
        let image = index.get("digitalocean", "fal-ai/fast-sdxl").unwrap();
        assert!(!session_model_supported(image));
        let mut sample = image.clone();
        sample.tool_calling = Some(true);
        assert!(!session_model_supported(&sample));
        sample.modalities = Some(serde_json::json!({"input":["audio"],"output":["text"]}));
        assert!(!session_model_supported(&sample));
        sample.modalities = None;
        sample.tool_calling = None;
        assert!(session_model_supported(&sample));
        sample.tool_calling = Some(false);
        assert!(!session_model_supported(&sample));
        assert_eq!(index.get("digitalocean", "fal-ai/fast-sdxl"), Some(image));
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn catalog_profile_models_require_their_own_configured_credential() {
        use crate::cli::provider_profiles::{add_profile, ProfileProtocol, ProviderProfile};
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};

        let _environment = lock_environment();
        let directory = TempDir::new();
        let paths = paths(&directory);
        let profile = ProviderProfile {
            id: "fixture-cerebras".into(),
            label: crate::cli::provider_profiles::catalog_profile_label("cerebras"),
            enabled: true,
            protocol: ProfileProtocol::OpenAiCompatibleChat,
            endpoint: "https://example.invalid/v1/chat/completions".into(),
            catalog_provider_id: Some("cerebras".into()),
            credential_ref: Some("profile:fixture-cerebras:api-key".into()),
        };
        add_profile(&paths.provider_profiles, profile).unwrap();
        let routing = ModelRoutingService::for_user_settings(&paths);
        let key = "REJENTT_PROVIDER_FIXTURE_CEREBRAS_API_KEY";
        {
            let _key = RestoreEnvironmentVariable::remove(key);
            assert!(routing
                .session_model_groups()
                .unwrap()
                .iter()
                .all(|group| { group.provider_id != "fixture-cerebras" }));
        }
        {
            let _key = RestoreEnvironmentVariable::set(key, "fixture-not-sent");
            let groups = routing.session_model_groups().unwrap();
            let group = groups
                .iter()
                .find(|group| group.provider_id == "fixture-cerebras")
                .unwrap();
            assert_eq!(group.catalog_provider_id.as_deref(), Some("cerebras"));
            assert!(!group.models.is_empty());
            assert!(group
                .models
                .iter()
                .all(|model| model.provider == "cerebras"));
            assert!(!format!("{groups:?}").contains("fixture-not-sent"));
        }
    }

    fn openai_entry(catalog: &LoadedCatalog) -> &crate::catalog_sources::CatalogModel {
        catalog
            .view
            .models
            .iter()
            .find(|entry| {
                entry.model.provider == "openai" && entry.model.tool_calling == Some(true)
            })
            .expect("embedded catalog has an OpenAI tool-calling model")
    }

    fn test_credentials() -> CredentialStore {
        let mut credentials = CredentialStore::empty();
        credentials.insert("OPENAI_API_KEY", "fixture-token-not-sent".to_owned());
        credentials
    }

    fn probe_record(
        paths: &UserSettingsPaths,
        model: &str,
        health: EvidenceHealth,
        credentials: &CredentialStore,
    ) -> ProviderEvidenceRecord {
        let provider = crate::brain::provider_descriptor_by_selector("openai")
            .copied()
            .expect("OpenAI provider descriptor");
        let (revision, configured) =
            configuration_revision_for_provider(paths, provider, model, credentials).unwrap();
        assert!(configured);
        let mut record = ProviderEvidenceRecord::new(
            "openai",
            model,
            &revision,
            ProviderEvidenceObservation {
                observed_at_unix_secs: now_unix_secs(),
                health,
                latency_ms: 12,
                rate_limit_status: None,
                retry_after_secs: None,
                failure_code: None,
                usage: None,
            },
        )
        .unwrap();
        record
            .add_capability_fact(
                CapabilityName::DecisionRequest,
                Some(health == EvidenceHealth::Healthy),
                if health == EvidenceHealth::Healthy {
                    CapabilityProvenance::Verified
                } else {
                    CapabilityProvenance::Observed
                },
            )
            .unwrap();
        record
    }

    fn candidate_options<'a>(
        paths: &'a UserSettingsPaths,
        credentials: &'a CredentialStore,
        evidence_records: &'a [ProviderEvidenceRecord],
    ) -> CandidateBuildOptions<'a> {
        CandidateBuildOptions {
            read_credentials: load_credentials,
            paths,
            credentials,
            evidence_records,
            anchor_provider: "openai",
            allow_cross_provider_data_transfer: false,
            compatible_only: false,
            create_revision_key: false,
        }
    }

    #[test]
    fn nvidia_unreadable_store_does_not_block_unrelated_routing_candidates() {
        let _lock = crate::test_support::lock_environment();
        let _key = crate::test_support::RestoreEnvironmentVariable::remove("OPENAI_API_KEY");
        let directory = TempDir::new();
        let paths = paths(&directory);
        let catalog = load_catalog(None).unwrap();
        assert!(catalog
            .view
            .models
            .iter()
            .any(|m| m.model.provider == "nvidia"));
        let model = openai_entry(&catalog).model.id.clone();
        let credentials = test_credentials();
        let records = [probe_record(
            &paths,
            &model,
            EvidenceHealth::Healthy,
            &credentials,
        )];
        std::fs::create_dir_all(paths.nvidia_nim_credentials()).unwrap();
        let mut options = candidate_options(&paths, &credentials, &records);
        options.allow_cross_provider_data_transfer = true;
        let candidates = build_candidates(&catalog, options).unwrap();
        assert!(candidates
            .iter()
            .any(|candidate| candidate.provider == "openai" && candidate.model.id == model));
    }

    #[test]
    fn routing_distinguishes_no_candidate_and_dependency_errors() {
        use std::error::Error;

        let directory = TempDir::new();
        let paths = paths(&directory);
        let defaults = ModelDefaults {
            provider: Some("openai".to_owned()),
            model: "gpt-4.1".to_owned(),
            path: paths.model.clone(),
            routing_mode: RoutingMode::Automatic,
            allow_cross_provider_data_transfer: false,
            fallback_budget_micro_usd: None,
        };
        let catalog = load_catalog(None).unwrap();
        let Err(ModelRoutingError::NoCandidate {
            decision,
            origin,
            stale,
        }) = resolve_automatic_route(&defaults, &paths, false, false, load_credentials)
        else {
            panic!("expected structured no-candidate decision");
        };
        assert_eq!(decision.reason, NoCandidateReasonCode::NoCandidatesProvided);
        assert!(decision.rejected.is_empty());
        assert_eq!(origin, catalog.origin);
        assert_eq!(stale, catalog.stale);

        std::fs::create_dir(&paths.model_evidence).unwrap();
        let Err(error) = resolve_automatic_route(&defaults, &paths, false, false, load_credentials)
        else {
            panic!("expected invalid evidence file");
        };
        assert!(matches!(error, ModelRoutingError::Evidence(_)));
        assert!(error
            .source()
            .unwrap()
            .is::<super::super::model_evidence::ModelEvidenceError>());
        assert_eq!(
            error.to_string(),
            format!(
                "provider evidence '{}' is not a regular file",
                paths.model_evidence.display()
            )
        );

        let profile_defaults = ModelDefaults {
            provider: Some("example-profile".to_owned()),
            ..defaults
        };
        std::fs::create_dir(&paths.provider_profiles).unwrap();
        let error = provider_readiness_for_default(&paths, &profile_defaults).unwrap_err();
        assert!(matches!(error, ModelRoutingError::Profiles(_)));
        assert!(error
            .source()
            .unwrap()
            .is::<super::super::provider_profiles::ProviderProfilesLoadError>());
    }

    #[test]
    fn automatic_route_error_points_to_the_interactive_probe_flow() {
        let catalog = load_catalog(None).unwrap();
        let message = format_no_candidate(
            &NoCandidate {
                reason: NoCandidateReasonCode::AllCandidatesRejected,
                rejected: Vec::new(),
            },
            &catalog.origin,
            catalog.stale,
        );
        assert!(message.contains("run `rejentt setup` and accept its connection-test prompt"));
        assert!(!message.contains("setup --test"));
    }

    #[test]
    fn automatic_route_requires_fresh_successful_probe_for_the_exact_model() {
        let _lock = crate::test_support::lock_environment();
        let _key = crate::test_support::RestoreEnvironmentVariable::remove("OPENAI_API_KEY");
        let directory = TempDir::new();
        let paths = paths(&directory);
        let mut catalog = load_catalog(None).unwrap();
        catalog.stale = false;
        let entry = openai_entry(&catalog);
        let model = entry.model.id.clone();
        let credentials = test_credentials();
        let successful_probe = probe_record(&paths, &model, EvidenceHealth::Healthy, &credentials);
        let request = AutomaticRoutingRequest {
            required_capabilities: vec![
                CapabilityName::DecisionRequest,
                CapabilityName::ToolCalling,
            ],
            minimum_context_window_tokens: Some(1),
            minimum_output_tokens: Some(1),
            maximum_estimated_cost_micro_usd: None,
            preferences: vec![SelectionPreference::LowestLatency],
        };

        let missing_probe =
            build_candidates(&catalog, candidate_options(&paths, &credentials, &[])).unwrap();
        assert!(missing_probe.is_empty());

        let candidates = build_candidates(
            &catalog,
            candidate_options(&paths, &credentials, &[successful_probe]),
        )
        .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].model.id, model);
        assert_eq!(
            candidates[0].capabilities[0].support,
            CapabilitySupport::Supported
        );
        assert_eq!(
            candidates[0].capabilities[0].provenance,
            CapabilityProvenance::Verified
        );
        assert!(matches!(
            DeterministicModelRouter.route(&RoutingRequest::Automatic(request), &candidates),
            RoutingDecision::Selected(_)
        ));
    }

    #[test]
    fn failed_probe_is_not_an_eligible_automatic_provider() {
        let _lock = crate::test_support::lock_environment();
        let _key = crate::test_support::RestoreEnvironmentVariable::remove("OPENAI_API_KEY");
        let directory = TempDir::new();
        let paths = paths(&directory);
        let mut catalog = load_catalog(None).unwrap();
        catalog.stale = false;
        let model = openai_entry(&catalog).model.id.clone();
        let credentials = test_credentials();
        let failed_probe = probe_record(&paths, &model, EvidenceHealth::Unhealthy, &credentials);
        let candidates = build_candidates(
            &catalog,
            candidate_options(&paths, &credentials, &[failed_probe]),
        )
        .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].readiness.verification,
            CapabilityVerification::Failed
        );
        assert!(matches!(
            DeterministicModelRouter.route(
                &RoutingRequest::Automatic(AutomaticRoutingRequest {
                    required_capabilities: vec![CapabilityName::DecisionRequest],
                    ..AutomaticRoutingRequest::default()
                }),
                &candidates,
            ),
            RoutingDecision::NoCandidate(_)
        ));
    }
}
