//! Offline catalog candidates for an explicit model picker, not automatic routing.

use crate::brain::provider_descriptors;
use crate::catalog_data::{
    embedded_model_index, model_is_session_selectable, ModelCatalogIndex, ModelSpec,
};
use crate::routing::ProviderReadiness;
use std::collections::BTreeMap;

/// One trusted built-in connection and the descriptive model rows it can list.
///
/// Store a selection as this group's provider ID plus the row's model ID,
/// not the row's catalog provider ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredModelGroup<'a> {
    pub provider_id: &'static str,
    pub label: &'static str,
    pub models: Vec<&'a ModelSpec>,
}

/// A session-picker group with an owned connection ID. Both built-in and
/// catalog-linked user profiles borrow models from the same embedded index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionModelGroup<'a> {
    pub provider_id: String,
    pub label: String,
    pub catalog_provider_id: Option<String>,
    pub connection_binding: Option<super::session_model::SessionConnectionBinding>,
    pub models: Vec<&'a ModelSpec>,
}

impl<'a> From<ConfiguredModelGroup<'a>> for SessionModelGroup<'a> {
    fn from(group: ConfiguredModelGroup<'a>) -> Self {
        Self {
            provider_id: group.provider_id.into(),
            label: group.label.into(),
            catalog_provider_id: None,
            connection_binding: None,
            models: group.models,
        }
    }
}

/// Build the picker from a host-supplied readiness snapshot keyed by canonical
/// built-in provider ID. No settings, credentials, refreshed cache, or provider
/// network are accessed. Configuration does not prove entitlement or live
/// verification. Custom profiles and local model IDs without catalog rows must
/// be supplied separately by their owning host; no candidate is invented.
pub fn browse(
    connections: &BTreeMap<&str, ProviderReadiness>,
) -> Result<Vec<ConfiguredModelGroup<'static>>, serde_json::Error> {
    if connections.is_empty() {
        return Ok(Vec::new());
    }
    let index = embedded_model_index()?;
    Ok(project(index, connections))
}

fn project<'a>(
    index: &'a ModelCatalogIndex,
    connections: &BTreeMap<&str, ProviderReadiness>,
) -> Vec<ConfiguredModelGroup<'a>> {
    let mut groups = Vec::new();
    for descriptor in provider_descriptors() {
        if !connections
            .get(descriptor.selector)
            .is_some_and(|readiness| {
                readiness.discoverable && readiness.executable && readiness.configured
            })
        {
            continue;
        }
        let mut models = BTreeMap::new();
        for catalog_id in descriptor.catalog_provider_ids {
            for model in index.for_catalog_provider(catalog_id) {
                // Prefer the descriptor's first matching catalog within a
                // connection. The same model ID in another connection is
                // still a separate selection there.
                models.entry(model.id.as_str()).or_insert(model);
            }
        }
        models.retain(|_, model| model_is_session_selectable(model));
        if !models.is_empty() {
            groups.push(ConfiguredModelGroup {
                provider_id: descriptor.selector,
                label: descriptor.setup_label,
                models: models.into_values().collect(),
            });
        }
    }
    groups.sort_unstable_by_key(|group| group.provider_id);
    groups
}

#[cfg(feature = "interactive-host")]
pub use crate::catalog_data::builtin_text_tool_session_supported as builtin_session_model_allowed;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::CapabilityVerification;

    fn configured() -> ProviderReadiness {
        ProviderReadiness {
            discoverable: true,
            executable: true,
            configured: true,
            verification: CapabilityVerification::Unknown,
        }
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn native_picker_and_host_agree_on_known_gemini_audio_model() {
        let groups = browse(&BTreeMap::from([("gemini", configured())])).unwrap();
        let models = &groups
            .iter()
            .find(|g| g.provider_id == "gemini")
            .unwrap()
            .models;
        let audio = "gemini-3.1-flash-tts-preview";
        assert!(embedded_model_index()
            .unwrap()
            .get("google", audio)
            .is_some());
        assert!(!models.iter().any(|row| row.id == audio));
        assert!(!builtin_session_model_allowed("gemini", audio).unwrap());
        assert!(builtin_session_model_allowed("gemini", "uncatalogued-model-for-fixture").unwrap());
        assert!(models.iter().any(|row| row.id == "gemini-2.5-flash"));
    }

    #[test]
    fn only_explicit_configured_executable_builtin_connections_are_listed() {
        assert!(browse(&BTreeMap::new()).unwrap().is_empty());
        let connections = BTreeMap::from([
            ("openai", configured()),
            (
                "anthropic",
                ProviderReadiness {
                    configured: false,
                    verification: CapabilityVerification::Verified,
                    ..configured()
                },
            ),
            (
                "gemini",
                ProviderReadiness {
                    executable: false,
                    ..configured()
                },
            ),
            (
                "groq",
                ProviderReadiness {
                    discoverable: false,
                    ..configured()
                },
            ),
            ("invented-connection", configured()),
            ("ollama", configured()),
        ]);
        let groups = browse(&connections).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].provider_id, "openai");
        assert!(!groups[0].models.is_empty());
    }

    #[test]
    fn a_single_catalog_model_can_be_selected_through_two_distinct_connections() {
        let groups = browse(&BTreeMap::from([
            ("cloudflare", configured()),
            ("cloudflare-ai-gateway", configured()),
        ]))
        .unwrap();
        assert_eq!(groups[0].provider_id, "cloudflare");
        assert_eq!(groups[1].provider_id, "cloudflare-ai-gateway");
        assert!(groups[0].models.iter().any(|direct| groups[1]
            .models
            .iter()
            .any(|gateway| gateway.id == direct.id)));
        for group in groups {
            assert!(group.models.windows(2).all(|w| w[0].id < w[1].id));
        }
    }
}
