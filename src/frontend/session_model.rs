//! Session-local model selection, separate from saved preferences and sending input.

use super::configured_models::SessionModelGroup;

/// Host-issued identity for a confirmed connection; contains no credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConnectionBinding(pub(crate) [u8; 32], pub(crate) Option<uuid::Uuid>);

/// A previously selected connection no longer matches the trusted binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConnectionChanged;

impl std::fmt::Display for SessionConnectionChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Provider connection changed; reselect the model in /model.")
    }
}

impl std::error::Error for SessionConnectionChanged {}

/// Exact provider and model pair for one native session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionModelRoute {
    pub provider: String,
    pub model: String,
    pub connection_binding: Option<SessionConnectionBinding>,
}

/// A user preference, not a claim that a provider is connected or entitled.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionModelDefault {
    Unconfigured,
    Manual(SessionModelRoute),
    Automatic,
}

/// In-memory selection. Switching here never writes account settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionModelSelection {
    default: SessionModelDefault,
    selected: Option<SessionModelRoute>,
}

impl SessionModelSelection {
    pub fn new(default: SessionModelDefault) -> Self {
        Self {
            default,
            selected: None,
        }
    }

    pub fn default(&self) -> &SessionModelDefault {
        &self.default
    }

    pub fn active_route(&self) -> Option<&SessionModelRoute> {
        self.selected.as_ref().or(match &self.default {
            SessionModelDefault::Manual(route) => Some(route),
            SessionModelDefault::Unconfigured | SessionModelDefault::Automatic => None,
        })
    }

    /// Accept only an exact entry from the connection browser. Do not resolve
    /// ambiguous names or create a connection as a side effect.
    pub fn select(
        &mut self,
        groups: &[SessionModelGroup<'_>],
        provider: &str,
        model: &str,
    ) -> bool {
        let Some(group) = groups.iter().find(|group| {
            group.provider_id == provider && group.models.iter().any(|entry| entry.id == model)
        }) else {
            return false;
        };
        self.selected = Some(SessionModelRoute {
            provider: provider.to_owned(),
            model: model.to_owned(),
            connection_binding: group.connection_binding,
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontend::configured_models::browse;
    use crate::routing::{CapabilityVerification, ProviderReadiness};
    use std::collections::BTreeMap;

    #[test]
    fn a_fresh_session_uses_the_saved_default_after_another_session_switches_models() {
        let saved = SessionModelDefault::Manual(SessionModelRoute {
            provider: "openai".into(),
            model: "gpt-4.1".into(),
            connection_binding: None,
        });
        let groups = browse(&BTreeMap::from([(
            "gemini",
            ProviderReadiness {
                discoverable: true,
                executable: true,
                configured: true,
                verification: CapabilityVerification::Unknown,
            },
        )]))
        .unwrap();
        let mut session = SessionModelSelection::new(saved.clone());
        assert_eq!(session.active_route().unwrap().model, "gpt-4.1");
        let groups: Vec<_> = groups.into_iter().map(SessionModelGroup::from).collect();
        let model = groups[0].models[0].id.as_str();
        assert!(!session.select(&groups, "openai", model));
        assert_eq!(session.active_route().unwrap().provider, "openai");
        assert!(session.select(&groups, "gemini", model));
        assert_eq!(session.active_route().unwrap().model, model);
        assert_eq!(session.active_route().unwrap().provider, "gemini");

        let fresh = SessionModelSelection::new(session.default().clone());
        assert_eq!(fresh.default(), &saved);
        assert_eq!(fresh.active_route().unwrap().model, "gpt-4.1");
    }

    #[test]
    fn absent_or_automatic_defaults_never_invent_an_active_route() {
        for default in [
            SessionModelDefault::Unconfigured,
            SessionModelDefault::Automatic,
        ] {
            assert!(SessionModelSelection::new(default).active_route().is_none());
        }
    }
}

/// Compatibility output from the standalone picker; excludes connection metadata.
#[cfg(feature = "interactive-host")]
pub fn format_picked_model(route: &SessionModelRoute) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::json!({"provider": route.provider, "model": route.model}))
}
