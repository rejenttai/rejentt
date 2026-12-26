// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Host-selected saved-domain rules adapted from pinned Codex
//! core/src/config/network_proxy_spec.rs::with_exec_policy_network_rules.
//! Compilation alone neither enables the proxy nor authorizes an OS route.

use crate::{
    NetworkProxyConfig, NetworkProxyConstraints, Platform, validate_policy_against_constraints,
};

/// Assemble a saved-rule policy without granting access or starting transport.
///
/// The caller obtains the selectors from Rejentt's trusted policy-file loader.
/// Existing controller denials must not be overwritten by saved grants. Unlike
/// the upstream recovery path, a malformed or constraint-invalid batch returns
/// an error rather than dropping failed grants and continuing. The caller must
/// fail closed until native enforcement can consume the resulting policy.
pub fn compile_saved_domain_policy(
    mut config: NetworkProxyConfig,
    constraints: &NetworkProxyConstraints,
    allowed: Vec<String>,
    denied: &[String],
    executor_os: Platform,
) -> anyhow::Result<NetworkProxyConfig> {
    // Establish the trusted baseline before applying untrusted saved changes.
    validate_policy_against_constraints(&config, constraints)?;
    crate::policy::compile_allowlist(&allowed)?;
    crate::policy::compile_denylist(denied)?;

    let mut effective_denials = config.denied_domains().unwrap_or_default();
    effective_denials.extend_from_slice(denied);
    config.apply_saved_domain_rules(allowed, &effective_denials);
    validate_policy_against_constraints(&config, constraints)?;
    // Reuse the actual source-derived matcher and policy compilation checks,
    // without constructing listeners, reading TLS roots, or creating a CA.
    crate::state::build_policy_state(config.clone(), constraints.clone(), executor_os)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{HostBlockDecision, HostBlockReason, network_proxy_state_for_policy};

    #[tokio::test]
    async fn saved_allow_does_not_erase_controller_denials_or_create_proxy() {
        let mut base = NetworkProxyConfig::default();
        base.set_denied_domains(vec!["8.8.8.8".to_owned()]);
        let compiled = compile_saved_domain_policy(
            base,
            &NetworkProxyConstraints::default(),
            vec!["8.8.8.8".to_owned(), "1.1.1.1".to_owned()],
            &[],
            Platform::native(),
        )
        .expect("valid saved rule policy");
        assert!(!compiled.enabled);
        let state = network_proxy_state_for_policy(compiled);
        assert_eq!(
            state.host_blocked("8.8.8.8", 443).await.unwrap(),
            HostBlockDecision::Blocked(HostBlockReason::Denied)
        );
        assert_eq!(
            state.host_blocked("1.1.1.1", 443).await.unwrap(),
            HostBlockDecision::Allowed
        );
    }

    #[test]
    fn malformed_or_constraint_invalid_saved_batch_is_rejected() {
        let mut base = NetworkProxyConfig::default();
        base.set_allowed_domains(vec!["1.1.1.1".to_owned()]);
        let constraints = NetworkProxyConstraints {
            allowed_domains: Some(vec!["1.1.1.1".to_owned()]),
            allowlist_expansion_enabled: Some(false),
            ..Default::default()
        };
        assert!(
            compile_saved_domain_policy(
                base.clone(),
                &constraints,
                vec!["8.8.8.8".to_owned()],
                &[],
                Platform::native(),
            )
            .is_err()
        );
        assert!(
            compile_saved_domain_policy(
                base,
                &constraints,
                vec!["1.1.1.1".to_owned()],
                &["bad host".to_owned()],
                Platform::native(),
            )
            .is_err()
        );
    }
}
