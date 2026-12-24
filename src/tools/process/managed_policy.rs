//! Shared qualification-only immutable policy; native execution remains test gated.
use rejentt_network_proxy::{
    compile_saved_domain_policy, NetworkProxyConfig, NetworkProxyConstraints, Platform,
};
use std::{io, sync::Arc, time::Instant};
use tokio::sync::watch;

pub(crate) type ManagedApprovalFactory = Box<
    dyn FnOnce(
            String,
            String,
            uuid::Uuid,
            watch::Receiver<bool>,
            Option<Instant>,
        ) -> Arc<dyn rejentt_network_proxy::NetworkPolicyDecider>
        + Send,
>;

/// Immutable controller-selected policy merged with validated saved selectors.
/// No fields originate in a model's process request or its environment.
#[derive(Clone)]
pub(crate) struct ManagedPolicySnapshot {
    command_rules: rejentt_execpolicy::RequirementsExecPolicy,
    pub(super) config: NetworkProxyConfig,
    pub(super) constraints: NetworkProxyConstraints,
}
impl PartialEq for ManagedPolicySnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.constraints == other.constraints
            && self.command_rules == other.command_rules
            && self.command_rules.as_ref().host_executables()
                == other.command_rules.as_ref().host_executables()
            && self.command_rules.as_ref().network_rules()
                == other.command_rules.as_ref().network_rules()
    }
}
impl Eq for ManagedPolicySnapshot {}
impl std::fmt::Debug for ManagedPolicySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedPolicySnapshot")
            .finish_non_exhaustive()
    }
}
impl ManagedPolicySnapshot {
    pub(crate) fn command_rules(&self) -> &rejentt_execpolicy::Policy {
        self.command_rules.as_ref()
    }
    pub(crate) fn compile(
        policy: &rejentt_execpolicy::Policy,
        config: NetworkProxyConfig,
        constraints: NetworkProxyConstraints,
    ) -> io::Result<Self> {
        policy
            .validate_compiled_network_domains()
            .map_err(io::Error::other)?;
        if !config.enabled
            || !config.enable_socks5
            || config.enable_socks5_udp
            || config.transparent_tcp
            || config.allow_local_binding()
            || config.allow_upstream_proxy
            || config.dangerously_allow_non_loopback_proxy
            || config.dangerously_allow_all_unix_sockets == Some(true)
            || config.unix_sockets.is_some()
            || config.credential_broker
            || !config.credential_providers.is_empty()
            || config.dangerously_allow_plaintext_credential_injection
            || config.mitm
            || config.mitm_ca.is_some()
            || !config.mitm_hooks.is_empty()
            || !config.review_domains.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "managed route policy cannot be enforced by qualification backend",
            ));
        }
        let (allowed, denied) = policy.compiled_network_domains();
        let config =
            compile_saved_domain_policy(config, &constraints, allowed, &denied, Platform::native())
                .map_err(io::Error::other)?;
        Ok(Self {
            command_rules: rejentt_execpolicy::RequirementsExecPolicy::new(policy.clone()),
            config,
            constraints,
        })
    }
}
