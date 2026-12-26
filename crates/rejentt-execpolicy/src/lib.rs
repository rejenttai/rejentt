//! Codex-compatible command execution policy parser adapted from the pinned
//! Apache-2.0 source. The policy has no authority to launch a process or select
//! a sandbox; Rejentt's host-owned runtime applies its decisions.

mod error;
mod parser;

pub use error::Error;
pub use error::Result;
pub use parser::PolicyParser;
pub use rejentt_execpolicy_rules::rule;
pub use rejentt_execpolicy_rules::{
    CompiledNetworkDomains, ConfiguredDomainDecision, Decision, Error as RuleError, ErrorLocation,
    Evaluation, MatchOptions, NetworkRuleProtocol, PatternToken, Policy, PrefixPattern, PrefixRule,
    RequirementsExecPolicy, Rule, RuleMatch, RuleRef, TextPosition, TextRange,
};
