//! Environment names retained by the adapted Windows provisioning contract.
//!
//! These are checked only to prevent a privileged service from provisioning a sandbox for a
//! caller whose workload identity is carried outside the authenticated IPC request.

pub const OPENAI_FEDERATION_RULE_ID_ENV_VAR: &str = "OPENAI_FEDERATION_RULE_ID";
pub const OPENAI_IDENTITY_TOKEN_FILE_ENV_VAR: &str = "OPENAI_IDENTITY_TOKEN_FILE";
