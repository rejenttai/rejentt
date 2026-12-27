//! Codex command-safety source adapted from OpenAI Codex commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0).
//!
//! The classifier is called by Rejentt's existing action-permission gate. It has no authority to
//! grant execution, select a sandbox, or bypass TaskSession authorization.

mod bash;
pub(crate) mod is_dangerous_command;
#[cfg(any(windows, test))]
mod powershell_tree_sitter;
