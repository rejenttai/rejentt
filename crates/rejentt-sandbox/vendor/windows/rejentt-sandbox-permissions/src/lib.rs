// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Rejentt's adapted Codex filesystem permission resolver and its narrow policy contract.
//!
//! The filesystem resolver is derived from the pinned Codex source. The protocol types in this
//! crate contain only the sandbox contract needed by that resolver and the Windows native backend;
//! they do not import the Codex protocol/runtime crate.

pub mod config_types;
pub mod models;
pub mod permissions;
pub mod protocol;
pub mod shell_environment;
