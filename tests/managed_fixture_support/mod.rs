//! Host-only fixture selection; neither mode grants any runtime authority.

use std::{fs, path::Path, process::Command};

#[derive(Clone, Copy)]
pub enum HelperMode {
    Existing,
    Bundled,
    System,
}

impl HelperMode {
    pub fn from_env() -> Self {
        match std::env::var("REJENTT_TEST_MANAGED_BWRAP_MODE").as_deref() {
            Err(std::env::VarError::NotPresent) => Self::Existing,
            Ok("bundled") => Self::Bundled,
            Ok("system") => Self::System,
            other => panic!("invalid managed test helper selection: {other:?}"),
        }
    }

    pub fn stage(self, runner_source: &Path, install: &Path) {
        let bundled = runner_source.with_file_name("rejentt-bwrap");
        match self {
            Self::Existing => {
                if bundled.is_file() {
                    fs::copy(bundled, install.join("rejentt-bwrap")).unwrap();
                }
            }
            Self::Bundled => {
                // The actual host still verifies its build-time digest; a
                // missing or invalid bundle must fail, not select system.
                fs::copy(bundled, install.join("rejentt-bwrap")).unwrap();
            }
            Self::System => {
                // Deliberately leave no adjacent helper. Installed native
                // admission must therefore use a compatible system helper.
                assert!(!install.join("rejentt-bwrap").exists());
            }
        }
    }

    pub fn configure(self, command: &mut Command) {
        if matches!(self, Self::Bundled) {
            command.env("REJENTT_FORCE_BUNDLED_BWRAP", "1");
        }
    }
}
