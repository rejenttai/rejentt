//! Launch the adapted request with inherited stdio and MXC-owned containment.

use anyhow::Context;
use mxc_sdk::v1;

#[link(name = "advapi32")]
unsafe extern "system" {}

pub(super) enum LaunchError {
    Spawn(v1::Error),
    Wait(anyhow::Error),
}

impl LaunchError {
    pub(super) fn exit_code(&self) -> i32 {
        match self {
            Self::Spawn(error) => spawn_exit_code(error),
            Self::Wait(_) => 1,
        }
    }
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(error) => write!(formatter, "MXC spawn failed ({:?})", error.code),
            Self::Wait(error) => write!(formatter, "{error:#}"),
        }
    }
}

/// Spawn the workload from the internal wrapper. The wrapper itself is already
/// attached to the shared pipe or ConPTY session, so MXC inherits those handles
/// instead of attempting a second nested PTY containment operation.
pub(super) fn launch(
    request: v1::ContainerRequest,
    writer: &mut crate::receipt::Writer,
) -> Result<i32, LaunchError> {
    let mut options = v1::SpawnExtendedOptions::default();
    options.stdio = v1::SpawnStdio::Inherit;
    let mut child = v1::spawn_with_extended_options(request, options).map_err(|error| {
        let _ = writer.rejected();
        LaunchError::Spawn(error)
    })?;
    if let Err(error) = writer.started(child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(LaunchError::Wait(error.into()));
    }
    let result = match child.wait().context("waiting for the MXC workload") {
        Ok(v1::WaitResult::Exited(code)) => Ok(code),
        Ok(v1::WaitResult::TimedOut) => Err(anyhow::anyhow!("MXC workload timed out")),
        Err(error) => Err(error),
    };
    match result {
        Ok(code) => {
            writer
                .finished(code)
                .map_err(|e| LaunchError::Wait(e.into()))?;
            Ok(code)
        }
        Err(error) => {
            let _ = writer.wait_failed();
            Err(LaunchError::Wait(error))
        }
    }
}

fn spawn_exit_code(error: &v1::Error) -> i32 {
    use v1::ErrorCode;

    if error.operation.as_deref() == Some("CreateProcessSecurityEnvironment") {
        if let Some(code) = error.native_code.as_deref()
            && let Some(hex) = code.strip_prefix("0x8007")
            && hex.len() == 4
            && let Ok(win32) = u16::from_str_radix(hex, 16)
        {
            return 1_100_000 + i32::from(win32);
        }
        return 1_000_006;
    }
    match error.code {
        ErrorCode::BackendUnavailable => 1_000_002,
        ErrorCode::PolicyValidation => 1_000_003,
        ErrorCode::MalformedRequest => 1_000_004,
        _ => 1_000_005,
    }
}
