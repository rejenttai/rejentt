//! Applies the fixed optional filesystem-write policy before the fixed Cargo payload.

#[cfg(target_os = "linux")]
#[path = "rejentt-sandbox-runner/general_network.rs"]
mod general_network;
#[cfg(target_os = "linux")]
#[path = "rejentt-sandbox-runner/loopback_verify.rs"]
mod loopback_verify;

#[cfg(target_os = "linux")]
mod linux {
    use rejentt_sandbox::runner_contract::{
        is_valid_git_status_arguments, is_valid_read_only_exec_arguments, is_valid_test_filter,
        is_valid_workspace_relative_path, workspace_cwd_path, BOUNDED_COPY_EXEC_PROFILE_ID,
        FIXED_CARGO_ARGUMENTS, GIT_STATUS_PROFILE_ID, ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID,
        READ_ONLY_EXEC_PROFILE_ID, RESTRICTED_EGRESS_READ_ONLY_EXEC_PROFILE_ID, RUNNER_MOUNT_PATH,
        WORKSPACE_CWD_MOUNT_FD, WORKSPACE_MOUNT,
    };
    use rejentt_sandbox::runner_protocol::{
        encode_status, RunnerStatus, ACK_FD, ACK_FRAME, NETWORK_HANDOFF_FD, STATUS_FD,
        WORKSPACE_HANDOFF_FD,
    };
    use rejentt_sandbox::{apply_landlock_write_policy, LandlockSetupStatus};
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    const CARGO_EXECUTABLE: &str = "/toolchain/bin/cargo";
    const RUSTC_EXECUTABLE: &str = "/toolchain/bin/rustc";
    const GIT_EXECUTABLE: &str = "/usr/bin/git";
    const OFFLINE_CARGO_TEST_PROFILE_ID: &str = "offline_cargo_test";

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Invocation {
        requirement: Requirement,
        profile_id: &'static str,
        executable: &'static str,
        working_directory: String,
        payload_arguments: Vec<String>,
        parent_netns: Option<super::loopback_verify::Namespace>,
        managed_connect: bool,
        workspace_export: bool,
    }

    pub(super) fn run() -> i32 {
        let Ok(arguments) = std::env::args_os()
            .map(|argument| argument.into_string())
            .collect::<Result<Vec<_>, _>>()
        else {
            return 126;
        };
        let Some(invocation) = parse_invocation(&arguments) else {
            eprintln!("sandbox runner invocation validation failed before payload");
            return report_failure(libc::EINVAL);
        };
        let Some((setup_cwd, payload_cwd)) = expected_working_directories(&invocation) else {
            return report_failure(libc::EINVAL);
        };
        if !valid_execution_context(&invocation, &setup_cwd) {
            return report_failure(libc::EPERM);
        }
        if let Some(parent) = invocation.parent_netns {
            if let Err(error) = super::loopback_verify::verify(parent) {
                eprintln!("isolated-network verification failed before payload: {error}");
                return report_failure(
                    error
                        .raw_os_error()
                        .filter(|errno| *errno > 0)
                        .unwrap_or(libc::EIO),
                );
            }
        }
        if let Err(error) = close_if_open(WORKSPACE_CWD_MOUNT_FD) {
            return report_failure(error.raw_os_error().unwrap_or(libc::EIO));
        }

        if !invocation.workspace_export {
            if let Err(error) = close_if_open(WORKSPACE_HANDOFF_FD) {
                return report_failure(error.raw_os_error().unwrap_or(libc::EIO));
            }
        }
        let bounded_copy = invocation.profile_id == BOUNDED_COPY_EXEC_PROFILE_ID;
        if bounded_copy {
            let working_directory = invocation.working_directory.clone();
            let workspace_export = invocation.workspace_export;
            // This descriptor originally supplied the Bubblewrap read-only bind. A pathname
            // open below pins the actual lower mount, not the original host-side descriptor.
            return run_after_bounded_workspace_copy(
                || {
                    close_if_open(WORKSPACE_MOUNT.0).and_then(|()| {
                        prepare_bounded_workspace(&working_directory, workspace_export)
                    })
                },
                |error| {
                    eprintln!("bounded workspace preparation failed before payload: {error}");
                    report_failure(error.raw_os_error().unwrap_or(libc::EIO))
                },
                || {
                    finish_after_setup(
                        invocation,
                        payload_cwd,
                        true,
                        rejentt_sandbox::apply_bounded_workspace_landlock_policy(),
                    )
                },
            );
        }

        let landlock_policy = if invocation.profile_id == GIT_STATUS_PROFILE_ID {
            rejentt_sandbox::apply_landlock_git_status_policy(invocation.executable)
        } else {
            apply_landlock_write_policy()
        };
        finish_after_setup(invocation, payload_cwd, false, landlock_policy)
    }

    fn run_after_bounded_workspace_copy<T>(
        prepare: impl FnOnce() -> std::io::Result<()>,
        on_failure: impl FnOnce(std::io::Error) -> T,
        on_success: impl FnOnce() -> T,
    ) -> T {
        match prepare() {
            Ok(()) => on_success(),
            Err(error) => on_failure(error),
        }
    }

    fn finish_after_setup(
        invocation: Invocation,
        payload_cwd: String,
        bounded_copy: bool,
        policy_result: std::io::Result<LandlockSetupStatus>,
    ) -> i32 {
        let mut status = runner_status_after_landlock_setup(policy_result, bounded_copy);
        if invocation.managed_connect {
            if let RunnerStatus::Applied { abi } = status {
                let listener = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
                    Ok(listener) => listener,
                    Err(error) => return report_failure(error.raw_os_error().unwrap_or(libc::EIO)),
                };
                let broker_ready = match rejentt_sandbox::hand_managed_connect_listener(
                    NETWORK_HANDOFF_FD,
                    &listener,
                ) {
                    Ok(ready) => ready,
                    Err(error) => return report_failure(error.raw_os_error().unwrap_or(libc::EIO)),
                };
                status = RunnerStatus::ManagedConnectApplied {
                    payload_landlock_abi: abi,
                    broker_landlock_abi: broker_ready.landlock_abi,
                    broker_filesystem_confined: broker_ready.filesystem_confined,
                    broker_seccomp_applied: broker_ready.seccomp_applied,
                    proxy_port: broker_ready.proxy_port,
                };
            }
        }
        if !runner_setup_allows_payload(status, invocation.requirement)
            && matches!(status, RunnerStatus::Unavailable { .. })
        {
            return report_status(status);
        }

        let Some(mut status_pipe) = take_fd(STATUS_FD) else {
            return 126;
        };
        let Some(acknowledgement) = take_fd(ACK_FD) else {
            let _ = write_status(
                &mut status_pipe,
                RunnerStatus::Failed { errno: libc::EBADF },
            );
            return 125;
        };
        let mut status_pipe = Some(status_pipe);
        let mut acknowledgement = Some(acknowledgement);
        match run_after_runner_setup(status, invocation.requirement, || {
            let Some(mut status_pipe) = status_pipe.take() else {
                return 125;
            };
            let Some(mut acknowledgement) = acknowledgement.take() else {
                return 125;
            };
            if write_status(&mut status_pipe, status).is_err() {
                return 125;
            }
            let mut ack = [0u8; ACK_FRAME.len()];
            if acknowledgement.read_exact(&mut ack).is_err() || &ack != ACK_FRAME {
                return 125;
            }
            drop(status_pipe);
            drop(acknowledgement);

            let mut payload = Command::new(invocation.executable);
            payload.args(&invocation.payload_arguments);
            if bounded_copy {
                payload.env("PWD", payload_cwd);
            }
            if let RunnerStatus::ManagedConnectApplied { proxy_port, .. } = status {
                let proxy = format!("http://127.0.0.1:{proxy_port}");
                for name in [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ] {
                    payload.env(name, &proxy);
                }
                payload.env("NO_PROXY", "").env("no_proxy", "");
            }
            let error = payload.exec();
            eprintln!("offline process exec failed: {error}");
            126
        }) {
            Ok(result) => result,
            Err(status) => {
                let Some(mut status_pipe) = status_pipe else {
                    return 126;
                };
                let _ = write_status(&mut status_pipe, status);
                125
            }
        }
    }

    fn runner_status_after_landlock_setup(
        policy_result: std::io::Result<LandlockSetupStatus>,
        bounded_copy: bool,
    ) -> RunnerStatus {
        match policy_result {
            Ok(LandlockSetupStatus::Applied { abi }) if bounded_copy => {
                RunnerStatus::BoundedWorkspaceApplied { abi }
            }
            Ok(LandlockSetupStatus::Applied { abi }) => RunnerStatus::Applied { abi },
            Ok(LandlockSetupStatus::Unavailable { abi }) => RunnerStatus::Unavailable { abi },
            Err(error) => RunnerStatus::Failed {
                errno: error.raw_os_error().unwrap_or(libc::EIO),
            },
        }
    }

    fn runner_setup_allows_payload(status: RunnerStatus, requirement: Requirement) -> bool {
        match status {
            RunnerStatus::Failed { .. }
            | RunnerStatus::GeneralLoopbackApplied
            | RunnerStatus::GeneralScopedConnectApplied { .. } => false,
            RunnerStatus::Unavailable { .. } => requirement == Requirement::Optional,
            RunnerStatus::Applied { .. }
            | RunnerStatus::BoundedWorkspaceApplied { .. }
            | RunnerStatus::ManagedConnectApplied { .. } => true,
        }
    }

    fn run_after_runner_setup<T>(
        status: RunnerStatus,
        requirement: Requirement,
        payload: impl FnOnce() -> T,
    ) -> Result<T, RunnerStatus> {
        if runner_setup_allows_payload(status, requirement) {
            Ok(payload())
        } else {
            Err(status)
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Requirement {
        Optional,
        Required,
    }

    fn parse_invocation(arguments: &[String]) -> Option<Invocation> {
        if arguments.len() < 13
            || arguments[0] != RUNNER_MOUNT_PATH
            || arguments[1] != "--rejentt-landlock-runner-v1"
            || arguments[2] != "--status-fd"
            || arguments[3] != STATUS_FD.to_string()
            || arguments[4] != "--ack-fd"
            || arguments[5] != ACK_FD.to_string()
        {
            return None;
        }
        let requirement = match arguments[6].as_str() {
            "--optional" => Requirement::Optional,
            "--required" => Requirement::Required,
            _ => return None,
        };
        if arguments
            .get(7)
            .is_some_and(|argument| argument == "--profile")
        {
            let profile_id = match arguments[8].as_str() {
                READ_ONLY_EXEC_PROFILE_ID => READ_ONLY_EXEC_PROFILE_ID,
                GIT_STATUS_PROFILE_ID => GIT_STATUS_PROFILE_ID,
                BOUNDED_COPY_EXEC_PROFILE_ID => BOUNDED_COPY_EXEC_PROFILE_ID,
                ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID => {
                    ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID
                }
                RESTRICTED_EGRESS_READ_ONLY_EXEC_PROFILE_ID => {
                    RESTRICTED_EGRESS_READ_ONLY_EXEC_PROFILE_ID
                }
                _ => return None,
            };
            let isolated = profile_id == ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID;
            let managed_connect = profile_id == RESTRICTED_EGRESS_READ_ONLY_EXEC_PROFILE_ID;
            let has_isolated_network = isolated || managed_connect;
            let (parent_netns, mut cwd_index) = if has_isolated_network {
                if arguments.get(9)?.as_str() != "--parent-netns-v1" {
                    return None;
                }
                (
                    Some(super::loopback_verify::parse_namespace(arguments.get(10)?)?),
                    11,
                )
            } else {
                (None, 9)
            };
            let workspace_export = arguments.get(cwd_index)?.as_str() == "--workspace-stage-fd";
            if workspace_export {
                if profile_id != BOUNDED_COPY_EXEC_PROFILE_ID
                    || arguments.get(cwd_index + 1)? != &WORKSPACE_HANDOFF_FD.to_string()
                {
                    return None;
                }
                cwd_index += 2;
            }
            if requirement != Requirement::Required
                || arguments.get(cwd_index)?.as_str() != "--cwd"
                || !is_valid_workspace_relative_path(arguments.get(cwd_index + 1)?)
                || arguments.get(cwd_index + 2)?.as_str() != "--"
            {
                return None;
            }
            let executable = match (profile_id, arguments.get(cwd_index + 3)?.as_str()) {
                (GIT_STATUS_PROFILE_ID, GIT_EXECUTABLE) => GIT_EXECUTABLE,
                (GIT_STATUS_PROFILE_ID, _) => return None,
                (_, CARGO_EXECUTABLE) => CARGO_EXECUTABLE,
                (_, RUSTC_EXECUTABLE) => RUSTC_EXECUTABLE,
                _ => return None,
            };
            let payload_arguments = arguments.get(cwd_index + 4..)?.to_vec();
            let arguments_valid = if profile_id == GIT_STATUS_PROFILE_ID {
                arguments.get(cwd_index + 1).is_some_and(|cwd| cwd == ".")
                    && is_valid_git_status_arguments(&payload_arguments)
            } else {
                is_valid_read_only_exec_arguments(&payload_arguments)
            };
            if !arguments_valid {
                return None;
            }
            return Some(Invocation {
                requirement,
                profile_id,
                executable,
                working_directory: arguments[cwd_index + 1].clone(),
                parent_netns,
                managed_connect,
                workspace_export,
                payload_arguments,
            });
        }
        if arguments[7] != "--" || arguments[8] != CARGO_EXECUTABLE {
            return None;
        }
        let cargo_arguments = &arguments[9..];
        if cargo_arguments.len() < FIXED_CARGO_ARGUMENTS.len()
            || !cargo_arguments
                .iter()
                .take(FIXED_CARGO_ARGUMENTS.len())
                .map(String::as_str)
                .eq(FIXED_CARGO_ARGUMENTS.iter().copied())
        {
            return None;
        }
        match &cargo_arguments[FIXED_CARGO_ARGUMENTS.len()..] {
            [] => Some(Invocation {
                requirement,
                profile_id: "offline_cargo_test",
                executable: CARGO_EXECUTABLE,
                working_directory: ".".to_owned(),
                parent_netns: None,
                managed_connect: false,
                workspace_export: false,
                payload_arguments: cargo_arguments.to_vec(),
            }),
            [separator, filter] if separator.as_str() == "--" && is_valid_test_filter(filter) => {
                Some(Invocation {
                    requirement,
                    profile_id: "offline_cargo_test",
                    executable: CARGO_EXECUTABLE,
                    working_directory: ".".to_owned(),
                    parent_netns: None,
                    managed_connect: false,
                    workspace_export: false,
                    payload_arguments: cargo_arguments.to_vec(),
                })
            }
            _ => None,
        }
    }

    fn expected_working_directories(invocation: &Invocation) -> Option<(String, String)> {
        let payload_cwd = workspace_cwd_path(&invocation.working_directory)?;
        let setup_cwd = if invocation.profile_id == BOUNDED_COPY_EXEC_PROFILE_ID {
            // Nested directories do not exist in the tmpfs at Bubblewrap setup time.
            WORKSPACE_MOUNT.1.to_owned()
        } else {
            payload_cwd.clone()
        };
        Some((setup_cwd, payload_cwd))
    }

    fn valid_execution_context(invocation: &Invocation, setup_cwd: &str) -> bool {
        let current_executable = std::env::current_exe().ok();
        let current_directory = std::env::current_dir().ok();
        let actual = std::env::vars_os()
            .map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .collect::<Option<BTreeMap<_, _>>>();
        let Some(actual) = actual else {
            return false;
        };

        execution_context_matches(
            invocation,
            setup_cwd,
            current_executable.as_deref(),
            current_directory.as_deref(),
            &actual,
        )
    }

    fn execution_context_matches(
        invocation: &Invocation,
        setup_cwd: &str,
        current_executable: Option<&Path>,
        current_directory: Option<&Path>,
        actual_environment: &BTreeMap<String, String>,
    ) -> bool {
        if current_executable != Some(Path::new(RUNNER_MOUNT_PATH))
            || current_directory != Some(Path::new(setup_cwd))
        {
            return false;
        }
        let expected_environment = match invocation.profile_id {
            OFFLINE_CARGO_TEST_PROFILE_ID
            | READ_ONLY_EXEC_PROFILE_ID
            | BOUNDED_COPY_EXEC_PROFILE_ID
            | ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID
            | RESTRICTED_EGRESS_READ_ONLY_EXEC_PROFILE_ID => {
                rejentt_sandbox::OFFLINE_CARGO_TEST_ENVIRONMENT
            }
            GIT_STATUS_PROFILE_ID => rejentt_sandbox::GIT_STATUS_ENVIRONMENT,
            _ => return false,
        };
        let expected = expected_environment
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    if *name == "PWD" {
                        setup_cwd.to_owned()
                    } else {
                        (*value).to_owned()
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        actual_environment == &expected
    }

    #[cfg(all(
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    fn prepare_bounded_workspace(
        relative_cwd: &str,
        workspace_export: bool,
    ) -> std::io::Result<()> {
        use rejentt_sandbox::runner_contract::BOUNDED_COPY_SOURCE_MOUNT;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let open_mount = |path: &str| {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(path)
        };
        let lower = open_mount(BOUNDED_COPY_SOURCE_MOUNT.1)?;
        let workspace = open_mount(WORKSPACE_MOUNT.1)?;
        let cwd = rejentt_sandbox::copy_bounded_workspace(&lower, &workspace, relative_cwd)?;
        if workspace_export {
            let handoff = take_fd(WORKSPACE_HANDOFF_FD)
                .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EBADF))?;
            let handoff: std::os::fd::OwnedFd = handoff.into();
            rejentt_sandbox::hand_workspace_stage_to_host(
                std::os::unix::net::UnixStream::from(handoff),
                &workspace,
            )?;
        }
        // Before Landlock and the status/ACK exchange, release both mount handles and enter the
        // directory pinned in the completed snapshot. Its descriptor is closed on return.
        drop(lower);
        drop(workspace);
        // SAFETY: the successful copy returned an owned descriptor for a validated directory.
        if unsafe { libc::fchdir(cwd.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(not(all(
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    )))]
    fn prepare_bounded_workspace(
        _relative_cwd: &str,
        _workspace_export: bool,
    ) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
    }

    fn take_fd(fd: i32) -> Option<File> {
        // Check ownership before converting the descriptor into an owning File.
        // SAFETY: `fd` is one of the two fixed inherited protocol descriptors; F_GETFD reads
        // its descriptor flags and does not dereference any user pointer.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return None;
        }
        // SAFETY: the preceding F_GETFD confirmed `fd` is open; F_SETFD updates only its flags.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return None;
        }
        // SAFETY: this process inherited the fixed descriptor from the sandbox supervisor and
        // `fcntl(F_GETFD)` confirmed it is open. The returned File owns it from this point onward.
        Some(unsafe { File::from_raw_fd(fd) })
    }

    fn close_if_open(fd: i32) -> std::io::Result<()> {
        // SAFETY: F_GETFD only inspects the fixed host-owned descriptor slot.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::EBADF) {
                Ok(())
            } else {
                Err(error)
            };
        }
        // SAFETY: F_GETFD established that this fixed descriptor slot is open.
        if unsafe { libc::close(fd) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn report_failure(errno: i32) -> i32 {
        let Some(mut status_pipe) = take_fd(STATUS_FD) else {
            return 126;
        };
        let _ = write_status(&mut status_pipe, RunnerStatus::Failed { errno });
        125
    }

    fn report_status(status: RunnerStatus) -> i32 {
        let Some(mut status_pipe) = take_fd(STATUS_FD) else {
            return 126;
        };
        let _ = write_status(&mut status_pipe, status);
        125
    }

    fn write_status(pipe: &mut File, status: RunnerStatus) -> std::io::Result<()> {
        pipe.write_all(&encode_status(status))
    }

    #[cfg(test)]
    mod tests {
        use super::{
            execution_context_matches, parse_invocation, run_after_runner_setup,
            runner_status_after_landlock_setup, Requirement, ACK_FD, CARGO_EXECUTABLE,
            GIT_EXECUTABLE, RUSTC_EXECUTABLE, STATUS_FD,
        };
        use rejentt_sandbox::runner_contract::RUNNER_MOUNT_PATH;
        use rejentt_sandbox::runner_protocol::RunnerStatus;
        use rejentt_sandbox::LandlockSetupStatus;
        use std::cell::Cell;
        use std::collections::BTreeMap;
        use std::path::Path;

        fn fixed_environment(values: &[(&str, &str)], setup_cwd: &str) -> BTreeMap<String, String> {
            values
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).to_owned(),
                        if *name == "PWD" {
                            setup_cwd.to_owned()
                        } else {
                            (*value).to_owned()
                        },
                    )
                })
                .collect()
        }

        #[test]
        fn bounded_workspace_copy_failure_stops_before_payload_path() {
            let failure_reported = Cell::new(false);
            let payload_started = Cell::new(false);

            let exit_code = super::run_after_bounded_workspace_copy(
                || Err(std::io::Error::other("snapshot copy failed")),
                |error| {
                    assert_eq!(error.to_string(), "snapshot copy failed");
                    failure_reported.set(true);
                    125
                },
                || {
                    // The success continuation owns the status/ACK exchange and payload exec.
                    payload_started.set(true);
                    0
                },
            );

            assert_eq!(exit_code, 125);
            assert!(failure_reported.get());
            assert!(!payload_started.get());
        }

        #[test]
        fn bounded_workspace_landlock_failure_stops_before_payload_path() {
            let payload_started = Cell::new(false);
            let status = runner_status_after_landlock_setup(
                Err(std::io::Error::other("Landlock setup failed")),
                true,
            );

            assert!(matches!(status, RunnerStatus::Failed { .. }));
            let outcome = run_after_runner_setup(status, Requirement::Required, || {
                payload_started.set(true);
                0
            });

            assert_eq!(outcome, Err(status));
            assert!(!payload_started.get());
        }

        #[test]
        fn required_landlock_unavailable_stops_before_payload_path() {
            let status = runner_status_after_landlock_setup(
                Ok(LandlockSetupStatus::Unavailable { abi: None }),
                true,
            );

            assert_eq!(
                run_after_runner_setup(status, Requirement::Required, || true),
                Err(status)
            );
            assert_eq!(
                run_after_runner_setup(status, Requirement::Optional, || true),
                Ok(true)
            );
        }

        #[test]
        fn bounded_copy_runner_requires_landlock_and_starts_at_tmpfs_root() {
            let args: Vec<String> = [
                RUNNER_MOUNT_PATH,
                "--rejentt-landlock-runner-v1",
                "--status-fd",
                &STATUS_FD.to_string(),
                "--ack-fd",
                &ACK_FD.to_string(),
                "--required",
                "--profile",
                rejentt_sandbox::runner_contract::BOUNDED_COPY_EXEC_PROFILE_ID,
                "--cwd",
                "nested/project",
                "--",
                CARGO_EXECUTABLE,
                "check",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            let invocation = parse_invocation(&args).unwrap();
            assert_eq!(invocation.requirement, Requirement::Required);
            assert!(!invocation.workspace_export);
            let mut export = args.clone();
            export.splice(
                9..9,
                [
                    "--workspace-stage-fd".to_owned(),
                    rejentt_sandbox::runner_protocol::WORKSPACE_HANDOFF_FD.to_string(),
                ],
            );
            assert!(parse_invocation(&export).unwrap().workspace_export);
            let mut wrong_fd = export.clone();
            wrong_fd[10] = super::NETWORK_HANDOFF_FD.to_string();
            assert!(parse_invocation(&wrong_fd).is_none());
            export[8] = rejentt_sandbox::runner_contract::READ_ONLY_EXEC_PROFILE_ID.into();
            assert!(parse_invocation(&export).is_none());
            assert_eq!(
                super::expected_working_directories(&invocation),
                Some(("/workspace".into(), "/workspace/nested/project".into()))
            );
            let mut invalid = args.clone();
            invalid[6] = "--optional".into();
            assert!(parse_invocation(&invalid).is_none());
            invalid = args.clone();
            invalid[10] = "../host".into();
            assert!(parse_invocation(&invalid).is_none());
            invalid = args;
            invalid[8] = "transactional_workspace_exec_v1".into();
            assert!(parse_invocation(&invalid).is_none());
        }

        fn invocation(requirement: &str, cargo_tail: &[&str]) -> Vec<String> {
            let mut args = vec![
                RUNNER_MOUNT_PATH.to_owned(),
                "--rejentt-landlock-runner-v1".to_owned(),
                "--status-fd".to_owned(),
                STATUS_FD.to_string(),
                "--ack-fd".to_owned(),
                ACK_FD.to_string(),
                requirement.to_owned(),
                "--".to_owned(),
                CARGO_EXECUTABLE.to_owned(),
                "test".to_owned(),
                "--offline".to_owned(),
                "--locked".to_owned(),
                "--all-targets".to_owned(),
            ];
            args.extend(cargo_tail.iter().map(|argument| (*argument).to_owned()));
            args
        }

        #[test]
        fn accepts_fixed_optional_and_required_invocations() {
            assert_eq!(
                parse_invocation(&invocation("--optional", &[])).map(|value| value.requirement),
                Some(Requirement::Optional)
            );
            assert_eq!(
                parse_invocation(&invocation("--required", &["--", "fixture::case"]))
                    .map(|value| value.requirement),
                Some(Requirement::Required)
            );
        }

        #[test]
        fn accepts_only_the_pinned_direct_exec_profile_and_executables() {
            let mut args = vec![
                RUNNER_MOUNT_PATH.to_owned(),
                "--rejentt-landlock-runner-v1".to_owned(),
                "--status-fd".to_owned(),
                STATUS_FD.to_string(),
                "--ack-fd".to_owned(),
                ACK_FD.to_string(),
                "--required".to_owned(),
                "--profile".to_owned(),
                "offline_read_only_exec_v1".to_owned(),
                "--cwd".to_owned(),
                "crates/example".to_owned(),
                "--".to_owned(),
                "/toolchain/bin/rustc".to_owned(),
                "--version".to_owned(),
            ];
            let parsed = parse_invocation(&args).unwrap();
            assert_eq!(parsed.profile_id, "offline_read_only_exec_v1");
            assert_eq!(parsed.executable, "/toolchain/bin/rustc");
            assert_eq!(parsed.working_directory, "crates/example");
            assert_eq!(parsed.payload_arguments, ["--version"]);

            args[6] = "--optional".to_owned();
            assert!(parse_invocation(&args).is_none());
            args[6] = "--required".to_owned();
            args[12] = "/tmp/rustc".to_owned();
            assert!(parse_invocation(&args).is_none());
            args[12] = "/toolchain/bin/rustc".to_owned();
            args[10] = "../outside".to_owned();
            assert!(parse_invocation(&args).is_none());
        }

        #[test]
        fn accepts_only_the_fixed_git_status_operation() {
            let mut args = vec![
                RUNNER_MOUNT_PATH.to_owned(),
                "--rejentt-landlock-runner-v1".to_owned(),
                "--status-fd".to_owned(),
                STATUS_FD.to_string(),
                "--ack-fd".to_owned(),
                ACK_FD.to_string(),
                "--required".to_owned(),
                "--profile".to_owned(),
                rejentt_sandbox::runner_contract::GIT_STATUS_PROFILE_ID.to_owned(),
                "--cwd".to_owned(),
                ".".to_owned(),
                "--".to_owned(),
                GIT_EXECUTABLE.to_owned(),
            ];
            args.extend(
                rejentt_sandbox::runner_contract::GIT_STATUS_ARGUMENTS
                    .iter()
                    .map(|argument| (*argument).to_owned()),
            );

            let parsed = parse_invocation(&args).unwrap();
            assert_eq!(parsed.executable, GIT_EXECUTABLE);
            assert_eq!(
                parsed.profile_id,
                rejentt_sandbox::runner_contract::GIT_STATUS_PROFILE_ID
            );

            *args.last_mut().unwrap() = "--ignored".to_owned();
            assert!(parse_invocation(&args).is_none());
            *args.last_mut().unwrap() = "-z".to_owned();
            args[10] = "nested".to_owned();
            assert!(parse_invocation(&args).is_none());
            args[10] = ".".to_owned();
            args[6] = "--optional".to_owned();
            assert!(parse_invocation(&args).is_none());
            args[6] = "--required".to_owned();
            args[12] = RUSTC_EXECUTABLE.to_owned();
            assert!(parse_invocation(&args).is_none());
        }

        #[test]
        fn execution_context_uses_the_environment_for_the_validated_profile() {
            let git_args = {
                let mut args = vec![
                    RUNNER_MOUNT_PATH.to_owned(),
                    "--rejentt-landlock-runner-v1".to_owned(),
                    "--status-fd".to_owned(),
                    STATUS_FD.to_string(),
                    "--ack-fd".to_owned(),
                    ACK_FD.to_string(),
                    "--required".to_owned(),
                    "--profile".to_owned(),
                    rejentt_sandbox::runner_contract::GIT_STATUS_PROFILE_ID.to_owned(),
                    "--cwd".to_owned(),
                    ".".to_owned(),
                    "--".to_owned(),
                    GIT_EXECUTABLE.to_owned(),
                ];
                args.extend(
                    rejentt_sandbox::runner_contract::GIT_STATUS_ARGUMENTS
                        .iter()
                        .map(|argument| (*argument).to_owned()),
                );
                args
            };
            let git_invocation = parse_invocation(&git_args).unwrap();
            let cargo_invocation = parse_invocation(&invocation("--required", &[])).unwrap();
            let cwd = "/workspace";
            let current_executable = Some(Path::new(RUNNER_MOUNT_PATH));
            let current_directory = Some(Path::new(cwd));
            let git_environment = fixed_environment(rejentt_sandbox::GIT_STATUS_ENVIRONMENT, cwd);
            let cargo_environment =
                fixed_environment(rejentt_sandbox::OFFLINE_CARGO_TEST_ENVIRONMENT, cwd);

            assert!(execution_context_matches(
                &git_invocation,
                cwd,
                current_executable,
                current_directory,
                &git_environment,
            ));
            assert!(!execution_context_matches(
                &git_invocation,
                cwd,
                current_executable,
                current_directory,
                &cargo_environment,
            ));
            assert!(execution_context_matches(
                &cargo_invocation,
                cwd,
                current_executable,
                current_directory,
                &cargo_environment,
            ));
            assert!(!execution_context_matches(
                &cargo_invocation,
                cwd,
                current_executable,
                current_directory,
                &git_environment,
            ));
        }

        #[test]
        fn isolated_profile_requires_exact_parent_namespace_argument() {
            let mut args: Vec<String> = [
                RUNNER_MOUNT_PATH,
                "--rejentt-landlock-runner-v1",
                "--status-fd",
                "204",
                "--ack-fd",
                "205",
                "--required",
                "--profile",
                "offline_read_only_exec_isolated_loopback_v1",
                "--parent-netns-v1",
                "4:5",
                "--cwd",
                ".",
                "--",
                "/toolchain/bin/rustc",
                "--version",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            // Use the exported profile spelling rather than duplicating its version contract.
            args[8] = rejentt_sandbox::runner_contract::ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID
                .to_owned();
            assert!(parse_invocation(&args).is_some());
            args[10] = "4:5:6".to_owned();
            assert!(parse_invocation(&args).is_none());
            args[10] = "4:5".to_owned();
            args[8] = rejentt_sandbox::runner_contract::READ_ONLY_EXEC_PROFILE_ID.to_owned();
            assert!(parse_invocation(&args).is_none());
            args[8] = rejentt_sandbox::runner_contract::ISOLATED_LOOPBACK_READ_ONLY_EXEC_PROFILE_ID
                .to_owned();
            args.drain(9..11);
            assert!(parse_invocation(&args).is_none());
        }

        #[test]
        fn managed_profile_requires_exact_parent_namespace_argument() {
            let args: Vec<String> = [
                RUNNER_MOUNT_PATH,
                "--rejentt-landlock-runner-v1",
                "--status-fd",
                "204",
                "--ack-fd",
                "205",
                "--required",
                "--profile",
                "restricted_egress_read_only_exec_v1",
                "--parent-netns-v1",
                "4:5",
                "--cwd",
                ".",
                "--",
                "/toolchain/bin/cargo",
                "check",
                "--offline",
                "--locked",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            assert!(parse_invocation(&args).is_some());

            let mut without_namespace = args.clone();
            without_namespace.drain(9..11);
            assert!(parse_invocation(&without_namespace).is_none());

            let mut invalid_namespace = args;
            invalid_namespace[10] = "invalid".into();
            assert!(parse_invocation(&invalid_namespace).is_none());
        }

        #[test]
        fn rejects_changes_to_fixed_runner_and_cargo_arguments() {
            let mut args = invocation("--optional", &[]);
            args[3] = "203".to_owned();
            assert_eq!(parse_invocation(&args), None);

            let mut args = invocation("--optional", &[]);
            args[9] = "build".to_owned();
            assert_eq!(parse_invocation(&args), None);

            let mut args = invocation("--optional", &[]);
            args[8] = "/tmp/cargo".to_owned();
            assert_eq!(parse_invocation(&args), None);
        }

        #[test]
        fn rejects_invalid_filters_and_extra_arguments() {
            assert_eq!(
                parse_invocation(&invocation("--optional", &["--", "-bad-filter"])),
                None
            );
            assert_eq!(
                parse_invocation(&invocation("--optional", &["--", "valid", "unexpected"])),
                None
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    entry()
}

#[cfg(target_os = "linux")]
pub fn entry() {
    let args_os = std::env::args_os().collect::<Vec<_>>();
    if args_os
        .get(1)
        .is_some_and(|arg| arg == "--rejentt-general-network-v1")
    {
        std::process::exit(general_network::run());
    }
    let Ok(arguments) = args_os
        .into_iter()
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        std::process::exit(126);
    };
    if arguments
        .get(1)
        .is_some_and(|arg| arg == "--rejentt-scoped-connect-broker-v1")
    {
        let Ok(policy) =
            rejentt_sandbox::ScopedTcpPolicy::parse(arguments[2..].iter().map(String::as_str))
        else {
            std::process::exit(126);
        };
        let status = match rejentt_sandbox::run_scoped_connect_broker(policy) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("scoped CONNECT broker stopped: {error}");
                125
            }
        };
        std::process::exit(status);
    }
    if arguments
        .get(1)
        .is_some_and(|argument| argument == "--rejentt-managed-connect-broker-v1")
    {
        let Some(hostname) = arguments
            .get(3)
            .filter(|_| arguments.get(2).is_some_and(|arg| arg == "--hostname"))
        else {
            std::process::exit(126);
        };
        let Some(port) = arguments
            .get(5)
            .filter(|_| arguments.get(4).is_some_and(|arg| arg == "--port"))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port > 0)
        else {
            std::process::exit(126);
        };
        if arguments.len() != 6 {
            std::process::exit(126);
        }
        let status = match rejentt_sandbox::run_managed_connect_broker(hostname, port) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("managed CONNECT broker stopped: {error}");
                125
            }
        };
        std::process::exit(status);
    }
    std::process::exit(linux::run());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    entry()
}

#[cfg(not(target_os = "linux"))]
pub fn entry() {
    std::process::exit(126);
}
