//! The immutable syscall profile for the offline Cargo sandbox.

use std::io;

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
use seccompiler::{
    sock_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

/// The kernel reads the socket type from the low four bits; the remaining bits are creation flags.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
const SOCKET_BASE_TYPE_MASK: u64 = 0xf;

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn unix_domain_condition() -> io::Result<seccompiler::SeccompCondition> {
    seccompiler::SeccompCondition::new(
        0,
        seccompiler::SeccompCmpArgLen::Dword,
        seccompiler::SeccompCmpOp::Eq,
        libc::AF_UNIX as u64,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn unix_socket_rule() -> io::Result<seccompiler::SeccompRule> {
    seccompiler::SeccompRule::new(vec![unix_domain_condition()?])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
}

/// Deny every `AF_UNIX` socket type except connection-oriented stream and seqpacket sockets. A
/// datagram socket can address a host pathname socket through `sendmsg` even when `connect` and
/// `sendto` are blocked. seccompiler has no masked not-equal comparison, so each other base type
/// has its own deny rule.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn unix_connection_socket_deny_rules() -> io::Result<Vec<seccompiler::SeccompRule>> {
    (0..=SOCKET_BASE_TYPE_MASK)
        .filter(|base| *base != libc::SOCK_STREAM as u64 && *base != libc::SOCK_SEQPACKET as u64)
        .map(|base| {
            let type_condition = seccompiler::SeccompCondition::new(
                1,
                seccompiler::SeccompCmpArgLen::Dword,
                seccompiler::SeccompCmpOp::MaskedEq(SOCKET_BASE_TYPE_MASK),
                base,
            )
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
            seccompiler::SeccompRule::new(vec![unix_domain_condition()?, type_condition])
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
        })
        .collect()
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn compile_program(requirement: crate::SyscallRequirement) -> io::Result<BpfProgram> {
    use std::collections::BTreeMap;

    let mut rules = BTreeMap::new();
    for syscall in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        rules.insert(syscall, Vec::new());
    }

    // The syscall ABI treats the domain as an int. Comparing only its low 32 bits also
    // prevents a caller from hiding AF_VSOCK in an argument's upper half.
    let vsock_condition = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_VSOCK as u64,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let vsock_rule = SeccompRule::new(vec![vsock_condition])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

    let mut socket_rules = vec![vsock_rule.clone()];
    let mut socketpair_rules = vec![vsock_rule];
    if matches!(
        requirement,
        crate::SyscallRequirement::IsolatedLoopbackReadOnlyExecV1
            | crate::SyscallRequirement::ManagedConnectReadOnlyExecV1
    ) {
        socket_rules.push(unix_socket_rule()?);
        socketpair_rules.extend(unix_connection_socket_deny_rules()?);
    }
    if requirement == crate::SyscallRequirement::GitStatusV1 {
        // The fixed status action communicates only through its inherited
        // standard streams and runner handshake. It never needs a socket.
        for syscall in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_shutdown,
        ] {
            rules.insert(syscall, Vec::new());
        }
    } else {
        rules.insert(libc::SYS_socket, socket_rules);
        rules.insert(libc::SYS_socketpair, socketpair_rules);
    }

    #[cfg(target_arch = "x86_64")]
    let target_arch = TargetArch::x86_64;
    #[cfg(target_arch = "aarch64")]
    let target_arch = TargetArch::aarch64;
    #[cfg(target_arch = "riscv64")]
    let target_arch = TargetArch::riscv64;

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let program = BpfProgram::try_from(filter)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

    #[cfg(target_arch = "x86_64")]
    {
        let mut program = program;
        prepend_x86_64_abi_guard(&mut program)?;
        Ok(program)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(program)
    }
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn serialize_program(program: &[sock_filter]) -> io::Result<Vec<u8>> {
    const MAX_BPF_INSTRUCTIONS: usize = 4096;
    const BPF_INSTRUCTION_BYTES: usize = 8;

    if program.is_empty() || program.len() > MAX_BPF_INSTRUCTIONS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed syscall filter has an invalid instruction count",
        ));
    }
    let mut bytes = Vec::with_capacity(program.len() * BPF_INSTRUCTION_BYTES);
    for instruction in program {
        bytes.extend_from_slice(&instruction.code.to_ne_bytes());
        bytes.push(instruction.jt);
        bytes.push(instruction.jf);
        bytes.extend_from_slice(&instruction.k.to_ne_bytes());
    }
    Ok(bytes)
}

/// Compile the immutable syscall policy selected by one validated process profile.
/// Every profile shares the baseline deny set; isolated loopback and managed CONNECT also deny
/// `socket(AF_UNIX)` and every `AF_UNIX` socket pair that is not stream or seqpacket.
/// The fixed Git status profile denies socket creation and socket I/O entirely.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(crate) fn compile_filter_for(requirement: crate::SyscallRequirement) -> io::Result<Vec<u8>> {
    match requirement {
        crate::SyscallRequirement::OfflineCargoTestV1
        | crate::SyscallRequirement::OfflineReadOnlyExecV1
        | crate::SyscallRequirement::GitStatusV1
        | crate::SyscallRequirement::IsolatedLoopbackReadOnlyExecV1
        | crate::SyscallRequirement::ManagedConnectReadOnlyExecV1 => {
            serialize_program(&compile_program(requirement)?)
        }
    }
}

/// Install defense-in-depth restrictions in the host-side CONNECT broker after DNS setup.
/// Network calls remain available, while host process control, path-based opens, arbitrary file
/// handles, Unix sockets and raw/non-IP sockets are denied.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(crate) fn install_managed_connect_broker_filter() -> io::Result<()> {
    let program = compile_managed_connect_broker_program()?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let length = u16::try_from(program.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "managed CONNECT broker filter is too large",
        )
    })?;
    let mut filter = libc::sock_fprog {
        len: length,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: the BPF program and sock_fprog stay alive for the synchronous prctl call; the
    // kernel copies the instructions before returning. no_new_privs was set immediately above.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &mut filter as *mut libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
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
pub(crate) fn install_managed_connect_broker_filter() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "managed CONNECT broker syscall filtering is unsupported on this architecture or ABI",
    ))
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn compile_managed_connect_broker_program() -> io::Result<BpfProgram> {
    use std::collections::BTreeMap;

    let mut rules = BTreeMap::new();
    for syscall in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_request_key,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_pidfd_getfd,
        libc::SYS_kcmp,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_open_by_handle_at,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_bind,
        libc::SYS_listen,
    ] {
        rules.insert(syscall, Vec::new());
    }
    // These legacy syscall numbers are available in libc only on x86-family targets. Other
    // supported 64-bit architectures use the modern interfaces already denied above.
    #[cfg(target_arch = "x86_64")]
    for syscall in [
        libc::SYS_open,
        libc::SYS_creat,
        libc::SYS_iopl,
        libc::SYS_ioperm,
    ] {
        rules.insert(syscall, Vec::new());
    }

    // The broker receives its only Unix stream as fd 0 before seccomp is installed. It needs no
    // fresh pathname or abstract Unix sockets after startup, so keep that host-local surface out.
    let allowed_socket_domains = [libc::AF_INET, libc::AF_INET6];
    let domain_conditions = allowed_socket_domains
        .iter()
        .map(|domain| {
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, *domain as u64)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let unsupported_domain = SeccompRule::new(domain_conditions)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let mut socket_rules = vec![unsupported_domain];
    socket_rules.extend(
        (0..=SOCKET_BASE_TYPE_MASK)
            .filter(|base| *base != libc::SOCK_STREAM as u64 && *base != libc::SOCK_DGRAM as u64)
            .map(|base| {
                SeccompCondition::new(
                    1,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(SOCKET_BASE_TYPE_MASK),
                    base,
                )
                .and_then(|condition| SeccompRule::new(vec![condition]))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
            })
            .collect::<io::Result<Vec<_>>>()?,
    );
    rules.insert(libc::SYS_socket, socket_rules);
    rules.insert(libc::SYS_socketpair, Vec::new());

    #[cfg(target_arch = "x86_64")]
    let target_arch = TargetArch::x86_64;
    #[cfg(target_arch = "aarch64")]
    let target_arch = TargetArch::aarch64;
    #[cfg(target_arch = "riscv64")]
    let target_arch = TargetArch::riscv64;

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let program = BpfProgram::try_from(filter)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    #[cfg(target_arch = "x86_64")]
    {
        let mut program = program;
        prepend_x86_64_abi_guard(&mut program)?;
        Ok(program)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(program)
    }
}

/// Compile the Codex-derived Linux command filter used by the general Bubblewrap profile.
///
/// Restricted networking follows the pinned Codex seccomp policy: deny host process inspection
/// and request-key helpers; all sandboxed modes deny io_uring and AF_VSOCK because they can
/// bypass socket-family filtering or reach host services. Network-enabled mode otherwise
/// preserves the host's network and process syscalls. Workspace Write adds hardlink protections
/// for aliases outside the authorized workspace. This profile deliberately does not install
/// Rejentt's fixed Cargo resource or Landlock policy.
#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(crate) fn compile_general_exec_filter(
    network_restricted: bool,
    workspace_write: bool,
) -> io::Result<Vec<u8>> {
    compile_general_exec_filter_mode(
        if network_restricted {
            GeneralNetworkMode::Restricted
        } else {
            GeneralNetworkMode::Enabled
        },
        workspace_write,
    )
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GeneralNetworkMode {
    Restricted,
    Enabled,
    IsolatedTcp { allow_listeners: bool },
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(super) fn compile_general_exec_filter_mode(
    network: GeneralNetworkMode,
    workspace_write: bool,
) -> io::Result<Vec<u8>> {
    serialize_program(&compile_general_exec_program(network, workspace_write)?)
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
fn compile_general_exec_program(
    network: GeneralNetworkMode,
    workspace_write: bool,
) -> io::Result<BpfProgram> {
    use std::collections::BTreeMap;

    fn deny(rules: &mut BTreeMap<i64, Vec<SeccompRule>>, syscall: i64) {
        rules.insert(syscall, Vec::new());
    }

    fn add_socket_rules(
        rules: &mut BTreeMap<i64, Vec<SeccompRule>>,
        syscall: i64,
        extra: Vec<SeccompRule>,
    ) {
        #[cfg(target_arch = "x86_64")]
        {
            const X32_SYSCALL_BIT: i64 = 0x4000_0000;
            rules.insert(syscall | X32_SYSCALL_BIT, extra.clone());
        }
        rules.insert(syscall, extra);
    }

    let mut rules = BTreeMap::new();
    if network != GeneralNetworkMode::Enabled {
        for syscall in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_request_key,
        ] {
            deny(&mut rules, syscall);
        }
    }
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ] {
        deny(&mut rules, syscall);
    }
    if workspace_write {
        // A writable bind otherwise lets a pre-existing hard link mutate the same inode through
        // an alias outside the workspace. The launcher mounts such aliases read-only and blocks
        // creating new aliases that could bypass those mounts.
        #[cfg(target_arch = "x86_64")]
        deny(&mut rules, libc::SYS_link);
        deny(&mut rules, libc::SYS_linkat);
    }

    let vsock_condition = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_VSOCK as u64,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let vsock = SeccompRule::new(vec![vsock_condition])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let mut socket_rules = vec![vsock.clone()];
    let mut socketpair_rules = vec![vsock];
    if network == GeneralNetworkMode::Restricted {
        for syscall in [
            libc::SYS_connect,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_getpeername,
            libc::SYS_getsockname,
            libc::SYS_shutdown,
            libc::SYS_sendto,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
        ] {
            deny(&mut rules, syscall);
        }
        // Codex permits AF_UNIX sockets for local process communication while denying IP and
        // other socket families in the restricted profile.
        let not_unix_condition = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let not_unix = SeccompRule::new(vec![not_unix_condition])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        socket_rules.push(not_unix.clone());
        socketpair_rules.push(not_unix);
        // AF_UNIX datagram `sendmsg` accepts a pathname destination directly, bypassing the
        // restricted profile's denied connect/sendto syscalls. Preserve local connection-oriented
        // IPC while denying datagram and other non-stream socket types at creation.
        let denied_unix_types = unix_connection_socket_deny_rules()?;
        socket_rules.extend(denied_unix_types.iter().cloned());
        socketpair_rules.extend(denied_unix_types);
    }
    if let GeneralNetworkMode::IsolatedTcp { allow_listeners } = network {
        // The trusted runner has verified a private namespace with only loopback.
        // Reject non-TCP families/protocols and host pathname sockets. Anonymous
        // Unix stream/seqpacket socketpairs remain useful for process-local IPC.
        let condition = |argument, comparison, value| {
            SeccompCondition::new(argument, SeccompCmpArgLen::Dword, comparison, value)
                .map_err(|error| io::Error::other(error.to_string()))
        };
        let rule = |conditions| {
            SeccompRule::new(conditions).map_err(|error| io::Error::other(error.to_string()))
        };
        socket_rules.push(rule(vec![
            condition(0, SeccompCmpOp::Ne, libc::AF_INET as u64)?,
            condition(0, SeccompCmpOp::Ne, libc::AF_INET6 as u64)?,
        ])?);
        for kind in (0..=SOCKET_BASE_TYPE_MASK).filter(|kind| *kind != libc::SOCK_STREAM as u64) {
            socket_rules.push(rule(vec![condition(
                1,
                SeccompCmpOp::MaskedEq(SOCKET_BASE_TYPE_MASK),
                kind,
            )?])?);
        }
        socket_rules.push(rule(vec![
            condition(2, SeccompCmpOp::Ne, 0)?,
            condition(2, SeccompCmpOp::Ne, libc::IPPROTO_TCP as u64)?,
        ])?);
        socketpair_rules.push(rule(vec![condition(
            0,
            SeccompCmpOp::Ne,
            libc::AF_UNIX as u64,
        )?])?);
        socketpair_rules.extend(unix_connection_socket_deny_rules()?);
        for syscall in [
            libc::SYS_setns,
            libc::SYS_unshare,
            libc::SYS_bpf,
            libc::SYS_pidfd_getfd,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_keyctl,
            libc::SYS_add_key,
        ] {
            deny(&mut rules, syscall);
        }
        if !allow_listeners {
            for syscall in [
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
            ] {
                deny(&mut rules, syscall);
            }
        }
    }
    add_socket_rules(&mut rules, libc::SYS_socket, socket_rules);
    add_socket_rules(&mut rules, libc::SYS_socketpair, socketpair_rules);

    #[cfg(target_arch = "x86_64")]
    let target_arch = TargetArch::x86_64;
    #[cfg(target_arch = "aarch64")]
    let target_arch = TargetArch::aarch64;
    #[cfg(target_arch = "riscv64")]
    let target_arch = TargetArch::riscv64;

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let program = BpfProgram::try_from(filter)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    #[cfg(target_arch = "x86_64")]
    {
        let mut program = program;
        prepend_x86_64_abi_guard(&mut program)?;
        Ok(program)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(program)
    }
}

#[cfg(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
pub(crate) fn install_general_tcp_scope_filter(allow_listeners: bool) -> io::Result<()> {
    let program =
        compile_general_exec_program(GeneralNetworkMode::IsolatedTcp { allow_listeners }, false)?;
    // SAFETY: prctl sets no_new_privs for this trusted runner before it execs payload.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut filter = libc::sock_fprog {
        len: u16::try_from(program.len())
            .map_err(|_| io::Error::other("scope filter too large"))?,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: the kernel synchronously copies the still-live BPF array.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &mut filter as *mut libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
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
pub(crate) fn install_general_tcp_scope_filter(_allow_listeners: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP scope filter unavailable",
    ))
}

#[cfg(not(all(
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
)))]
pub(crate) fn compile_general_exec_filter(
    _network_restricted: bool,
    _workspace_write: bool,
) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "general Bubblewrap syscall filtering is unsupported on this Linux architecture",
    ))
}

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
fn prepend_x86_64_abi_guard(program: &mut BpfProgram) -> io::Result<()> {
    const ARCH_GUARD_INSTRUCTIONS: usize = 3;
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JSET_K: u16 = 0x45;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_JMP_JGT_K: u16 = 0x25;
    const BPF_RET_K: u16 = 0x06;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const X86_64_RESERVED_SYSCALL_START: u32 = 512;
    const X86_64_RESERVED_SYSCALL_END: u32 = 547;
    const X86_64_AUDIT_ARCH: u32 = 0xc000_003e;
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

    // The compiler emits an architecture guard as its first three instructions. Refuse to
    // alter an unexpected layout so a dependency change cannot silently weaken ABI checks.
    if program.len() < ARCH_GUARD_INSTRUCTIONS
        || program[0].code != BPF_LD_W_ABS
        || program[0].k != 4
        || program[1].code != BPF_JMP_JEQ_K
        || program[1].jt != 1
        || program[1].jf != 0
        || program[1].k != X86_64_AUDIT_ARCH
        || program[2].code != BPF_RET_K
        || program[2].k != libc::SECCOMP_RET_KILL_PROCESS
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed syscall filter architecture guard layout changed",
        ));
    }

    let _ = program.splice(
        ARCH_GUARD_INSTRUCTIONS..ARCH_GUARD_INSTRUCTIONS,
        [
            sock_filter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            sock_filter {
                code: BPF_JMP_JSET_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            },
            sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: deny,
            },
            sock_filter {
                code: BPF_JMP_JGE_K,
                jt: 0,
                jf: 2,
                k: X86_64_RESERVED_SYSCALL_START,
            },
            sock_filter {
                code: BPF_JMP_JGT_K,
                jt: 1,
                jf: 0,
                k: X86_64_RESERVED_SYSCALL_END,
            },
            sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: deny,
            },
        ],
    );
    Ok(())
}

#[cfg(all(
    test,
    target_endian = "little",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod tests {
    use super::{
        compile_general_exec_filter, compile_managed_connect_broker_program, compile_program,
        serialize_program, SOCKET_BASE_TYPE_MASK,
    };
    use crate::SyscallRequirement;
    use seccompiler::sock_filter;

    const SECCOMP_DATA_ARCH_OFFSET: usize = 4;
    const SECCOMP_DATA_NR_OFFSET: usize = 0;
    const SECCOMP_DATA_ARGS_OFFSET: usize = 16;

    fn evaluate(program: &[sock_filter], number: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut accumulator = 0u32;
        let mut pc = 0usize;
        let mut steps = 0usize;
        loop {
            steps += 1;
            assert!(steps <= program.len() * 4, "BPF program did not terminate");
            let instruction = program.get(pc).expect("BPF jump must remain in program");
            let next = pc + 1;
            match instruction.code {
                0x20 => {
                    let offset = instruction.k as usize;
                    accumulator = if offset == SECCOMP_DATA_NR_OFFSET {
                        number
                    } else if offset == SECCOMP_DATA_ARCH_OFFSET {
                        arch
                    } else if offset >= SECCOMP_DATA_ARGS_OFFSET {
                        let argument = (offset - SECCOMP_DATA_ARGS_OFFSET) / 8;
                        let upper_word = (offset - SECCOMP_DATA_ARGS_OFFSET) % 8 == 4;
                        let value = *args.get(argument).expect("valid seccomp argument offset");
                        if upper_word {
                            (value >> 32) as u32
                        } else {
                            value as u32
                        }
                    } else {
                        panic!("unexpected seccomp data offset {offset}");
                    };
                    pc = next;
                }
                0x05 => pc = next + instruction.k as usize,
                0x15 => {
                    pc = next
                        + if accumulator == instruction.k {
                            instruction.jt as usize
                        } else {
                            instruction.jf as usize
                        };
                }
                0x25 => {
                    pc = next
                        + if accumulator > instruction.k {
                            instruction.jt as usize
                        } else {
                            instruction.jf as usize
                        };
                }
                0x35 => {
                    pc = next
                        + if accumulator >= instruction.k {
                            instruction.jt as usize
                        } else {
                            instruction.jf as usize
                        };
                }
                0x45 => {
                    pc = next
                        + if accumulator & instruction.k != 0 {
                            instruction.jt as usize
                        } else {
                            instruction.jf as usize
                        };
                }
                0x54 => {
                    accumulator &= instruction.k;
                    pc = next;
                }
                0x06 => return instruction.k,
                opcode => panic!("unexpected BPF opcode {opcode:#x}"),
            }
        }
    }

    fn action(program: &[sock_filter], number: u32, args: [u64; 6]) -> u32 {
        let native_arch = program[1].k;
        evaluate(program, number, native_arch, args)
    }

    fn denied() -> u32 {
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
    }

    fn decode_general_filter(network_restricted: bool, workspace_write: bool) -> Vec<sock_filter> {
        let instructions = compile_general_exec_filter(network_restricted, workspace_write)
            .expect("compile Codex-derived general execution filter");
        decode_filter(&instructions)
    }

    fn decode_filter(instructions: &[u8]) -> Vec<sock_filter> {
        let (instructions, remainder) = instructions.as_chunks::<8>();
        assert!(
            remainder.is_empty(),
            "seccomp bytecode must align to BPF instructions"
        );
        instructions
            .iter()
            .map(|instruction| sock_filter {
                code: u16::from_ne_bytes([instruction[0], instruction[1]]),
                jt: instruction[2],
                jf: instruction[3],
                k: u32::from_ne_bytes([
                    instruction[4],
                    instruction[5],
                    instruction[6],
                    instruction[7],
                ]),
            })
            .collect()
    }

    #[test]
    fn generic_tcp_scope_denies_non_tcp_and_host_socket_families() {
        use super::{compile_general_exec_filter_mode, GeneralNetworkMode};
        for allow_listeners in [false, true] {
            let program = decode_filter(
                &compile_general_exec_filter_mode(
                    GeneralNetworkMode::IsolatedTcp { allow_listeners },
                    false,
                )
                .unwrap(),
            );
            for family in [libc::AF_INET, libc::AF_INET6] {
                assert_eq!(
                    action(
                        &program,
                        libc::SYS_socket as u32,
                        [
                            family as u64,
                            (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                            libc::IPPROTO_TCP as u64,
                            0,
                            0,
                            0
                        ]
                    ),
                    libc::SECCOMP_RET_ALLOW
                );
                for (kind, protocol) in [
                    (libc::SOCK_DGRAM, 0),
                    (libc::SOCK_RAW, 0),
                    (libc::SOCK_STREAM, libc::IPPROTO_UDP),
                ] {
                    assert_eq!(
                        action(
                            &program,
                            libc::SYS_socket as u32,
                            [family as u64, kind as u64, protocol as u64, 0, 0, 0]
                        ),
                        denied()
                    );
                }
            }
            for family in [
                libc::AF_UNIX,
                libc::AF_NETLINK,
                libc::AF_VSOCK,
                libc::AF_PACKET,
            ] {
                assert_eq!(
                    action(
                        &program,
                        libc::SYS_socket as u32,
                        [family as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
                    ),
                    denied()
                );
            }
            assert_eq!(
                action(
                    &program,
                    libc::SYS_socketpair as u32,
                    [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                action(
                    &program,
                    libc::SYS_socketpair as u32,
                    [libc::AF_UNIX as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0]
                ),
                denied()
            );
            for syscall in [
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
            ] {
                assert_eq!(
                    action(&program, syscall as u32, [0; 6]),
                    if allow_listeners {
                        libc::SECCOMP_RET_ALLOW
                    } else {
                        denied()
                    }
                );
            }
            for syscall in [
                libc::SYS_setns,
                libc::SYS_unshare,
                libc::SYS_pidfd_getfd,
                libc::SYS_io_uring_setup,
                libc::SYS_bpf,
            ] {
                assert_eq!(action(&program, syscall as u32, [0; 6]), denied());
            }
        }
    }

    #[test]
    fn general_exec_filter_preserves_network_rules_and_hardlink_protection() {
        let restricted = decode_general_filter(true, false);
        let enabled = decode_general_filter(false, false);
        for syscall in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_request_key,
        ] {
            assert_eq!(action(&restricted, syscall as u32, [0; 6]), denied());
            assert_eq!(
                action(&enabled, syscall as u32, [0; 6]),
                libc::SECCOMP_RET_ALLOW
            );
        }
        for program in [&restricted, &enabled] {
            for syscall in [
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
            ] {
                assert_eq!(action(program, syscall as u32, [0; 6]), denied());
            }
            for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
                assert_eq!(
                    action(
                        program,
                        syscall as u32,
                        [libc::AF_VSOCK as u64, 0, 0, 0, 0, 0]
                    ),
                    denied()
                );
            }
        }
        let workspace_write = decode_general_filter(false, true);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            action(&workspace_write, libc::SYS_link as u32, [0; 6]),
            denied()
        );
        assert_eq!(
            action(&workspace_write, libc::SYS_linkat as u32, [0; 6]),
            denied()
        );
        assert_eq!(
            action(&enabled, libc::SYS_linkat as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            action(&enabled, libc::SYS_link as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );

        for syscall in [
            libc::SYS_connect,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_getpeername,
            libc::SYS_getsockname,
            libc::SYS_shutdown,
            libc::SYS_sendto,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
        ] {
            assert_eq!(action(&restricted, syscall as u32, [0; 6]), denied());
            assert_eq!(
                action(&enabled, syscall as u32, [0; 6]),
                libc::SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            action(&restricted, libc::SYS_recvfrom as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW,
            "Codex deliberately permits recvfrom for subprocess management"
        );
        for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
            for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
                for flags in [0, libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK] {
                    assert_eq!(
                        action(
                            &restricted,
                            syscall as u32,
                            [libc::AF_UNIX as u64, (kind | flags) as u64, 0, 0, 0, 0]
                        ),
                        libc::SECCOMP_RET_ALLOW,
                        "restricted networking must preserve AF_UNIX stream/seqpacket IPC"
                    );
                }
            }
            for kind in (0..=SOCKET_BASE_TYPE_MASK).filter(|kind| {
                *kind != libc::SOCK_STREAM as u64 && *kind != libc::SOCK_SEQPACKET as u64
            }) {
                assert_eq!(
                    action(
                        &restricted,
                        syscall as u32,
                        [libc::AF_UNIX as u64, kind, 0, 0, 0, 0]
                    ),
                    denied(),
                    "restricted networking must deny AF_UNIX socket type {kind}"
                );
            }
            assert_eq!(
                action(
                    &restricted,
                    syscall as u32,
                    [libc::AF_INET as u64, 0, 0, 0, 0, 0]
                ),
                denied()
            );
            assert_eq!(
                action(
                    &enabled,
                    syscall as u32,
                    [libc::AF_INET as u64, 0, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            action(
                &restricted,
                libc::SYS_socket as u32 | 0x4000_0000,
                [libc::AF_INET as u64, 0, 0, 0, 0, 0]
            ),
            denied(),
            "the x32 ABI must not bypass the filter"
        );
    }

    #[test]
    fn git_status_filter_denies_sockets_without_changing_offline_exec() {
        let git = compile_program(SyscallRequirement::GitStatusV1).unwrap();
        let offline = compile_program(SyscallRequirement::OfflineReadOnlyExecV1).unwrap();
        for domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            let args = [domain as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0];
            for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
                assert_eq!(action(&git, syscall as u32, args), denied());
            }
        }
        for syscall in [libc::SYS_connect, libc::SYS_sendmsg, libc::SYS_recvmsg] {
            assert_eq!(action(&git, syscall as u32, [0; 6]), denied());
        }
        assert_eq!(
            action(&git, libc::SYS_read as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            action(
                &offline,
                libc::SYS_socket as u32,
                [libc::AF_UNIX as u64, 0, 0, 0, 0, 0]
            ),
            libc::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn fixed_policy_denies_sensitive_syscalls_and_preserves_unix_sockets() {
        let program = compile_program(SyscallRequirement::OfflineCargoTestV1).unwrap();
        for syscall in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_request_key,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(
                action(&program, syscall as u32, [0; 6]),
                denied(),
                "syscall {syscall} must return EPERM"
            );
        }
        for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
            assert_eq!(
                action(
                    &program,
                    syscall as u32,
                    [libc::AF_VSOCK as u64, 0, 0, 0, 0, 0]
                ),
                denied()
            );
            assert_eq!(
                action(
                    &program,
                    syscall as u32,
                    [libc::AF_UNIX as u64, 0, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                action(
                    &program,
                    syscall as u32,
                    [libc::AF_VSOCK as u64 | (1u64 << 32), 0, 0, 0, 0, 0],
                ),
                denied(),
                "AF_VSOCK in the low word must not be hidden by argument upper bits"
            );
        }
    }

    #[test]
    fn managed_connect_broker_filter_denies_process_control_and_path_open_syscalls() {
        let program = compile_managed_connect_broker_program().unwrap();
        for syscall in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_request_key,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_io_uring_setup,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_pidfd_getfd,
            libc::SYS_mount,
            libc::SYS_setns,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_socketpair,
        ] {
            assert_eq!(
                action(&program, syscall as u32, [0; 6]),
                denied(),
                "broker syscall {syscall} must be denied"
            );
        }
        #[cfg(target_arch = "x86_64")]
        for syscall in [libc::SYS_open, libc::SYS_creat] {
            assert_eq!(
                action(&program, syscall as u32, [0; 6]),
                denied(),
                "broker must not open or create host filesystem paths after resolver setup"
            );
        }
        for (domain, socket_type) in [
            (libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC),
            (libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK),
        ] {
            assert_eq!(
                action(
                    &program,
                    libc::SYS_socket as u32,
                    [domain as u64, socket_type as u64, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            action(
                &program,
                libc::SYS_socket as u32,
                [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
            ),
            denied(),
            "broker has no need to open host-local Unix sockets after setup"
        );
        assert_eq!(
            action(
                &program,
                libc::SYS_socket as u32,
                [libc::AF_PACKET as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0]
            ),
            denied()
        );
        assert_eq!(
            action(
                &program,
                libc::SYS_socket as u32,
                [libc::AF_INET as u64, libc::SOCK_RAW as u64, 0, 0, 0, 0]
            ),
            denied()
        );
        assert_eq!(
            action(&program, libc::SYS_connect as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            action(&program, libc::SYS_accept4 as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn architecture_and_abi_guards_fail_closed() {
        let program = compile_program(SyscallRequirement::OfflineCargoTestV1).unwrap();
        let wrong_arch = program[1].k ^ 1;
        assert_eq!(
            evaluate(&program, libc::SYS_getpid as u32, wrong_arch, [0; 6]),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            action(&program, libc::SYS_getpid as u32, [0; 6]),
            libc::SECCOMP_RET_ALLOW
        );
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                action(&program, libc::SYS_getpid as u32 | 0x4000_0000, [0; 6]),
                denied(),
                "tagged x32 ABI calls must return EPERM"
            );
            assert_eq!(action(&program, 511, [0; 6]), libc::SECCOMP_RET_ALLOW);
            assert_eq!(action(&program, 512, [0; 6]), denied());
            assert_eq!(action(&program, 547, [0; 6]), denied());
            assert_eq!(action(&program, 548, [0; 6]), libc::SECCOMP_RET_ALLOW);
        }

        let bytes = serialize_program(&program).unwrap();
        assert_eq!(bytes.len(), program.len() * 8);
    }

    #[test]
    fn isolated_loopback_denies_unix_sockets_while_other_profiles_preserve_them() {
        let isolated = compile_program(SyscallRequirement::IsolatedLoopbackReadOnlyExecV1).unwrap();
        let offline = compile_program(SyscallRequirement::OfflineReadOnlyExecV1).unwrap();

        for domain in [libc::AF_UNIX as u64, libc::AF_UNIX as u64 | (1u64 << 32)] {
            assert_eq!(
                action(&isolated, libc::SYS_socket as u32, [domain, 0, 0, 0, 0, 0]),
                denied(),
                "isolated loopback must deny AF_UNIX socket creation"
            );
        }
        let flag_sets = [
            0,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        ];
        for base in 0..=0xf_u64 {
            let expected =
                if base == libc::SOCK_STREAM as u64 || base == libc::SOCK_SEQPACKET as u64 {
                    libc::SECCOMP_RET_ALLOW
                } else {
                    denied()
                };
            for flags in flag_sets {
                let socket_type = base | flags as u64;
                for domain in [libc::AF_UNIX as u64, libc::AF_UNIX as u64 | (1u64 << 32)] {
                    for kind in [socket_type, socket_type | (1u64 << 32)] {
                        assert_eq!(
                            action(
                                &isolated,
                                libc::SYS_socketpair as u32,
                                [domain, kind, 0, 0, 0, 0]
                            ),
                            expected,
                            "unexpected AF_UNIX socketpair decision for type {kind:#x}"
                        );
                    }
                }
                assert_eq!(
                    action(
                        &offline,
                        libc::SYS_socketpair as u32,
                        [libc::AF_UNIX as u64, socket_type, 0, 0, 0, 0]
                    ),
                    libc::SECCOMP_RET_ALLOW,
                    "the offline read-only profile keeps every AF_UNIX socket pair type"
                );
            }
        }
        assert_eq!(
            action(
                &isolated,
                libc::SYS_socketpair as u32,
                [libc::AF_VSOCK as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
            ),
            denied(),
            "AF_VSOCK stays denied for otherwise allowed socket pair types"
        );
        for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
            assert_eq!(
                action(
                    &offline,
                    syscall as u32,
                    [libc::AF_UNIX as u64, 0, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW,
                "the offline read-only profile keeps its existing AF_UNIX behavior"
            );
        }

        for domain in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                action(
                    &isolated,
                    libc::SYS_socket as u32,
                    [domain as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
                ),
                libc::SECCOMP_RET_ALLOW,
                "isolated loopback must keep IP sockets available"
            );
        }
    }
}

#[cfg(all(
    test,
    not(all(
        target_endian = "little",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))
))]
mod unsupported_tests {
    #[test]
    fn unsupported_architectures_fail_before_filter_use() {
        assert_eq!(
            super::compile_filter().unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
    }
}
