//! Darwin reports synthetic 0660 permissions for every anonymous pipe.
//! Named FIFOs are vnodes, not kernel pipe objects. Only accept the latter.
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, BorrowedFd};

// Darwin <sys/proc_info.h>: PROC_PIDFDPIPEINFO returns exactly one pipe_fdinfo.
// libc exposes the syscall and vinfo_stat but not this flavor or outer record.
const PROC_PIDFDPIPEINFO: libc::c_int = 6;
#[repr(C)]
struct PipeFdInfo {
    // struct proc_fileinfo
    open_flags: u32,
    status: u32,
    offset: libc::off_t,
    kind: i32,
    guard_flags: u32,
    // struct pipe_info
    stat: libc::vinfo_stat,
    handle: u64,
    peer_handle: u64,
    pipe_status: i32,
    reserved: i32,
}

pub(super) fn is_anonymous_pipe(fd: BorrowedFd<'_>) -> bool {
    let mut info = MaybeUninit::<PipeFdInfo>::uninit();
    let size = size_of::<PipeFdInfo>() as libc::c_int;
    // SAFETY: the borrowed fd stays live; the kernel writes at most size bytes
    // to this properly aligned record. No data is used after error/short copy.
    let written = unsafe {
        libc::proc_pidfdinfo(
            libc::getpid(),
            fd.as_raw_fd(),
            PROC_PIDFDPIPEINFO,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return false;
    }
    // SAFETY: a complete record was returned by the kernel.
    unsafe { (*info.as_ptr()).kind == libc::PROX_FDTYPE_PIPE }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::fd::AsFd;
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream};

    #[test]
    fn both_anonymous_ends_but_not_a_file_socket_or_named_fifo() {
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(is_anonymous_pipe(reader.as_fd()));
        assert!(is_anonymous_pipe(writer.as_fd()));
        assert!(!is_anonymous_pipe(tempfile::tempfile().unwrap().as_fd()));
        let (socket, _peer) = UnixStream::pair().unwrap();
        assert!(!is_anonymous_pipe(socket.as_fd()));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("named.fifo");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a NUL-terminated path inside the private fixture.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let fifo = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .unwrap();
        assert!(!is_anonymous_pipe(fifo.as_fd()));
    }
}
