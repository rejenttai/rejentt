//! Keep Bubblewrap's real Linux parent-death boundary alive for a resumable
//! child even when the frontend's short-lived turn worker has returned.
//!
//! The existing host spawn gate authorizes the exact Command synchronously;
//! this worker only owns its creating thread lifetime, never a reusable grant.

use std::io;
use std::process::{Child, Command};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

pub(super) struct LinuxSpawnParent {
    stop: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl LinuxSpawnParent {
    pub(super) fn spawn(mut command: Command) -> io::Result<(Child, Self)> {
        let (result, receive_result) = mpsc::sync_channel(0);
        let (stop, hold_parent) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("rejentt-native-spawn-parent".into())
            .spawn(move || match command.spawn() {
                Ok(child) => match result.send(Ok(child)) {
                    Ok(()) => {
                        // On Linux PDEATHSIG follows the creating *thread*.
                        // Do not return from it until the actual process owner
                        // confirms cleanup or drops its outstanding authority.
                        let _ = hold_parent.recv();
                    }
                    Err(mpsc::SendError(Ok(mut child))) => {
                        // The host lost the launch result before registering
                        // the child. Reap our own child, not merely its handle.
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    Err(mpsc::SendError(Err(_))) => unreachable!(),
                },
                Err(error) => {
                    let _ = result.send(Err(error));
                }
            })?;
        let parent = Self {
            stop: Some(stop),
            worker: Some(worker),
        };
        let child = receive_result.recv().map_err(|_| {
            io::Error::other("native spawn parent exited before reporting launch")
        })??;
        Ok((child, parent))
    }
}

impl Drop for LinuxSpawnParent {
    fn drop(&mut self) {
        // Closing the channel also releases the worker on host unwind. Any
        // still-live Bubblewrap child receives its existing parent-death kill.
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    // Controlled kernel contract fixture: no Bubblewrap, namespace or native
    // access claim. The real kernel parent-death signal is the only difference.
    fn parent_death_command() -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "IFS= read -r line; printf 'accepted:%s' \"$line\""])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: only the scalar async-signal-safe prctl operation is used
        // between fork and exec; it sets a death signal on this fixture child.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }

    #[test]
    fn native_spawn_parent_survives_short_lived_turn_creator_until_real_cleanup() {
        // Negative control: direct spawn in a thread that returns reproduces
        // the kernel kill that ended genuine App Server background commands.
        let old_child = thread::spawn(|| parent_death_command().spawn().unwrap())
            .join()
            .unwrap();
        let old = old_child.wait_with_output().unwrap();
        assert_eq!(old.status.signal(), Some(libc::SIGKILL));

        let (mut child, parent) = thread::spawn(|| {
            LinuxSpawnParent::spawn(parent_death_command()).expect("spawn controlled child")
        })
        .join()
        .unwrap();
        assert!(
            child.try_wait().unwrap().is_none(),
            "child died with turn worker"
        );
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"cross-turn input\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"accepted:cross-turn input");
        drop(parent);
    }

    #[test]
    fn native_spawn_parent_drop_keeps_parent_death_fail_closed() {
        let (child, parent) = LinuxSpawnParent::spawn(parent_death_command()).unwrap();
        drop(parent);
        assert_eq!(
            child.wait_with_output().unwrap().status.signal(),
            Some(libc::SIGKILL)
        );
        assert!(
            LinuxSpawnParent::spawn(Command::new("/rejentt-fixture-missing-executable")).is_err()
        );
    }
}
