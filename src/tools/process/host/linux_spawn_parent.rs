//! Keep Bubblewrap's real Linux parent-death boundary alive for a resumable
//! child even when the frontend's short-lived turn worker has returned.
//!
//! The existing host spawn gate authorizes the exact Command synchronously;
//! this worker only owns its creating thread lifetime, never a reusable grant.

use std::io;
use std::process::{Child, Command};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};

pub(super) struct LinuxSpawnParent {
    stop: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl LinuxSpawnParent {
    #[cfg(test)]
    pub(super) fn spawn(command: Command) -> io::Result<(Child, Self)> {
        Self::spawn_with_broker(command, None)
    }

    pub(super) fn spawn_with_broker(
        mut command: Command,
        broker: Option<(Command, Arc<Mutex<Option<Child>>>)>,
    ) -> io::Result<(Child, Self)> {
        let (result, receive_result) = mpsc::sync_channel(0);
        let (stop, hold_parent) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("rejentt-native-spawn-parent".into())
            .spawn(move || {
                let spawned = (|| {
                    if let Some((mut broker, slot)) = broker {
                        let mut slot = slot
                            .lock()
                            .map_err(|_| io::Error::other("native broker owner unavailable"))?;
                        if slot.is_some() {
                            return Err(io::Error::other("native broker already started"));
                        }
                        *slot = Some(broker.spawn()?);
                    }
                    command.spawn()
                })();
                // The command owns pre-exec descriptors, including the native
                // status writer. Release them after exec, before keeping this
                // thread alive for parent-death protection. Otherwise EOF on
                // the status pipe would wait for the same cleanup proof that
                // depends on that EOF.
                drop(command);
                match spawned {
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
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // Controlled kernel contract fixture: no Bubblewrap, namespace or native
    // access claim. The real kernel parent-death signal is the only difference.
    fn parent_death_command() -> Command {
        let mut command = Command::new("/bin/sh");
        command
            // `Child::wait` closes the parent-side stdin handle. If EOF made
            // this fixture exit normally, that could race the parent-death
            // signal and make this test pass or fail depending on scheduling.
            // Keep the child alive on EOF so the observed exit proves the
            // kernel delivered the configured signal.
            .args([
                "-c",
                "IFS= read -r line || exec /bin/sleep 3; printf 'accepted:%s' \"$line\"",
            ])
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
    fn same_creating_thread_owns_broker_and_payload_and_partial_spawn() {
        let slot = Arc::new(Mutex::new(None));
        let worker_slot = Arc::clone(&slot);
        let (mut payload, parent) = thread::spawn(move || {
            LinuxSpawnParent::spawn_with_broker(
                parent_death_command(),
                Some((parent_death_command(), worker_slot)),
            )
        })
        .join()
        .unwrap()
        .unwrap();
        assert!(payload.try_wait().unwrap().is_none());
        assert!(slot
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        drop(parent);
        assert_eq!(payload.wait().unwrap().signal(), Some(libc::SIGKILL));
        let mut broker = slot.lock().unwrap().take().unwrap();
        assert_eq!(broker.wait().unwrap().signal(), Some(libc::SIGKILL));
        let slot = Arc::new(Mutex::new(None));
        assert!(LinuxSpawnParent::spawn_with_broker(
            Command::new("/rejentt-fixture-missing-scoped-branch-payload"),
            Some((parent_death_command(), Arc::clone(&slot)))
        )
        .is_err());
        let mut broker = slot.lock().unwrap().take().unwrap();
        assert_eq!(broker.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn native_spawn_parent_survives_short_lived_turn_creator_until_real_cleanup() {
        // Negative control: direct spawn in a thread that returns reproduces
        // the kernel kill that ended genuine App Server background commands.
        let mut old_child = thread::spawn(|| parent_death_command().spawn().unwrap())
            .join()
            .unwrap();
        // Keep stdin open while waiting. `wait_with_output` closes stdin before
        // waiting, so the shell can observe EOF and exit normally before the
        // asynchronous parent-death signal is delivered.
        let deadline = Instant::now() + Duration::from_secs(2);
        let old_status = loop {
            if let Some(status) = old_child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = old_child.kill();
                let _ = old_child.wait();
                panic!("direct spawn child survived its creating thread");
            }
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(old_status.signal(), Some(libc::SIGKILL));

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
    fn native_spawn_parent_closes_command_owned_status_writer_before_cleanup() {
        let (mut reader, writer) = std::io::pipe().expect("private status pipe");
        let mut command = parent_death_command();
        // Match linux_exec's ownership: the pre-exec closure captures the host
        // status writer. The real monitor cannot prove cleanup until EOF.
        // SAFETY: the child reports a fixed byte using an async-signal-safe write.
        unsafe {
            command.pre_exec(move || {
                let status = b"s";
                if libc::write(writer.as_raw_fd(), status.as_ptr().cast(), status.len()) != 1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let (mut child, parent) = LinuxSpawnParent::spawn(command).unwrap();
        child.stdin.take().unwrap().write_all(b"done\n").unwrap();
        assert!(child.wait_with_output().unwrap().status.success());
        let (send, receive) = mpsc::channel();
        let monitor = thread::spawn(move || {
            let mut status = Vec::new();
            reader.read_to_end(&mut status).unwrap();
            send.send(status).unwrap();
        });
        // EOF is required while the real parent owner still lives. Dropping
        // it before this check would mask the cleanup dependency cycle.
        let status = receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(parent);
        monitor.join().unwrap();
        assert_eq!(status.expect("command retained native status writer"), b"s");
    }

    #[test]
    fn native_spawn_parent_drop_keeps_parent_death_fail_closed() {
        // Keep the child alive independently of stdin so `wait_with_output`
        // cannot let EOF win the race with the kernel parent-death signal.
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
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
        let (child, parent) = LinuxSpawnParent::spawn(command).unwrap();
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
