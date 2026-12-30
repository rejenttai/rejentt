//! Trusted native startup and broker cleanup attached to the existing process owner.
use super::{CLEANUP_WAIT, POLL_INTERVAL};
use std::{
    process::{Child, Command},
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::Instant,
};

pub(super) struct LinuxRouteLaunch {
    pub(super) route: rejentt_sandbox::LinuxNetworkRoute,
    pub(super) broker_command: Option<Command>,
    pub(super) broker_slot: Arc<Mutex<Option<Child>>>,
    pub(super) ready: Arc<AtomicBool>,
    pub(super) resource_guard: Option<Arc<rejentt_sandbox::LinuxExecResourceGuard>>,
}

pub(super) fn reap_scoped_broker(slot: &Mutex<Option<Child>>) -> bool {
    let Ok(mut slot) = slot.lock() else {
        return false;
    };
    match slot.as_mut() {
        None => true,
        Some(child) => match child.try_wait() {
            Ok(Some(_)) => {
                slot.take();
                true
            }
            _ => false,
        },
    }
}

pub(super) fn settle_scoped_broker(slot: &Mutex<Option<Child>>) -> bool {
    let deadline = Instant::now() + CLEANUP_WAIT;
    loop {
        if reap_scoped_broker(slot) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}
