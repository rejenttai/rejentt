//! Read-only diagnostics for the disposable native Windows CI fixture.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{LUID, STATUS_SUCCESS};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData,
    SECURITY_LOGON_SESSION_DATA,
};

struct LsaBuffer<T>(*mut T);

impl<T> Drop for LsaBuffer<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: The pointer was allocated by an LSA query.
            unsafe { LsaFreeReturnBuffer(self.0.cast::<c_void>()) };
        }
    }
}

pub(super) fn trace_sandbox_logons(stage: &str) {
    let mut count = 0;
    let mut ids = null_mut();
    // SAFETY: Both out parameters are valid and the returned allocation is owned below.
    let status = unsafe { LsaEnumerateLogonSessions(&mut count, &mut ids) };
    if status != STATUS_SUCCESS {
        eprintln!("Windows sandbox logon trace ({stage}): enumeration failed ({status:#x})");
        return;
    }
    let ids = LsaBuffer::<LUID>(ids);
    let mut sessions = Vec::new();
    if count > 0 && !ids.0.is_null() {
        // SAFETY: On success, LSA returns an array of count logon IDs.
        for id in unsafe { std::slice::from_raw_parts(ids.0, count as usize) } {
            let mut session = null_mut();
            // SAFETY: The logon ID and the output pointer are valid during the call.
            let status = unsafe { LsaGetLogonSessionData(id, &mut session) };
            if status != STATUS_SUCCESS || session.is_null() {
                continue;
            }
            let Some(session_pointer) = NonNull::new(session.cast::<SECURITY_LOGON_SESSION_DATA>())
            else {
                continue;
            };
            let _session_buffer = LsaBuffer(session_pointer.as_ptr());
            // SAFETY: LSA returned this non-null record on success; its owner above
            // keeps the allocation live through every field access in this iteration.
            let data = unsafe { session_pointer.as_ref() };
            let name = data.UserName;
            if name.Buffer.is_null() || name.Length == 0 || name.Length % 2 != 0 {
                continue;
            }
            // SAFETY: The name is part of the live LSA record and Length is in bytes.
            let name =
                unsafe { std::slice::from_raw_parts(name.Buffer, usize::from(name.Length) / 2) };
            // Emit only the fixture accounts, never the host's other identities or sessions.
            if let Some(account) = ["RejenttSandboxOff", "RejenttSandboxOnline"]
                .into_iter()
                .find(|account| account.encode_utf16().eq(name.iter().copied()))
            {
                sessions.push(format!(
                    "{account} {:08x}:{:08x} type={} session={}",
                    id.HighPart, id.LowPart, data.LogonType, data.Session
                ));
            }
        }
    }
    sessions.sort_unstable();
    eprintln!("Windows sandbox logon trace ({stage}): {sessions:?}");
}
