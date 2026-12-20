//! Read-only diagnostics for the disposable native Windows CI fixture.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{LUID, STATUS_SUCCESS};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData,
    SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::GetLengthSid;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW,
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

struct WtsBuffer<T>(*mut T);

impl<T> Drop for WtsBuffer<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: The pointer was allocated by WTSEnumerateProcessesW.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}

fn wide_string(pointer: *mut u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: WTS strings are NUL-terminated within the allocation returned by WTS.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
    }
}

fn sid_hex(pointer: *mut c_void) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: LSA and WTS return valid SID pointers in their owned result buffers.
    let length = unsafe { GetLengthSid(pointer) } as usize;
    if !(8..=68).contains(&length) {
        return None;
    }
    // SAFETY: GetLengthSid reports the byte extent of the valid SID in the result buffer.
    let bytes = unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), length) };
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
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
    let mut sandbox_sids = Vec::new();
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
                let sid = sid_hex(data.Sid).unwrap_or_else(|| "invalid".into());
                sandbox_sids.push(sid.clone());
                sessions.push(format!(
                    "{account} sid={sid} {:08x}:{:08x} type={} session={}",
                    id.HighPart, id.LowPart, data.LogonType, data.Session
                ));
            }
        }
    }
    sessions.sort_unstable();
    let mut process_count = 0;
    let mut process_info = null_mut();
    // SAFETY: Both out parameters are valid and the returned allocation is owned below.
    let process_status = unsafe {
        WTSEnumerateProcessesW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut process_info,
            &mut process_count,
        )
    };
    if process_status == 0 {
        eprintln!("Windows sandbox process trace ({stage}): enumeration failed");
        eprintln!("Windows sandbox logon trace ({stage}): {sessions:?}");
        return;
    }
    let process_info = WtsBuffer::<WTS_PROCESS_INFOW>(process_info);
    let mut processes = Vec::new();
    if process_count > 0 && !process_info.0.is_null() {
        // SAFETY: On success, WTS returns an array of process_count records.
        for process in unsafe { std::slice::from_raw_parts(process_info.0, process_count as usize) }
        {
            let sid = sid_hex(process.pUserSid.cast());
            if let Some(sid) = sid.filter(|sid| sandbox_sids.iter().any(|expected| expected == sid))
            {
                processes.push(format!(
                    "sid={sid} pid={} session={} image={}",
                    process.ProcessId,
                    process.SessionId,
                    wide_string(process.pProcessName)
                ));
            }
        }
    }
    processes.sort_unstable();
    eprintln!("Windows sandbox process trace ({stage}): {processes:?}");
    eprintln!("Windows sandbox logon trace ({stage}): {sessions:?}");
}
