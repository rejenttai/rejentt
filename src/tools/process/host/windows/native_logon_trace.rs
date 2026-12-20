//! Read-only diagnostics for the disposable native Windows CI fixture.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_SUCH_LOGON_SESSION, HANDLE, INVALID_HANDLE_VALUE, LUID, STATUS_SUCCESS,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData, LsaNtStatusToWinError,
    SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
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

struct Snapshot(HANDLE);

impl Drop for Snapshot {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: CreateToolhelp32Snapshot returned this owned snapshot handle.
            unsafe { CloseHandle(self.0) };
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

/// Return live logon sessions owned by the disposable sandbox accounts.
///
/// This query is intentionally separate from the diagnostic trace below so native tests can
/// assert that cancellation and crash recovery release every LSA session, not only every process.
pub(super) fn sandbox_logon_sessions() -> Result<Vec<String>, String> {
    let mut count = 0;
    let mut ids = null_mut();
    // SAFETY: Both out parameters are valid and the returned allocation is owned below.
    let status = unsafe { LsaEnumerateLogonSessions(&mut count, &mut ids) };
    if status != STATUS_SUCCESS {
        return Err(format!(
            "LSA logon-session enumeration failed ({status:#x})"
        ));
    }
    let ids = LsaBuffer::<LUID>(ids);
    if count > 0 && ids.0.is_null() {
        return Err("LSA returned a null logon-session list".into());
    }

    let mut sessions = Vec::new();
    if count > 0 {
        // SAFETY: On success, LSA returns an array of count logon IDs.
        for id in unsafe { std::slice::from_raw_parts(ids.0, count as usize) } {
            // LocalSystem uses this reserved logon ID and has no ordinary session record.
            if id.HighPart == 0 && id.LowPart == 0x3e7 {
                continue;
            }
            let mut session = null_mut();
            // SAFETY: The logon ID and the output pointer are valid during the call.
            let status = unsafe { LsaGetLogonSessionData(id, &mut session) };
            if status != STATUS_SUCCESS {
                if unsafe { LsaNtStatusToWinError(status) } == ERROR_NO_SUCH_LOGON_SESSION {
                    continue;
                }
                return Err(format!(
                    "LSA logon-session query failed for {:08x}:{:08x} ({status:#x})",
                    id.HighPart, id.LowPart
                ));
            }
            let Some(session_pointer) = NonNull::new(session.cast::<SECURITY_LOGON_SESSION_DATA>())
            else {
                return Err(format!(
                    "LSA returned no data for logon {:08x}:{:08x}",
                    id.HighPart, id.LowPart
                ));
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
    Ok(sessions)
}

pub(super) fn wait_for_sandbox_logons_to_clear(
    stage: &str,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let sessions = sandbox_logon_sessions()?;
        if sessions.is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "sandbox LSA logon sessions remained {stage}: {sessions:?}"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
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
    trace_all_processes_for_sandbox_sids(stage, &sandbox_sids);
}

fn trace_all_processes_for_sandbox_sids(stage: &str, sandbox_sids: &[String]) {
    let snapshot = Snapshot(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
    if snapshot.0 == INVALID_HANDLE_VALUE {
        eprintln!("Windows sandbox all-process trace ({stage}): snapshot failed");
        return;
    }
    // SAFETY: PROCESSENTRY32W is a plain C output struct and Process32FirstW initializes it.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    let mut processes = Vec::new();
    while found != 0 {
        if let Some(sid) = process_user_sid(entry.th32ProcessID)
            .filter(|sid| sandbox_sids.iter().any(|expected| expected == sid))
        {
            processes.push(format!(
                "sid={sid} pid={} image={}",
                entry.th32ProcessID,
                wide_string(entry.szExeFile.as_mut_ptr())
            ));
        }
        found = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    processes.sort_unstable();
    eprintln!("Windows sandbox all-process trace ({stage}): {processes:?}");
}

fn process_user_sid(process_id: u32) -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    // SAFETY: OpenProcess creates an owned query-only handle for this enumerated PID.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process as _) };
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle() as HANDLE, TOKEN_QUERY, &mut token) } == 0
    {
        return None;
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
    // TOKEN_USER contains a SID pointer into this aligned output buffer.
    let mut buffer = [0u64; 64];
    let mut returned = 0;
    let result = unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut returned,
        )
    };
    if result == 0 || returned < std::mem::size_of::<TOKEN_USER>() as u32 {
        return None;
    }
    // SAFETY: GetTokenInformation initialized TOKEN_USER within the aligned buffer above.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_hex(user.User.Sid)
}
