//! Read-only diagnostics for the disposable native Windows CI fixture.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED,
    ERROR_NO_SUCH_LOGON_SESSION, ERROR_NO_TOKEN, HANDLE, INVALID_HANDLE_VALUE, LUID,
    STATUS_SUCCESS,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaEnumerateLogonSessions, LsaFreeReturnBuffer, LsaGetLogonSessionData, LsaNtStatusToWinError,
    SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetLengthSid, GetTokenInformation, LookupPrivilegeValueW,
    TokenPrivileges, TokenStatistics, TokenUser, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_STATISTICS,
    TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next,
    PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateProcessesW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, OpenThread, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY_INFORMATION,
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
    let mut sandbox_logon_ids = Vec::new();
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
                sandbox_logon_ids.push((account.to_owned(), *id));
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
    if !sandbox_logon_ids.is_empty() {
        trace_token_owners(stage, &sandbox_logon_ids);
    }
}

/// Find accessible process and impersonation tokens that reference a lingering sandbox LSA
/// session. A SID-only process scan misses tokens duplicated into another account's process.
fn trace_token_owners(stage: &str, logon_ids: &[(String, LUID)]) {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    let expected: std::collections::HashMap<(u32, i32), &str> = logon_ids
        .iter()
        .map(|(account, id)| ((id.LowPart, id.HighPart), account.as_str()))
        .collect();
    let process_snapshot = Snapshot(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
    if process_snapshot.0 == INVALID_HANDLE_VALUE {
        eprintln!("Windows sandbox token-owner trace ({stage}): process snapshot failed");
        return;
    }

    let mut inaccessible_processes = Vec::new();
    let mut process_names = std::collections::HashMap::new();
    let mut owners = Vec::new();
    // SAFETY: PROCESSENTRY32W is a plain C output struct and Process32FirstW initializes it.
    let mut process: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    process.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(process_snapshot.0, &mut process) };
    while found != 0 {
        let process_id = process.th32ProcessID;
        let process_name = wide_string(process.szExeFile.as_mut_ptr());
        process_names.insert(process_id, process_name.clone());
        // SAFETY: OpenProcess creates an owned query-only handle for this enumerated PID.
        let process_handle =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process_handle.is_null() {
            inaccessible_processes.push(format!(
                "pid={process_id} image={process_name} OpenProcess error={}",
                unsafe { GetLastError() }
            ));
        } else {
            // SAFETY: OpenProcess returned this owned process handle.
            let process_handle = unsafe { OwnedHandle::from_raw_handle(process_handle as _) };
            let mut token = null_mut();
            if unsafe {
                OpenProcessToken(
                    process_handle.as_raw_handle() as HANDLE,
                    TOKEN_QUERY,
                    &mut token,
                )
            } == 0
            {
                inaccessible_processes.push(format!(
                    "pid={process_id} image={process_name} OpenProcessToken error={}",
                    unsafe { GetLastError() }
                ));
            } else {
                // SAFETY: OpenProcessToken returned this owned token handle.
                let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
                match token_authentication_id(token.as_raw_handle() as HANDLE) {
                    Some(id) => {
                        if let Some(account) = expected.get(&(id.LowPart, id.HighPart)) {
                            owners.push(format!(
                                "primary-token account={account} pid={process_id} image={process_name}"
                            ));
                        }
                    }
                    None => inaccessible_processes.push(format!(
                        "pid={process_id} image={process_name} TokenStatistics error={}",
                        unsafe { GetLastError() }
                    )),
                }
            }
        }
        found = unsafe { Process32NextW(process_snapshot.0, &mut process) };
    }

    let system_token_inaccessible = inaccessible_processes
        .iter()
        .any(|entry| entry.starts_with("pid=4 image=System OpenProcessToken error=5"));
    let thread_snapshot = Snapshot(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) });
    let mut inaccessible_threads = std::collections::HashMap::<u32, usize>::new();
    if thread_snapshot.0 != INVALID_HANDLE_VALUE {
        // SAFETY: THREADENTRY32 is a plain C output struct and Thread32First initializes it.
        let mut thread: THREADENTRY32 = unsafe { std::mem::zeroed() };
        thread.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut found = unsafe { Thread32First(thread_snapshot.0, &mut thread) };
        while found != 0 {
            // SAFETY: OpenThread creates a query-only handle for this enumerated TID.
            let thread_handle =
                unsafe { OpenThread(THREAD_QUERY_INFORMATION, 0, thread.th32ThreadID) };
            if thread_handle.is_null() {
                *inaccessible_threads
                    .entry(thread.th32OwnerProcessID)
                    .or_default() += 1;
            } else {
                // SAFETY: OpenThread returned this owned thread handle.
                let thread_handle = unsafe { OwnedHandle::from_raw_handle(thread_handle as _) };
                let mut token = null_mut();
                if unsafe {
                    OpenThreadToken(
                        thread_handle.as_raw_handle() as HANDLE,
                        TOKEN_QUERY,
                        1,
                        &mut token,
                    )
                } != 0
                {
                    // SAFETY: OpenThreadToken returned this owned impersonation token.
                    let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
                    match token_authentication_id(token.as_raw_handle() as HANDLE) {
                        Some(id) => {
                            if let Some(account) = expected.get(&(id.LowPart, id.HighPart)) {
                                owners.push(format!(
                                    "impersonation-token account={account} pid={} tid={}",
                                    thread.th32OwnerProcessID, thread.th32ThreadID
                                ));
                            }
                        }
                        None => {
                            *inaccessible_threads
                                .entry(thread.th32OwnerProcessID)
                                .or_default() += 1;
                        }
                    }
                } else if unsafe { GetLastError() } != ERROR_NO_TOKEN {
                    *inaccessible_threads
                        .entry(thread.th32OwnerProcessID)
                        .or_default() += 1;
                }
            }
            found = unsafe { Thread32Next(thread_snapshot.0, &mut thread) };
        }
    } else {
        eprintln!("Windows sandbox token-owner trace ({stage}): thread snapshot failed");
    }

    owners.sort_unstable();
    inaccessible_processes.sort_unstable();
    let mut inaccessible_thread_owners: Vec<_> = inaccessible_threads
        .into_iter()
        .map(|(process_id, count)| {
            format!(
                "pid={process_id} image={} unreadable_threads={count}",
                process_names
                    .get(&process_id)
                    .map(String::as_str)
                    .unwrap_or("unknown")
            )
        })
        .collect();
    inaccessible_thread_owners.sort_unstable();
    eprintln!(
        "Windows sandbox token-owner trace ({stage}): matching={owners:?} inaccessible_processes={inaccessible_processes:?} inaccessible_thread_owners={inaccessible_thread_owners:?}"
    );
    // Only attempt the privileged PID 4 query after the ordinary scan has also
    // checked every readable thread impersonation token.
    if owners.is_empty() && system_token_inaccessible && !logon_ids.is_empty() {
        trace_system_token_owners(stage, &expected);
    }
}

/// Temporarily enable only an already-assigned SeDebugPrivilege in this disposable test process,
/// then query the otherwise inaccessible System process token and restore the exact prior state.
/// This reads only whether its authentication ID matches the sandbox session; it does not change
/// machine policy or enumerate other protected process tokens.
fn trace_system_token_owners(stage: &str, expected: &std::collections::HashMap<(u32, i32), &str>) {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    let privilege = match ScopedDebugPrivilege::enable() {
        Ok(privilege) => privilege,
        Err(error) => {
            eprintln!(
                "Windows sandbox System-token trace ({stage}): temporary privilege unavailable ({error})"
            );
            return;
        }
    };

    let mut owners = Vec::new();
    // PID 4 is the sole process whose token query was denied by the ordinary read-only trace.
    let system_process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, 4) };
    if system_process.is_null() {
        eprintln!(
            "Windows sandbox System-token trace ({stage}): OpenProcess error={}",
            unsafe { GetLastError() }
        );
    } else {
        // SAFETY: OpenProcess returned this owned query-only process handle.
        let system_process = unsafe { OwnedHandle::from_raw_handle(system_process as _) };
        let mut token = null_mut();
        if unsafe {
            OpenProcessToken(
                system_process.as_raw_handle() as HANDLE,
                TOKEN_QUERY,
                &mut token,
            )
        } == 0
        {
            eprintln!(
                "Windows sandbox System-token trace ({stage}): OpenProcessToken error={}",
                unsafe { GetLastError() }
            );
        } else {
            // SAFETY: OpenProcessToken returned this owned System token handle.
            let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
            if let Some(id) = token_authentication_id(token.as_raw_handle() as HANDLE) {
                if let Some(account) = expected.get(&(id.LowPart, id.HighPart)) {
                    owners.push(format!("System-primary-token account={account}"));
                }
            }
        }

        let snapshot = Snapshot(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) });
        if snapshot.0 != INVALID_HANDLE_VALUE {
            // SAFETY: THREADENTRY32 is a plain C output struct and Thread32First initializes it.
            let mut thread: THREADENTRY32 = unsafe { std::mem::zeroed() };
            thread.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut found = unsafe { Thread32First(snapshot.0, &mut thread) };
            while found != 0 {
                if thread.th32OwnerProcessID == 4 {
                    // SAFETY: OpenThread creates a query-only handle for this enumerated TID.
                    let thread_handle =
                        unsafe { OpenThread(THREAD_QUERY_INFORMATION, 0, thread.th32ThreadID) };
                    if !thread_handle.is_null() {
                        // SAFETY: OpenThread returned this owned System thread handle.
                        let thread_handle =
                            unsafe { OwnedHandle::from_raw_handle(thread_handle as _) };
                        let mut token = null_mut();
                        if unsafe {
                            OpenThreadToken(
                                thread_handle.as_raw_handle() as HANDLE,
                                TOKEN_QUERY,
                                1,
                                &mut token,
                            )
                        } != 0
                        {
                            // SAFETY: OpenThreadToken returned this owned impersonation token.
                            let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
                            if let Some(id) =
                                token_authentication_id(token.as_raw_handle() as HANDLE)
                            {
                                if let Some(account) = expected.get(&(id.LowPart, id.HighPart)) {
                                    owners.push(format!(
                                        "System-thread-token account={account} tid={}",
                                        thread.th32ThreadID
                                    ));
                                }
                            }
                        }
                    }
                }
                found = unsafe { Thread32Next(snapshot.0, &mut thread) };
            }
        }
    }

    owners.sort_unstable();
    let restore = privilege.restore();
    eprintln!(
        "Windows sandbox System-token trace ({stage}): matching={owners:?} privilege_restored={restore:?}"
    );
    if let Err(error) = restore {
        panic!("temporary Windows diagnostic privilege was not restored ({error})");
    }
}

struct ScopedDebugPrivilege {
    token: std::os::windows::io::OwnedHandle,
    previous: TOKEN_PRIVILEGES,
    debug_luid: LUID,
    restored: bool,
}

impl ScopedDebugPrivilege {
    fn enable() -> Result<Self, u32> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};

        let mut token = null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: OpenProcessToken returned this owned current-process token handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
        let mut debug_luid = LUID::default();
        if unsafe { LookupPrivilegeValueW(null_mut(), SE_DEBUG_NAME, &mut debug_luid) } == 0 {
            return Err(unsafe { GetLastError() });
        }

        let requested = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: debug_luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut returned = 0;
        unsafe { SetLastError(0) };
        if unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle() as HANDLE,
                0,
                &requested,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut previous,
                &mut returned,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_NOT_ALL_ASSIGNED {
            return Err(error);
        }
        Ok(Self {
            token,
            previous,
            debug_luid,
            restored: false,
        })
    }

    fn restore(mut self) -> Result<(), u32> {
        let handle = self.token.as_raw_handle() as HANDLE;
        unsafe { SetLastError(0) };
        if unsafe {
            AdjustTokenPrivileges(
                handle,
                0,
                &self.previous,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            return Err(ERROR_NOT_ALL_ASSIGNED);
        }

        let mut required = 0;
        unsafe {
            SetLastError(0);
        }
        let query =
            unsafe { GetTokenInformation(handle, TokenPrivileges, null_mut(), 0, &mut required) };
        if query != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || required == 0 {
            return Err(unsafe { GetLastError() });
        }
        let mut buffer = vec![0u64; (required as usize).div_ceil(std::mem::size_of::<u64>())];
        let mut returned = 0;
        if unsafe {
            GetTokenInformation(
                handle,
                TokenPrivileges,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * std::mem::size_of::<u64>()) as u32,
                &mut returned,
            )
        } == 0
        {
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: GetTokenInformation initialized the flexible TOKEN_PRIVILEGES array above.
        let actual = unsafe { &*buffer.as_ptr().cast::<TOKEN_PRIVILEGES>() };
        let actual_privileges = unsafe {
            std::slice::from_raw_parts(actual.Privileges.as_ptr(), actual.PrivilegeCount as usize)
        };
        let Some(actual_debug) = actual_privileges.iter().find(|privilege| {
            privilege.Luid.LowPart == self.debug_luid.LowPart
                && privilege.Luid.HighPart == self.debug_luid.HighPart
        }) else {
            return Err(ERROR_NOT_ALL_ASSIGNED);
        };
        if actual_debug.Attributes != self.previous.Privileges[0].Attributes {
            return Err(ERROR_NOT_ALL_ASSIGNED);
        }
        self.restored = true;
        Ok(())
    }
}

impl Drop for ScopedDebugPrivilege {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        // SAFETY: Restore the exact privilege state returned by AdjustTokenPrivileges.
        unsafe {
            AdjustTokenPrivileges(
                self.token.as_raw_handle() as HANDLE,
                0,
                &self.previous,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                null_mut(),
                null_mut(),
            );
        }
    }
}

fn token_authentication_id(token: HANDLE) -> Option<LUID> {
    // TOKEN_STATISTICS is naturally aligned by the u64 backing storage.
    let mut buffer = [0u64; 32];
    let mut returned = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut returned,
        )
    };
    if result == 0 || returned < std::mem::size_of::<TOKEN_STATISTICS>() as u32 {
        return None;
    }
    // SAFETY: GetTokenInformation initialized TOKEN_STATISTICS within the aligned buffer above.
    Some(unsafe { (*buffer.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId })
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
