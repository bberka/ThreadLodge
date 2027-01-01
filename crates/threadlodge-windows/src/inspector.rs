//! Process Inspector: full command line, SHA-256 (CNG `bcrypt.dll`),
//! Authenticode verification (`WinVerifyTrust`), threads, and loaded modules.

use crate::network::NetConnection;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ThreadInfo {
    pub tid: u32,
    pub base_priority: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub size_kb: u64,
    pub base_addr: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInspection {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
    pub sha256: Option<String>,
    pub signature: String,
    pub threads: Vec<ThreadInfo>,
    pub modules: Vec<ModuleInfo>,
    pub connections: Vec<NetConnection>,
    pub note: Option<String>,
}

#[allow(dead_code)]
pub fn sha256_bytes_hex(bytes: &[u8]) -> Option<String> {
    imp::sha256_bytes_hex(bytes)
}

pub fn is_valid_signature(sig: &str) -> bool {
    imp::is_valid_signature(sig)
}

pub fn inspect_process(
    pid: u32,
    creation_time_100ns: u64,
    exe_path_hint: Option<&str>,
    all_connections: &[NetConnection],
) -> ProcessInspection {
    imp::inspect_process(pid, creation_time_100ns, exe_path_hint, all_connections)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::io::Read;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
        TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
        Thread32Next,
    };

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
        data1: 0x00AAC56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        file_path: *const u16,
        file_handle: HANDLE,
        known_subject: *const Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        policy_callback_data: *mut c_void,
        sip_client_data: *mut c_void,
        ui_choice: u32,
        revocation_checks: u32,
        union_choice: u32,
        file_info: *mut WintrustFileInfo,
        state_action: u32,
        state_data: HANDLE,
        url_reference: *const u16,
        prov_flags: u32,
        ui_context: u32,
        signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    unsafe extern "system" {
        fn WinVerifyTrust(hwnd: isize, action_id: *const Guid, data: *mut WintrustData) -> i32;
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            alg_handle: *mut *mut c_void,
            alg_id: *const u16,
            implementation: *const u16,
            flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(alg_handle: *mut c_void, flags: u32) -> i32;
        fn BCryptCreateHash(
            alg_handle: *mut c_void,
            hash_handle: *mut *mut c_void,
            hash_object: *mut u8,
            hash_object_len: u32,
            secret: *const u8,
            secret_len: u32,
            flags: u32,
        ) -> i32;
        fn BCryptHashData(
            hash_handle: *mut c_void,
            input: *const u8,
            input_len: u32,
            flags: u32,
        ) -> i32;
        fn BCryptFinishHash(
            hash_handle: *mut c_void,
            output: *mut u8,
            output_len: u32,
            flags: u32,
        ) -> i32;
        fn BCryptDestroyHash(hash_handle: *mut c_void) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[allow(dead_code)]
    pub fn sha256_bytes_hex(bytes: &[u8]) -> Option<String> {
        let alg_name = wide("SHA256");
        let mut alg: *mut c_void = null_mut();
        if unsafe { BCryptOpenAlgorithmProvider(&mut alg, alg_name.as_ptr(), null(), 0) } != 0 {
            return None;
        }
        let mut hash: *mut c_void = null_mut();
        let rc = unsafe { BCryptCreateHash(alg, &mut hash, null_mut(), 0, null(), 0, 0) };
        let mut out = None;
        if rc == 0 {
            let hrc = unsafe {
                BCryptHashData(hash, bytes.as_ptr(), bytes.len() as u32, 0)
            };
            if hrc == 0 {
                let mut digest = [0u8; 32];
                if unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), 32, 0) } == 0 {
                    out = Some(to_hex(&digest));
                }
            }
            unsafe {
                let _ = BCryptDestroyHash(hash);
            }
        }
        unsafe {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
        }
        out
    }

    pub fn sha256_file_hex(path: &str) -> Option<String> {
        let mut file = std::fs::File::open(path).ok()?;
        let alg_name = wide("SHA256");
        let mut alg: *mut c_void = null_mut();
        if unsafe { BCryptOpenAlgorithmProvider(&mut alg, alg_name.as_ptr(), null(), 0) } != 0 {
            return None;
        }
        let mut hash: *mut c_void = null_mut();
        let rc = unsafe { BCryptCreateHash(alg, &mut hash, null_mut(), 0, null(), 0, 0) };
        let mut out = None;
        if rc == 0 {
            let mut buf = vec![0u8; 64 * 1024];
            let mut ok = true;
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if unsafe { BCryptHashData(hash, buf.as_ptr(), n as u32, 0) } != 0 {
                            ok = false;
                            break;
                        }
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let mut digest = [0u8; 32];
                if unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), 32, 0) } == 0 {
                    out = Some(to_hex(&digest));
                }
            }
            unsafe {
                let _ = BCryptDestroyHash(hash);
            }
        }
        unsafe {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
        }
        out
    }

    pub fn verify_authenticode(path: &str) -> String {
        let pw = wide(path);
        let mut file_info = WintrustFileInfo {
            cb_struct: size_of::<WintrustFileInfo>() as u32,
            file_path: pw.as_ptr(),
            file_handle: null_mut(),
            known_subject: null(),
        };
        let mut data: WintrustData = unsafe { zeroed() };
        data.cb_struct = size_of::<WintrustData>() as u32;
        data.ui_choice = WTD_UI_NONE;
        data.revocation_checks = WTD_REVOKE_NONE;
        data.union_choice = WTD_CHOICE_FILE;
        data.file_info = &mut file_info;
        data.state_action = WTD_STATEACTION_VERIFY;
        data.prov_flags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let res = unsafe { WinVerifyTrust(0, &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data) };
        data.state_action = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(0, &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data);
        }

        match res as u32 {
            0 => "Valid (Authenticode)".into(),
            0x800B_0100 => "Unsigned".into(),
            0x800B_0101 => "Expired certificate".into(),
            0x800B_0109 => "Untrusted root".into(),
            0x8009_6010 => "Signature hash mismatch".into(),
            code => format!("Unverified (0x{code:08x})"),
        }
    }

    pub fn is_valid_signature(sig: &str) -> bool {
        sig == "Valid (Authenticode)"
    }

    fn list_threads(pid: u32) -> Vec<ThreadInfo> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        if unsafe { Thread32First(snap, &mut te) } != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    out.push(ThreadInfo {
                        tid: te.th32ThreadID,
                        base_priority: te.tpBasePri,
                    });
                }
                te.dwSize = size_of::<THREADENTRY32>() as u32;
                if unsafe { Thread32Next(snap, &mut te) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        out
    }

    fn list_modules(pid: u32) -> Vec<ModuleInfo> {
        let snap =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut me: MODULEENTRY32W = unsafe { zeroed() };
        me.dwSize = size_of::<MODULEENTRY32W>() as u32;
        if unsafe { Module32FirstW(snap, &mut me) } != 0 {
            loop {
                out.push(ModuleInfo {
                    name: wide_to_string(&me.szModule),
                    path: wide_to_string(&me.szExePath),
                    size_kb: (me.modBaseSize as u64) / 1024,
                    base_addr: me.modBaseAddr as usize as u64,
                });
                me.dwSize = size_of::<MODULEENTRY32W>() as u32;
                if unsafe { Module32NextW(snap, &mut me) } == 0 || out.len() >= 512 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        out
    }

    fn expected_mismatch(pid: u32, expected_ct: u64) -> bool {
        if expected_ct == 0 {
            return false;
        }
        match crate::win::process_creation_time(pid) {
            Some(actual) => actual != expected_ct,
            None => true,
        }
    }

    pub fn inspect_process(
        pid: u32,
        creation_time_100ns: u64,
        exe_path_hint: Option<&str>,
        all_connections: &[NetConnection],
    ) -> ProcessInspection {
        if expected_mismatch(pid, creation_time_100ns) {
            return ProcessInspection {
                pid,
                creation_time_100ns,
                exe_path: None,
                command_line: None,
                sha256: None,
                signature: "PID exited or was reused".into(),
                threads: Vec::new(),
                modules: Vec::new(),
                connections: Vec::new(),
                note: Some("Process identity changed before inspection; refresh Processes and retry.".into()),
            };
        }
        let exe_path = exe_path_hint
            .map(String::from)
            .or_else(|| crate::win::process_exe_path(pid));
        let command_line = crate::win::query_process_command_line(pid);
        let (sha256, signature) = if let Some(ref p) = exe_path {
            (sha256_file_hex(p), verify_authenticode(p))
        } else {
            (None, "Unavailable (access denied or system process)".into())
        };
        let threads = list_threads(pid);
        let modules = list_modules(pid);
        let connections = all_connections
            .iter()
            .filter(|c| c.pid == pid)
            .cloned()
            .collect();
        let note = if modules.is_empty() && pid > 4 {
            Some("Module list unavailable (process may be elevated/protected).".into())
        } else {
            None
        };
        ProcessInspection {
            pid,
            creation_time_100ns,
            exe_path,
            command_line,
            sha256,
            signature,
            threads,
            modules,
            connections,
            note,
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn sha256_file_hex(_: &str) -> Option<String> {
        None
    }
    pub fn sha256_bytes_hex(_: &[u8]) -> Option<String> {
        None
    }
    pub fn verify_authenticode(_: &str) -> String {
        "Unsupported".into()
    }
    pub fn is_valid_signature(_: &str) -> bool {
        false
    }
    fn expected_mismatch(pid: u32, expected_ct: u64) -> bool {
        if expected_ct == 0 {
            return false;
        }
        match crate::win::process_creation_time(pid) {
            Some(actual) => actual != expected_ct,
            None => true,
        }
    }

    pub fn inspect_process(
        pid: u32,
        creation_time_100ns: u64,
        exe_path_hint: Option<&str>,
        _: &[NetConnection],
    ) -> ProcessInspection {
        ProcessInspection {
            pid,
            creation_time_100ns,
            exe_path: exe_path_hint.map(String::from),
            command_line: None,
            sha256: None,
            signature: "Unsupported".into(),
            threads: Vec::new(),
            modules: Vec::new(),
            connections: Vec::new(),
            note: None,
        }
    }
}
