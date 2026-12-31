use crate::config::{IoPriority, MemoryPriority, PriorityClass, Rule, normalize_proc_name};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub normalized_name: String,
    pub exe_path: Option<String>,
    pub threads: u32,
    pub working_set_mb: f64,
    pub private_mb: f64,
    pub creation_time_100ns: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub pid: u32,
    pub name: String,
    pub rule_name: String,
    pub applied: Vec<String>,
    pub skipped_reason: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemStats {
    pub logical_cpus: u32,
    pub self_pid: u32,
    pub self_working_set_mb: f64,
    pub self_private_mb: f64,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes,
        MEMORY_PRIORITY_INFORMATION, OpenProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
        ProcessMemoryPriority, ProcessPowerThrottling, QueryFullProcessImageNameW,
        SetPriorityClass, SetProcessAffinityMask, SetProcessInformation,
    };

    const PROCESS_IO_PRIORITY: i32 = 33;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationProcess(
            process_handle: HANDLE,
            process_information_class: i32,
            process_information: *const c_void,
            process_information_length: u32,
        ) -> i32;
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn utf16_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn query_process_meta(pid: u32) -> (Option<String>, f64, f64, u64) {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return (None, 0.0, 0.0, 0);
        }
        let handle = OwnedHandle(raw);

        let mut path_buf = [0u16; 1024];
        let mut size = path_buf.len() as u32;
        let exe_path = unsafe {
            if QueryFullProcessImageNameW(handle.0, 0, path_buf.as_mut_ptr(), &mut size) != 0 {
                Some(String::from_utf16_lossy(&path_buf[..size as usize]))
            } else {
                None
            }
        };

        let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let (ws_mb, priv_mb) = unsafe {
            if GetProcessMemoryInfo(
                handle.0,
                &mut counters as *mut _ as *mut _,
                size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ) != 0
            {
                (
                    counters.WorkingSetSize as f64 / (1024.0 * 1024.0),
                    counters.PrivateUsage as f64 / (1024.0 * 1024.0),
                )
            } else {
                (0.0, 0.0)
            }
        };

        let mut create: FILETIME = unsafe { zeroed() };
        let mut exit: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        let creation_time = unsafe {
            if GetProcessTimes(handle.0, &mut create, &mut exit, &mut kernel, &mut user) != 0 {
                filetime_to_u64(create)
            } else {
                0
            }
        };

        (exe_path, ws_mb, priv_mb, creation_time)
    }

    pub fn system_stats() -> SystemStats {
        let mut info: SYSTEM_INFO = unsafe { zeroed() };
        unsafe { GetSystemInfo(&mut info) };

        let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let (ws_mb, priv_mb) = unsafe {
            if GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters as *mut _ as *mut _,
                size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            ) != 0
            {
                (
                    counters.WorkingSetSize as f64 / (1024.0 * 1024.0),
                    counters.PrivateUsage as f64 / (1024.0 * 1024.0),
                )
            } else {
                (0.0, 0.0)
            }
        };

        SystemStats {
            logical_cpus: info.dwNumberOfProcessors,
            self_pid: unsafe { GetCurrentProcessId() },
            self_working_set_mb: (ws_mb * 100.0).round() / 100.0,
            self_private_mb: (priv_mb * 100.0).round() / 100.0,
        }
    }

    pub fn list_processes(include_meta: bool) -> Vec<ProcessEntry> {
        let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            return Vec::new();
        }
        let snap = OwnedHandle(snap_raw);

        let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        let mut out = Vec::with_capacity(256);
        let mut ok = unsafe { Process32FirstW(snap.0, &mut pe) };
        while ok != 0 {
            let pid = pe.th32ProcessID;
            let name = utf16_to_string(&pe.szExeFile);
            let normalized_name = normalize_proc_name(&name);
            let (exe_path, ws_mb, priv_mb, creation_time_100ns) = if include_meta && pid > 4 {
                query_process_meta(pid)
            } else {
                (None, 0.0, 0.0, 0)
            };
            out.push(ProcessEntry {
                pid,
                name,
                normalized_name,
                exe_path,
                threads: pe.cntThreads,
                working_set_mb: (ws_mb * 10.0).round() / 10.0,
                private_mb: (priv_mb * 10.0).round() / 10.0,
                creation_time_100ns,
            });
            ok = unsafe { Process32NextW(snap.0, &mut pe) };
        }
        out
    }

    pub fn apply_rule_to_process(proc_entry: &ProcessEntry, rule: &Rule, dry_run: bool) -> ApplyOutcome {
        let mut outcome = ApplyOutcome {
            pid: proc_entry.pid,
            name: proc_entry.name.clone(),
            rule_name: rule.name.clone(),
            applied: Vec::new(),
            skipped_reason: None,
            errors: Vec::new(),
        };

        if dry_run {
            if let Some(p) = rule.priority {
                outcome.applied.push(format!("priority={p:?} (dry-run)"));
            }
            if let Some(m) = rule.affinity_mask {
                outcome.applied.push(format!("affinity=0x{m:x} (dry-run)"));
            }
            if let Some(io) = rule.io_priority {
                outcome.applied.push(format!("io_priority={io:?} (dry-run)"));
            }
            if let Some(mem) = rule.memory_priority {
                outcome.applied.push(format!("memory_priority={mem:?} (dry-run)"));
            }
            if let Some(eff) = rule.efficiency_mode {
                outcome.applied.push(format!("efficiency_mode={eff} (dry-run)"));
            }
            return outcome;
        }

        let desired_access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
        let raw = unsafe { OpenProcess(desired_access, 0, proc_entry.pid) };
        if raw.is_null() {
            // Short-lived process exited or access denied (protected/system process).
            outcome.skipped_reason = Some("exited_or_access_denied".into());
            return outcome;
        }
        let handle = OwnedHandle(raw);

        if let Some(p) = rule.priority {
            let ok = unsafe { SetPriorityClass(handle.0, p.to_win32()) };
            if ok != 0 {
                outcome.applied.push(format!("priority={p:?}"));
            } else {
                outcome.errors.push(format!("SetPriorityClass failed for {p:?}"));
            }
        }

        if let Some(mask) = rule.affinity_mask {
            let ok = unsafe { SetProcessAffinityMask(handle.0, mask as usize) };
            if ok != 0 {
                outcome.applied.push(format!("affinity=0x{mask:x}"));
            } else {
                outcome
                    .errors
                    .push(format!("SetProcessAffinityMask failed for 0x{mask:x}"));
            }
        }

        if let Some(io) = rule.io_priority {
            let val: u32 = io.to_win32();
            let status = unsafe {
                NtSetInformationProcess(
                    handle.0,
                    PROCESS_IO_PRIORITY,
                    &val as *const u32 as *const c_void,
                    size_of::<u32>() as u32,
                )
            };
            if status == 0 {
                outcome.applied.push(format!("io_priority={io:?}"));
            } else {
                outcome
                    .errors
                    .push(format!("NtSetInformationProcess(IO) NTSTATUS=0x{status:08x}"));
            }
        }

        if let Some(mem) = rule.memory_priority {
            let info = MEMORY_PRIORITY_INFORMATION {
                MemoryPriority: mem.to_win32(),
            };
            let ok = unsafe {
                SetProcessInformation(
                    handle.0,
                    ProcessMemoryPriority,
                    &info as *const _ as *const c_void,
                    size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
                )
            };
            if ok != 0 {
                outcome.applied.push(format!("memory_priority={mem:?}"));
            } else {
                outcome.errors.push(format!("SetProcessInformation(Mem) failed for {mem:?}"));
            }
        }

        if let Some(enable_eco) = rule.efficiency_mode {
            let state = PROCESS_POWER_THROTTLING_STATE {
                Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                StateMask: if enable_eco {
                    PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                } else {
                    0
                },
            };
            let ok = unsafe {
                SetProcessInformation(
                    handle.0,
                    ProcessPowerThrottling,
                    &state as *const _ as *const c_void,
                    size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                )
            };
            if ok != 0 {
                outcome.applied.push(format!("efficiency_mode={enable_eco}"));
            } else {
                outcome
                    .errors
                    .push("SetProcessInformation(PowerThrottling) failed".into());
            }
        }

        let _ = (PriorityClass::Normal, IoPriority::Normal, MemoryPriority::Normal);
        outcome
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn system_stats() -> SystemStats {
        SystemStats {
            logical_cpus: std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1),
            self_pid: std::process::id(),
            self_working_set_mb: 0.0,
            self_private_mb: 0.0,
        }
    }
    pub fn list_processes(_include_meta: bool) -> Vec<ProcessEntry> {
        Vec::new()
    }
    pub fn apply_rule_to_process(proc_entry: &ProcessEntry, rule: &Rule, _dry_run: bool) -> ApplyOutcome {
        ApplyOutcome {
            pid: proc_entry.pid,
            name: proc_entry.name.clone(),
            rule_name: rule.name.clone(),
            applied: Vec::new(),
            skipped_reason: Some("not_windows".into()),
            errors: Vec::new(),
        }
    }
}

pub use imp::{apply_rule_to_process, list_processes, system_stats};
