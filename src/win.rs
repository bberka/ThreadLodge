use crate::config::{
    GpuPreference, IoPriority, MemoryPriority, PriorityClass, Rule, normalize_proc_name,
};
use crate::topology::CpuTopology;
use anyhow::{Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub normalized_name: String,
    pub window_title: Option<String>,
    pub exe_path: Option<String>,
    pub threads: u32,
    pub handles: u32,
    pub working_set_mb: f64,
    pub private_mb: f64,
    pub creation_time_100ns: u64,
    pub kernel_user_time_100ns: u64,
    pub page_faults: u64,
    pub io_bytes: u64,
    pub cpu_pct: f64,
    pub page_faults_per_s: f64,
    pub io_mb_s: f64,
    pub gpu_pct: f64,
    pub gpu_vram_mb: f64,
    pub gpu_shared_mb: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CorePerfRaw {
    pub idle_time: i64,
    pub kernel_time: i64,
    pub user_time: i64,
    pub dpc_time: i64,
    pub interrupt_time: i64,
    pub interrupt_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryCleanAction {
    CombinePages,
    LowPriorityStandby,
    StandbyList,
    FlushModified,
    EmptyWorkingSets,
}

impl MemoryCleanAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::CombinePages => "Combine Physical Pages",
            Self::LowPriorityStandby => "Purge Low-Priority Standby",
            Self::StandbyList => "Purge Standby List",
            Self::FlushModified => "Flush Modified Page List",
            Self::EmptyWorkingSets => "Empty System Working Sets",
        }
    }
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

#[derive(Debug, Clone, Serialize)]
pub struct MemoryStatus {
    pub load_pct: u32,
    pub total_mb: f64,
    pub avail_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimerResInfo {
    pub min_ms: f64,
    pub max_ms: f64,
    pub current_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StandbyInfo {
    pub zero_mb: f64,
    pub free_mb: f64,
    pub standby_mb: f64,
    pub modified_mb: f64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Locked,
    Fullscreen,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, RECT,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegQueryValueExW,
        RegSetValueExW,
    };

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub(crate) fn RegCreateKeyExW(
            h_key: HKEY,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut HKEY,
            lpdw_disposition: *mut u32,
        ) -> u32;
    }
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        EmptyWorkingSet, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, GetTickCount, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetPriorityClass, MEMORY_PRIORITY_INFORMATION,
        OpenProcess, OpenThread, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_TERMINATE, ProcessMemoryPriority, ProcessPowerThrottling,
        QueryFullProcessImageNameW, SetPriorityClass, SetProcessAffinityMask,
        SetProcessInformation, SetThreadIdealProcessor, THREAD_SET_INFORMATION, TerminateProcess,
    };

    const PROCESS_IO_PRIORITY: i32 = 33;
    const PROCESS_PAGE_PRIORITY: i32 = 39;
    const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: i32 = 8;
    const SYSTEM_PROCESS_INFORMATION: i32 = 5;
    const SYSTEM_MEMORY_LIST_INFORMATION: i32 = 80;
    const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: i32 = 130;
    const MEMORY_EMPTY_WORKING_SETS: u32 = 2;
    const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
    const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
    const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;
    const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;
    const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
    const ERROR_SUCCESS_U32: u32 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_ELEVATION_CLASS: i32 = 20;
    const SE_PRIVILEGE_ENABLED: u32 = 0x00000002;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const ES_CONTINUOUS: u32 = 0x80000000;
    const ES_SYSTEM_REQUIRED: u32 = 0x00000001;
    const ES_DISPLAY_REQUIRED: u32 = 0x00000002;
    const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    const JOB_OBJECT_CPU_RATE_CONTROL_INFO_CLASS: i32 = 15;
    const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x1;
    const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x4;
    const QUNS_NOT_PRESENT: i32 = 1;
    const QUNS_RUNNING_D3D_FULL_SCREEN: i32 = 3;
    const WTS_CONNECT_STATE: i32 = 8;
    const WTS_ACTIVE: i32 = 0;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;

    #[repr(C)]
    struct LastInputInfo {
        cb_size: u32,
        dw_time: u32,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: RECT,
        rc_work: RECT,
        dw_flags: u32,
    }

    #[repr(C)]
    struct JobCpuRateControlInfo {
        control_flags: u32,
        cpu_rate: u32, // 1..=10000 (100ths of a percent)
    }

    #[repr(C)]
    struct SystemMemoryListInfo {
        zero_page_count: usize,
        free_page_count: usize,
        modified_page_count: usize,
        modified_no_write_page_count: usize,
        bad_page_count: usize,
        page_count_by_priority: [usize; 8],
        repurposed_pages_by_priority: [usize; 8],
        modified_page_count_page_file: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct TokenPrivileges {
        privilege_count: u32,
        privileges: [LuidAndAttributes; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SystemProcessorPerfInfo {
        idle_time: i64,
        kernel_time: i64,
        user_time: i64,
        dpc_time: i64,
        interrupt_time: i64,
        interrupt_count: u32,
    }

    #[repr(C)]
    struct MemoryCombineInfoEx {
        handle: HANDLE,
        pages_combined: usize,
        flags: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: u32,
            token_handle: *mut HANDLE,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn LookupPrivilegeValueW(
            lp_system_name: *const u16,
            lp_name: *const u16,
            lp_luid: *mut Luid,
        ) -> i32;
        fn AdjustTokenPrivileges(
            token_handle: HANDLE,
            disable_all_privileges: i32,
            new_state: *const TokenPrivileges,
            buffer_length: u32,
            previous_state: *mut TokenPrivileges,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationProcess(
            process_handle: HANDLE,
            process_information_class: i32,
            process_information: *const c_void,
            process_information_length: u32,
        ) -> i32;
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: i32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn NtQuerySystemInformation(
            system_information_class: i32,
            system_information: *mut c_void,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn NtSetSystemInformation(
            system_information_class: i32,
            system_information: *mut c_void,
            system_information_length: u32,
        ) -> i32;
        fn NtQueryTimerResolution(
            minimum_resolution: *mut u32,
            maximum_resolution: *mut u32,
            current_resolution: *mut u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> HANDLE;
        fn GetWindowThreadProcessId(hwnd: HANDLE, process_id: *mut u32) -> u32;
        fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
        fn GetWindowRect(hwnd: HANDLE, lp_rect: *mut RECT) -> i32;
        fn MonitorFromWindow(hwnd: HANDLE, dw_flags: u32) -> HANDLE;
        fn GetMonitorInfoW(h_monitor: HANDLE, lpmi: *mut MonitorInfo) -> i32;
        fn EnumWindows(
            cb: Option<unsafe extern "system" fn(HANDLE, isize) -> i32>,
            lparam: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: HANDLE) -> i32;
        fn ShowWindow(hwnd: HANDLE, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: HANDLE) -> i32;
        fn BringWindowToTop(hwnd: HANDLE) -> i32;
        fn PostMessageW(hwnd: HANDLE, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn GetWindowTextLengthW(hwnd: HANDLE) -> i32;
        fn GetWindowTextW(hwnd: HANDLE, string: *mut u16, max_count: i32) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
        fn CommandLineToArgvW(lp_cmd_line: *const u16, p_num_args: *mut i32) -> *mut *mut u16;
    }

    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSQuerySessionInformationW(
            h_server: HANDLE,
            session_id: u32,
            wts_info_class: i32,
            pp_buffer: *mut *mut c_void,
            p_bytes_returned: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(p_memory: *mut c_void);
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn D3DKMTSetProcessSchedulingPriorityClass(
            h_process: HANDLE,
            priority_class: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetThreadExecutionState(es_flags: u32) -> u32;
        fn SetProcessDefaultCpuSets(
            process: HANDLE,
            cpu_set_ids: *const u32,
            cpu_set_id_count: u32,
        ) -> i32;
        fn SetThreadSelectedCpuSets(
            thread: HANDLE,
            cpu_set_ids: *const u32,
            cpu_set_id_count: u32,
        ) -> i32;
        fn SetProcessPriorityBoost(h_process: HANDLE, b_disable_priority_boost: i32) -> i32;
        fn GetProcessPriorityBoost(h_process: HANDLE, p_disable_priority_boost: *mut i32) -> i32;
        fn GetProcessIdOfThread(thread: HANDLE) -> u32;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> HANDLE;
        fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
        fn SetInformationJobObject(
            h_job: HANDLE,
            job_object_info_class: i32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: u32,
        ) -> i32;
        fn GetLastError() -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn GetProcessTimes(
            h_process: HANDLE,
            lp_creation_time: *mut FILETIME,
            lp_exit_time: *mut FILETIME,
            lp_kernel_time: *mut FILETIME,
            lp_user_time: *mut FILETIME,
        ) -> i32;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: u32) -> u32;
        fn IsProcessCritical(h_process: HANDLE, critical: *mut i32) -> i32;
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    // Keeps Job Object handles alive so the kernel enforces CPU rate caps with zero polling.
    fn job_handles() -> &'static Mutex<HashMap<(u32, u64), usize>> {
        static JOBS: OnceLock<Mutex<HashMap<(u32, u64), usize>>> = OnceLock::new();
        JOBS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    unsafe extern "system" fn collect_window_title_cb(hwnd: HANDLE, lparam: isize) -> i32 {
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let len = unsafe { GetWindowTextLengthW(hwnd) };
        if len <= 0 {
            return 1;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid <= 4 {
            return 1;
        }
        let cap = (len as usize).min(256) + 1;
        let mut buf = vec![0u16; cap];
        let written = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), cap as i32) };
        if written <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&buf[..written as usize])
            .trim()
            .to_string();
        if title.is_empty() || title == "Program Manager" {
            return 1;
        }
        let map = unsafe { &mut *(lparam as *mut HashMap<u32, String>) };
        match map.get(&pid) {
            Some(existing) if existing.len() >= title.len() => {}
            _ => {
                map.insert(pid, title);
            }
        }
        1
    }

    fn collect_window_titles() -> HashMap<u32, String> {
        let mut map = HashMap::new();
        unsafe {
            EnumWindows(
                Some(collect_window_title_cb),
                &mut map as *mut _ as isize,
            );
        }
        map
    }

    pub fn query_exe_path(pid: u32) -> Option<String> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut path_buf = [0u16; 1024];
        let mut size = path_buf.len() as u32;
        unsafe {
            if QueryFullProcessImageNameW(handle.0, 0, path_buf.as_mut_ptr(), &mut size) != 0 {
                Some(String::from_utf16_lossy(&path_buf[..size as usize]))
            } else {
                None
            }
        }
    }

    /// Retryable topology cache: rejects empty detections so failed queries are retried
    /// instead of permanently pinned for the lifetime of the process.
    pub fn cached_topology() -> CpuTopology {
        static TOPO: std::sync::RwLock<Option<CpuTopology>> = std::sync::RwLock::new(None);
        if let Ok(guard) = TOPO.read()
            && let Some(ref t) = *guard
            && t.logical_cpus > 0
            && !t.sets.is_empty()
        {
            return t.clone();
        }
        let detected = CpuTopology::detect();
        if detected.logical_cpus > 0 && !detected.sets.is_empty() {
            if let Ok(mut guard) = TOPO.write() {
                *guard = Some(detected.clone());
            }
        }
        detected
    }

    /// Single system-wide thread snapshot grouped by owning PID.
    /// Returns `None` if the snapshot itself fails so callers can distinguish
    /// snapshot failure from a process that genuinely has zero threads.
    pub fn snapshot_threads_by_pid() -> Option<HashMap<u32, Vec<u32>>> {
        let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            return None;
        }
        let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
        let snap = OwnedHandle(snap_raw);
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut ok = unsafe { Thread32First(snap.0, &mut te) };
        while ok != 0 {
            if te.th32OwnerProcessID > 4 {
                map.entry(te.th32OwnerProcessID).or_default().push(te.th32ThreadID);
            }
            te.dwSize = size_of::<THREADENTRY32>() as u32;
            ok = unsafe { Thread32Next(snap.0, &mut te) };
        }
        Some(map)
    }

    pub fn memory_status() -> MemoryStatus {
        let mut ms: MemoryStatusEx = unsafe { zeroed() };
        ms.dw_length = size_of::<MemoryStatusEx>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
            MemoryStatus {
                load_pct: ms.dw_memory_load,
                total_mb: (ms.ull_total_phys as f64 / (1024.0 * 1024.0)).round(),
                avail_mb: (ms.ull_avail_phys as f64 / (1024.0 * 1024.0)).round(),
            }
        } else {
            MemoryStatus {
                load_pct: 0,
                total_mb: 0.0,
                avail_mb: 0.0,
            }
        }
    }

    pub fn timer_resolution_ms() -> Option<TimerResInfo> {
        let (mut min_100ns, mut max_100ns, mut cur_100ns) = (0u32, 0u32, 0u32);
        let st = unsafe { NtQueryTimerResolution(&mut min_100ns, &mut max_100ns, &mut cur_100ns) };
        if st == 0 {
            Some(TimerResInfo {
                min_ms: (min_100ns as f64 / 10_000.0 * 1000.0).round() / 1000.0,
                max_ms: (max_100ns as f64 / 10_000.0 * 1000.0).round() / 1000.0,
                current_ms: (cur_100ns as f64 / 10_000.0 * 1000.0).round() / 1000.0,
            })
        } else {
            None
        }
    }

    pub fn standby_memory_info() -> Option<StandbyInfo> {
        let mut info: SystemMemoryListInfo = unsafe { zeroed() };
        let mut ret = 0u32;
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION,
                &mut info as *mut _ as *mut c_void,
                size_of::<SystemMemoryListInfo>() as u32,
                &mut ret,
            )
        };
        if st != 0 {
            return None;
        }
        // 4 KB pages -> MB = pages / 256.0
        let standby_pages: usize = info.page_count_by_priority.iter().sum();
        let to_mb = |pages: usize| (pages as f64 / 256.0 * 10.0).round() / 10.0;
        Some(StandbyInfo {
            zero_mb: to_mb(info.zero_page_count),
            free_mb: to_mb(info.free_page_count),
            standby_mb: to_mb(standby_pages),
            modified_mb: to_mb(info.modified_page_count),
        })
    }

    pub fn is_session_locked() -> bool {
        let mut buf: *mut c_void = std::ptr::null_mut();
        let mut bytes = 0u32;
        let ok = unsafe {
            WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                u32::MAX, // WTS_CURRENT_SESSION
                WTS_CONNECT_STATE,
                &mut buf,
                &mut bytes,
            )
        };
        if ok != 0 && !buf.is_null() {
            let state = unsafe { *(buf as *const i32) };
            unsafe { WTSFreeMemory(buf) };
            if state != WTS_ACTIVE {
                return true;
            }
        }
        let mut quns = 0i32;
        if unsafe { SHQueryUserNotificationState(&mut quns) } == 0 && quns == QUNS_NOT_PRESENT {
            return true;
        }
        false
    }

    pub fn is_foreground_fullscreen() -> bool {
        let mut quns = 0i32;
        if unsafe { SHQueryUserNotificationState(&mut quns) } == 0
            && quns == QUNS_RUNNING_D3D_FULL_SCREEN
        {
            return true;
        }
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return false;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid == 0 || pid == unsafe { GetCurrentProcessId() } {
            return false;
        }
        let mut win_rect: RECT = unsafe { zeroed() };
        if unsafe { GetWindowRect(hwnd, &mut win_rect) } == 0 {
            return false;
        }
        let mon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        if mon.is_null() {
            return false;
        }
        let mut mi: MonitorInfo = unsafe { zeroed() };
        mi.cb_size = size_of::<MonitorInfo>() as u32;
        if unsafe { GetMonitorInfoW(mon, &mut mi) } == 0 {
            return false;
        }
        let mr = mi.rc_monitor;
        // Skip tiny windows or exact desktop shell (which we exclude by name at caller level too).
        win_rect.left <= mr.left
            && win_rect.top <= mr.top
            && win_rect.right >= mr.right
            && win_rect.bottom >= mr.bottom
    }

    pub fn detect_session_state(fg_norm_name: Option<&str>) -> SessionState {
        if is_session_locked() {
            return SessionState::Locked;
        }
        let is_shell = matches!(
            fg_norm_name,
            Some("explorer" | "searchhost" | "startmenuexperiencehost" | "shellexperiencehost" | "lockapp")
        );
        if !is_shell && is_foreground_fullscreen() {
            SessionState::Fullscreen
        } else {
            SessionState::Active
        }
    }

    pub fn foreground_pid() -> Option<u32> {
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        (pid > 0).then_some(pid)
    }

    pub fn idle_duration_secs() -> u64 {
        let mut lii = LastInputInfo {
            cb_size: size_of::<LastInputInfo>() as u32,
            dw_time: 0,
        };
        if unsafe { GetLastInputInfo(&mut lii) } == 0 {
            return 0;
        }
        let now = unsafe { GetTickCount() };
        (now.wrapping_sub(lii.dw_time) / 1000) as u64
    }

    pub fn set_keep_awake(system: bool, display: bool) -> bool {
        let mut flags = ES_CONTINUOUS;
        if system {
            flags |= ES_SYSTEM_REQUIRED;
        }
        if display {
            flags |= ES_DISPLAY_REQUIRED;
        }
        unsafe { SetThreadExecutionState(flags) != 0 }
    }

    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;

    struct ShowTarget<'a> {
        pid: u32,
        title: &'a str,
        found: Option<HANDLE>,
    }

    unsafe extern "system" fn find_own_window_cb(hwnd: HANDLE, lparam: isize) -> i32 {
        let state = unsafe { &mut *(lparam as *mut ShowTarget<'_>) };
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid != state.pid {
            return 1;
        }
        let len = unsafe { GetWindowTextLengthW(hwnd) };
        if len <= 0 {
            return 1;
        }
        let cap = (len as usize).min(256) + 1;
        let mut buf = vec![0u16; cap];
        let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), cap as i32) };
        if copied <= 0 {
            return 1;
        }
        let text = String::from_utf16_lossy(&buf[..copied as usize]);
        if text == state.title {
            state.found = Some(hwnd);
            return 0;
        }
        1
    }

    /// Shows, restores, and focuses a target PID's main window by exact title even if hidden.
    pub fn show_window_by_pid(pid: u32, title: &str) -> bool {
        let mut state = ShowTarget {
            pid,
            title,
            found: None,
        };
        unsafe {
            EnumWindows(
                Some(find_own_window_cb),
                &mut state as *mut ShowTarget<'_> as isize,
            );
        }
        if let Some(hwnd) = state.found {
            unsafe {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                BringWindowToTop(hwnd);
                SetForegroundWindow(hwnd);
            }
            true
        } else {
            false
        }
    }

    /// Shows, restores, and focuses this process's main window by exact title even if hidden.
    pub fn show_own_window(title: &str) -> bool {
        show_window_by_pid(unsafe { GetCurrentProcessId() }, title)
    }

    /// Posts `WM_CLOSE` to a target PID's main window by exact title even if hidden.
    pub fn post_close_window_by_pid(pid: u32, title: &str) -> bool {
        const WM_CLOSE: u32 = 0x0010;
        let mut state = ShowTarget {
            pid,
            title,
            found: None,
        };
        unsafe {
            EnumWindows(
                Some(find_own_window_cb),
                &mut state as *mut ShowTarget<'_> as isize,
            );
        }
        if let Some(hwnd) = state.found {
            unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 }
        } else {
            false
        }
    }

    /// Posts `WM_CLOSE` to this process's main window by exact title even if hidden.
    pub fn post_close_own_window(title: &str) -> bool {
        post_close_window_by_pid(unsafe { GetCurrentProcessId() }, title)
    }

    pub fn get_process_priority(pid: u32) -> Option<PriorityClass> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let val = unsafe { GetPriorityClass(handle.0) };
        PriorityClass::from_win32(val)
    }

    pub fn set_process_priority(pid: u32, priority: PriorityClass) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if unsafe { SetPriorityClass(handle.0, priority.to_win32()) } == 0 {
            bail!("SetPriorityClass failed for PID {pid} ({priority:?})");
        }
        Ok(())
    }

    pub fn set_process_affinity(pid: u32, mask: u64) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if unsafe { SetProcessAffinityMask(handle.0, mask as usize) } == 0 {
            bail!("SetProcessAffinityMask failed for PID {pid} (0x{mask:x})");
        }
        Ok(())
    }

    pub fn set_process_eco_mode(pid: u32, enable_eco: bool) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: if enable_eco {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            } else {
                0
            },
        };
        if unsafe {
            SetProcessInformation(
                handle.0,
                ProcessPowerThrottling,
                &state as *const _ as *const c_void,
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        } == 0
        {
            bail!("SetProcessInformation(PowerThrottling) failed for PID {pid}");
        }
        Ok(())
    }

    pub fn set_process_io_priority(pid: u32, io: IoPriority) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let val: u32 = io.to_win32();
        let status = unsafe {
            NtSetInformationProcess(
                handle.0,
                PROCESS_IO_PRIORITY,
                &val as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            )
        };
        if status != 0 {
            bail!("NtSetInformationProcess(IO) failed for PID {pid} (0x{status:08x})");
        }
        Ok(())
    }

    pub fn set_process_page_priority(pid: u32, page_prio: u32) -> Result<()> {
        let val = page_prio.clamp(1, 5);
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let status = unsafe {
            NtSetInformationProcess(
                handle.0,
                PROCESS_PAGE_PRIORITY,
                &val as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            )
        };
        if status != 0 {
            bail!("NtSetInformationProcess(PagePriority) failed for PID {pid} (0x{status:08x})");
        }
        Ok(())
    }

    pub fn get_process_io_priority(pid: u32) -> Option<IoPriority> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut val: u32 = 0;
        let mut ret: u32 = 0;
        let st = unsafe {
            NtQueryInformationProcess(
                handle.0,
                PROCESS_IO_PRIORITY,
                &mut val as *mut u32 as *mut c_void,
                size_of::<u32>() as u32,
                &mut ret,
            )
        };
        if st == 0 {
            IoPriority::from_win32(val)
        } else {
            None
        }
    }

    pub fn get_process_page_priority(pid: u32) -> Option<u32> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut val: u32 = 0;
        let mut ret: u32 = 0;
        let st = unsafe {
            NtQueryInformationProcess(
                handle.0,
                PROCESS_PAGE_PRIORITY,
                &mut val as *mut u32 as *mut c_void,
                size_of::<u32>() as u32,
                &mut ret,
            )
        };
        if st == 0 {
            Some(val.clamp(1, 5))
        } else {
            None
        }
    }

    pub fn get_process_priority_boost_disabled(pid: u32) -> Option<bool> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut disabled: i32 = 0;
        if unsafe { GetProcessPriorityBoost(handle.0, &mut disabled) } != 0 {
            Some(disabled != 0)
        } else {
            None
        }
    }

    pub fn verify_pid_identity(pid: u32, expected_creation_100ns: u64) -> bool {
        if pid <= 4 || expected_creation_100ns == 0 {
            return false;
        }
        process_creation_time(pid) == Some(expected_creation_100ns)
    }

    pub fn set_process_priority_boost_disabled(pid: u32, disable: bool) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if unsafe { SetProcessPriorityBoost(handle.0, if disable { 1 } else { 0 }) } == 0 {
            bail!("SetProcessPriorityBoost failed for PID {pid}");
        }
        Ok(())
    }

    pub fn set_process_memory_priority(pid: u32, mem: MemoryPriority) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let info = MEMORY_PRIORITY_INFORMATION {
            MemoryPriority: mem.to_win32(),
        };
        if unsafe {
            SetProcessInformation(
                handle.0,
                ProcessMemoryPriority,
                &info as *const _ as *const c_void,
                size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
            )
        } == 0
        {
            bail!("SetProcessInformation(Mem) failed for PID {pid} ({mem:?})");
        }
        Ok(())
    }

    pub fn trim_working_set(pid: u32) -> Result<f64> {
        if pid <= 4 {
            bail!("Refusing to trim system PID {pid}");
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                0,
                pid,
            )
        };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let read_ws_mb = |h: HANDLE| -> f64 {
            let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
            counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            if unsafe {
                GetProcessMemoryInfo(
                    h,
                    &mut counters as *mut _ as *mut _,
                    size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                )
            } != 0
            {
                counters.WorkingSetSize as f64 / (1024.0 * 1024.0)
            } else {
                0.0
            }
        };
        let before = read_ws_mb(handle.0);
        if unsafe { EmptyWorkingSet(handle.0) } == 0 {
            bail!("EmptyWorkingSet failed for PID {pid}");
        }
        let after = read_ws_mb(handle.0);
        Ok(((before - after).max(0.0) * 10.0).round() / 10.0)
    }

    fn set_cpu_set_ids_on_handle(
        pid: u32,
        handle: HANDLE,
        ids: &[u32],
        tids: Option<&[u32]>,
    ) -> Result<u32> {
        if ids.is_empty() {
            if unsafe { SetProcessDefaultCpuSets(handle, std::ptr::null(), 0) } == 0 {
                bail!("Failed to clear CPU Sets for PID {pid}");
            }
        } else if unsafe { SetProcessDefaultCpuSets(handle, ids.as_ptr(), ids.len() as u32) } == 0 {
            bail!("SetProcessDefaultCpuSets failed for PID {pid}");
        }

        let mut updated = 0u32;
        let apply_tid = |tid: u32| -> bool {
            let th_raw = unsafe {
                OpenThread(
                    THREAD_SET_LIMITED_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    tid,
                )
            };
            if th_raw.is_null() {
                return false;
            }
            let th = OwnedHandle(th_raw);
            // Guard against recycled thread IDs now owned by a different process.
            if unsafe { GetProcessIdOfThread(th.0) } != pid {
                return false;
            }
            let res = if ids.is_empty() {
                unsafe { SetThreadSelectedCpuSets(th.0, std::ptr::null(), 0) }
            } else {
                unsafe { SetThreadSelectedCpuSets(th.0, ids.as_ptr(), ids.len() as u32) }
            };
            res != 0
        };

        if let Some(list) = tids {
            for &tid in list {
                if apply_tid(tid) {
                    updated += 1;
                }
            }
        } else {
            let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
            if snap_raw != INVALID_HANDLE_VALUE && !snap_raw.is_null() {
                let snap = OwnedHandle(snap_raw);
                let mut te: THREADENTRY32 = unsafe { zeroed() };
                te.dwSize = size_of::<THREADENTRY32>() as u32;
                let mut ok = unsafe { Thread32First(snap.0, &mut te) };
                while ok != 0 {
                    if te.th32OwnerProcessID == pid && apply_tid(te.th32ThreadID) {
                        updated += 1;
                    }
                    ok = unsafe { Thread32Next(snap.0, &mut te) };
                }
            }
        }
        Ok(updated)
    }

    /// Sets CPU Sets for BOTH future threads (`SetProcessDefaultCpuSets`) and all existing threads (`SetThreadSelectedCpuSets`).
    pub fn set_process_cpu_set_ids(pid: u32, ids: &[u32]) -> Result<u32> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        set_cpu_set_ids_on_handle(pid, handle.0, ids, None)
    }

    fn set_ideal_processors_spread_with_tids(
        pid: u32,
        allowed_logical: &[u32],
        tids: Option<&[u32]>,
    ) -> Result<u32> {
        if allowed_logical.is_empty() {
            return Ok(0);
        }
        let mut updated = 0u32;
        let mut idx = 0usize;
        let mut apply_tid = |tid: u32| {
            let th_raw = unsafe {
                OpenThread(
                    THREAD_SET_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    tid,
                )
            };
            if !th_raw.is_null() {
                let th = OwnedHandle(th_raw);
                if unsafe { GetProcessIdOfThread(th.0) } != pid {
                    return;
                }
                let cpu = allowed_logical[idx % allowed_logical.len()];
                idx += 1;
                if unsafe { SetThreadIdealProcessor(th.0, cpu) } != u32::MAX {
                    updated += 1;
                }
            }
        };
        if let Some(list) = tids {
            for &tid in list {
                apply_tid(tid);
            }
        } else {
            let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
            if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
                bail!("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed");
            }
            let snap = OwnedHandle(snap_raw);
            let mut te: THREADENTRY32 = unsafe { zeroed() };
            te.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut ok = unsafe { Thread32First(snap.0, &mut te) };
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    apply_tid(te.th32ThreadID);
                }
                ok = unsafe { Thread32Next(snap.0, &mut te) };
            }
        }
        Ok(updated)
    }

    /// Applies a kernel-enforced Job Object hard CPU rate cap (1..=100%).
    pub fn apply_job_cpu_cap(pid: u32, creation_time: u64, cap_pct: u32) -> Result<()> {
        let clamped = cap_pct.clamp(1, 100);
        let rate = clamped * 100; // 100ths of a percent
        let info = JobCpuRateControlInfo {
            control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            cpu_rate: rate,
        };
        let key = (pid, creation_time);
        let mut map = job_handles().lock().unwrap();
        if let Some(&h_usize) = map.get(&key) {
            let ok = unsafe {
                SetInformationJobObject(
                    h_usize as HANDLE,
                    JOB_OBJECT_CPU_RATE_CONTROL_INFO_CLASS,
                    &info as *const _ as *const c_void,
                    size_of::<JobCpuRateControlInfo>() as u32,
                )
            };
            if ok == 0 {
                bail!("Failed to update Job CPU rate cap for PID {pid}");
            }
            return Ok(());
        }

        let proc_raw = unsafe {
            OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if proc_raw.is_null() {
            bail!("OpenProcess(JOB) failed for PID {pid}");
        }
        let proc_handle = OwnedHandle(proc_raw);
        let actual_ct = handle_creation_time_100ns(proc_handle.0)?;
        if creation_time != 0 && actual_ct != creation_time {
            bail!("PID {pid} identity changed before Job assignment (creation time mismatch)");
        }
        let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job_raw.is_null() {
            bail!("CreateJobObjectW failed");
        }
        let ok_info = unsafe {
            SetInformationJobObject(
                job_raw,
                JOB_OBJECT_CPU_RATE_CONTROL_INFO_CLASS,
                &info as *const _ as *const c_void,
                size_of::<JobCpuRateControlInfo>() as u32,
            )
        };
        if ok_info == 0 {
            unsafe { CloseHandle(job_raw) };
            bail!("SetInformationJobObject failed for PID {pid}");
        }
        let ok_assign = unsafe { AssignProcessToJobObject(job_raw, proc_handle.0) };
        if ok_assign == 0 {
            unsafe { CloseHandle(job_raw) };
            bail!("AssignProcessToJobObject failed for PID {pid} (may already be in a job)");
        }
        map.insert(key, job_raw as usize);
        Ok(())
    }

    /// Closes cached Job Object handles for processes that have exited.
    pub fn prune_job_handles(live: &std::collections::HashSet<(u32, u64)>) {
        let mut map = job_handles().lock().unwrap();
        map.retain(|key, h_usize| {
            if live.contains(key) {
                true
            } else {
                unsafe { CloseHandle(*h_usize as HANDLE) };
                false
            }
        });
    }

    pub(crate) fn nt_query_system_information(
        info_class: i32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> i32 {
        unsafe { NtQuerySystemInformation(info_class, info, info_len, return_len) }
    }

    pub(crate) fn handle_creation_time_100ns(handle: HANDLE) -> Result<u64> {
        let mut creation: FILETIME = unsafe { zeroed() };
        let mut exit: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
            bail!("GetProcessTimes failed");
        }
        Ok(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
    }

    pub(crate) fn is_process_critical_handle(handle: HANDLE) -> Result<bool> {
        let mut critical = 0i32;
        if unsafe { IsProcessCritical(handle, &mut critical) } == 0 {
            bail!("IsProcessCritical check failed");
        }
        Ok(critical != 0)
    }

    fn handle_is_elevated(handle: HANDLE) -> Result<bool> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token) } == 0 {
            bail!("OpenProcessToken failed");
        }
        let tok = OwnedHandle(token);
        let mut elev = 0u32;
        let mut ret = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                tok.0,
                TOKEN_ELEVATION_CLASS,
                &mut elev as *mut u32 as *mut c_void,
                size_of::<u32>() as u32,
                &mut ret,
            )
        };
        if ok == 0 {
            bail!("GetTokenInformation(TokenElevation) failed");
        }
        Ok(elev != 0)
    }

    fn open_verified_process(
        pid: u32,
        expected_creation_100ns: u64,
        extra_access: u32,
    ) -> Result<OwnedHandle> {
        let self_pid = unsafe { GetCurrentProcessId() };
        if pid <= 4 || pid == self_pid {
            bail!("Refusing to terminate protected PID {pid}");
        }
        let raw = unsafe {
            OpenProcess(extra_access | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if expected_creation_100ns != 0 {
            let actual = handle_creation_time_100ns(handle.0)?;
            if actual != expected_creation_100ns {
                bail!("PID {pid} was reused (creation time mismatch)");
            }
        }
        if is_process_critical_handle(handle.0)? {
            bail!("Refusing to terminate critical Windows process (PID {pid})");
        }
        Ok(handle)
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    fn query_process_args(handle: HANDLE) -> Vec<String> {
        let mut needed = 0u32;
        let _ = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 || needed > 128 * 1024 {
            return Vec::new();
        }
        let words = (needed as usize).div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let st = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<u64>()) as u32,
                &mut needed,
            )
        };
        if st != 0 {
            return Vec::new();
        }
        let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
        if us.buffer.is_null() || us.length == 0 {
            return Vec::new();
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + (needed as usize).min(buf.len() * size_of::<u64>());
        let ptr_addr = us.buffer as usize;
        let byte_len = us.length as usize;
        if ptr_addr < buf_start || ptr_addr.saturating_add(byte_len) > buf_end {
            return Vec::new();
        }
        let mut cmd_w: Vec<u16> = unsafe {
            std::slice::from_raw_parts(us.buffer, byte_len / 2).to_vec()
        };
        cmd_w.push(0);
        let mut argc = 0i32;
        let argv = unsafe { CommandLineToArgvW(cmd_w.as_ptr(), &mut argc) };
        if argv.is_null() || argc <= 1 {
            if !argv.is_null() {
                unsafe { LocalFree(argv as *mut c_void) };
            }
            return Vec::new();
        }
        let mut args = Vec::with_capacity((argc - 1) as usize);
        for i in 1..argc {
            let p = unsafe { *argv.add(i as usize) };
            if p.is_null() {
                continue;
            }
            let mut len = 0usize;
            unsafe {
                while *p.add(len) != 0 {
                    len += 1;
                }
                args.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
            }
        }
        unsafe { LocalFree(argv as *mut c_void) };
        args
    }

    pub fn terminate_process_verified(pid: u32, expected_creation_100ns: u64) -> Result<()> {
        let handle = open_verified_process(pid, expected_creation_100ns, PROCESS_TERMINATE)?;
        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            bail!("TerminateProcess failed for PID {pid}");
        }
        Ok(())
    }

    /// Terminates a process and its verified descendant tree bottom-up (checks creation times
    /// against PID reuse, refuses critical/protected/self PIDs, and reports root/partial failures).
    pub fn terminate_process_tree(
        pid: u32,
        expected_creation_100ns: u64,
        procs: &[ProcessEntry],
    ) -> Result<usize> {
        let self_pid = unsafe { GetCurrentProcessId() };
        if pid <= 4 || pid == self_pid {
            bail!("Refusing to terminate protected PID {pid}");
        }
        let root_ct = if expected_creation_100ns != 0 {
            expected_creation_100ns
        } else {
            procs
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| p.creation_time_100ns)
                .unwrap_or(0)
        };
        let mut to_kill: Vec<(u32, u64)> = Vec::new();
        let mut stack: Vec<(u32, u64)> = vec![(pid, root_ct)];
        let mut seen = std::collections::HashSet::new();
        while let Some((cur_pid, cur_ct)) = stack.pop() {
            if cur_pid <= 4 || cur_pid == self_pid || !seen.insert(cur_pid) {
                continue;
            }
            to_kill.push((cur_pid, cur_ct));
            for p in procs {
                if p.parent_pid == cur_pid
                    && !seen.contains(&p.pid)
                    && p.creation_time_100ns != 0
                    && (cur_ct == 0 || p.creation_time_100ns >= cur_ct)
                {
                    stack.push((p.pid, p.creation_time_100ns));
                }
            }
        }
        let mut killed = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let mut root_err: Option<String> = None;
        for (target_pid, target_ct) in to_kill.into_iter().rev() {
            match terminate_process_verified(target_pid, target_ct) {
                Ok(()) => killed += 1,
                Err(e) => {
                    if target_pid == pid {
                        root_err = Some(e.to_string());
                    } else {
                        failed.push(format!("PID {target_pid}: {e}"));
                    }
                }
            }
        }
        if let Some(re) = root_err {
            bail!("Root process PID {pid} survived ({killed} child(ren) terminated): {re}");
        }
        if !failed.is_empty() {
            bail!(
                "Terminated {killed} process(es), but {} child(ren) failed ({})",
                failed.len(),
                failed[0]
            );
        }
        Ok(killed)
    }

    pub fn open_file_location(exe_path: &str) -> Result<()> {
        let p = std::path::Path::new(exe_path);
        if !p.exists() {
            bail!("File does not exist: {exe_path}");
        }
        std::process::Command::new("explorer.exe")
            .arg(format!("/select,{exe_path}"))
            .spawn()?;
        Ok(())
    }

    pub fn restart_process(
        pid: u32,
        expected_creation_100ns: u64,
        exe_path: &str,
    ) -> Result<()> {
        let p = std::path::Path::new(exe_path);
        if !p.exists() {
            bail!("Executable not found: {exe_path}");
        }
        let handle = open_verified_process(
            pid,
            expected_creation_100ns,
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
        )?;
        // Never silently elevate a non-elevated app when ThreadLodge is running as Administrator.
        if is_elevated() {
            match handle_is_elevated(handle.0) {
                Ok(true) => {}
                Ok(false) => {
                    bail!(
                        "Refusing to restart non-elevated app from an elevated ThreadLodge (would grant admin rights)"
                    );
                }
                Err(e) => {
                    bail!("Refusing to restart PID {pid}: could not verify token elevation ({e})");
                }
            }
        }
        let args = query_process_args(handle.0);
        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            bail!("TerminateProcess failed for PID {pid}");
        }
        // Wait up to 5 seconds on the verified process handle for clean exit.
        let wait_rc = unsafe { WaitForSingleObject(handle.0, 5000) };
        if wait_rc == 0x0000_0102 {
            // WAIT_TIMEOUT
            bail!("Timed out waiting for PID {pid} to exit; did not relaunch");
        }
        let mut cmd = std::process::Command::new(exe_path);
        if !args.is_empty() {
            cmd.args(&args);
        }
        if let Some(dir) = p.parent() {
            cmd.current_dir(dir);
        }
        cmd.spawn()?;
        Ok(())
    }

    /// Per-process timer-resolution exemption (`PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION = 0x4`).
    /// When `keep_precise` is true, Windows honors high-res timer requests even when minimized/occluded.
    pub fn set_process_ignore_timer_res(pid: u32, keep_precise: bool) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            StateMask: if keep_precise {
                0
            } else {
                PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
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
        if ok == 0 {
            bail!("SetProcessInformation(IGNORE_TIMER_RESOLUTION) failed for PID {pid}");
        }
        Ok(())
    }

    /// Sets per-app Windows GPU preference (`HKCU\Software\Microsoft\DirectX\UserGpuPreferences`).
    /// No admin required; takes effect on next launch of the application.
    pub fn set_app_gpu_preference(exe_path: &str, pref: GpuPreference) -> Result<()> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        let sub: Vec<u16> = OsStr::new(r"Software\Microsoft\DirectX\UserGpuPreferences")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let name: Vec<u16> = OsStr::new(exe_path).encode_wide().chain(Some(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disp = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_READ | KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc != 0 {
            bail!("RegCreateKeyExW failed ({rc})");
        }
        let existing = (|| -> Result<String> {
            let mut len = 0u32;
            let mut ty = 0u32;
            let qrc = unsafe {
                RegQueryValueExW(
                    hkey,
                    name.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    std::ptr::null_mut(),
                    &mut len,
                )
            };
            if qrc == ERROR_FILE_NOT_FOUND {
                return Ok(String::new());
            }
            if qrc != 0 && qrc != ERROR_MORE_DATA {
                bail!("RegQueryValueExW failed ({qrc}); refusing to overwrite existing value");
            }
            if ty != REG_SZ {
                bail!("Unexpected registry value type ({ty}); refusing to overwrite existing value");
            }
            for _ in 0..3 {
                let units = ((len as usize) / 2).max(1) + 1;
                let mut buf = vec![0u16; units];
                let mut out_len = (buf.len() * 2) as u32;
                let mut out_ty = 0u32;
                let rrc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        name.as_ptr(),
                        std::ptr::null(),
                        &mut out_ty,
                        buf.as_mut_ptr() as *mut u8,
                        &mut out_len,
                    )
                };
                if rrc == ERROR_MORE_DATA {
                    len = out_len;
                    continue;
                }
                if rrc != 0 {
                    bail!("RegQueryValueExW failed ({rrc}); refusing to overwrite existing value");
                }
                if out_ty != REG_SZ {
                    bail!("Unexpected registry value type ({out_ty}); refusing to overwrite existing value");
                }
                let got_units = (out_len as usize / 2).min(buf.len());
                let end = buf[..got_units].iter().position(|&c| c == 0).unwrap_or(got_units);
                return Ok(String::from_utf16_lossy(&buf[..end]));
            }
            bail!("Registry value changed repeatedly while reading; aborting")
        })();
        let existing = match existing {
            Ok(s) => s,
            Err(e) => {
                unsafe { RegCloseKey(hkey) };
                return Err(e);
            }
        };
        let mut parts: Vec<String> = existing
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("GpuPreference="))
            .map(String::from)
            .collect();
        parts.push(format!("GpuPreference={}", pref.to_pref_num()));
        let mut val_str = parts.join(";");
        val_str.push(';');
        let val_u16: Vec<u16> = OsStr::new(&val_str).encode_wide().chain(Some(0)).collect();
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                REG_SZ,
                val_u16.as_ptr() as *const u8,
                (val_u16.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if wrc != 0 {
            bail!("RegSetValueExW failed ({wrc})");
        }
        Ok(())
    }

    pub fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let tok = OwnedHandle(token);
        let mut elev = 0u32;
        let mut ret = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                tok.0,
                TOKEN_ELEVATION_CLASS,
                &mut elev as *mut u32 as *mut c_void,
                size_of::<u32>() as u32,
                &mut ret,
            )
        };
        ok != 0 && elev != 0
    }

    struct PrivilegeGuard {
        token: OwnedHandle,
        previous: TokenPrivileges,
        restore: bool,
    }

    impl Drop for PrivilegeGuard {
        fn drop(&mut self) {
            if self.restore && self.previous.privilege_count > 0 {
                unsafe {
                    AdjustTokenPrivileges(
                        self.token.0,
                        0,
                        &self.previous,
                        size_of::<TokenPrivileges>() as u32,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
            }
        }
    }

    fn enable_privilege(priv_name: &str) -> Result<PrivilegeGuard> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        } == 0
        {
            bail!("OpenProcessToken failed");
        }
        let tok = OwnedHandle(token);
        let wide: Vec<u16> = OsStr::new(priv_name).encode_wide().chain(Some(0)).collect();
        let mut luid = Luid::default();
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) } == 0 {
            bail!("LookupPrivilegeValueW({priv_name}) failed");
        }
        let tp = TokenPrivileges {
            privilege_count: 1,
            privileges: [LuidAndAttributes {
                luid,
                attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut prev = TokenPrivileges {
            privilege_count: 0,
            privileges: [LuidAndAttributes {
                luid: Luid::default(),
                attributes: 0,
            }],
        };
        let mut ret_len = 0u32;
        let ok = unsafe {
            AdjustTokenPrivileges(
                tok.0,
                0,
                &tp,
                size_of::<TokenPrivileges>() as u32,
                &mut prev,
                &mut ret_len,
            )
        };
        let err = unsafe { GetLastError() };
        if ok == 0 || err == ERROR_NOT_ALL_ASSIGNED || err != ERROR_SUCCESS_U32 {
            bail!("AdjustTokenPrivileges({priv_name}) failed (error {err}) — run as Administrator");
        }
        Ok(PrivilegeGuard {
            token: tok,
            previous: prev,
            restore: prev.privilege_count > 0,
        })
    }

    /// Runs a manual Mem Reduct-style kernel memory list command (requires Administrator).
    /// Returns estimated MB freed (`avail_after - avail_before`).
    pub fn run_memory_clean(action: MemoryCleanAction) -> Result<f64> {
        if !is_elevated() {
            bail!("Administrator privileges required for {}", action.label());
        }
        let before = memory_status().avail_mb;
        match action {
            MemoryCleanAction::CombinePages => {
                let _priv = enable_privilege("SeProfileSingleProcessPrivilege")?;
                let mut info = MemoryCombineInfoEx {
                    handle: std::ptr::null_mut(),
                    pages_combined: 0,
                    flags: 0,
                };
                let st = unsafe {
                    NtSetSystemInformation(
                        SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
                        &mut info as *mut _ as *mut c_void,
                        size_of::<MemoryCombineInfoEx>() as u32,
                    )
                };
                if st != 0 {
                    bail!("CombinePages failed (NTSTATUS 0x{st:08x})");
                }
            }
            MemoryCleanAction::EmptyWorkingSets => {
                let _priv1 = enable_privilege("SeProfileSingleProcessPrivilege")?;
                let _priv2 = enable_privilege("SeIncreaseQuotaPrivilege").ok();
                let mut cmd = MEMORY_EMPTY_WORKING_SETS;
                let st = unsafe {
                    NtSetSystemInformation(
                        SYSTEM_MEMORY_LIST_INFORMATION,
                        &mut cmd as *mut u32 as *mut c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st != 0 {
                    bail!("EmptyWorkingSets failed (NTSTATUS 0x{st:08x})");
                }
            }
            MemoryCleanAction::FlushModified => {
                let _priv = enable_privilege("SeProfileSingleProcessPrivilege")?;
                let mut cmd = MEMORY_FLUSH_MODIFIED_LIST;
                let st = unsafe {
                    NtSetSystemInformation(
                        SYSTEM_MEMORY_LIST_INFORMATION,
                        &mut cmd as *mut u32 as *mut c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st != 0 {
                    bail!("FlushModified failed (NTSTATUS 0x{st:08x})");
                }
            }
            MemoryCleanAction::StandbyList => {
                let _priv = enable_privilege("SeProfileSingleProcessPrivilege")?;
                let mut cmd = MEMORY_PURGE_STANDBY_LIST;
                let st = unsafe {
                    NtSetSystemInformation(
                        SYSTEM_MEMORY_LIST_INFORMATION,
                        &mut cmd as *mut u32 as *mut c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st != 0 {
                    bail!("PurgeStandbyList failed (NTSTATUS 0x{st:08x})");
                }
            }
            MemoryCleanAction::LowPriorityStandby => {
                let _priv = enable_privilege("SeProfileSingleProcessPrivilege")?;
                let mut cmd = MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST;
                let st = unsafe {
                    NtSetSystemInformation(
                        SYSTEM_MEMORY_LIST_INFORMATION,
                        &mut cmd as *mut u32 as *mut c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st != 0 {
                    bail!("PurgeLowPriorityStandby failed (NTSTATUS 0x{st:08x})");
                }
            }
        }
        let after = memory_status().avail_mb;
        Ok(((after - before).max(0.0) * 10.0).round() / 10.0)
    }

    pub fn query_per_core_perf() -> Vec<CorePerfRaw> {
        let mut info: SYSTEM_INFO = unsafe { zeroed() };
        unsafe { GetSystemInfo(&mut info) };
        let cpus = info.dwNumberOfProcessors.max(1) as usize;
        let mut raw = vec![SystemProcessorPerfInfo::default(); cpus];
        let mut ret_len = 0u32;
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
                raw.as_mut_ptr() as *mut c_void,
                (cpus * size_of::<SystemProcessorPerfInfo>()) as u32,
                &mut ret_len,
            )
        };
        if st != 0 {
            return Vec::new();
        }
        let count = (ret_len as usize / size_of::<SystemProcessorPerfInfo>()).min(cpus);
        raw[..count]
            .iter()
            .map(|r| CorePerfRaw {
                idle_time: r.idle_time,
                kernel_time: r.kernel_time,
                user_time: r.user_time,
                dpc_time: r.dpc_time,
                interrupt_time: r.interrupt_time,
                interrupt_count: r.interrupt_count,
            })
            .collect()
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

    /// Single-pass `NtQuerySystemInformation(SystemProcessInformation)` scanner.
    /// Zero per-PID `OpenProcess` calls unless `include_paths` is requested.
    pub fn list_processes(include_meta: bool) -> Vec<ProcessEntry> {
        let mut buf_size: u32 = 512 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_size as usize];
        let mut ret_len: u32 = 0;

        let mut query_ok = false;
        for _ in 0..6 {
            let st = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    buf_size,
                    &mut ret_len,
                )
            };
            if st == 0 {
                query_ok = true;
                break;
            }
            if st == STATUS_INFO_LENGTH_MISMATCH {
                buf_size = ret_len.saturating_add(128 * 1024).max(buf_size.saturating_mul(2));
                if buf_size > 128 * 1024 * 1024 {
                    return Vec::new();
                }
                buf.resize(buf_size as usize, 0);
            } else {
                return Vec::new();
            }
        }
        if !query_ok {
            return Vec::new();
        }
        let valid_len = if ret_len > 0 {
            (ret_len as usize).min(buf.len())
        } else {
            buf.len()
        };
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start.saturating_add(valid_len);

        let mut titles = if include_meta {
            collect_window_titles()
        } else {
            HashMap::new()
        };

        // Verified x64 SYSTEM_PROCESS_INFORMATION field offsets (stable since Vista, checked on Win11 26300):
        //   0: NextEntryOffset (u32)
        //   4: NumberOfThreads (u32)
        //  32: CreateTime (i64, 100ns)
        //  40: UserTime (i64, 100ns)
        //  48: KernelTime (i64, 100ns)
        //  56: ImageName.Length (u16)
        //  64: ImageName.Buffer (usize ptr)
        //  80: UniqueProcessId (usize)
        //  88: InheritedFromUniqueProcessId (usize)
        //  96: HandleCount (u32)
        // 128: PageFaultCount (u32)
        // 144: WorkingSetSize (usize bytes)
        // 200: PrivatePageCount (usize bytes)
        // 232: ReadTransferCount (i64 bytes)
        // 240: WriteTransferCount (i64 bytes)
        const MIN_ENTRY: usize = 256;
        let read_u16 = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]);
        let read_u32 = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let read_u64 = |o: usize| {
            u64::from_le_bytes([
                buf[o], buf[o + 1], buf[o + 2], buf[o + 3], buf[o + 4], buf[o + 5], buf[o + 6],
                buf[o + 7],
            ])
        };

        let mut out = Vec::with_capacity(512);
        let mut offset = 0usize;
        while offset.saturating_add(MIN_ENTRY) <= valid_len {
            let next_off = read_u32(offset) as usize;
            let threads = read_u32(offset + 4);
            let creation_time = read_u64(offset + 32);
            let user_time = read_u64(offset + 40);
            let kernel_time = read_u64(offset + 48);
            let img_len_bytes = read_u16(offset + 56) as usize;
            let img_addr = read_u64(offset + 64) as usize;
            let pid = read_u64(offset + 80) as u32;
            let parent_pid = read_u64(offset + 88) as u32;
            let handles = read_u32(offset + 96);
            let page_faults = read_u32(offset + 128) as u64;
            let ws_bytes = read_u64(offset + 144) as f64;
            let priv_bytes = read_u64(offset + 200) as f64;
            let io_read = read_u64(offset + 232);
            let io_write = read_u64(offset + 240);

            let name = if pid == 0 {
                "[System Process]".into()
            } else if img_addr != 0 && img_len_bytes >= 2 && (img_addr % 2 == 0) && (img_len_bytes % 2 == 0) {
                let capped_bytes = img_len_bytes.min(260 * 2);
                // Decode strictly from verified bounds inside the returned buffer.
                if img_addr >= buf_start && img_addr.saturating_add(capped_bytes) <= buf_end {
                    let rel = img_addr - buf_start;
                    let mut chars = Vec::with_capacity(capped_bytes / 2);
                    for chunk in buf[rel..rel + capped_bytes].chunks_exact(2) {
                        chars.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                    }
                    String::from_utf16_lossy(&chars)
                } else {
                    format!("PID {pid}")
                }
            } else {
                format!("PID {pid}")
            };
            let normalized_name = normalize_proc_name(&name);
            let exe_path = if include_meta && pid > 4 {
                query_exe_path(pid)
            } else {
                None
            };
            let window_title = titles.remove(&pid);

            out.push(ProcessEntry {
                pid,
                parent_pid,
                name,
                normalized_name,
                window_title,
                exe_path,
                threads,
                handles,
                working_set_mb: ((ws_bytes / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                private_mb: ((priv_bytes / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                creation_time_100ns: creation_time,
                kernel_user_time_100ns: kernel_time.saturating_add(user_time),
                page_faults,
                io_bytes: io_read.saturating_add(io_write),
                cpu_pct: 0.0,
                page_faults_per_s: 0.0,
                io_mb_s: 0.0,
                gpu_pct: 0.0,
                gpu_vram_mb: 0.0,
                gpu_shared_mb: 0.0,
            });

            if next_off == 0 || next_off < MIN_ENTRY || (next_off % 8) != 0 {
                break;
            }
            let next = offset.saturating_add(next_off);
            if next <= offset || next >= valid_len {
                break;
            }
            offset = next;
        }
        out
    }

    /// Fast batch variant: reuses one cached `CpuTopology`, one pre-snapshotted thread map,
    /// and a single `OpenProcess(PROCESS_SET_INFORMATION)` handle across all rule mutations.
    pub fn apply_rule_to_process_ctx(
        proc_entry: &ProcessEntry,
        rule: &Rule,
        dry_run: bool,
        topo: &CpuTopology,
        thread_map: Option<&HashMap<u32, Vec<u32>>>,
    ) -> ApplyOutcome {
        let mut outcome = ApplyOutcome {
            pid: proc_entry.pid,
            name: proc_entry.name.clone(),
            rule_name: rule.name.clone(),
            applied: Vec::new(),
            skipped_reason: None,
            errors: Vec::new(),
        };

        if dry_run {
            if rule.disallowed.unwrap_or(false) {
                outcome.applied.push("terminate (dry-run)".into());
                return outcome;
            }
            if let Some(p) = rule.priority {
                outcome.applied.push(format!("priority={p:?} (dry-run)"));
            }
            if let Some(preset) = rule.cpu_preset {
                outcome.applied.push(format!("cpu_preset={} (dry-run)", preset.label()));
            }
            if let Some(m) = rule.affinity_mask {
                outcome.applied.push(format!("affinity=0x{m:x} (dry-run)"));
            }
            if let Some(ref sets) = rule.cpu_sets {
                outcome.applied.push(format!("cpu_sets={sets:?} (dry-run)"));
            }
            if let Some(cap) = rule.cpu_cap_pct {
                outcome.applied.push(format!("cpu_cap={cap}% (dry-run)"));
            }
            if let Some(ideal) = rule.ideal_processor {
                outcome.applied.push(format!("ideal_spread_from={ideal} (dry-run)"));
            }
            if let Some(io) = rule.io_priority {
                outcome.applied.push(format!("io_priority={io:?} (dry-run)"));
            }
            if let Some(mem) = rule.memory_priority {
                outcome.applied.push(format!("memory_priority={mem:?} (dry-run)"));
            }
            if let Some(pg) = rule.page_priority {
                outcome.applied.push(format!("page_priority={pg} (dry-run)"));
            }
            if let Some(gpu) = rule.gpu_priority {
                outcome.applied.push(format!("gpu_priority={gpu:?} (dry-run)"));
            }
            if let Some(gp) = rule.gpu_preference {
                outcome.applied.push(format!("gpu_preference={gp:?} (dry-run)"));
            }
            if let Some(pt) = rule.keep_precise_timers {
                outcome.applied.push(format!("keep_precise_timers={pt} (dry-run)"));
            }
            if let Some(eff) = rule.efficiency_mode {
                outcome.applied.push(format!("efficiency_mode={eff} (dry-run)"));
            }
            return outcome;
        }

        if rule.disallowed.unwrap_or(false) {
            match terminate_process_verified(proc_entry.pid, proc_entry.creation_time_100ns) {
                Ok(()) => outcome.applied.push("terminated (disallowed)".into()),
                Err(e) => outcome.errors.push(e.to_string()),
            }
            return outcome;
        }

        let pid = proc_entry.pid;
        let tids = thread_map.and_then(|m| m.get(&pid).map(|v| v.as_slice()));

        // Open ONE shared PROCESS_SET_INFORMATION handle for all kernel mutations on this PID.
        let needs_set_info = rule.priority.is_some()
            || rule.cpu_preset.is_some()
            || rule.affinity_mask.is_some()
            || rule.cpu_sets.is_some()
            || rule.io_priority.is_some()
            || rule.memory_priority.is_some()
            || rule.page_priority.is_some()
            || rule.gpu_priority.is_some()
            || rule.keep_precise_timers.is_some()
            || rule.efficiency_mode.is_some();

        let shared_handle = if needs_set_info {
            let raw = unsafe {
                OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
            };
            if raw.is_null() {
                None
            } else {
                let h = OwnedHandle(raw);
                // Verify creation time to avoid mutating a recycled PID.
                if proc_entry.creation_time_100ns != 0 {
                    match handle_creation_time_100ns(h.0) {
                        Ok(ct) if ct == proc_entry.creation_time_100ns => Some(h),
                        _ => {
                            outcome.skipped_reason = Some("PID identity changed before apply".into());
                            return outcome;
                        }
                    }
                } else {
                    Some(h)
                }
            }
        } else {
            None
        };

        if let Some(p) = rule.priority {
            if let Some(ref h) = shared_handle {
                if unsafe { SetPriorityClass(h.0, p.to_win32()) } != 0 {
                    outcome.applied.push(format!("priority={p:?}"));
                } else {
                    outcome.errors.push(format!("SetPriorityClass failed for PID {pid} ({p:?})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(preset) = rule.cpu_preset {
            if let Some(ref h) = shared_handle {
                let (ids, _logical, _mask) = topo.resolve_preset(preset);
                match set_cpu_set_ids_on_handle(pid, h.0, &ids, tids) {
                    Ok(n) => outcome.applied.push(format!("cpu_preset={} ({n} threads)", preset.label())),
                    Err(e) => outcome.errors.push(e.to_string()),
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(mask) = rule.affinity_mask {
            if let Some(ref h) = shared_handle {
                if unsafe { SetProcessAffinityMask(h.0, mask as usize) } != 0 {
                    outcome.applied.push(format!("affinity=0x{mask:x}"));
                } else {
                    outcome.errors.push(format!("SetProcessAffinityMask failed for PID {pid} (0x{mask:x})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(ref sets) = rule.cpu_sets {
            if let Some(ref h) = shared_handle {
                let ids: Vec<u32> = if sets.is_empty() {
                    Vec::new()
                } else {
                    topo.sets
                        .iter()
                        .filter(|s| sets.contains(&s.logical_index))
                        .map(|s| s.id)
                        .collect()
                };
                if !sets.is_empty() && ids.is_empty() {
                    outcome.errors.push(format!("No matching CPU Set IDs for indices {sets:?}"));
                } else {
                    match set_cpu_set_ids_on_handle(pid, h.0, &ids, tids) {
                        Ok(n) => outcome.applied.push(format!("cpu_sets={sets:?} ({n} threads)")),
                        Err(e) => outcome.errors.push(e.to_string()),
                    }
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(cap) = rule.cpu_cap_pct {
            match apply_job_cpu_cap(pid, proc_entry.creation_time_100ns, cap) {
                Ok(()) => outcome.applied.push(format!("cpu_cap={cap}%")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(ideal) = rule.ideal_processor {
            let mut allowed: Vec<u32> = if let Some(ref s) = rule.cpu_sets {
                s.clone()
            } else if let Some(preset) = rule.cpu_preset {
                topo.resolve_preset(preset).1
            } else {
                topo.sets.iter().map(|s| s.logical_index).collect()
            };
            if let Some(pos) = allowed.iter().position(|&c| c == ideal) {
                allowed.rotate_left(pos);
            }
            match set_ideal_processors_spread_with_tids(pid, &allowed, tids) {
                Ok(n) => outcome.applied.push(format!("ideal_spread ({n} threads)")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(io) = rule.io_priority {
            if let Some(ref h) = shared_handle {
                let val: u32 = io.to_win32();
                let st = unsafe {
                    NtSetInformationProcess(
                        h.0,
                        PROCESS_IO_PRIORITY,
                        &val as *const u32 as *const c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st == 0 {
                    outcome.applied.push(format!("io_priority={io:?}"));
                } else {
                    outcome.errors.push(format!("NtSetInformationProcess(IO) failed for PID {pid} (0x{st:08x})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(mem) = rule.memory_priority {
            if let Some(ref h) = shared_handle {
                let info = MEMORY_PRIORITY_INFORMATION {
                    MemoryPriority: mem.to_win32(),
                };
                if unsafe {
                    SetProcessInformation(
                        h.0,
                        ProcessMemoryPriority,
                        &info as *const _ as *const c_void,
                        size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
                    )
                } != 0
                {
                    outcome.applied.push(format!("memory_priority={mem:?}"));
                } else {
                    outcome.errors.push(format!("SetProcessInformation(Mem) failed for PID {pid} ({mem:?})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(pg) = rule.page_priority {
            if let Some(ref h) = shared_handle {
                let val = pg.clamp(1, 5);
                let st = unsafe {
                    NtSetInformationProcess(
                        h.0,
                        PROCESS_PAGE_PRIORITY,
                        &val as *const u32 as *const c_void,
                        size_of::<u32>() as u32,
                    )
                };
                if st == 0 {
                    outcome.applied.push(format!("page_priority={pg}"));
                } else {
                    outcome.errors.push(format!("NtSetInformationProcess(PagePriority) failed for PID {pid} (0x{st:08x})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(gpu) = rule.gpu_priority {
            if let Some(ref h) = shared_handle {
                let st = unsafe { D3DKMTSetProcessSchedulingPriorityClass(h.0, gpu.to_d3dkmt()) };
                if st == 0 {
                    outcome.applied.push(format!("gpu_priority={gpu:?}"));
                } else {
                    outcome.errors.push(format!("D3DKMTSetProcessSchedulingPriorityClass failed (0x{st:08x})"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(gp) = rule.gpu_preference {
            if let Some(ref exe) = proc_entry.exe_path {
                match set_app_gpu_preference(exe, gp) {
                    Ok(()) => outcome.applied.push(format!("gpu_pref={gp:?}")),
                    Err(e) => outcome.errors.push(e.to_string()),
                }
            } else {
                outcome
                    .errors
                    .push("gpu_preference requires executable path (unavailable)".into());
            }
        }

        if let Some(pt) = rule.keep_precise_timers {
            if let Some(ref h) = shared_handle {
                let state = PROCESS_POWER_THROTTLING_STATE {
                    Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                    ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
                    StateMask: if pt {
                        0
                    } else {
                        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
                    },
                };
                if unsafe {
                    SetProcessInformation(
                        h.0,
                        ProcessPowerThrottling,
                        &state as *const _ as *const c_void,
                        size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                    )
                } != 0
                {
                    outcome.applied.push(format!("keep_precise_timers={pt}"));
                } else {
                    outcome.errors.push(format!("SetProcessInformation(IgnoreTimerResolution) failed for PID {pid}"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        if let Some(enable_eco) = rule.efficiency_mode {
            if let Some(ref h) = shared_handle {
                let state = PROCESS_POWER_THROTTLING_STATE {
                    Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                    ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                    StateMask: if enable_eco {
                        PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                    } else {
                        0
                    },
                };
                if unsafe {
                    SetProcessInformation(
                        h.0,
                        ProcessPowerThrottling,
                        &state as *const _ as *const c_void,
                        size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                    )
                } != 0
                {
                    outcome.applied.push(format!("efficiency_mode={enable_eco}"));
                } else {
                    outcome.errors.push(format!("SetProcessInformation(PowerThrottling) failed for PID {pid}"));
                }
            } else {
                outcome.errors.push(format!("OpenProcess failed for PID {pid}"));
            }
        }

        outcome
    }

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut c_void,
        h_instance: *mut c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_custom_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *const c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    pub fn pick_open_file(title: &str) -> Option<String> {
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_EXPLORER: u32 = 0x0008_0000;

        let filter: Vec<u16> = "Rule Files (*.json;*.ini;*.csv)\0*.json;*.ini;*.csv\0JSON Files (*.json)\0*.json\0Process Lasso (*.ini)\0*.ini\0CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let mut title_w: Vec<u16> = title.encode_utf16().collect();
        title_w.push(0);
        let mut file_buf = vec![0u16; 4096];

        let mut ofn: OpenFileNameW = unsafe { zeroed() };
        ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
        ofn.lpstr_filter = filter.as_ptr();
        ofn.n_filter_index = 1;
        ofn.lpstr_file = file_buf.as_mut_ptr();
        ofn.n_max_file = file_buf.len() as u32;
        ofn.lpstr_title = title_w.as_ptr();
        ofn.flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok == 0 {
            return None;
        }
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        let path = String::from_utf16_lossy(&file_buf[..end]);
        (!path.is_empty()).then_some(path)
    }

    pub fn relaunch_elevated(args: &str) -> Result<()> {
        const SW_SHOWNORMAL: i32 = 1;
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let exe = std::env::current_exe()?.to_string_lossy().into_owned();
        let to_w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
        let verb = to_w("runas");
        let file = to_w(&exe);
        let params = to_w(args);
        let rc = unsafe {
            ShellExecuteW(
                0,
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc <= 32 {
            bail!("Elevation was cancelled or refused (code {rc})");
        }
        Ok(())
    }

    pub fn process_exe_path(pid: u32) -> Option<String> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
        unsafe { CloseHandle(h) };
        if ok != 0 && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }

    pub fn query_process_command_line(pid: u32) -> Option<String> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut needed: u32 = 0;
        unsafe {
            let _ = NtQueryInformationProcess(
                h,
                PROCESS_COMMAND_LINE_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        let mut out = None;
        if needed > 0 && needed <= 128 * 1024 {
            let words = (needed as usize).div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let st = unsafe {
                NtQueryInformationProcess(
                    h,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * size_of::<u64>()) as u32,
                    &mut needed,
                )
            };
            if st == 0 {
                let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
                let buf_start = buf.as_ptr() as usize;
                let buf_end = buf_start + (needed as usize).min(buf.len() * size_of::<u64>());
                let ptr_addr = us.buffer as usize;
                let byte_len = us.length as usize;
                if !us.buffer.is_null()
                    && byte_len > 0
                    && byte_len % 2 == 0
                    && ptr_addr % std::mem::align_of::<u16>() == 0
                    && ptr_addr >= buf_start
                    && ptr_addr.saturating_add(byte_len) <= buf_end
                {
                    let slice = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
                    out = Some(String::from_utf16_lossy(slice));
                }
            }
        }
        unsafe { CloseHandle(h) };
        out
    }

    pub fn active_processor_group_count() -> u16 {
        unsafe extern "system" {
            fn GetActiveProcessorGroupCount() -> u16;
        }
        unsafe { GetActiveProcessorGroupCount() }.max(1)
    }

    /// Processor Group Extender (>64-thread CPUs): distributes a process's threads
    /// across active Windows processor groups using `SetThreadGroupAffinity`.
    /// Safely returns `Ok(0)` on single-group (<=64T) systems.
    pub fn apply_group_extender(pid: u32, expected_creation_100ns: u64) -> Result<u32> {
        let groups = active_processor_group_count();
        if groups <= 1 {
            return Ok(0);
        }
        #[repr(C)]
        struct GroupAffinity {
            mask: usize,
            group: u16,
            reserved: [u16; 3],
        }
        unsafe extern "system" {
            fn GetActiveProcessorCount(group_number: u16) -> u32;
            fn SetThreadGroupAffinity(
                h_thread: HANDLE,
                group_affinity: *const GroupAffinity,
                prev: *mut GroupAffinity,
            ) -> i32;
        }
        // Verify process identity first so PID reuse never touches the wrong process.
        let _proc = open_verified_process(pid, expected_creation_100ns, PROCESS_QUERY_LIMITED_INFORMATION)?;

        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            bail!("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed");
        }
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut moved = 0u32;
        let mut idx = 0u16;
        if unsafe { Thread32First(snap, &mut te) } != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    let g = idx % groups;
                    idx = idx.wrapping_add(1);
                    let cnt = unsafe { GetActiveProcessorCount(g) }.clamp(1, usize::BITS);
                    let mask: usize = if cnt >= usize::BITS { usize::MAX } else { (1usize << cnt) - 1 };
                    let th = unsafe { OpenThread(THREAD_SET_INFORMATION, 0, te.th32ThreadID) };
                    if !th.is_null() {
                        let ga = GroupAffinity {
                            mask,
                            group: g,
                            reserved: [0; 3],
                        };
                        if unsafe { SetThreadGroupAffinity(th, &ga, std::ptr::null_mut()) } != 0 {
                            moved += 1;
                        }
                        unsafe { CloseHandle(th) };
                    }
                }
                te.dwSize = size_of::<THREADENTRY32>() as u32;
                if unsafe { Thread32Next(snap, &mut te) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        Ok(moved)
    }
    pub fn process_creation_time(pid: u32) -> Option<u64> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let oh = OwnedHandle(h);
        handle_creation_time_100ns(oh.0).ok()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::collections::HashMap;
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
    pub fn memory_status() -> MemoryStatus {
        MemoryStatus { load_pct: 0, total_mb: 0.0, avail_mb: 0.0 }
    }
    pub fn timer_resolution_ms() -> Option<TimerResInfo> { None }
    pub fn standby_memory_info() -> Option<StandbyInfo> { None }
    pub fn detect_session_state(_fg_norm_name: Option<&str>) -> SessionState { SessionState::Active }
    pub fn list_processes(_include_meta: bool) -> Vec<ProcessEntry> { Vec::new() }
    pub fn foreground_pid() -> Option<u32> { None }
    pub fn show_own_window(_title: &str) -> bool { false }
    pub fn show_window_by_pid(_pid: u32, _title: &str) -> bool { false }
    pub fn post_close_own_window(_title: &str) -> bool { false }
    pub fn post_close_window_by_pid(_pid: u32, _title: &str) -> bool { false }
    pub fn idle_duration_secs() -> u64 { 0 }
    pub fn set_keep_awake(_system: bool, _display: bool) -> bool { false }
    pub fn get_process_priority(_pid: u32) -> Option<PriorityClass> { None }
    pub fn get_process_io_priority(_pid: u32) -> Option<IoPriority> { None }
    pub fn get_process_page_priority(_pid: u32) -> Option<u32> { None }
    pub fn get_process_priority_boost_disabled(_pid: u32) -> Option<bool> { None }
    pub fn verify_pid_identity(_pid: u32, _expected_creation_100ns: u64) -> bool { false }
    pub fn set_process_priority(_pid: u32, _priority: PriorityClass) -> Result<()> { bail!("not_windows") }
    pub fn set_process_affinity(_pid: u32, _mask: u64) -> Result<()> { bail!("not_windows") }
    pub fn set_process_eco_mode(_pid: u32, _enable_eco: bool) -> Result<()> { bail!("not_windows") }
    pub fn set_process_io_priority(_pid: u32, _io: IoPriority) -> Result<()> { bail!("not_windows") }
    pub fn set_process_page_priority(_pid: u32, _pg: u32) -> Result<()> { bail!("not_windows") }
    pub fn set_process_priority_boost_disabled(_pid: u32, _d: bool) -> Result<()> { bail!("not_windows") }
    pub fn set_process_memory_priority(_pid: u32, _mem: MemoryPriority) -> Result<()> { bail!("not_windows") }
    pub fn trim_working_set(_pid: u32) -> Result<f64> { bail!("not_windows") }
    pub fn set_process_cpu_set_ids(_pid: u32, _ids: &[u32]) -> Result<u32> { bail!("not_windows") }
    pub fn set_process_ignore_timer_res(_pid: u32, _k: bool) -> Result<()> { bail!("not_windows") }
    pub fn set_app_gpu_preference(_exe: &str, _p: GpuPreference) -> Result<()> { bail!("not_windows") }
    pub fn open_file_location(_exe: &str) -> Result<()> { bail!("not_windows") }
    pub fn terminate_process_verified(_pid: u32, _expected_creation_100ns: u64) -> Result<()> { bail!("not_windows") }
    pub fn terminate_process_tree(_pid: u32, _expected_creation_100ns: u64, _procs: &[ProcessEntry]) -> Result<usize> { bail!("not_windows") }
    pub fn restart_process(_pid: u32, _expected_creation_100ns: u64, _exe: &str) -> Result<()> { bail!("not_windows") }
    pub fn is_elevated() -> bool { false }
    pub fn run_memory_clean(_action: MemoryCleanAction) -> Result<f64> { bail!("not_windows") }
    pub fn query_per_core_perf() -> Vec<CorePerfRaw> { Vec::new() }
    pub fn prune_job_handles(_live: &std::collections::HashSet<(u32, u64)>) {}
    pub fn pick_open_file(_title: &str) -> Option<String> { None }
    pub fn relaunch_elevated(_args: &str) -> Result<()> { bail!("not_windows") }
    pub fn process_exe_path(_pid: u32) -> Option<String> { None }
    pub fn query_process_command_line(_pid: u32) -> Option<String> { None }
    pub fn active_processor_group_count() -> u16 { 1 }
    pub fn apply_group_extender(_pid: u32, _ct: u64) -> Result<u32> { Ok(0) }
    pub fn process_creation_time(_pid: u32) -> Option<u64> { None }
    pub fn query_exe_path(_pid: u32) -> Option<String> { None }
    pub fn cached_topology() -> CpuTopology {
        CpuTopology::detect()
    }
    pub fn snapshot_threads_by_pid() -> Option<HashMap<u32, Vec<u32>>> { Some(HashMap::new()) }
    pub fn apply_rule_to_process_ctx(
        proc_entry: &ProcessEntry,
        rule: &Rule,
        dry_run: bool,
        _topo: &CpuTopology,
        _thread_map: Option<&HashMap<u32, Vec<u32>>>,
    ) -> ApplyOutcome {
        apply_rule_to_process(proc_entry, rule, dry_run)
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

pub use imp::{
    active_processor_group_count, apply_group_extender,
    apply_rule_to_process_ctx, cached_topology, detect_session_state, foreground_pid,
    get_process_io_priority, get_process_page_priority, get_process_priority,
    get_process_priority_boost_disabled, idle_duration_secs, is_elevated, list_processes, memory_status,
    open_file_location, pick_open_file, post_close_own_window, post_close_window_by_pid, process_creation_time, process_exe_path,
    prune_job_handles, query_exe_path, query_per_core_perf, query_process_command_line,
    relaunch_elevated, restart_process, run_memory_clean, set_app_gpu_preference, set_keep_awake,
    set_process_affinity, set_process_cpu_set_ids, set_process_eco_mode,
    set_process_ignore_timer_res, set_process_io_priority, set_process_memory_priority,
    set_process_page_priority, set_process_priority, set_process_priority_boost_disabled,
    show_own_window, show_window_by_pid, snapshot_threads_by_pid, standby_memory_info, system_stats,
    terminate_process_tree, terminate_process_verified, timer_resolution_ms, trim_working_set,
    verify_pid_identity,
};
#[cfg(windows)]
pub(crate) use imp::{
    RegCreateKeyExW, handle_creation_time_100ns, is_process_critical_handle,
    nt_query_system_information,
};
