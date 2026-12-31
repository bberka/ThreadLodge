use crate::config::{GpuPriority, IoPriority, MemoryPriority, PriorityClass, Rule, normalize_proc_name};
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
    pub working_set_mb: f64,
    pub private_mb: f64,
    pub creation_time_100ns: u64,
    pub kernel_user_time_100ns: u64,
    pub cpu_pct: f64,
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
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, RECT,
    };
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
    const SYSTEM_PROCESS_INFORMATION: i32 = 5;
    const SYSTEM_MEMORY_LIST_INFORMATION: i32 = 80;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const ES_CONTINUOUS: u32 = 0x80000000;
    const ES_SYSTEM_REQUIRED: u32 = 0x00000001;
    const ES_DISPLAY_REQUIRED: u32 = 0x00000002;
    const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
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

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSetInformationProcess(
            process_handle: HANDLE,
            process_information_class: i32,
            process_information: *const c_void,
            process_information_length: u32,
        ) -> i32;
        fn NtQuerySystemInformation(
            system_information_class: i32,
            system_information: *mut c_void,
            system_information_length: u32,
            return_length: *mut u32,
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
        fn GetWindowTextLengthW(hwnd: HANDLE) -> i32;
        fn GetWindowTextW(hwnd: HANDLE, string: *mut u16, max_count: i32) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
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
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> HANDLE;
        fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
        fn SetInformationJobObject(
            h_job: HANDLE,
            job_object_info_class: i32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: u32,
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

    fn query_exe_path(pid: u32) -> Option<String> {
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

    /// Shows, restores, and focuses this process's main window by exact title even if hidden.
    pub fn show_own_window(title: &str) -> bool {
        let pid = unsafe { GetCurrentProcessId() };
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

    pub fn set_process_gpu_priority(pid: u32, prio: GpuPriority) -> Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        let st = unsafe { D3DKMTSetProcessSchedulingPriorityClass(handle.0, prio.to_d3dkmt()) };
        if st != 0 {
            bail!("D3DKMTSetProcessSchedulingPriorityClass failed (0x{st:08x})");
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

    /// Sets CPU Sets for BOTH future threads (`SetProcessDefaultCpuSets`) and all existing threads (`SetThreadSelectedCpuSets`).
    pub fn set_process_cpu_set_ids(pid: u32, ids: &[u32]) -> Result<u32> {
        let raw = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if ids.is_empty() {
            if unsafe { SetProcessDefaultCpuSets(handle.0, std::ptr::null(), 0) } == 0 {
                bail!("Failed to clear CPU Sets for PID {pid}");
            }
        } else if unsafe { SetProcessDefaultCpuSets(handle.0, ids.as_ptr(), ids.len() as u32) } == 0 {
            bail!("SetProcessDefaultCpuSets failed for PID {pid}");
        }

        // Also apply to already-running threads.
        let mut updated = 0u32;
        let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap_raw != INVALID_HANDLE_VALUE && !snap_raw.is_null() {
            let snap = OwnedHandle(snap_raw);
            let mut te: THREADENTRY32 = unsafe { zeroed() };
            te.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut ok = unsafe { Thread32First(snap.0, &mut te) };
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    let th_raw = unsafe { OpenThread(THREAD_SET_LIMITED_INFORMATION, 0, te.th32ThreadID) };
                    if !th_raw.is_null() {
                        let th = OwnedHandle(th_raw);
                        let res = if ids.is_empty() {
                            unsafe { SetThreadSelectedCpuSets(th.0, std::ptr::null(), 0) }
                        } else {
                            unsafe { SetThreadSelectedCpuSets(th.0, ids.as_ptr(), ids.len() as u32) }
                        };
                        if res != 0 {
                            updated += 1;
                        }
                    }
                }
                ok = unsafe { Thread32Next(snap.0, &mut te) };
            }
        }
        Ok(updated)
    }

    pub fn set_process_cpu_sets(pid: u32, logical_indices: &[u32]) -> Result<u32> {
        let topo = CpuTopology::detect();
        if logical_indices.is_empty() {
            return set_process_cpu_set_ids(pid, &[]);
        }
        let ids: Vec<u32> = topo
            .sets
            .iter()
            .filter(|s| logical_indices.contains(&s.logical_index))
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            bail!("No matching CPU Set IDs for indices {logical_indices:?}");
        }
        set_process_cpu_set_ids(pid, &ids)
    }

    /// Spreads threads round-robin across `allowed_logical` instead of piling all threads onto one core.
    pub fn set_process_ideal_processors_spread(pid: u32, allowed_logical: &[u32]) -> Result<u32> {
        if allowed_logical.is_empty() {
            return Ok(0);
        }
        let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap_raw == INVALID_HANDLE_VALUE || snap_raw.is_null() {
            bail!("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed");
        }
        let snap = OwnedHandle(snap_raw);
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut updated = 0u32;
        let mut idx = 0usize;
        let mut ok = unsafe { Thread32First(snap.0, &mut te) };
        while ok != 0 {
            if te.th32OwnerProcessID == pid {
                let th_raw = unsafe { OpenThread(THREAD_SET_INFORMATION, 0, te.th32ThreadID) };
                if !th_raw.is_null() {
                    let th = OwnedHandle(th_raw);
                    let cpu = allowed_logical[idx % allowed_logical.len()];
                    idx += 1;
                    if unsafe { SetThreadIdealProcessor(th.0, cpu) } != u32::MAX {
                        updated += 1;
                    }
                }
            }
            ok = unsafe { Thread32Next(snap.0, &mut te) };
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

        let proc_raw = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_raw.is_null() {
            bail!("OpenProcess(JOB) failed for PID {pid}");
        }
        let proc_handle = OwnedHandle(proc_raw);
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

    pub fn terminate_process(pid: u32) -> Result<()> {
        let self_pid = unsafe { GetCurrentProcessId() };
        if pid <= 4 || pid == self_pid {
            bail!("Refusing to terminate protected PID {pid}");
        }
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if raw.is_null() {
            bail!("OpenProcess(TERMINATE) failed for PID {pid}");
        }
        let handle = OwnedHandle(raw);
        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            bail!("TerminateProcess failed for PID {pid}");
        }
        Ok(())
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
                break;
            }
            if st == STATUS_INFO_LENGTH_MISMATCH {
                buf_size = ret_len.saturating_add(128 * 1024).max(buf_size * 2);
                buf.resize(buf_size as usize, 0);
            } else {
                return Vec::new();
            }
        }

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
        // 144: WorkingSetSize (usize bytes)
        // 200: PrivatePageCount (usize bytes)
        const MIN_ENTRY: usize = 208;
        let read_u16 = |o: usize| u16::from_le_bytes(buf[o..o + 2].try_into().unwrap());
        let read_u32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let read_u64 = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());

        let mut out = Vec::with_capacity(512);
        let mut offset = 0usize;
        while offset + MIN_ENTRY <= buf.len() {
            let next_off = read_u32(offset) as usize;
            let threads = read_u32(offset + 4);
            let creation_time = read_u64(offset + 32);
            let user_time = read_u64(offset + 40);
            let kernel_time = read_u64(offset + 48);
            let img_len_bytes = read_u16(offset + 56) as usize;
            let img_ptr = read_u64(offset + 64) as *const u16;
            let pid = read_u64(offset + 80) as u32;
            let parent_pid = read_u64(offset + 88) as u32;
            let ws_bytes = read_u64(offset + 144) as f64;
            let priv_bytes = read_u64(offset + 200) as f64;

            let name = if pid == 0 {
                "[System Process]".into()
            } else if !img_ptr.is_null() && img_len_bytes >= 2 {
                let u16_len = (img_len_bytes / 2).min(260);
                let slice = unsafe { std::slice::from_raw_parts(img_ptr, u16_len) };
                String::from_utf16_lossy(slice)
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
                working_set_mb: ((ws_bytes / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                private_mb: ((priv_bytes / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                creation_time_100ns: creation_time,
                kernel_user_time_100ns: kernel_time.saturating_add(user_time),
                cpu_pct: 0.0,
            });

            if next_off == 0 {
                break;
            }
            offset = offset.saturating_add(next_off);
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

        let topo = (rule.cpu_preset.is_some() || rule.ideal_processor.is_some())
            .then(CpuTopology::detect);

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
            if let Some(eff) = rule.efficiency_mode {
                outcome.applied.push(format!("efficiency_mode={eff} (dry-run)"));
            }
            return outcome;
        }

        if rule.disallowed.unwrap_or(false) {
            match terminate_process(proc_entry.pid) {
                Ok(()) => outcome.applied.push("terminated (disallowed)".into()),
                Err(e) => outcome.errors.push(e.to_string()),
            }
            return outcome;
        }

        if let Some(p) = rule.priority {
            match set_process_priority(proc_entry.pid, p) {
                Ok(()) => outcome.applied.push(format!("priority={p:?}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(preset) = rule.cpu_preset
            && let Some(ref t) = topo
        {
            let (ids, _logical, _mask) = t.resolve_preset(preset);
            match set_process_cpu_set_ids(proc_entry.pid, &ids) {
                Ok(n) => outcome.applied.push(format!("cpu_preset={} ({n} threads)", preset.label())),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(mask) = rule.affinity_mask {
            match set_process_affinity(proc_entry.pid, mask) {
                Ok(()) => outcome.applied.push(format!("affinity=0x{mask:x}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(ref sets) = rule.cpu_sets {
            match set_process_cpu_sets(proc_entry.pid, sets) {
                Ok(n) => outcome.applied.push(format!("cpu_sets={sets:?} ({n} threads)")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(cap) = rule.cpu_cap_pct {
            match apply_job_cpu_cap(proc_entry.pid, proc_entry.creation_time_100ns, cap) {
                Ok(()) => outcome.applied.push(format!("cpu_cap={cap}%")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(ideal) = rule.ideal_processor {
            let mut allowed: Vec<u32> = if let Some(ref s) = rule.cpu_sets {
                s.clone()
            } else if let Some(preset) = rule.cpu_preset
                && let Some(ref t) = topo
            {
                t.resolve_preset(preset).1
            } else if let Some(ref t) = topo {
                t.sets.iter().map(|s| s.logical_index).collect()
            } else {
                vec![ideal]
            };
            if let Some(pos) = allowed.iter().position(|&c| c == ideal) {
                allowed.rotate_left(pos);
            }
            match set_process_ideal_processors_spread(proc_entry.pid, &allowed) {
                Ok(n) => outcome.applied.push(format!("ideal_spread ({n} threads)")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(io) = rule.io_priority {
            match set_process_io_priority(proc_entry.pid, io) {
                Ok(()) => outcome.applied.push(format!("io_priority={io:?}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(mem) = rule.memory_priority {
            match set_process_memory_priority(proc_entry.pid, mem) {
                Ok(()) => outcome.applied.push(format!("memory_priority={mem:?}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(pg) = rule.page_priority {
            match set_process_page_priority(proc_entry.pid, pg) {
                Ok(()) => outcome.applied.push(format!("page_priority={pg}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(gpu) = rule.gpu_priority {
            match set_process_gpu_priority(proc_entry.pid, gpu) {
                Ok(()) => outcome.applied.push(format!("gpu_priority={gpu:?}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

        if let Some(enable_eco) = rule.efficiency_mode {
            match set_process_eco_mode(proc_entry.pid, enable_eco) {
                Ok(()) => outcome.applied.push(format!("efficiency_mode={enable_eco}")),
                Err(e) => outcome.errors.push(e.to_string()),
            }
        }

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
    pub fn memory_status() -> MemoryStatus {
        MemoryStatus { load_pct: 0, total_mb: 0.0, avail_mb: 0.0 }
    }
    pub fn timer_resolution_ms() -> Option<TimerResInfo> { None }
    pub fn standby_memory_info() -> Option<StandbyInfo> { None }
    pub fn detect_session_state(_fg_norm_name: Option<&str>) -> SessionState { SessionState::Active }
    pub fn list_processes(_include_meta: bool) -> Vec<ProcessEntry> { Vec::new() }
    pub fn foreground_pid() -> Option<u32> { None }
    pub fn show_own_window(_title: &str) -> bool { false }
    pub fn idle_duration_secs() -> u64 { 0 }
    pub fn set_keep_awake(_system: bool, _display: bool) -> bool { false }
    pub fn get_process_priority(_pid: u32) -> Option<PriorityClass> { None }
    pub fn set_process_priority(_pid: u32, _priority: PriorityClass) -> Result<()> { bail!("not_windows") }
    pub fn set_process_affinity(_pid: u32, _mask: u64) -> Result<()> { bail!("not_windows") }
    pub fn set_process_eco_mode(_pid: u32, _enable_eco: bool) -> Result<()> { bail!("not_windows") }
    pub fn set_process_io_priority(_pid: u32, _io: IoPriority) -> Result<()> { bail!("not_windows") }
    pub fn set_process_page_priority(_pid: u32, _pg: u32) -> Result<()> { bail!("not_windows") }
    pub fn set_process_priority_boost_disabled(_pid: u32, _d: bool) -> Result<()> { bail!("not_windows") }
    pub fn set_process_memory_priority(_pid: u32, _mem: MemoryPriority) -> Result<()> { bail!("not_windows") }
    pub fn trim_working_set(_pid: u32) -> Result<f64> { bail!("not_windows") }
    pub fn set_process_cpu_set_ids(_pid: u32, _ids: &[u32]) -> Result<u32> { bail!("not_windows") }
    pub fn prune_job_handles(_live: &std::collections::HashSet<(u32, u64)>) {}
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
    apply_rule_to_process, detect_session_state, foreground_pid, get_process_priority,
    idle_duration_secs, list_processes, memory_status, prune_job_handles, set_keep_awake,
    set_process_affinity, set_process_cpu_set_ids,
    set_process_eco_mode, set_process_io_priority, set_process_memory_priority,
    set_process_page_priority, set_process_priority, set_process_priority_boost_disabled,
    show_own_window, standby_memory_info, system_stats, timer_resolution_ms, trim_working_set,
};
