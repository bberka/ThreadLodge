use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SensorSnapshot {
    // GPU (NVML — NVIDIA GPUs, zero WMI, no extra crates)
    pub gpu_available: bool,
    pub gpu_name: String,
    pub gpu_util_pct: f32,
    pub gpu_mem_ctrl_pct: f32,
    pub gpu_temp_c: Option<f32>,
    pub gpu_power_w: Option<f32>,
    pub gpu_power_limit_w: Option<f32>,
    pub gpu_clock_mhz: Option<u32>,
    pub gpu_mem_clock_mhz: Option<u32>,
    pub gpu_vram_used_mb: f32,
    pub gpu_vram_total_mb: f32,
    pub gpu_fan_pct: Option<u32>,
    pub gpu_pstate: Option<String>,

    // CPU Clocks & ACPI Thermal (PDH — zero WMI)
    pub cpu_base_ghz: Option<f32>,
    pub cpu_effective_ghz: Option<f32>,
    pub cpu_perf_pct: Option<f32>,
    pub acpi_temp_c: Option<f32>,

    // Battery & AC Power (powrprof / kernel32)
    pub on_ac: bool,
    pub battery_present: bool,
    pub battery_pct: Option<u8>,
    pub battery_charging: bool,
    pub battery_power_w: Option<f32>,

    // Extended System Counters (K32GetPerformanceInfo / GetTickCount64)
    pub uptime_secs: u64,
    pub commit_total_gb: f32,
    pub commit_limit_gb: f32,
    pub kernel_paged_mb: f32,
    pub kernel_nonpaged_mb: f32,
    pub handles: u32,
    pub threads: u32,
    pub processes: u32,

    // Paging / Disk Thrash Counters (PDH — zero WMI)
    pub pages_per_sec: Option<f32>,
    pub disk_time_pct: Option<f32>,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsStr, c_char, c_void};
    use std::mem::{align_of, size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const ERROR_SUCCESS: u32 = 0;
    const PDH_MORE_DATA: u32 = 0x800007D2;
    const PDH_FMT_DOUBLE: u32 = 0x00000200;
    const NVML_TEMPERATURE_GPU: u32 = 0;
    const NVML_CLOCK_GRAPHICS: u32 = 0;
    const NVML_CLOCK_MEM: u32 = 2;
    const SYSTEM_BATTERY_STATE: u32 = 5;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NvmlUtilization {
        gpu: u32,
        memory: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NvmlMemory {
        total: u64,
        free: u64,
        used: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemBatteryState {
        ac_on_line: u8,
        battery_present: u8,
        charging: u8,
        discharging: u8,
        spare1: [u8; 3],
        tag: u8,
        max_capacity: u32,
        remaining_capacity: u32,
        rate: i32,
        estimated_time: u32,
        default_alert1: u32,
        default_alert2: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PerformanceInformation {
        cb: u32,
        commit_total: usize,
        commit_limit: usize,
        commit_peak: usize,
        physical_total: usize,
        physical_available: usize,
        system_cache: usize,
        kernel_total: usize,
        kernel_paged: usize,
        kernel_nonpaged: usize,
        page_size: usize,
        handle_count: u32,
        process_count: u32,
        thread_count: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union PdhFmtValueUnion {
        double_value: f64,
        large_value: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PdhFmtCounterValue {
        c_status: u32,
        _pad: u32,
        value: PdhFmtValueUnion,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PdhFmtCounterValueItemW {
        sz_name: *const u16,
        fmt_value: PdhFmtCounterValue,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn GetTickCount64() -> u64;
        fn K32GetPerformanceInfo(p_info: *mut PerformanceInformation, cb: u32) -> i32;
    }

    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn CallNtPowerInformation(
            information_level: u32,
            input_buffer: *const c_void,
            input_buffer_length: u32,
            output_buffer: *mut c_void,
            output_buffer_length: u32,
        ) -> i32;
    }

    #[link(name = "pdh")]
    unsafe extern "system" {
        fn PdhOpenQueryW(sz_data_source: *const u16, dw_user_data: usize, ph_query: *mut isize) -> u32;
        fn PdhCloseQuery(h_query: isize) -> u32;
        fn PdhAddEnglishCounterW(
            h_query: isize,
            sz_full_counter_path: *const u16,
            dw_user_data: usize,
            ph_counter: *mut isize,
        ) -> u32;
        fn PdhCollectQueryData(h_query: isize) -> u32;
        fn PdhGetFormattedCounterValue(
            h_counter: isize,
            dw_format: u32,
            lpdw_type: *mut u32,
            p_value: *mut PdhFmtCounterValue,
        ) -> u32;
        fn PdhGetFormattedCounterArrayW(
            h_counter: isize,
            dw_format: u32,
            lpdw_buffer_size: *mut u32,
            lpdw_item_count: *mut u32,
            item_buffer: *mut c_void,
        ) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    type FnInit = unsafe extern "C" fn() -> i32;
    type FnShutdown = unsafe extern "C" fn() -> i32;
    type FnGetHandle = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
    type FnGetName = unsafe extern "C" fn(*mut c_void, *mut u8, u32) -> i32;
    type FnGetU32Arg = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
    type FnGetU32 = unsafe extern "C" fn(*mut c_void, *mut u32) -> i32;
    type FnGetUtil = unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> i32;
    type FnGetMem = unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> i32;

    struct NvmlClient {
        lib: *mut c_void,
        dev: *mut c_void,
        name: String,
        fn_shutdown: Option<FnShutdown>,
        fn_temp: Option<FnGetU32Arg>,
        fn_power: Option<FnGetU32>,
        fn_power_limit: Option<FnGetU32>,
        fn_clock: Option<FnGetU32Arg>,
        fn_util: Option<FnGetUtil>,
        fn_mem: Option<FnGetMem>,
        fn_fan: Option<FnGetU32>,
        fn_pstate: Option<FnGetU32>,
    }

    unsafe impl Send for NvmlClient {}

    impl Drop for NvmlClient {
        fn drop(&mut self) {
            if let Some(shutdown) = self.fn_shutdown {
                unsafe {
                    let _ = shutdown();
                }
            }
            if !self.lib.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.lib);
                }
            }
        }
    }

    unsafe fn sym<T: Copy>(lib: *mut c_void, name: &[u8]) -> Option<T> {
        let p = unsafe { GetProcAddress(lib, name.as_ptr() as *const c_char) };
        if p.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }
    }

    impl NvmlClient {
        fn try_open() -> Option<Self> {
            let dll = wide("nvml.dll");
            let lib = unsafe { LoadLibraryW(dll.as_ptr()) };
            if lib.is_null() {
                return None;
            }
            let fn_init: Option<FnInit> = unsafe { sym(lib, b"nvmlInit_v2\0") };
            let fn_shutdown: Option<FnShutdown> = unsafe { sym(lib, b"nvmlShutdown\0") };
            let fn_get_handle: Option<FnGetHandle> =
                unsafe { sym(lib, b"nvmlDeviceGetHandleByIndex_v2\0") };
            let (Some(init), Some(get_handle)) = (fn_init, fn_get_handle) else {
                unsafe { FreeLibrary(lib) };
                return None;
            };
            if unsafe { init() } != 0 {
                unsafe { FreeLibrary(lib) };
                return None;
            }
            let mut dev: *mut c_void = null_mut();
            if unsafe { get_handle(0, &mut dev) } != 0 || dev.is_null() {
                if let Some(sd) = fn_shutdown {
                    unsafe { let _ = sd(); }
                }
                unsafe { FreeLibrary(lib) };
                return None;
            }
            let fn_name: Option<FnGetName> = unsafe { sym(lib, b"nvmlDeviceGetName\0") };
            let mut name = String::from("NVIDIA GPU");
            if let Some(gn) = fn_name {
                let mut buf = [0u8; 96];
                if unsafe { gn(dev, buf.as_mut_ptr(), buf.len() as u32) } == 0 {
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
                    if !s.is_empty() {
                        name = s;
                    }
                }
            }
            Some(Self {
                lib,
                dev,
                name,
                fn_shutdown,
                fn_temp: unsafe { sym(lib, b"nvmlDeviceGetTemperature\0") },
                fn_power: unsafe { sym(lib, b"nvmlDeviceGetPowerUsage\0") },
                fn_power_limit: unsafe { sym(lib, b"nvmlDeviceGetPowerManagementLimit\0") },
                fn_clock: unsafe { sym(lib, b"nvmlDeviceGetClockInfo\0") },
                fn_util: unsafe { sym(lib, b"nvmlDeviceGetUtilizationRates\0") },
                fn_mem: unsafe { sym(lib, b"nvmlDeviceGetMemoryInfo\0") },
                fn_fan: unsafe { sym(lib, b"nvmlDeviceGetFanSpeed\0") },
                fn_pstate: unsafe { sym(lib, b"nvmlDeviceGetPerformanceState\0") },
            })
        }

        fn fill(&self, out: &mut SensorSnapshot) {
            out.gpu_available = true;
            out.gpu_name = self.name.clone();
            if let Some(f) = self.fn_util {
                let mut u = NvmlUtilization { gpu: 0, memory: 0 };
                if unsafe { f(self.dev, &mut u) } == 0 {
                    out.gpu_util_pct = u.gpu.min(100) as f32;
                    out.gpu_mem_ctrl_pct = u.memory.min(100) as f32;
                }
            }
            if let Some(f) = self.fn_temp {
                let mut t = 0u32;
                if unsafe { f(self.dev, NVML_TEMPERATURE_GPU, &mut t) } == 0 && t < 150 {
                    out.gpu_temp_c = Some(t as f32);
                }
            }
            if let Some(f) = self.fn_power {
                let mut mw = 0u32;
                if unsafe { f(self.dev, &mut mw) } == 0 && mw > 0 && mw < 2_000_000 {
                    out.gpu_power_w = Some((mw as f32 / 100.0).round() / 10.0);
                }
            }
            if let Some(f) = self.fn_power_limit {
                let mut mw = 0u32;
                if unsafe { f(self.dev, &mut mw) } == 0 && mw > 0 && mw < 2_000_000 {
                    out.gpu_power_limit_w = Some((mw as f32 / 100.0).round() / 10.0);
                }
            }
            if let Some(f) = self.fn_clock {
                let mut mhz = 0u32;
                if unsafe { f(self.dev, NVML_CLOCK_GRAPHICS, &mut mhz) } == 0 && mhz > 0 {
                    out.gpu_clock_mhz = Some(mhz);
                }
                let mut mmhz = 0u32;
                if unsafe { f(self.dev, NVML_CLOCK_MEM, &mut mmhz) } == 0 && mmhz > 0 {
                    out.gpu_mem_clock_mhz = Some(mmhz);
                }
            }
            if let Some(f) = self.fn_mem {
                let mut m = NvmlMemory { total: 0, free: 0, used: 0 };
                if unsafe { f(self.dev, &mut m) } == 0 && m.total > 0 {
                    out.gpu_vram_used_mb = (m.used as f64 / (1024.0 * 1024.0)) as f32;
                    out.gpu_vram_total_mb = (m.total as f64 / (1024.0 * 1024.0)) as f32;
                }
            }
            if let Some(f) = self.fn_fan {
                let mut pct = 0u32;
                if unsafe { f(self.dev, &mut pct) } == 0 && pct <= 100 {
                    out.gpu_fan_pct = Some(pct);
                }
            }
            if let Some(f) = self.fn_pstate {
                let mut ps = 0u32;
                if unsafe { f(self.dev, &mut ps) } == 0 && ps <= 15 {
                    out.gpu_pstate = Some(format!("P{ps}"));
                }
            }
        }
    }

    pub struct SensorMonitor {
        nvml: Option<NvmlClient>,
        pdh_query: isize,
        ctr_base_freq: isize,
        ctr_perf_pct: isize,
        ctr_actual_freq: isize,
        ctr_thermal: isize,
        ctr_pages_sec: isize,
        ctr_disk_pct: isize,
    }

    impl Drop for SensorMonitor {
        fn drop(&mut self) {
            if self.pdh_query != 0 {
                unsafe { PdhCloseQuery(self.pdh_query) };
            }
        }
    }

    impl Default for SensorMonitor {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SensorMonitor {
        pub fn new() -> Self {
            let nvml = NvmlClient::try_open();
            let mut pdh_query: isize = 0;
            let mut ctr_base_freq: isize = 0;
            let mut ctr_perf_pct: isize = 0;
            let mut ctr_actual_freq: isize = 0;
            let mut ctr_thermal: isize = 0;
            let mut ctr_pages_sec: isize = 0;
            let mut ctr_disk_pct: isize = 0;
            if unsafe { PdhOpenQueryW(null(), 0, &mut pdh_query) } == ERROR_SUCCESS && pdh_query != 0 {
                let p_base = wide(r"\Processor Information(_Total)\Processor Frequency");
                let p_perf = wide(r"\Processor Information(_Total)\% Processor Performance");
                let p_act = wide(r"\Processor Information(*)\Actual Frequency");
                let p_tz = wide(r"\Thermal Zone Information(*)\High Precision Temperature");
                let p_pg = wide(r"\Memory\Pages/sec");
                let p_dk = wide(r"\PhysicalDisk(_Total)\% Disk Time");
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_base.as_ptr(), 0, &mut ctr_base_freq) };
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_perf.as_ptr(), 0, &mut ctr_perf_pct) };
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_act.as_ptr(), 0, &mut ctr_actual_freq) };
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_tz.as_ptr(), 0, &mut ctr_thermal) };
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_pg.as_ptr(), 0, &mut ctr_pages_sec) };
                let _ = unsafe { PdhAddEnglishCounterW(pdh_query, p_dk.as_ptr(), 0, &mut ctr_disk_pct) };
                let _ = unsafe { PdhCollectQueryData(pdh_query) };
            }
            Self {
                nvml,
                pdh_query,
                ctr_base_freq,
                ctr_perf_pct,
                ctr_actual_freq,
                ctr_thermal,
                ctr_pages_sec,
                ctr_disk_pct,
            }
        }

        fn read_scalar(counter: isize) -> Option<f64> {
            if counter == 0 {
                return None;
            }
            let mut v = unsafe { zeroed::<PdhFmtCounterValue>() };
            let st = unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, null_mut(), &mut v) };
            if st == ERROR_SUCCESS && v.c_status <= 1 {
                let val = unsafe { v.value.double_value };
                if val.is_finite() {
                    return Some(val);
                }
            }
            None
        }

        fn read_array_max_or_avg(counter: isize, use_max: bool) -> Option<f64> {
            if counter == 0 {
                return None;
            }
            const {
                assert!(align_of::<PdhFmtCounterValueItemW>() <= align_of::<u64>());
            }
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let st = unsafe {
                PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut buf_size, &mut item_count, null_mut())
            };
            if st != PDH_MORE_DATA || buf_size == 0 || buf_size > 2 * 1024 * 1024 {
                return None;
            }
            let words = (buf_size as usize).div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let byte_cap = buf.len() * size_of::<u64>();
            buf_size = byte_cap.min(u32::MAX as usize) as u32;
            if unsafe {
                PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    buf.as_mut_ptr() as *mut c_void,
                )
            } != ERROR_SUCCESS
            {
                return None;
            }
            let used_bytes = (buf_size as usize).min(byte_cap);
            let count = (item_count as usize).min(used_bytes / size_of::<PdhFmtCounterValueItemW>());
            if count == 0 {
                return None;
            }
            let items = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const PdhFmtCounterValueItemW, count)
            };
            let mut best = 0.0f64;
            let mut sum = 0.0f64;
            let mut valid = 0usize;
            for it in items {
                if it.fmt_value.c_status <= 1 {
                    let val = unsafe { it.fmt_value.value.double_value };
                    if val.is_finite() && val > 0.0 {
                        if val > best {
                            best = val;
                        }
                        sum += val;
                        valid += 1;
                    }
                }
            }
            if valid == 0 {
                None
            } else if use_max {
                Some(best)
            } else {
                Some(sum / valid as f64)
            }
        }

        pub fn sample(&mut self) -> SensorSnapshot {
            let mut out = SensorSnapshot::default();
            if let Some(ref nvml) = self.nvml {
                nvml.fill(&mut out);
            }
            if self.pdh_query != 0 && unsafe { PdhCollectQueryData(self.pdh_query) } == ERROR_SUCCESS {
                if let Some(base_mhz) = Self::read_scalar(self.ctr_base_freq)
                    && base_mhz > 100.0
                {
                    out.cpu_base_ghz = Some((base_mhz / 10.0).round() as f32 / 100.0);
                }
                if let Some(perf) = Self::read_scalar(self.ctr_perf_pct)
                    && perf > 0.0
                    && perf < 500.0
                {
                    out.cpu_perf_pct = Some((perf * 10.0).round() as f32 / 10.0);
                    if let Some(base) = out.cpu_base_ghz {
                        out.cpu_effective_ghz = Some(((base * (perf as f32 / 100.0)) * 100.0).round() / 100.0);
                    }
                }
                if let Some(act_mhz) = Self::read_array_max_or_avg(self.ctr_actual_freq, false)
                    && act_mhz > 100.0
                {
                    out.cpu_effective_ghz = Some(((act_mhz / 1000.0) * 100.0).round() as f32 / 100.0);
                }
                // High Precision Temperature is in tenths of Kelvin.
                if let Some(dk) = Self::read_array_max_or_avg(self.ctr_thermal, true) {
                    let c = dk / 10.0 - 273.15;
                    if c > 0.0 && c < 130.0 {
                        out.acpi_temp_c = Some((c * 10.0).round() as f32 / 10.0);
                    }
                }
                if let Some(pg) = Self::read_scalar(self.ctr_pages_sec)
                    && pg >= 0.0
                {
                    out.pages_per_sec = Some(pg.round() as f32);
                }
                if let Some(dk) = Self::read_scalar(self.ctr_disk_pct)
                    && dk >= 0.0
                {
                    out.disk_time_pct = Some((dk * 10.0).round() as f32 / 10.0);
                }
            }

            // Battery & power draw (mW -> W)
            let mut bat = unsafe { zeroed::<SystemBatteryState>() };
            let st = unsafe {
                CallNtPowerInformation(
                    SYSTEM_BATTERY_STATE,
                    null(),
                    0,
                    &mut bat as *mut _ as *mut c_void,
                    size_of::<SystemBatteryState>() as u32,
                )
            };
            if st == 0 {
                out.on_ac = bat.ac_on_line != 0;
                out.battery_present = bat.battery_present != 0;
                out.battery_charging = bat.charging != 0;
                if out.battery_present && bat.max_capacity > 0 {
                    let pct = ((bat.remaining_capacity as f64 / bat.max_capacity as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u8;
                    out.battery_pct = Some(pct);
                }
                if bat.rate != i32::MIN && bat.rate != 0 {
                    let watts = (bat.rate as f64).abs() / 1000.0;
                    if watts < 500.0 {
                        out.battery_power_w = Some((watts * 10.0).round() as f32 / 10.0);
                    }
                }
            }

            // Uptime & PerformanceInfo
            out.uptime_secs = unsafe { GetTickCount64() } / 1000;
            let mut pi = unsafe { zeroed::<PerformanceInformation>() };
            pi.cb = size_of::<PerformanceInformation>() as u32;
            if unsafe { K32GetPerformanceInfo(&mut pi, pi.cb) } != 0 && pi.page_size > 0 {
                let ps = pi.page_size as f64;
                let gb = 1024.0 * 1024.0 * 1024.0;
                let mb = 1024.0 * 1024.0;
                out.commit_total_gb = ((pi.commit_total as f64 * ps / gb) * 10.0).round() as f32 / 10.0;
                out.commit_limit_gb = ((pi.commit_limit as f64 * ps / gb) * 10.0).round() as f32 / 10.0;
                out.kernel_paged_mb = ((pi.kernel_paged as f64 * ps / mb) * 10.0).round() as f32 / 10.0;
                out.kernel_nonpaged_mb = ((pi.kernel_nonpaged as f64 * ps / mb) * 10.0).round() as f32 / 10.0;
                out.handles = pi.handle_count;
                out.threads = pi.thread_count;
                out.processes = pi.process_count;
            }
            out
        }
    }

    pub fn sample_once() -> SensorSnapshot {
        let mut mon = SensorMonitor::new();
        std::thread::sleep(std::time::Duration::from_millis(120));
        mon.sample()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    #[derive(Default)]
    pub struct SensorMonitor;
    impl SensorMonitor {
        pub fn new() -> Self {
            Self
        }
        pub fn sample(&mut self) -> SensorSnapshot {
            SensorSnapshot::default()
        }
    }
    pub fn sample_once() -> SensorSnapshot {
        SensorSnapshot::default()
    }
}

pub use imp::{SensorMonitor, sample_once};
