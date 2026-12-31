use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default)]
pub struct GpuProcStats {
    pub gpu_pct: f64,
    pub dedicated_mb: f64,
    pub shared_mb: f64,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::mem::{align_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const ERROR_SUCCESS: u32 = 0;
    const PDH_MORE_DATA: u32 = 0x800007D2;
    const PDH_FMT_DOUBLE: u32 = 0x00000200;
    const PDH_FMT_LARGE: u32 = 0x00000400;

    #[repr(C)]
    #[derive(Clone, Copy)]
    union PdhFmtValueUnion {
        long_value: i32,
        double_value: f64,
        large_value: i64,
        ansi_string_value: *const i8,
        wide_string_value: *const u16,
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

    #[link(name = "pdh")]
    unsafe extern "system" {
        fn PdhOpenQueryW(
            sz_data_source: *const u16,
            dw_user_data: usize,
            ph_query: *mut isize,
        ) -> u32;
        fn PdhCloseQuery(h_query: isize) -> u32;
        fn PdhAddEnglishCounterW(
            h_query: isize,
            sz_full_counter_path: *const u16,
            dw_user_data: usize,
            ph_counter: *mut isize,
        ) -> u32;
        fn PdhCollectQueryData(h_query: isize) -> u32;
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

    fn parse_pid(instance_name: &str) -> Option<u32> {
        let rest = instance_name.strip_prefix("pid_")?;
        let end = rest.find('_').unwrap_or(rest.len());
        rest[..end].parse::<u32>().ok()
    }

    /// Parses `(pid, adapter_engine_key)` from PDH GPU Engine instance names like:
    /// `pid_1234_luid_0x00000000_0x00012345_phys_0_eng_0_engtype_3D`
    fn parse_engine_key(instance_name: &str) -> Option<(u32, String)> {
        let pid = parse_pid(instance_name)?;
        let luid = instance_name
            .find("_luid_")
            .map(|i| {
                let s = &instance_name[i + 6..];
                let end = s.find("_eng_").unwrap_or(s.len());
                &s[..end]
            })
            .unwrap_or("default");
        let engtype = instance_name
            .find("_engtype_")
            .map(|i| &instance_name[i + 9..])
            .unwrap_or("other");
        Some((pid, format!("{luid}|{engtype}")))
    }

    /// Reads a NUL-terminated UTF-16 string only if `ptr` lies within `[buf_start, buf_end)`.
    unsafe fn read_utf16_cstr_bounded(ptr: *const u16, buf_start: usize, buf_end: usize) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end || (addr & 1) != 0 {
            return String::new();
        }
        let max_units = ((buf_end - addr) / 2).min(512);
        let mut len = 0usize;
        unsafe {
            while len < max_units && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16_lossy(slice)
        }
    }

    pub struct GpuMonitor {
        query: isize,
        ctr_eng_util: isize,
        ctr_ded_mem: isize,
        ctr_shr_mem: isize,
        primed: bool,
    }

    impl Drop for GpuMonitor {
        fn drop(&mut self) {
            if self.query != 0 {
                unsafe { PdhCloseQuery(self.query) };
            }
        }
    }

    impl Default for GpuMonitor {
        fn default() -> Self {
            Self::new()
        }
    }

    impl GpuMonitor {
        pub fn new() -> Self {
            let mut query: isize = 0;
            let mut ctr_eng_util: isize = 0;
            let mut ctr_ded_mem: isize = 0;
            let mut ctr_shr_mem: isize = 0;
            let ok = unsafe { PdhOpenQueryW(null(), 0, &mut query) } == ERROR_SUCCESS;
            if ok && query != 0 {
                let p_eng = wide(r"\GPU Engine(*)\Utilization Percentage");
                let p_ded = wide(r"\GPU Process Memory(*)\Dedicated Usage");
                let p_shr = wide(r"\GPU Process Memory(*)\Shared Usage");
                let _ = unsafe { PdhAddEnglishCounterW(query, p_eng.as_ptr(), 0, &mut ctr_eng_util) };
                let _ = unsafe { PdhAddEnglishCounterW(query, p_ded.as_ptr(), 0, &mut ctr_ded_mem) };
                let _ = unsafe { PdhAddEnglishCounterW(query, p_shr.as_ptr(), 0, &mut ctr_shr_mem) };
                let _ = unsafe { PdhCollectQueryData(query) };
            }
            Self {
                query,
                ctr_eng_util,
                ctr_ded_mem,
                ctr_shr_mem,
                primed: true,
            }
        }

        fn read_array<F>(&self, counter: isize, fmt: u32, mut f: F)
        where
            F: FnMut(&str, &PdhFmtCounterValue),
        {
            if counter == 0 {
                return;
            }
            const {
                assert!(align_of::<PdhFmtCounterValueItemW>() <= align_of::<u64>());
            }
            let mut buf_size: u32 = 0;
            let mut item_count: u32 = 0;
            let st = unsafe {
                PdhGetFormattedCounterArrayW(counter, fmt, &mut buf_size, &mut item_count, null_mut())
            };
            if st != PDH_MORE_DATA || buf_size == 0 || buf_size > 16 * 1024 * 1024 {
                return;
            }
            // Allocate 8-byte aligned storage matching PdhFmtCounterValueItemW alignment.
            let words = (buf_size as usize).div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let byte_cap = buf.len() * size_of::<u64>();
            buf_size = byte_cap.min(u32::MAX as usize) as u32;
            let st2 = unsafe {
                PdhGetFormattedCounterArrayW(
                    counter,
                    fmt,
                    &mut buf_size,
                    &mut item_count,
                    buf.as_mut_ptr() as *mut c_void,
                )
            };
            if st2 != ERROR_SUCCESS {
                return;
            }
            let used_bytes = (buf_size as usize).min(byte_cap);
            let max_items = used_bytes / size_of::<PdhFmtCounterValueItemW>();
            let count = (item_count as usize).min(max_items);
            if count == 0 {
                return;
            }
            let buf_start = buf.as_ptr() as usize;
            let buf_end = buf_start + used_bytes;
            let items = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const PdhFmtCounterValueItemW, count)
            };
            for item in items {
                // PDH_CSTATUS_VALID_DATA (0) or PDH_CSTATUS_NEW_DATA (1)
                if item.fmt_value.c_status <= 1 {
                    let name = unsafe { read_utf16_cstr_bounded(item.sz_name, buf_start, buf_end) };
                    if !name.is_empty() {
                        f(&name, &item.fmt_value);
                    }
                }
            }
        }

        /// Samples per-process GPU engine utilization % (max across engines per adapter, matching
        /// Task Manager) and dedicated/shared VRAM via PDH (unelevated).
        pub fn sample(&mut self) -> HashMap<u32, GpuProcStats> {
            let mut out: HashMap<u32, GpuProcStats> = HashMap::new();
            if self.query == 0 {
                return out;
            }
            if unsafe { PdhCollectQueryData(self.query) } != ERROR_SUCCESS {
                return out;
            }
            if !self.primed {
                self.primed = true;
                return out;
            }
            let mut eng_sums: HashMap<(u32, String), f64> = HashMap::new();
            self.read_array(self.ctr_eng_util, PDH_FMT_DOUBLE, |name, v| {
                let pct = unsafe { v.value.double_value };
                if pct.is_finite() && pct > 0.0
                    && let Some(key) = parse_engine_key(name)
                {
                    *eng_sums.entry(key).or_insert(0.0) += pct;
                }
            });
            for ((pid, _eng), sum_pct) in eng_sums {
                let clamped = sum_pct.min(100.0);
                let e = out.entry(pid).or_default();
                if clamped > e.gpu_pct {
                    e.gpu_pct = clamped;
                }
            }
            self.read_array(self.ctr_ded_mem, PDH_FMT_LARGE, |name, v| {
                let bytes = unsafe { v.value.large_value };
                if bytes > 0
                    && let Some(pid) = parse_pid(name)
                {
                    let e = out.entry(pid).or_default();
                    e.dedicated_mb += bytes as f64 / (1024.0 * 1024.0);
                }
            });
            self.read_array(self.ctr_shr_mem, PDH_FMT_LARGE, |name, v| {
                let bytes = unsafe { v.value.large_value };
                if bytes > 0
                    && let Some(pid) = parse_pid(name)
                {
                    let e = out.entry(pid).or_default();
                    e.shared_mb += bytes as f64 / (1024.0 * 1024.0);
                }
            });
            for stats in out.values_mut() {
                stats.gpu_pct = (stats.gpu_pct * 10.0).round() / 10.0;
                stats.dedicated_mb = (stats.dedicated_mb * 10.0).round() / 10.0;
                stats.shared_mb = (stats.shared_mb * 10.0).round() / 10.0;
            }
            out
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    #[derive(Default)]
    pub struct GpuMonitor;
    impl GpuMonitor {
        pub fn new() -> Self {
            Self
        }
        pub fn sample(&mut self) -> HashMap<u32, GpuProcStats> {
            HashMap::new()
        }
    }
}

pub use imp::GpuMonitor;
