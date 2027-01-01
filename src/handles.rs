//! Zero-WMI open file/handle finder (`Ctrl+F`) via `NtQuerySystemInformation`.
//! Guards against named-pipe hangs by running handle inspection on a bounded
//! worker thread and validates PID creation time + criticality before closing.

use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct HandleMatch {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub process_name: String,
    pub handle_value: u64,
    pub object_path: String,
    pub display_path: String,
    pub access_mask: u32,
}

pub fn find_handles(
    query: &str,
    pid_names: &HashMap<u32, String>,
    max_results: usize,
) -> Result<Vec<HandleMatch>> {
    imp::find_handles(query, pid_names, max_results)
}

pub fn close_remote_handle(
    pid: u32,
    expected_creation_100ns: u64,
    handle_value: u64,
    expected_object_path: Option<&str>,
) -> Result<()> {
    imp::close_remote_handle(pid, expected_creation_100ns, handle_value, expected_object_path)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{
        handle_creation_time_100ns, is_process_critical_handle, nt_query_system_information,
    };
    use anyhow::bail;
    use std::ffi::c_void;
    use std::mem::{align_of, size_of};
    use std::ptr::null_mut;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const OBJECT_NAME_INFORMATION: u32 = 1;
    const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
    const DUPLICATE_CLOSE_SOURCE: u32 = 0x0001;
    const FILE_TYPE_DISK: u32 = 0x0001;

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemHandleTableEntryInfoEx {
        object: *mut c_void,
        unique_process_id: usize,
        handle_value: usize,
        granted_access: u32,
        creator_back_trace_index: u16,
        object_type_index: u16,
        handle_attributes: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct SystemHandleInformationExHeader {
        number_of_handles: usize,
        reserved: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<SystemHandleTableEntryInfoEx>() == 40);
        assert!(size_of::<SystemHandleInformationExHeader>() == 16);
    };

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryObject(
            handle: HANDLE,
            info_class: u32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DuplicateHandle(
            src_proc: HANDLE,
            src_handle: HANDLE,
            dst_proc: HANDLE,
            dst_handle: *mut HANDLE,
            desired_access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
        fn GetFileType(file: HANDLE) -> u32;
        fn GetFinalPathNameByHandleW(
            file: HANDLE,
            path: *mut u16,
            path_len: u32,
            flags: u32,
        ) -> u32;
    }

    /// Validates that a `UnicodeString` returned inside `buf` points strictly within bounds.
    fn decode_unicode_string_in_buf(buf: &[u64]) -> Option<String> {
        if buf.len() * 8 < size_of::<UnicodeString>() {
            return None;
        }
        let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
        let byte_len = us.length as usize;
        if us.buffer.is_null() || byte_len == 0 || byte_len % 2 != 0 {
            return None;
        }
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let addr = us.buffer as usize;
        if addr % align_of::<u16>() != 0 || addr < start || addr.saturating_add(byte_len) > end {
            return None;
        }
        let units = (byte_len / 2).min(512);
        let slice = unsafe { std::slice::from_raw_parts(us.buffer, units) };
        Some(String::from_utf16_lossy(slice))
    }

    fn query_disk_handle_name(dup: HANDLE) -> Option<(String, String)> {
        if unsafe { GetFileType(dup) } != FILE_TYPE_DISK {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let n = unsafe { GetFinalPathNameByHandleW(dup, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if n > 0 && (n as usize) < buf.len() {
            let full = String::from_utf16_lossy(&buf[..n as usize]);
            let disp = full.strip_prefix(r"\\?\").unwrap_or(&full).to_string();
            return Some((full, disp));
        }
        let mut raw = vec![0u64; 256];
        let mut ret = 0u32;
        let st = unsafe {
            NtQueryObject(
                dup,
                OBJECT_NAME_INFORMATION,
                raw.as_mut_ptr() as *mut c_void,
                (raw.len() * 8) as u32,
                &mut ret,
            )
        };
        if st >= 0
            && let Some(s) = decode_unicode_string_in_buf(&raw)
        {
            return Some((s.clone(), s));
        }
        None
    }

    /// Runs `query_disk_handle_name` on a dedicated worker with a hard timeout so
    /// a hanging named-pipe handle never freezes the scanner forever.
    /// Owns each duplicated handle inside the worker thread so timed-out queries never leak handles,
    /// and bounds outstanding stalled workers to prevent unbounded thread growth.
    struct TimedNameQuerier {
        req_tx: mpsc::Sender<usize>,
        resp_rx: mpsc::Receiver<Option<(String, String)>>,
    }

    static ACTIVE_STALLED_WORKERS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    const MAX_STALLED_WORKERS: usize = 8;

    impl TimedNameQuerier {
        fn new() -> Option<Self> {
            if ACTIVE_STALLED_WORKERS.load(std::sync::atomic::Ordering::Acquire)
                >= MAX_STALLED_WORKERS
            {
                return None;
            }
            let (req_tx, req_rx) = mpsc::channel::<usize>();
            let (resp_tx, resp_rx) = mpsc::channel::<Option<(String, String)>>();
            std::thread::Builder::new()
                .name("tl-handle-query".into())
                .spawn(move || {
                    while let Ok(hv) = req_rx.recv() {
                        let dup = OwnedHandle(hv as HANDLE);
                        let res = query_disk_handle_name(dup.0);
                        drop(dup); // Always close handle even after caller timeout!
                        if resp_tx.send(res).is_err() {
                            ACTIVE_STALLED_WORKERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            return;
                        }
                    }
                })
                .ok()?;
            Some(Self { req_tx, resp_rx })
        }

        /// Transfers ownership of `dup` to the worker thread (always closed by worker).
        /// Returns `Ok(res)` if worker responded in time, `Err(())` if it hung (caller may replace worker).
        fn query(&self, dup: HANDLE, timeout: Duration) -> Result<Option<(String, String)>, ()> {
            if self.req_tx.send(dup as usize).is_err() {
                unsafe { CloseHandle(dup) };
                return Err(());
            }
            match self.resp_rx.recv_timeout(timeout) {
                Ok(v) => Ok(v),
                Err(_) => {
                    ACTIVE_STALLED_WORKERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    Err(())
                }
            }
        }
    }

    pub fn find_handles(
        query: &str,
        pid_names: &HashMap<u32, String>,
        max_results: usize,
    ) -> Result<Vec<HandleMatch>> {
        let needle = query.trim().to_ascii_lowercase();
        if needle.len() < 2 {
            bail!("Enter at least 2 characters to search open handles.");
        }

        let mut size: usize = 2 * 1024 * 1024;
        let mut buf: Vec<u64>;
        loop {
            buf = vec![0u64; size.div_ceil(8)];
            let mut ret: u32 = 0;
            let st = nt_query_system_information(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut ret,
            );
            if st == 0 {
                break;
            }
            if st == STATUS_INFO_LENGTH_MISMATCH && size < 128 * 1024 * 1024 {
                size = ((ret as usize).max(size * 2)).saturating_add(1024 * 1024);
                continue;
            }
            bail!("NtQuerySystemInformation(Handles) failed: 0x{:08x}", st as u32);
        }

        let header = unsafe { &*(buf.as_ptr() as *const SystemHandleInformationExHeader) };
        let header_sz = size_of::<SystemHandleInformationExHeader>();
        let entry_sz = size_of::<SystemHandleTableEntryInfoEx>();
        let total_bytes = buf.len() * 8;
        let max_entries = total_bytes.saturating_sub(header_sz) / entry_sz;
        let count = header.number_of_handles.min(max_entries);
        let entries_ptr = unsafe {
            (buf.as_ptr() as *const u8).add(header_sz) as *const SystemHandleTableEntryInfoEx
        };

        let self_pid = std::process::id() as usize;
        let self_proc = unsafe { GetCurrentProcess() };
        let mut proc_handles: HashMap<usize, (Option<OwnedHandle>, u64)> = HashMap::new();
        let mut out = Vec::new();
        let cap = max_results.clamp(1, 300);
        let started = Instant::now();
        let budget = Duration::from_secs(6);
        let mut querier = TimedNameQuerier::new();

        for i in 0..count {
            if out.len() >= cap || started.elapsed() >= budget {
                break;
            }
            let e = unsafe { entries_ptr.add(i).read_unaligned() };
            let pid = e.unique_process_id;
            if pid <= 4 || pid == self_pid {
                continue;
            }
            // Skip common pipe wait access masks before duplicating.
            if matches!(e.granted_access, 0x0012_019F | 0x0012_0189 | 0x001A_019F) {
                continue;
            }
            let entry = proc_handles.entry(pid).or_insert_with(|| {
                let h = unsafe {
                    OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32)
                };
                if h.is_null() {
                    (None, 0)
                } else {
                    let oh = OwnedHandle(h);
                    let ct = handle_creation_time_100ns(oh.0).unwrap_or(0);
                    (Some(oh), ct)
                }
            });
            let (Some(src_proc), ct) = (&entry.0, entry.1) else {
                continue;
            };

            let mut dup: HANDLE = null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    src_proc.0,
                    e.handle_value as HANDLE,
                    self_proc,
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 || dup.is_null() {
                continue;
            }
            let found = if let Some(ref q) = querier {
                match q.query(dup, Duration::from_millis(50)) {
                    Ok(v) => v,
                    Err(()) => {
                        // Worker stalled on a blocking pipe/device; worker owns & closes `dup` when it wakes.
                        querier = TimedNameQuerier::new();
                        None
                    }
                }
            } else {
                unsafe { CloseHandle(dup) };
                break;
            };

            if let Some((full, disp)) = found
                && (disp.to_ascii_lowercase().contains(&needle)
                    || full.to_ascii_lowercase().contains(&needle))
            {
                let name = pid_names
                    .get(&(pid as u32))
                    .cloned()
                    .unwrap_or_else(|| format!("PID {pid}"));
                out.push(HandleMatch {
                    pid: pid as u32,
                    creation_time_100ns: ct,
                    process_name: name,
                    handle_value: e.handle_value as u64,
                    object_path: full,
                    display_path: disp,
                    access_mask: e.granted_access,
                });
            }
        }

        Ok(out)
    }

    pub fn close_remote_handle(
        pid: u32,
        expected_creation_100ns: u64,
        handle_value: u64,
        expected_object_path: Option<&str>,
    ) -> Result<()> {
        if pid <= 4 || pid == std::process::id() {
            bail!("Refusing to close handle in protected PID {pid}.");
        }
        let h = unsafe {
            OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        };
        if h.is_null() {
            bail!("OpenProcess(PROCESS_DUP_HANDLE, {pid}) failed — run as Administrator.");
        }
        let src_proc = OwnedHandle(h);
        // Criticality & PID-reuse guards (prevents BSOD or corrupting wrong process).
        if is_process_critical_handle(src_proc.0)? {
            bail!("Refusing to close handle inside critical Windows process (PID {pid}).");
        }
        let actual_ct = handle_creation_time_100ns(src_proc.0)?;
        if expected_creation_100ns == 0 || actual_ct != expected_creation_100ns {
            bail!("PID {pid} identity changed since scan (creation time mismatch). Rescan handles.");
        }
        // Revalidate the target handle's actual object path immediately before closing to guard against handle-value reuse.
        if let Some(expected_path) = expected_object_path {
            let mut probe: HANDLE = null_mut();
            let self_proc = unsafe { GetCurrentProcess() };
            let ok_probe = unsafe {
                DuplicateHandle(
                    src_proc.0,
                    handle_value as usize as HANDLE,
                    self_proc,
                    &mut probe,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok_probe == 0 || probe.is_null() {
                bail!("Handle 0x{handle_value:x} in PID {pid} is no longer accessible. Rescan handles.");
            }
            let current_name = TimedNameQuerier::new()
                .and_then(|q| q.query(probe, Duration::from_millis(200)).ok())
                .flatten();
            let matches = current_name
                .as_ref()
                .is_some_and(|(full, disp)| {
                    full.eq_ignore_ascii_case(expected_path)
                        || disp.eq_ignore_ascii_case(expected_path)
                });
            if !matches {
                bail!("Handle 0x{handle_value:x} in PID {pid} changed or could not be re-verified. Rescan handles.");
            }
        }
        let mut dummy: HANDLE = null_mut();
        let ok = unsafe {
            DuplicateHandle(
                src_proc.0,
                handle_value as usize as HANDLE,
                null_mut(),
                &mut dummy,
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            bail!("DuplicateHandle(DUPLICATE_CLOSE_SOURCE) failed (source handle state may be ambiguous — rescan): {err}");
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::decode_unicode_string_in_buf;
        use super::UnicodeString;

        #[test]
        fn rejects_out_of_bounds_unicode_string() {
            let mut raw = vec![0u64; 8];
            let us = raw.as_mut_ptr() as *mut UnicodeString;
            unsafe {
                (*us).length = 128; // exceeds buffer
                (*us).maximum_length = 128;
                (*us).buffer = (raw.as_ptr() as usize + 16) as *mut u16;
            }
            assert!(decode_unicode_string_in_buf(&raw).is_none());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::bail;
    pub fn find_handles(_: &str, _: &HashMap<u32, String>, _: usize) -> Result<Vec<HandleMatch>> {
        bail!("Only supported on Windows")
    }
    pub fn close_remote_handle(_: u32, _: u64, _: u64, _: Option<&str>) -> Result<()> {
        bail!("Only supported on Windows")
    }
}
