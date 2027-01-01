//! Hybrid ETW Process-Start Monitor (`Microsoft-Windows-Kernel-Process`).
//! Uses a real-time ETW trace session when elevated, and gracefully falls back
//! to polling when unelevated or unavailable. Zero WMI, zero drivers.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug, Clone, Default)]
pub struct EtwStatus {
    pub active: bool,
    pub events_received: u64,
    pub note: String,
}

pub struct EtwProcessMonitor {
    running: Arc<AtomicBool>,
    note: String,
    #[cfg(windows)]
    session_name: String,
    #[cfg(windows)]
    trace_handle: u64,
    #[cfg(windows)]
    worker: Option<std::thread::JoinHandle<()>>,
}

impl EtwProcessMonitor {
    pub fn start() -> Self {
        imp::start()
    }

    /// Returns true (and clears the flag) if at least one process start/stop
    /// event arrived since the last check.
    pub fn take_dirty(&self) -> bool {
        imp::take_dirty()
    }

    pub fn status(&self) -> EtwStatus {
        EtwStatus {
            active: self.running.load(Ordering::Acquire),
            events_received: imp::event_count(),
            note: self.note.clone(),
        }
    }

    pub fn stop(&mut self) {
        imp::stop(self);
    }
}

impl Drop for EtwProcessMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const SESSION_PREFIX: &str = "ThreadLodgeKernelProcETW";
    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
    const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
    const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
    const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
    const TRACE_LEVEL_INFORMATION: u8 = 4;
    const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

    static ETW_DIRTY: AtomicBool = AtomicBool::new(false);
    static ETW_EVENTS: AtomicU64 = AtomicU64::new(0);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
    const KERNEL_PROCESS_GUID: Guid = Guid {
        data1: 0x22FB2CD6,
        data2: 0x0E7B,
        data3: 0x422B,
        data4: [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
    };

    #[repr(C)]
    struct WnodeHeader {
        buffer_size: u32,
        provider_id: u32,
        historical_context: u64,
        time_stamp: i64,
        guid: Guid,
        client_context: u32,
        flags: u32,
    }

    #[repr(C)]
    struct EventTraceProperties {
        wnode: WnodeHeader,
        buffer_size: u32,
        minimum_buffers: u32,
        maximum_buffers: u32,
        maximum_file_size: u32,
        log_file_mode: u32,
        flush_timer: u32,
        enable_flags: u32,
        age_limit: i32,
        number_of_buffers: u32,
        free_buffers: u32,
        events_lost: u32,
        buffers_written: u32,
        log_buffers_lost: u32,
        real_time_buffers_lost: u32,
        logger_thread_id: isize,
        log_file_name_offset: u32,
        logger_name_offset: u32,
    }

    #[repr(C)]
    struct EventDescriptor {
        id: u16,
        version: u8,
        channel: u8,
        level: u8,
        opcode: u8,
        task: u16,
        keyword: u64,
    }

    #[repr(C)]
    struct EventHeader {
        size: u16,
        header_type: u16,
        flags: u16,
        event_property: u16,
        thread_id: u32,
        process_id: u32,
        time_stamp: i64,
        provider_id: Guid,
        event_descriptor: EventDescriptor,
        union_time: u64,
        activity_id: Guid,
    }

    #[repr(C)]
    struct EventRecord {
        event_header: EventHeader,
        buffer_context: u32, // ETW_BUFFER_CONTEXT (4 bytes)
        extended_data_count: u16,
        user_data_length: u16,
        extended_data: *mut std::ffi::c_void,
        user_data: *mut std::ffi::c_void,
        user_context: *mut std::ffi::c_void,
    }

    #[repr(C)]
    struct EventTraceHeader {
        size: u16,
        field_type_flags: u16,
        version: u32,
        thread_id: u32,
        process_id: u32,
        time_stamp: i64,
        guid: Guid,
        union_time: u64,
    }

    #[repr(C)]
    struct EventTrace {
        header: EventTraceHeader,
        instance_id: u32,
        parent_instance_id: u32,
        parent_guid: Guid,
        mof_data: *mut std::ffi::c_void,
        mof_length: u32,
        buffer_context: u32,
    }

    #[repr(C, align(8))]
    struct TraceLogfileHeader {
        data: [u8; 280],
    }

    #[repr(C)]
    struct EventTraceLogfileW {
        log_file_name: *mut u16,
        logger_name: *mut u16,
        current_time: i64,
        buffers_read: u32,
        process_trace_mode: u32,
        current_event: EventTrace,
        logfile_header: TraceLogfileHeader,
        buffer_callback: Option<unsafe extern "system" fn(*mut EventTraceLogfileW) -> u32>,
        buffer_size: u32,
        filled: u32,
        events_lost: u32,
        event_record_callback: Option<unsafe extern "system" fn(*mut EventRecord)>,
        is_kernel_trace: u32,
        context: *mut std::ffi::c_void,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<EventTraceProperties>() == 120);
        assert!(size_of::<EventHeader>() == 80);
        assert!(size_of::<EventRecord>() == 112);
        assert!(size_of::<EventTraceLogfileW>() == 448);
    };

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn StartTraceW(
            session_handle: *mut u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
        ) -> u32;
        fn ControlTraceW(
            session_handle: u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
            control_code: u32,
        ) -> u32;
        fn EnableTraceEx2(
            trace_handle: u64,
            provider_id: *const Guid,
            control_code: u32,
            level: u8,
            match_any_keyword: u64,
            match_all_keyword: u64,
            timeout: u32,
            enable_parameters: *const std::ffi::c_void,
        ) -> u32;
        fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
        fn ProcessTrace(
            handle_array: *const u64,
            handle_count: u32,
            start_time: *const i64,
            end_time: *const i64,
        ) -> u32;
        fn CloseTrace(trace_handle: u64) -> u32;
    }

    unsafe extern "system" fn on_event(rec: *mut EventRecord) {
        if rec.is_null() {
            return;
        }
        let id = unsafe { (*rec).event_header.event_descriptor.id };
        // Microsoft-Windows-Kernel-Process: 1 = ProcessStart, 2 = ProcessStop
        if id == 1 || id == 2 {
            ETW_EVENTS.fetch_add(1, Ordering::Relaxed);
            ETW_DIRTY.store(true, Ordering::Release);
        }
    }

    pub fn take_dirty() -> bool {
        ETW_DIRTY.swap(false, Ordering::AcqRel)
    }

    pub fn event_count() -> u64 {
        ETW_EVENTS.load(Ordering::Relaxed)
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn build_props(session_wide: &[u16]) -> Vec<u64> {
        let name_bytes = session_wide.len() * 2;
        let header_bytes = size_of::<EventTraceProperties>();
        let total_bytes = header_bytes + name_bytes + 64;
        let words = total_bytes.div_ceil(8);
        let mut buf = vec![0u64; words];
        unsafe {
            let props = buf.as_mut_ptr() as *mut EventTraceProperties;
            (*props).wnode.buffer_size = (words * 8) as u32;
            (*props).wnode.client_context = 1; // QPC
            (*props).wnode.flags = WNODE_FLAG_TRACED_GUID;
            (*props).buffer_size = 16; // 16 KB
            (*props).minimum_buffers = 2;
            (*props).maximum_buffers = 8;
            (*props).log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).flush_timer = 1;
            (*props).logger_name_offset = header_bytes as u32;
            let dst = (buf.as_mut_ptr() as *mut u8).add(header_bytes) as *mut u16;
            std::ptr::copy_nonoverlapping(session_wide.as_ptr(), dst, session_wide.len());
        }
        buf
    }

    fn stop_session(session_handle: u64, name_w: &[u16]) {
        let mut stop_buf = build_props(name_w);
        unsafe {
            let _ = ControlTraceW(
                session_handle,
                name_w.as_ptr(),
                stop_buf.as_mut_ptr() as *mut EventTraceProperties,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    pub fn start() -> EtwProcessMonitor {
        let running = Arc::new(AtomicBool::new(false));
        let session_name = format!("{SESSION_PREFIX}-{}", std::process::id());
        if !crate::win::is_elevated() {
            return EtwProcessMonitor {
                running,
                note: "Polling mode (run as Admin to enable ETW kernel events)".into(),
                session_name,
                trace_handle: INVALID_PROCESSTRACE_HANDLE,
                worker: None,
            };
        }

        let name_w = wide(&session_name);
        let mut prop_buf = build_props(&name_w);
        let mut session_handle: u64 = 0;

        let mut rc = unsafe {
            StartTraceW(
                &mut session_handle,
                name_w.as_ptr(),
                prop_buf.as_mut_ptr() as *mut EventTraceProperties,
            )
        };
        if rc == ERROR_ALREADY_EXISTS {
            stop_session(0, &name_w);
            prop_buf = build_props(&name_w);
            rc = unsafe {
                StartTraceW(
                    &mut session_handle,
                    name_w.as_ptr(),
                    prop_buf.as_mut_ptr() as *mut EventTraceProperties,
                )
            };
        }

        if rc != 0 {
            let note = if rc == ERROR_ACCESS_DENIED {
                "Polling mode (ETW access denied)".into()
            } else {
                format!("Polling mode (StartTraceW error {rc})")
            };
            return EtwProcessMonitor {
                running,
                note,
                session_name,
                trace_handle: INVALID_PROCESSTRACE_HANDLE,
                worker: None,
            };
        }

        let en_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_PROCESS_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                WINEVENT_KEYWORD_PROCESS,
                0,
                0,
                null(),
            )
        };
        if en_rc != 0 {
            stop_session(session_handle, &name_w);
            return EtwProcessMonitor {
                running,
                note: format!("Polling mode (EnableTraceEx2 error {en_rc})"),
                session_name,
                trace_handle: INVALID_PROCESSTRACE_HANDLE,
                worker: None,
            };
        }

        let mut logger_w = wide(&session_name);
        let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
        logfile.logger_name = logger_w.as_mut_ptr();
        logfile.process_trace_mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.event_record_callback = Some(on_event);
        logfile.context = null_mut();

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle == INVALID_PROCESSTRACE_HANDLE {
            stop_session(session_handle, &name_w);
            return EtwProcessMonitor {
                running,
                note: "Polling mode (OpenTraceW failed)".into(),
                session_name,
                trace_handle: INVALID_PROCESSTRACE_HANDLE,
                worker: None,
            };
        }

        let running_bg = Arc::clone(&running);
        let handle_copy = trace_handle;
        match std::thread::Builder::new()
            .name("threadlodge-etw".into())
            .spawn(move || {
                let handles = [handle_copy];
                let _ = unsafe { ProcessTrace(handles.as_ptr(), 1, null(), null()) };
                running_bg.store(false, Ordering::Release);
            }) {
            Ok(worker) => {
                running.store(true, Ordering::Release);
                EtwProcessMonitor {
                    running,
                    note: "ETW Kernel-Process active".into(),
                    session_name,
                    trace_handle,
                    worker: Some(worker),
                }
            }
            Err(e) => {
                stop_session(session_handle, &name_w);
                unsafe {
                    let _ = CloseTrace(trace_handle);
                }
                EtwProcessMonitor {
                    running,
                    note: format!("Polling mode (ETW thread spawn failed: {e})"),
                    session_name,
                    trace_handle: INVALID_PROCESSTRACE_HANDLE,
                    worker: None,
                }
            }
        }
    }

    pub fn stop(m: &mut EtwProcessMonitor) {
        if m.trace_handle != INVALID_PROCESSTRACE_HANDLE {
            let name_w = wide(&m.session_name);
            stop_session(0, &name_w);
            unsafe {
                let _ = CloseTrace(m.trace_handle);
            }
            m.trace_handle = INVALID_PROCESSTRACE_HANDLE;
        }
        m.running.store(false, Ordering::Release);
        if let Some(w) = m.worker.take() {
            let _ = w.join();
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn take_dirty() -> bool {
        false
    }
    pub fn event_count() -> u64 {
        0
    }
    pub fn start() -> EtwProcessMonitor {
        EtwProcessMonitor {
            running: Arc::new(AtomicBool::new(false)),
            note: "ETW unavailable on this platform".into(),
        }
    }
    pub fn stop(_: &mut EtwProcessMonitor) {}
}
