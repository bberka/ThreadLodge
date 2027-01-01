//! Single-instance enforcement and per-user named-pipe IPC.
//! Allows second launches and CLI commands (`threadlodge toggle`, `trigger`, `status`,
//! `tray`, `reload`, etc.) to communicate directly with the running ThreadLodge GUI/guard.

use crate::config::{AppAction, TrayBgStyle, TrayColorMode, TrayIconMode, TrayMetric};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Action {
        action: AppAction,
    },
    SetTray {
        mode: Option<TrayIconMode>,
        metric: Option<TrayMetric>,
        color_mode: Option<TrayColorMode>,
        custom_color: Option<String>,
        bg_style: Option<TrayBgStyle>,
    },
    SetGuard {
        enabled: bool,
    },
    SetGameMode {
        active: bool,
    },
    ReloadConfig,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatusPayload {
    pub version: String,
    pub pid: u32,
    pub guard_enabled: bool,
    pub probalance_enabled: bool,
    pub game_mode_active: bool,
    pub keep_awake: bool,
    pub hotkeys_enabled: bool,
    pub cpu_pct: f32,
    pub ram_pct: u32,
    pub restrained_count: usize,
    pub rules_count: usize,
    pub tray_mode: TrayIconMode,
    pub tray_metric: TrayMetric,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<LiveStatusPayload>,
}

impl IpcResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            status: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            status: None,
        }
    }

    pub fn with_status(status: LiveStatusPayload) -> Self {
        Self {
            ok: true,
            message: "ok".into(),
            status: Some(status),
        }
    }
}

pub struct IncomingIpc {
    pub req: IpcRequest,
    pub reply: std::sync::mpsc::SyncSender<IpcResponse>,
}

/// Unique scope key derived from the current process token SID (on Windows) plus optional
/// `THREADLODGE_HOME` override so isolated test environments never collide with a live instance.
fn scope_key() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    let identity = imp::current_user_scope_id();
    identity.to_ascii_lowercase().hash(&mut h);
    if let Ok(custom) = std::env::var("THREADLODGE_HOME")
        && !custom.trim().is_empty()
    {
        custom.to_ascii_lowercase().hash(&mut h);
    }
    format!("{:016x}", h.finish())
}

pub fn pipe_name() -> String {
    format!(r"\\.\pipe\ThreadLodge.IPC.{}", scope_key())
}

pub fn mutex_name() -> String {
    format!(r"Local\ThreadLodge.SingleInstance.{}", scope_key())
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const MAX_MSG_BYTES: usize = 64 * 1024;
    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const SecurityAttributes,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> HANDLE;
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *const SecurityAttributes,
        ) -> HANDLE;
        fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: HANDLE,
        ) -> HANDLE;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
        fn ReadFile(
            h_file: HANDLE,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: HANDLE,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: HANDLE) -> i32;
        fn PeekNamedPipe(
            h_named_pipe: HANDLE,
            lp_buffer: *mut u8,
            n_buffer_size: u32,
            lp_bytes_read: *mut u32,
            lp_total_bytes_avail: *mut u32,
            lp_bytes_left_this_message: *mut u32,
        ) -> i32;
        fn GetLastError() -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn OpenProcessToken(
            process_handle: HANDLE,
            desired_access: u32,
            token_handle: *mut HANDLE,
        ) -> i32;
        fn GetCurrentProcess() -> HANDLE;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetTokenInformation(
            token_handle: HANDLE,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct PipeSd(*mut c_void);
    impl Drop for PipeSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    pub fn current_user_scope_id() -> String {
        current_user_sid_string().unwrap_or_else(|| {
            std::env::var("USERNAME").unwrap_or_else(|_| "default".into())
        })
    }

    fn current_user_sid_string() -> Option<String> {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: i32 = 1;
        let mut token: HANDLE = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed) };
        if needed == 0 {
            unsafe { CloseHandle(token) };
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 || buf.len() < std::mem::size_of::<*mut c_void>() {
            return None;
        }
        let sid_ptr = unsafe { *(buf.as_ptr() as *const *mut c_void) };
        let mut str_sid: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(sid_ptr, &mut str_sid) } == 0 || str_sid.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *str_sid.add(len) } != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(str_sid, len) });
        unsafe { LocalFree(str_sid as *mut c_void) };
        Some(sid)
    }

    /// Build a restrictive DACL allowing only the current user SID and SYSTEM.
    fn current_user_sddl() -> Option<String> {
        let sid = current_user_sid_string()?;
        Some(format!("D:(A;;GA;;;SY)(A;;GA;;;{sid})"))
    }

    fn build_pipe_sd() -> Option<PipeSd> {
        let sddl = current_user_sddl()?;
        let sddl_w = wide(&sddl);
        let mut sd: *mut c_void = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok != 0 && !sd.is_null() {
            Some(PipeSd(sd))
        } else {
            None
        }
    }

    pub struct SingleInstanceGuard {
        handle: HANDLE,
    }

    unsafe impl Send for SingleInstanceGuard {}

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { CloseHandle(self.handle) };
                self.handle = null_mut();
            }
        }
    }

    /// Returns `Some(guard)` if this process owns the single-instance mutex, or `None`
    /// if another instance is running or mutex creation failed (fail closed).
    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let name = wide(&mutex_name());
        let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if h.is_null() {
            return None;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            None
        } else {
            Some(SingleInstanceGuard { handle: h })
        }
    }

    pub struct IpcServer {
        stop: Arc<AtomicBool>,
        done_rx: mpsc::Receiver<()>,
        join: Option<JoinHandle<()>>,
        pub rx: Receiver<IncomingIpc>,
    }

    impl IpcServer {
        pub fn start(
            live_status: Arc<Mutex<LiveStatusPayload>>,
            quit_flag: Arc<AtomicBool>,
            wake: impl Fn() + Send + 'static,
        ) -> Self {
            let (tx, rx) = mpsc::channel::<IncomingIpc>();
            let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let pname = pipe_name();

            let join = thread::Builder::new()
                .name("tl-ipc".into())
                .spawn(move || {
                    struct SignalDone(mpsc::SyncSender<()>);
                    impl Drop for SignalDone {
                        fn drop(&mut self) {
                            let _ = self.0.try_send(());
                        }
                    }
                    let _done = SignalDone(done_tx);

                    // Fail closed: refuse to create a named pipe without an explicit user+SYSTEM DACL.
                    let Some(sd) = build_pipe_sd() else {
                        return;
                    };
                    let pname_w = wide(&pname);
                    while !stop_bg.load(Ordering::Acquire) {
                        let sa = SecurityAttributes {
                            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                            lp_security_descriptor: sd.0,
                            b_inherit_handle: 0,
                        };
                        let pipe = unsafe {
                            CreateNamedPipeW(
                                pname_w.as_ptr(),
                                PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                PIPE_UNLIMITED_INSTANCES,
                                16 * 1024,
                                16 * 1024,
                                1000,
                                &sa as *const _,
                            )
                        };
                        if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
                            thread::sleep(Duration::from_millis(200));
                            continue;
                        }
                        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0
                            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                        if !connected {
                            unsafe { CloseHandle(pipe) };
                            continue;
                        }
                        if stop_bg.load(Ordering::Acquire) {
                            unsafe {
                                DisconnectNamedPipe(pipe);
                                CloseHandle(pipe);
                            }
                            break;
                        }

                        if let Some(line) = read_line_bounded(pipe, MAX_MSG_BYTES) {
                            let mut trigger_quit = false;
                            let resp = match serde_json::from_str::<IpcRequest>(&line) {
                                Ok(IpcRequest::Ping) => IpcResponse::ok("pong"),
                                Ok(IpcRequest::Status) => {
                                    // Answer immediately from shared live snapshot even while minimized/hidden.
                                    let snap = live_status
                                        .lock()
                                        .map(|g| g.clone())
                                        .unwrap_or_else(|e| e.into_inner().clone());
                                    IpcResponse::with_status(snap)
                                }
                                Ok(IpcRequest::Quit) => {
                                    trigger_quit = true;
                                    IpcResponse::ok("Quitting ThreadLodge")
                                }
                                Ok(req) => {
                                    let (rtx, rrx) = mpsc::sync_channel::<IpcResponse>(1);
                                    let req_for_fallback = req.clone();
                                    let is_show = matches!(
                                        req,
                                        IpcRequest::Action {
                                            action: AppAction::ShowWindow
                                        }
                                    );
                                    if is_show {
                                        let _ = crate::win::show_own_window("ThreadLodge");
                                    }
                                    if tx.send(IncomingIpc { req, reply: rtx }).is_ok() {
                                        wake();
                                        // Give the GUI/tray thread a short window to handle directly;
                                        // reply gracefully if it is busy or exiting.
                                        rrx.recv_timeout(Duration::from_millis(600)).unwrap_or_else(|_| {
                                            fallback_hidden_reply(&req_for_fallback, &live_status)
                                        })
                                    } else {
                                        IpcResponse::err("Instance shutting down")
                                    }
                                }
                                Err(e) => IpcResponse::err(format!("Invalid IPC request: {e}")),
                            };
                            if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                                bytes.push(b'\n');
                                write_all(pipe, &bytes);
                                // Avoid unbounded FlushFileBuffers on Quit so a client that stops reading cannot freeze shutdown.
                                if !trigger_quit {
                                    let _ = unsafe { FlushFileBuffers(pipe) };
                                }
                            }
                            if trigger_quit {
                                quit_flag.store(true, Ordering::Release);
                                wake();
                                let _ = crate::win::show_own_window("ThreadLodge");
                                let _ = crate::win::post_close_own_window("ThreadLodge");
                                unsafe {
                                    DisconnectNamedPipe(pipe);
                                    CloseHandle(pipe);
                                }
                                break;
                            }
                        }

                        unsafe {
                            DisconnectNamedPipe(pipe);
                            CloseHandle(pipe);
                        }
                    }
                })
                .ok();

            Self { stop, done_rx, join, rx }
        }
    }

    fn fallback_hidden_reply(
        req: &IpcRequest,
        live_status: &Arc<Mutex<LiveStatusPayload>>,
    ) -> IpcResponse {
        let mut st = live_status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone());
        let resp = match req {
            IpcRequest::Ping => IpcResponse::ok("pong"),
            IpcRequest::Status => IpcResponse::with_status(st),
            IpcRequest::Quit => {
                let _ = crate::win::post_close_own_window("ThreadLodge");
                IpcResponse::ok("Quitting ThreadLodge")
            }
            IpcRequest::ReloadConfig => IpcResponse::ok("Queued reload (window hidden)"),
            IpcRequest::SetGuard { enabled } => {
                st.guard_enabled = *enabled;
                if let Ok(mut g) = live_status.lock() {
                    *g = st;
                }
                IpcResponse::ok(format!(
                    "Auto-Apply {} (queued while hidden)",
                    if *enabled { "enabled" } else { "paused" }
                ))
            }
            IpcRequest::SetGameMode { active } => {
                st.game_mode_active = *active;
                if let Ok(mut g) = live_status.lock() {
                    *g = st;
                }
                IpcResponse::ok(format!(
                    "Game Mode {} (queued while hidden)",
                    if *active { "ON" } else { "OFF" }
                ))
            }
            IpcRequest::SetTray { mode, metric, .. } => {
                if let Some(m) = mode {
                    st.tray_mode = *m;
                }
                if let Some(mt) = metric {
                    st.tray_metric = *mt;
                }
                if let Ok(mut g) = live_status.lock() {
                    *g = st;
                }
                IpcResponse::ok("Tray icon updated (queued while hidden)")
            }
            IpcRequest::Action { action } => match action {
                AppAction::ShowWindow => {
                    let _ = crate::win::show_own_window("ThreadLodge");
                    IpcResponse::ok("Window shown")
                }
                AppAction::CycleTrayMode => {
                    st.tray_mode = st.tray_mode.next();
                    let label = st.tray_mode.label();
                    if let Ok(mut g) = live_status.lock() {
                        *g = st;
                    }
                    IpcResponse::ok(format!("Tray mode: {label} (queued)"))
                }
                AppAction::CycleTrayMetric => {
                    st.tray_metric = st.tray_metric.next();
                    let label = st.tray_metric.label();
                    if let Ok(mut g) = live_status.lock() {
                        *g = st;
                    }
                    IpcResponse::ok(format!("Tray metric: {label} (queued)"))
                }
                other => IpcResponse::ok(format!("Queued '{}' (window hidden)", other.cli_name())),
            },
        };
        resp
    }

    impl Drop for IpcServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            // Best-effort wakeup of a blocked ConnectNamedPipe without stalling forever.
            let pname_w = wide(&pipe_name());
            let h = unsafe {
                CreateFileW(
                    pname_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                unsafe { CloseHandle(h) };
            }
            // Wait up to 1.5s for worker exit; never deadlock shutdown on a stalled client.
            if self.done_rx.recv_timeout(Duration::from_millis(1500)).is_ok() {
                if let Some(j) = self.join.take() {
                    let _ = j.join();
                }
            }
        }
    }

    fn read_line_bounded(pipe: HANDLE, max_bytes: usize) -> Option<String> {
        let mut out = Vec::with_capacity(256);
        let mut chunk = [0u8; 1024];
        let deadline = std::time::Instant::now() + Duration::from_millis(1500);
        loop {
            // Poll availability with PeekNamedPipe so a stalled client can never block forever.
            let mut avail = 0u32;
            let peek_ok = unsafe {
                PeekNamedPipe(pipe, null_mut(), 0, null_mut(), &mut avail, null_mut())
            };
            if peek_ok == 0 {
                break;
            }
            if avail == 0 {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            let to_read = (avail as usize).min(chunk.len()) as u32;
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    to_read,
                    &mut read,
                    null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                break;
            }
            let slice = &chunk[..read as usize];
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                out.extend_from_slice(&slice[..pos]);
                break;
            }
            out.extend_from_slice(slice);
            if out.len() > max_bytes {
                return None;
            }
        }
        if out.is_empty() {
            None
        } else {
            String::from_utf8(out).ok()
        }
    }

    fn write_all(pipe: HANDLE, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    pipe,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                return false;
            }
            bytes = &bytes[written as usize..];
        }
        true
    }

    pub fn send_request(req: &IpcRequest) -> Result<IpcResponse> {
        let pname_w = wide(&pipe_name());
        let mut pipe = INVALID_HANDLE_VALUE;
        for _ in 0..8 {
            pipe = unsafe {
                CreateFileW(
                    pname_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if pipe != INVALID_HANDLE_VALUE && !pipe.is_null() {
                break;
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                unsafe { WaitNamedPipeW(pname_w.as_ptr(), 500) };
                continue;
            }
            bail!("No running ThreadLodge instance found (error {err})");
        }
        if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
            bail!("Timed out connecting to running ThreadLodge instance");
        }
        let mut payload = serde_json::to_vec(req)?;
        payload.push(b'\n');
        let ok = write_all(pipe, &payload);
        let resp_line = if ok {
            read_line_bounded(pipe, MAX_MSG_BYTES)
        } else {
            None
        };
        unsafe { CloseHandle(pipe) };
        let Some(line) = resp_line else {
            bail!("Running ThreadLodge instance closed the IPC pipe without replying");
        };
        let resp: IpcResponse = serde_json::from_str(&line)?;
        Ok(resp)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    pub fn current_user_scope_id() -> String {
        std::env::var("USER").unwrap_or_else(|_| "default".into())
    }

    pub struct SingleInstanceGuard;
    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        Some(SingleInstanceGuard)
    }

    pub struct IpcServer {
        pub rx: Receiver<IncomingIpc>,
    }
    impl IpcServer {
        pub fn start(
            _live_status: Arc<Mutex<LiveStatusPayload>>,
            _quit_flag: Arc<AtomicBool>,
            _wake: impl Fn() + Send + 'static,
        ) -> Self {
            let (_tx, rx) = mpsc::channel();
            Self { rx }
        }
    }

    pub fn send_request(_req: &IpcRequest) -> Result<IpcResponse> {
        bail!("IPC is only supported on Windows")
    }
}

pub use imp::{IpcServer, SingleInstanceGuard, acquire_single_instance, send_request};

/// Best-effort notification to a running GUI instance after a CLI config edit.
pub fn notify_reload_if_running() {
    let _ = send_request(&IpcRequest::ReloadConfig);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_round_trip_serde() {
        let req = IpcRequest::Action {
            action: AppAction::ToggleGuard,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: IpcRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            parsed,
            IpcRequest::Action {
                action: AppAction::ToggleGuard
            }
        ));
    }
}
