//! Linux single-instance lock (`flock`) and Unix domain socket IPC server/client.
//! Socket lives at `$XDG_RUNTIME_DIR/threadlodge.sock` with mode `0600`.

use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
pub use threadlodge_core::ipc_protocol::{
    IncomingIpc, IpcRequest, IpcResponse, LiveStatusPayload,
};

#[cfg(target_os = "linux")]
pub fn runtime_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("THREADLODGE_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg);
    }
    std::env::temp_dir().join(format!("threadlodge-{}", std::env::var("USER").unwrap_or_default()))
}

#[cfg(target_os = "linux")]
pub fn socket_path() -> PathBuf {
    runtime_dir().join("threadlodge.sock")
}

#[cfg(target_os = "linux")]
pub fn lock_path() -> PathBuf {
    runtime_dir().join("threadlodge.lock")
}

pub struct SingleInstanceGuard {
    #[cfg(target_os = "linux")]
    _file: std::fs::File,
}

#[cfg(target_os = "linux")]
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    use std::os::unix::io::AsRawFd;
    let path = lock_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .truncate(false)
        .open(&path)
        .ok()?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return None;
    }
    Some(SingleInstanceGuard { _file: file })
}

#[cfg(not(target_os = "linux"))]
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard {})
}

pub fn send_request(req: &IpcRequest) -> Result<IpcResponse> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = req;
        bail!("Unix socket IPC is only available on Linux")
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let path = socket_path();
        let mut stream = UnixStream::connect(&path)?;
        stream.set_read_timeout(Some(Duration::from_millis(2000)))?;
        stream.set_write_timeout(Some(Duration::from_millis(2000)))?;
        let mut payload = serde_json::to_vec(req)?;
        payload.push(b'\n');
        stream.write_all(&payload)?;
        stream.flush()?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line)?;
        let resp: IpcResponse = serde_json::from_str(line.trim())?;
        Ok(resp)
    }
}

pub fn notify_reload_if_running() {
    let _ = send_request(&IpcRequest::ReloadConfig);
}

pub struct IpcServer {
    pub rx: Receiver<IncomingIpc>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = send_request(&IpcRequest::Ping);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = std::fs::remove_file(socket_path());
        }
    }
}

impl IpcServer {
    #[cfg(not(target_os = "linux"))]
    pub fn start(
        _live_status: std::sync::Arc<std::sync::Mutex<LiveStatusPayload>>,
        _quit_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        let (_tx, rx) = std::sync::mpsc::channel();
        Self {
            rx,
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            join: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn start(
        live_status: std::sync::Arc<std::sync::Mutex<LiveStatusPayload>>,
        quit_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::Ordering;
        use std::sync::mpsc;
        use std::time::Duration;

        let (tx, rx) = mpsc::channel::<IncomingIpc>();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);

        let join = std::thread::Builder::new()
            .name("tl-unix-ipc".into())
            .spawn(move || {
                let path = socket_path();
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::remove_file(&path);
                let Ok(listener) = UnixListener::bind(&path) else {
                    return;
                };
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                for incoming_stream in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming_stream else {
                        continue;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
                    let mut line = String::new();
                    let Ok(read_stream) = stream.try_clone() else {
                        continue;
                    };
                    if BufReader::new(read_stream).read_line(&mut line).is_err() || line.trim().is_empty() {
                        continue;
                    }
                    let mut trigger_quit = false;
                    let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
                        Ok(IpcRequest::Ping) => IpcResponse::ok("pong"),
                        Ok(IpcRequest::Status) => {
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
                            if tx.send(IncomingIpc { req, reply: rtx }).is_ok() {
                                rrx.recv_timeout(Duration::from_millis(600))
                                    .unwrap_or_else(|_| IpcResponse::ok("Queued"))
                            } else {
                                IpcResponse::err("Instance shutting down")
                            }
                        }
                        Err(e) => IpcResponse::err(format!("Invalid IPC request: {e}")),
                    };
                    if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                        bytes.push(b'\n');
                        let _ = stream.write_all(&bytes);
                        if !trigger_quit {
                            let _ = stream.flush();
                        }
                    }
                    if trigger_quit {
                        quit_flag.store(true, Ordering::Release);
                        break;
                    }
                }
            })
            .ok();

        Self { rx, stop, join }
    }
}
