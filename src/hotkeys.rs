use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyAction {
    ToggleWindow,
    ToggleGuard,
    ToggleGameMode,
}

#[derive(Debug, Clone, Default)]
pub struct HotkeyStartStatus {
    pub registered: Vec<&'static str>,
    pub failed: Vec<&'static str>,
}

impl HotkeyStartStatus {
    pub fn any_ok(&self) -> bool {
        !self.registered.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.registered.is_empty() {
            format!("Global hotkeys failed (in use): {}", self.failed.join(", "))
        } else if self.failed.is_empty() {
            format!(
                "Global hotkeys active: {}",
                self.registered.join(", ")
            )
        } else {
            format!(
                "Global hotkeys partial ({}/{} active; failed: {})",
                self.registered.len(),
                self.registered.len() + self.failed.len(),
                self.failed.join(", ")
            )
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const MOD_CONTROL: u32 = 0x0002;
    const MOD_SHIFT: u32 = 0x0004;
    const MOD_NOREPEAT: u32 = 0x4000;
    const WM_HOTKEY: u32 = 0x0312;
    const WM_QUIT: u32 = 0x0012;
    const PM_NOREMOVE: u32 = 0x0000;

    const HK_TOGGLE_WINDOW: i32 = 1;
    const HK_TOGGLE_GUARD: i32 = 2;
    const HK_TOGGLE_GAME: i32 = 3;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterHotKey(h_wnd: isize, id: i32, fs_modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(h_wnd: isize, id: i32) -> i32;
        fn PeekMessageW(
            lp_msg: *mut Msg,
            h_wnd: isize,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            h_wnd: isize,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    pub struct HotkeyManager {
        stop: Arc<AtomicBool>,
        alive: Arc<AtomicBool>,
        thread_id: Arc<AtomicU32>,
        join: Option<JoinHandle<()>>,
        pub status: HotkeyStartStatus,
        pub rx: Receiver<HotkeyAction>,
    }

    impl HotkeyManager {
        pub fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        /// Starts a tiny background message-loop thread listening for:
        /// - Ctrl+Shift+T: Show/Hide ThreadLodge
        /// - Ctrl+Shift+M: Toggle Guard
        /// - Ctrl+Shift+G: Toggle Game Mode
        pub fn start(wake: impl Fn() + Send + 'static) -> Self {
            let (tx, rx) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<(u32, HotkeyStartStatus)>(1);
            let stop = Arc::new(AtomicBool::new(false));
            let alive = Arc::new(AtomicBool::new(true));
            let thread_id = Arc::new(AtomicU32::new(0));
            let stop_bg = stop.clone();
            let alive_bg = alive.clone();
            let tid_bg = thread_id.clone();

            let join = thread::spawn(move || {
                // Force-create this thread's message queue before publishing tid.
                let mut init_msg = Msg::default();
                unsafe { PeekMessageW(&mut init_msg, 0, 0, 0, PM_NOREMOVE) };
                let tid = unsafe { GetCurrentThreadId() };
                tid_bg.store(tid, Ordering::SeqCst);

                let mods = MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT;
                let ok_t = unsafe { RegisterHotKey(0, HK_TOGGLE_WINDOW, mods, b'T' as u32) } != 0;
                let ok_m = unsafe { RegisterHotKey(0, HK_TOGGLE_GUARD, mods, b'M' as u32) } != 0;
                let ok_g = unsafe { RegisterHotKey(0, HK_TOGGLE_GAME, mods, b'G' as u32) } != 0;

                let mut status = HotkeyStartStatus::default();
                for (ok, label) in [
                    (ok_t, "Ctrl+Shift+T"),
                    (ok_m, "Ctrl+Shift+M"),
                    (ok_g, "Ctrl+Shift+G"),
                ] {
                    if ok {
                        status.registered.push(label);
                    } else {
                        status.failed.push(label);
                    }
                }
                let any_ok = status.any_ok();
                let _ = ready_tx.send((tid, status));

                if any_ok {
                    let mut msg = Msg::default();
                    while !stop_bg.load(Ordering::SeqCst) {
                        let ret = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
                        if ret <= 0 {
                            break;
                        }
                        if msg.message == WM_HOTKEY {
                            let act = match msg.w_param as i32 {
                                HK_TOGGLE_WINDOW => Some(HotkeyAction::ToggleWindow),
                                HK_TOGGLE_GUARD => Some(HotkeyAction::ToggleGuard),
                                HK_TOGGLE_GAME => Some(HotkeyAction::ToggleGameMode),
                                _ => None,
                            };
                            if let Some(a) = act {
                                if tx.send(a).is_err() {
                                    break;
                                }
                                wake();
                            }
                        }
                    }
                }

                if ok_t {
                    unsafe { UnregisterHotKey(0, HK_TOGGLE_WINDOW) };
                }
                if ok_m {
                    unsafe { UnregisterHotKey(0, HK_TOGGLE_GUARD) };
                }
                if ok_g {
                    unsafe { UnregisterHotKey(0, HK_TOGGLE_GAME) };
                }
                alive_bg.store(false, Ordering::SeqCst);
            });

            let status = match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok((_tid, s)) => s,
                Err(_) => HotkeyStartStatus {
                    registered: Vec::new(),
                    failed: vec!["Ctrl+Shift+T", "Ctrl+Shift+M", "Ctrl+Shift+G"],
                },
            };

            Self {
                stop,
                alive,
                thread_id,
                join: Some(join),
                status,
                rx,
            }
        }
    }

    impl Drop for HotkeyManager {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let tid = self.thread_id.load(Ordering::SeqCst);
            if tid != 0 && self.alive.load(Ordering::SeqCst) {
                for _ in 0..10 {
                    if !self.alive.load(Ordering::SeqCst) {
                        break;
                    }
                    if unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) } != 0 {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            if let Some(j) = self.join.take() {
                // Only join if the worker actually exited or accepted WM_QUIT.
                if !self.alive.load(Ordering::SeqCst) || tid != 0 {
                    let _ = j.join();
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::sync::mpsc;
    pub struct HotkeyManager {
        pub status: HotkeyStartStatus,
        pub rx: Receiver<HotkeyAction>,
    }
    impl HotkeyManager {
        pub fn is_alive(&self) -> bool {
            false
        }
        pub fn start(_wake: impl Fn() + Send + 'static) -> Self {
            let (_tx, rx) = mpsc::channel();
            Self {
                status: HotkeyStartStatus::default(),
                rx,
            }
        }
    }
}

pub use imp::HotkeyManager;
