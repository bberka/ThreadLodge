use crate::config::{AppAction, HotkeyBinding};
use anyhow::{Result, bail};
use std::sync::mpsc::Receiver;

#[derive(Debug, Clone, Default)]
pub struct HotkeyStartStatus {
    pub registered: Vec<String>,
    pub failed: Vec<String>,
}

impl HotkeyStartStatus {
    pub fn any_ok(&self) -> bool {
        !self.registered.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.registered.is_empty() && self.failed.is_empty() {
            "Global hotkeys: no enabled bindings".into()
        } else if self.registered.is_empty() {
            format!("Global hotkeys failed (in use / invalid): {}", self.failed.join(", "))
        } else if self.failed.is_empty() {
            format!("Global hotkeys active: {}", self.registered.join(", "))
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

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;
pub const MOD_NOREPEAT: u32 = 0x4000;

/// Parse a human-readable hotkey combo like `Ctrl+Shift+T`, `Alt+F9`, `Ctrl+Alt+Win+G`.
pub fn parse_hotkey_combo(combo: &str) -> Result<(u32, u32)> {
    let mut mods = MOD_NOREPEAT;
    let mut key: Option<u32> = None;
    for raw in combo.split('+') {
        let tok = raw.trim().to_ascii_uppercase();
        if tok.is_empty() {
            continue;
        }
        match tok.as_str() {
            "CTRL" | "CONTROL" => mods |= MOD_CONTROL,
            "ALT" | "MENU" => mods |= MOD_ALT,
            "SHIFT" => mods |= MOD_SHIFT,
            "WIN" | "SUPER" | "META" => mods |= MOD_WIN,
            other => {
                if key.is_some() {
                    bail!("Multiple primary keys in hotkey '{combo}'");
                }
                let vk = parse_vk(other)?;
                key = Some(vk);
            }
        }
    }
    let Some(vk) = key else {
        bail!("Missing key in hotkey '{combo}'");
    };
    if (mods & !MOD_NOREPEAT) == 0 {
        bail!("Global hotkey '{combo}' must include at least one modifier (Ctrl, Alt, Shift, or Win)");
    }
    Ok((mods, vk))
}

fn parse_vk(k: &str) -> Result<u32> {
    if k.len() == 1 {
        let b = k.as_bytes()[0];
        if b.is_ascii_alphanumeric() {
            return Ok(b as u32);
        }
    }
    if let Some(num) = k.strip_prefix('F')
        && let Ok(n) = num.parse::<u32>()
        && (1..=24).contains(&n)
    {
        return Ok(0x70 + (n - 1));
    }
    match k {
        "SPACE" => Ok(0x20),
        "ENTER" | "RETURN" => Ok(0x0D),
        "TAB" => Ok(0x09),
        "ESC" | "ESCAPE" => Ok(0x1B),
        "HOME" => Ok(0x24),
        "END" => Ok(0x23),
        "PGUP" | "PAGEUP" => Ok(0x21),
        "PGDN" | "PAGEDOWN" => Ok(0x22),
        "INS" | "INSERT" => Ok(0x2D),
        "DEL" | "DELETE" => Ok(0x2E),
        "UP" => Ok(0x26),
        "DOWN" => Ok(0x28),
        "LEFT" => Ok(0x25),
        "RIGHT" => Ok(0x27),
        "PAUSE" => Ok(0x13),
        other => bail!("Unsupported hotkey key '{other}'"),
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const WM_HOTKEY: u32 = 0x0312;
    const WM_QUIT: u32 = 0x0012;
    const PM_NOREMOVE: u32 = 0x0000;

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
        pub rx: Receiver<AppAction>,
    }

    impl HotkeyManager {
        pub fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        /// Starts an optional background message-loop thread listening for configured global hotkeys.
        pub fn start_with_bindings(
            bindings: Vec<HotkeyBinding>,
            wake: impl Fn() + Send + 'static,
        ) -> Self {
            let (tx, rx) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::sync_channel::<(u32, HotkeyStartStatus)>(1);
            let stop = Arc::new(AtomicBool::new(false));
            let alive = Arc::new(AtomicBool::new(true));
            let thread_id = Arc::new(AtomicU32::new(0));
            let stop_bg = stop.clone();
            let alive_bg = alive.clone();
            let tid_bg = thread_id.clone();

            let join = thread::Builder::new()
                .name("tl-hotkeys".into())
                .spawn(move || {
                    // Force-create this thread's message queue before publishing tid.
                    let mut init_msg = Msg::default();
                    unsafe { PeekMessageW(&mut init_msg, 0, 0, 0, PM_NOREMOVE) };
                    let tid = unsafe { GetCurrentThreadId() };
                    tid_bg.store(tid, Ordering::SeqCst);

                    let mut status = HotkeyStartStatus::default();
                    let mut id_to_action: HashMap<i32, AppAction> = HashMap::new();
                    let mut next_id = 1i32;

                    for b in bindings.into_iter().filter(|b| b.enabled) {
                        match parse_hotkey_combo(&b.combo) {
                            Ok((mods, vk)) => {
                                let id = next_id;
                                next_id += 1;
                                let ok = unsafe { RegisterHotKey(0, id, mods, vk) } != 0;
                                if ok {
                                    id_to_action.insert(id, b.action);
                                    status.registered.push(b.combo);
                                } else {
                                    status.failed.push(b.combo);
                                }
                            }
                            Err(_) => {
                                status.failed.push(b.combo);
                            }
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
                                let id = msg.w_param as i32;
                                if let Some(&act) = id_to_action.get(&id) {
                                    if tx.send(act).is_err() {
                                        break;
                                    }
                                    wake();
                                }
                            }
                        }
                    }

                    for id in id_to_action.keys() {
                        unsafe { UnregisterHotKey(0, *id) };
                    }
                    alive_bg.store(false, Ordering::SeqCst);
                })
                .ok();

            let status = match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok((_tid, s)) => s,
                Err(_) => HotkeyStartStatus {
                    registered: Vec::new(),
                    failed: vec!["Hotkey worker startup timeout".into()],
                },
            };

            Self {
                stop,
                alive,
                thread_id,
                join,
                status,
                rx,
            }
        }
    }

    impl Drop for HotkeyManager {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let tid = self.thread_id.load(Ordering::SeqCst);
            let mut posted_quit = false;
            if tid != 0 && self.alive.load(Ordering::SeqCst) {
                for _ in 0..10 {
                    if !self.alive.load(Ordering::SeqCst) {
                        break;
                    }
                    if unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) } != 0 {
                        posted_quit = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            if let Some(j) = self.join.take() {
                // Join ONLY if the worker already exited or confirmed accepting WM_QUIT.
                if !self.alive.load(Ordering::SeqCst) || posted_quit {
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
        pub rx: Receiver<AppAction>,
    }
    impl HotkeyManager {
        pub fn is_alive(&self) -> bool {
            false
        }
        pub fn start_with_bindings(
            _bindings: Vec<HotkeyBinding>,
            _wake: impl Fn() + Send + 'static,
        ) -> Self {
            let (_tx, rx) = mpsc::channel();
            Self {
                status: HotkeyStartStatus::default(),
                rx,
            }
        }
    }
}

pub use imp::HotkeyManager;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_hotkey_combos() {
        let (m, vk) = parse_hotkey_combo("Ctrl+Shift+T").unwrap();
        assert_eq!(m, MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT);
        assert_eq!(vk, b'T' as u32);

        let (m2, vk2) = parse_hotkey_combo("alt + f10").unwrap();
        assert_eq!(m2, MOD_ALT | MOD_NOREPEAT);
        assert_eq!(vk2, 0x79);
    }

    #[test]
    fn rejects_unmodified_or_invalid_combos() {
        assert!(parse_hotkey_combo("T").is_err());
        assert!(parse_hotkey_combo("Ctrl+Shift").is_err());
        assert!(parse_hotkey_combo("Ctrl+BadKey").is_err());
    }
}
