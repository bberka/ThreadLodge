//! Ultra-lightweight headless tray + guard + IPC + hotkey host for Windows.
//! Avoids the `eframe 0.31` / `winit` Windows `SW_HIDE` `ControlFlow::Poll` 100%-CPU spin bug
//! by never creating a hidden OpenGL window. Spawns `threadlodge.exe gui --ui-child` on demand.

use crate::config::{AppAction, Config, TrayIconMode, config_path, load_config, update_config};
use crate::hotkeys::HotkeyManager;
use crate::ipc::{
    IpcRequest, IpcResponse, IpcServer, LiveStatusPayload, acquire_single_instance, send_request,
};
use crate::runtime::RuntimeEngine;
use crate::tray_render::{
    ICON_SIZE, metric_value, render_signature, render_tray_rgba, render_unavailable_rgba,
};
use crate::win::{foreground_pid, memory_status, post_close_window_by_pid, show_window_by_pid};
use anyhow::Result;
use std::collections::VecDeque;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::sensors;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder,
        TrayIconEvent,
    };

    const ICON_PNG: &[u8] = include_bytes!("../../../assets/icon.png");
    const WM_QUIT: u32 = 0x0012;
    const PM_REMOVE: u32 = 0x0001;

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
        fn PeekMessageW(
            lp_msg: *mut Msg,
            h_wnd: isize,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn MsgWaitForMultipleObjects(
            n_count: u32,
            p_handles: *const isize,
            f_wait_all: i32,
            dw_milliseconds: u32,
            dw_wake_mask: u32,
        ) -> u32;
    }

    const QS_ALLINPUT: u32 = 0x04FF;

    fn load_logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
        let img = image::load_from_memory(ICON_PNG).ok()?.into_rgba8();
        let (w, h) = img.dimensions();
        Some((img.into_raw(), w, h))
    }

    fn spawn_ui_child(child: &mut Option<Child>) {
        if let Some(c) = child.as_mut() {
            match c.try_wait() {
                Ok(None) => {
                    // Target the child PID directly — never send Show back through our own IPC pipe.
                    let _ = show_window_by_pid(c.id(), "ThreadLodge");
                    return;
                }
                _ => {
                    *child = None;
                }
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Ok(c) = Command::new(exe).args(["gui", "--ui-child"]).spawn()
        {
            *child = Some(c);
        }
    }

    fn close_ui_child_gracefully(child: &mut Option<Child>) {
        let Some(mut c) = child.take() else { return };
        if let Ok(Some(_)) = c.try_wait() {
            return;
        }
        // Ask the UI window to close cleanly via WM_CLOSE first.
        let _ = post_close_window_by_pid(c.id(), "ThreadLodge");
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = c.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        // Only force-kill if still unresponsive after grace period, then reap.
        let _ = c.kill();
        let _ = c.wait();
    }

    fn is_ui_child_alive(child: &mut Option<Child>) -> bool {
        if let Some(c) = child.as_mut() {
            match c.try_wait() {
                Ok(None) => true,
                _ => {
                    *child = None;
                    false
                }
            }
        } else {
            false
        }
    }

    fn pump_win32_messages() -> bool {
        let mut msg = Msg::default();
        while unsafe { PeekMessageW(&mut msg, 0, 0, 0, PM_REMOVE) } != 0 {
            if msg.message == WM_QUIT {
                return false;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        true
    }

    /// Transactional config write guarded against overwriting a failed/damaged config file.
    fn mutate_cfg(
        cfg: &mut Config,
        last_rev: &mut Option<(u64, u128)>,
        load_err: &Option<String>,
        f: impl FnOnce(&mut Config) -> Result<()>,
    ) -> Result<()> {
        if let Some(err) = load_err {
            anyhow::bail!("Config load error (writes blocked): {err}");
        }
        let (updated, _) = update_config(f)?;
        *cfg = updated;
        *last_rev = crate::config::config_revision();
        Ok(())
    }

    pub fn run_tray_host(start_guard: bool) -> Result<()> {
        // Retry briefly in case a closing GUI window is handing off the mutex to us.
        let mut single = acquire_single_instance();
        if single.is_none() {
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(80));
                single = acquire_single_instance();
                if single.is_some() {
                    break;
                }
            }
        }
        let Some(_single) = single else {
            if start_guard {
                let _ = send_request(&IpcRequest::SetGuard { enabled: true });
            }
            return Ok(());
        };

        let (mut cfg, mut config_load_error) = match load_config() {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let mut guard_enabled = start_guard && config_load_error.is_none();
        let mut rt = RuntimeEngine::default();
        let mut procs = rt.snapshot_with_cpu();
        let mut last_guard_tick = Instant::now() - Duration::from_secs(10);
        let mut last_tray_update = Instant::now() - Duration::from_secs(10);
        let mut last_config_rev = crate::config::config_revision();
        let mut tray_sig = 0u64;
        let mut tray_hist: VecDeque<f32> = VecDeque::with_capacity(32);
        let mut ui_child: Option<Child> = None;

        let menu = Menu::new();
        let item_open = MenuItem::new("Open ThreadLodge", true, None);
        let item_update = MenuItem::new("Check for Updates", true, None);
        let item_guard = CheckMenuItem::new("Auto-Apply (Guard)", true, guard_enabled, None);
        let item_pb = CheckMenuItem::new("ProBalance", true, cfg.probalance.enabled, None);
        let item_game = CheckMenuItem::new("Game Mode", true, cfg.game_mode.manual_active, None);
        let item_awake = CheckMenuItem::new("Keep Awake", true, cfg.settings.keep_awake, None);
        let item_apply = MenuItem::new("Apply Rules Now", true, None);
        let item_trim = MenuItem::new("Trim Background RAM", true, None);
        let item_quit = MenuItem::new("Quit ThreadLodge", true, None);
        let _ = menu.append(&item_open);
        let _ = menu.append(&item_update);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_guard);
        let _ = menu.append(&item_pb);
        let _ = menu.append(&item_game);
        let _ = menu.append(&item_awake);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_apply);
        let _ = menu.append(&item_trim);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let initial_icon = load_logo_rgba()
            .and_then(|(b, w, h)| TrayIconImage::from_rgba(b, w, h).ok());
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("ThreadLodge")
            .with_menu_on_left_click(false);
        if let Some(ic) = initial_icon {
            builder = builder.with_icon(ic);
        }
        let tray: Option<TrayIcon> = builder.build().ok();

        let id_open = item_open.id().0.clone();
        let id_update = item_update.id().0.clone();
        let id_guard = item_guard.id().0.clone();
        let id_pb = item_pb.id().0.clone();
        let id_game = item_game.id().0.clone();
        let id_awake = item_awake.id().0.clone();
        let id_apply = item_apply.id().0.clone();
        let id_trim = item_trim.id().0.clone();
        let id_quit = item_quit.id().0.clone();

        let (menu_tx, menu_rx) = mpsc::channel::<String>();
        let open_flag = Arc::new(AtomicBool::new(false));
        let open_flag_cb = Arc::clone(&open_flag);
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            let clicked = matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            if clicked {
                open_flag_cb.store(true, Ordering::SeqCst);
            }
        }));
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            let _ = menu_tx.send(ev.id.0);
        }));

        let live_status = Arc::new(Mutex::new(LiveStatusPayload {
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            guard_enabled,
            probalance_enabled: cfg.probalance.enabled,
            game_mode_active: cfg.game_mode.manual_active,
            keep_awake: cfg.settings.keep_awake,
            hotkeys_enabled: cfg.settings.hotkeys_enabled,
            cpu_pct: 0.0,
            ram_pct: memory_status().load_pct,
            restrained_count: 0,
            rules_count: cfg.rules.len(),
            tray_mode: cfg.settings.tray_icon.mode,
            tray_metric: cfg.settings.tray_icon.metric,
        }));
        let quit_flag = Arc::new(AtomicBool::new(false));
        let ipc_server = IpcServer::start(
            Arc::clone(&live_status),
            Arc::clone(&quit_flag),
            || {},
        );

        let mut hotkeys: Option<HotkeyManager> = if cfg.settings.hotkeys_enabled && config_load_error.is_none() {
            let hk = HotkeyManager::start_with_bindings(
                cfg.settings.hotkeys.bindings.clone(),
                || {},
            );
            hk.status.any_ok().then_some(hk)
        } else {
            None
        };
        let mut hotkeys_dirty = false;

        // Background GitHub Releases update checker (never blocks Win32 message loop).
        let (upd_req_tx, upd_req_rx) = mpsc::channel::<bool>();
        let (upd_res_tx, upd_res_rx) = mpsc::channel::<Result<crate::updater::UpdateInfo, String>>();
        let _upd_thread = std::thread::spawn(move || {
            while let Ok(include_pre) = upd_req_rx.recv() {
                let res = crate::updater::check_latest_release(include_pre)
                    .map_err(|e| e.to_string());
                if upd_res_tx.send(res).is_err() {
                    break;
                }
            }
        });
        let upd_start_delay = Duration::from_secs(20);
        let upd_recheck_interval = Duration::from_secs(6 * 60 * 60);
        let host_started = Instant::now();
        let mut last_auto_upd_check: Option<Instant> = None;
        let mut upd_in_flight = false;
        let mut available_update_ver: Option<String> = None;

        let sync_checks = |g: bool, pb: bool, gm: bool, aw: bool| {
            item_guard.set_checked(g);
            item_pb.set_checked(pb);
            item_game.set_checked(gm);
            item_awake.set_checked(aw);
        };

        let mut quitting = false;
        while !quitting && !quit_flag.load(Ordering::Acquire) {
            if !pump_win32_messages() {
                break;
            }

            // Pick up external config edits saved by the UI child or CLI.
            let disk_rev = crate::config::config_revision();
            if disk_rev.is_some() && disk_rev != last_config_rev {
                match load_config() {
                    Ok(reloaded) => {
                        cfg = reloaded;
                        config_load_error = None;
                        last_config_rev = disk_rev;
                        tray_sig = 0;
                        hotkeys_dirty = true;
                        sync_checks(
                            guard_enabled,
                            cfg.probalance.enabled,
                            cfg.game_mode.manual_active,
                            cfg.settings.keep_awake,
                        );
                    }
                    Err(e) => {
                        config_load_error = Some(e.to_string());
                        last_config_rev = disk_rev;
                    }
                }
            }

            // Drop the previous hotkey manager BEFORE registering replacement bindings so
            // unchanged shortcuts do not conflict with themselves.
            if hotkeys_dirty {
                hotkeys_dirty = false;
                hotkeys = None;
                if cfg.settings.hotkeys_enabled && config_load_error.is_none() {
                    let hk = HotkeyManager::start_with_bindings(
                        cfg.settings.hotkeys.bindings.clone(),
                        || {},
                    );
                    hotkeys = hk.status.any_ok().then_some(hk);
                }
            }

            if open_flag.swap(false, Ordering::SeqCst) {
                spawn_ui_child(&mut ui_child);
            }
            // Drain background update check results.
            while let Ok(res) = upd_res_rx.try_recv() {
                upd_in_flight = false;
                match res {
                    Ok(info) if info.update_available => {
                        let ver = info.latest_version.clone();
                        item_update.set_text(format!("Update v{ver} Available (Open)"));
                        available_update_ver = Some(ver);
                        tray_sig = 0; // force tooltip refresh
                    }
                    Ok(_) => {
                        available_update_ver = None;
                        item_update.set_text("Check for Updates (Up to date)");
                        tray_sig = 0;
                    }
                    Err(_) => {
                        item_update.set_text("Check for Updates");
                    }
                }
            }
            // Schedule automatic background update checks if enabled in Settings.
            if cfg.settings.check_updates_on_startup && !upd_in_flight {
                let due = match last_auto_upd_check {
                    None => host_started.elapsed() >= upd_start_delay,
                    Some(prev) => prev.elapsed() >= upd_recheck_interval,
                };
                if due {
                    last_auto_upd_check = Some(Instant::now());
                    upd_in_flight = true;
                    let _ = upd_req_tx.send(cfg.settings.include_prerelease_updates);
                }
            }
            while let Ok(id) = menu_rx.try_recv() {
                if id == id_open {
                    spawn_ui_child(&mut ui_child);
                } else if id == id_update {
                    if available_update_ver.is_some() {
                        spawn_ui_child(&mut ui_child);
                    } else if !upd_in_flight {
                        upd_in_flight = true;
                        last_auto_upd_check = Some(Instant::now());
                        item_update.set_text("Checking for Updates...");
                        let _ = upd_req_tx.send(cfg.settings.include_prerelease_updates);
                    }
                } else if id == id_guard {
                    guard_enabled = !guard_enabled;
                    item_guard.set_checked(guard_enabled);
                } else if id == id_pb {
                    let _ = mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                        c.probalance.enabled = !c.probalance.enabled;
                        Ok(())
                    });
                    item_pb.set_checked(cfg.probalance.enabled);
                } else if id == id_game {
                    let _ = mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                        c.game_mode.enabled = true;
                        c.game_mode.manual_active = !c.game_mode.manual_active;
                        Ok(())
                    });
                    item_game.set_checked(cfg.game_mode.manual_active);
                } else if id == id_awake {
                    let _ = mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                        c.settings.keep_awake = !c.settings.keep_awake;
                        Ok(())
                    });
                    item_awake.set_checked(cfg.settings.keep_awake);
                } else if id == id_apply {
                    if config_load_error.is_none() {
                        let _ = crate::engine::apply_pass(&cfg, false, None);
                    }
                } else if id == id_trim {
                    let fg = foreground_pid();
                    let _ = rt.smart_trim.run_now(&cfg, &procs, fg, &mut rt.probalance);
                } else if id == id_quit {
                    quitting = true;
                }
            }

            let mut hk_actions = Vec::new();
            if let Some(ref hk) = hotkeys {
                while let Ok(a) = hk.rx.try_recv() {
                    hk_actions.push(a);
                }
            }
            for act in hk_actions {
                match act {
                    AppAction::ShowWindow => spawn_ui_child(&mut ui_child),
                    AppAction::HideWindow => close_ui_child_gracefully(&mut ui_child),
                    AppAction::ToggleWindow => {
                        if is_ui_child_alive(&mut ui_child) {
                            close_ui_child_gracefully(&mut ui_child);
                        } else {
                            spawn_ui_child(&mut ui_child);
                        }
                    }
                    AppAction::ToggleGuard => {
                        guard_enabled = !guard_enabled;
                        item_guard.set_checked(guard_enabled);
                    }
                    AppAction::ToggleGameMode => {
                        let _ = mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                            c.game_mode.enabled = true;
                            c.game_mode.manual_active = !c.game_mode.manual_active;
                            Ok(())
                        });
                        item_game.set_checked(cfg.game_mode.manual_active);
                    }
                    AppAction::ToggleProBalance => {
                        let _ = mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                            c.probalance.enabled = !c.probalance.enabled;
                            Ok(())
                        });
                        item_pb.set_checked(cfg.probalance.enabled);
                    }
                    AppAction::ApplyNow => {
                        if config_load_error.is_none() {
                            let _ = crate::engine::apply_pass(&cfg, false, None);
                        }
                    }
                    AppAction::TrimNow => {
                        let fg = foreground_pid();
                        let _ = rt.smart_trim.run_now(&cfg, &procs, fg, &mut rt.probalance);
                    }
                    AppAction::ReloadConfig => match load_config() {
                        Ok(reloaded) => {
                            cfg = reloaded;
                            config_load_error = None;
                            last_config_rev = crate::config::config_revision();
                            tray_sig = 0;
                            hotkeys_dirty = true;
                        }
                        Err(e) => {
                            config_load_error = Some(e.to_string());
                        }
                    },
                    AppAction::CycleTrayMode => {
                        if mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                            c.settings.tray_icon.mode = c.settings.tray_icon.mode.next();
                            Ok(())
                        })
                        .is_ok()
                        {
                            tray_sig = 0;
                        }
                    }
                    AppAction::CycleTrayMetric => {
                        if mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                            c.settings.tray_icon.metric = c.settings.tray_icon.metric.next();
                            Ok(())
                        })
                        .is_ok()
                        {
                            tray_sig = 0;
                        }
                    }
                }
            }

            while let Ok(incoming) = ipc_server.rx.try_recv() {
                let resp = match incoming.req {
                    IpcRequest::Ping => IpcResponse::ok("pong"),
                    IpcRequest::Status => {
                        let st = live_status
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_else(|e| e.into_inner().clone());
                        IpcResponse::with_status(st)
                    }
                    IpcRequest::SetGuard { enabled } => {
                        guard_enabled = enabled;
                        item_guard.set_checked(guard_enabled);
                        IpcResponse::ok(format!(
                            "Auto-Apply {}",
                            if enabled { "enabled" } else { "paused" }
                        ))
                    }
                    IpcRequest::SetGameMode { active } => {
                        match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                            c.game_mode.enabled = true;
                            c.game_mode.manual_active = active;
                            Ok(())
                        }) {
                            Ok(()) => {
                                item_game.set_checked(active);
                                IpcResponse::ok(format!("Game Mode {}", if active { "ON" } else { "OFF" }))
                            }
                            Err(e) => IpcResponse::err(e.to_string()),
                        }
                    }
                    IpcRequest::SetTray {
                        mode,
                        metric,
                        color_mode,
                        custom_color,
                        bg_style,
                    } => match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                        if let Some(m) = mode {
                            c.settings.tray_icon.mode = m;
                        }
                        if let Some(mt) = metric {
                            c.settings.tray_icon.metric = mt;
                        }
                        if let Some(cm) = color_mode {
                            c.settings.tray_icon.color_mode = cm;
                        }
                        if let Some(cc) = custom_color {
                            c.settings.tray_icon.custom_color = cc;
                        }
                        if let Some(bg) = bg_style {
                            c.settings.tray_icon.bg_style = bg;
                        }
                        Ok(())
                    }) {
                        Ok(()) => {
                            tray_sig = 0;
                            IpcResponse::ok(format!(
                                "Tray set to {} / {}",
                                cfg.settings.tray_icon.mode.label(),
                                cfg.settings.tray_icon.metric.label()
                            ))
                        }
                        Err(e) => IpcResponse::err(e.to_string()),
                    },
                    IpcRequest::ReloadConfig => match load_config() {
                        Ok(reloaded) => {
                            let n = reloaded.rules.len();
                            cfg = reloaded;
                            config_load_error = None;
                            last_config_rev = crate::config::config_revision();
                            tray_sig = 0;
                            hotkeys_dirty = true;
                            sync_checks(
                                guard_enabled,
                                cfg.probalance.enabled,
                                cfg.game_mode.manual_active,
                                cfg.settings.keep_awake,
                            );
                            IpcResponse::ok(format!("Reloaded ({n} rules)"))
                        }
                        Err(e) => {
                            config_load_error = Some(e.to_string());
                            IpcResponse::err(e.to_string())
                        }
                    },
                    IpcRequest::Action { action } => match action {
                        AppAction::ShowWindow => {
                            spawn_ui_child(&mut ui_child);
                            IpcResponse::ok("Window shown")
                        }
                        AppAction::HideWindow => {
                            close_ui_child_gracefully(&mut ui_child);
                            IpcResponse::ok("Window hidden")
                        }
                        AppAction::ToggleWindow => {
                            if is_ui_child_alive(&mut ui_child) {
                                close_ui_child_gracefully(&mut ui_child);
                                IpcResponse::ok("Window hidden")
                            } else {
                                spawn_ui_child(&mut ui_child);
                                IpcResponse::ok("Window shown")
                            }
                        }
                        AppAction::ToggleGuard => {
                            guard_enabled = !guard_enabled;
                            item_guard.set_checked(guard_enabled);
                            IpcResponse::ok(format!(
                                "Auto-Apply {}",
                                if guard_enabled { "enabled" } else { "paused" }
                            ))
                        }
                        AppAction::ToggleGameMode => {
                            match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                                c.game_mode.enabled = true;
                                c.game_mode.manual_active = !c.game_mode.manual_active;
                                Ok(())
                            }) {
                                Ok(()) => {
                                    item_game.set_checked(cfg.game_mode.manual_active);
                                    IpcResponse::ok(format!(
                                        "Game Mode {}",
                                        if cfg.game_mode.manual_active { "ON" } else { "OFF" }
                                    ))
                                }
                                Err(e) => IpcResponse::err(e.to_string()),
                            }
                        }
                        AppAction::ToggleProBalance => {
                            match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                                c.probalance.enabled = !c.probalance.enabled;
                                Ok(())
                            }) {
                                Ok(()) => {
                                    item_pb.set_checked(cfg.probalance.enabled);
                                    IpcResponse::ok(format!(
                                        "ProBalance {}",
                                        if cfg.probalance.enabled { "enabled" } else { "disabled" }
                                    ))
                                }
                                Err(e) => IpcResponse::err(e.to_string()),
                            }
                        }
                        AppAction::ApplyNow => {
                            if config_load_error.is_some() {
                                IpcResponse::err("Config load error — fix config before applying")
                            } else {
                                let rep = crate::engine::apply_pass(&cfg, false, None);
                                IpcResponse::ok(format!(
                                    "Applied {} (errors {})",
                                    rep.applied_count, rep.error_count
                                ))
                            }
                        }
                        AppAction::TrimNow => {
                            let fg = foreground_pid();
                            let (cnt, mb) =
                                rt.smart_trim.run_now(&cfg, &procs, fg, &mut rt.probalance);
                            IpcResponse::ok(format!(
                                "SmartTrim: trimmed {cnt} process(es), reclaimed {mb:.1} MB"
                            ))
                        }
                        AppAction::ReloadConfig => match load_config() {
                            Ok(reloaded) => {
                                let n = reloaded.rules.len();
                                cfg = reloaded;
                                config_load_error = None;
                                last_config_rev = crate::config::config_revision();
                                tray_sig = 0;
                                hotkeys_dirty = true;
                                IpcResponse::ok(format!("Reloaded ({n} rules)"))
                            }
                            Err(e) => {
                                config_load_error = Some(e.to_string());
                                IpcResponse::err(e.to_string())
                            }
                        },
                        AppAction::CycleTrayMode => {
                            match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                                c.settings.tray_icon.mode = c.settings.tray_icon.mode.next();
                                Ok(())
                            }) {
                                Ok(()) => {
                                    tray_sig = 0;
                                    IpcResponse::ok(format!(
                                        "Tray mode: {}",
                                        cfg.settings.tray_icon.mode.label()
                                    ))
                                }
                                Err(e) => IpcResponse::err(e.to_string()),
                            }
                        }
                        AppAction::CycleTrayMetric => {
                            match mutate_cfg(&mut cfg, &mut last_config_rev, &config_load_error, |c| {
                                c.settings.tray_icon.metric = c.settings.tray_icon.metric.next();
                                Ok(())
                            }) {
                                Ok(()) => {
                                    tray_sig = 0;
                                    IpcResponse::ok(format!(
                                        "Tray metric: {}",
                                        cfg.settings.tray_icon.metric.label()
                                    ))
                                }
                                Err(e) => IpcResponse::err(e.to_string()),
                            }
                        }
                    },
                    IpcRequest::Quit => {
                        quitting = true;
                        IpcResponse::ok("Quitting ThreadLodge")
                    }
                };
                let _ = incoming.reply.send(resp);
            }

            let poll = Duration::from_millis(cfg.settings.poll_interval_ms.max(500));
            if guard_enabled && config_load_error.is_none() && last_guard_tick.elapsed() >= poll {
                let (updated_procs, _applied, _errors) = rt.tick(&cfg);
                procs = updated_procs;
                last_guard_tick = Instant::now();
            }

            let tray_interval =
                Duration::from_millis(cfg.settings.tray_icon.refresh_ms.clamp(500, 10_000));
            if last_tray_update.elapsed() >= tray_interval || tray_sig == 0 {
                last_tray_update = Instant::now();
                let ram = memory_status().load_pct as f32;
                let cpu: f32 = if !guard_enabled && cfg.settings.tray_icon.mode != TrayIconMode::Logo {
                    procs = rt.snapshot_with_cpu();
                    crate::runtime::total_cpu_pct(&procs) as f32
                } else {
                    crate::runtime::total_cpu_pct(&procs) as f32
                };
                let (temp, gpu) = if matches!(
                    cfg.settings.tray_icon.metric,
                    crate::config::TrayMetric::CpuTemp | crate::config::TrayMetric::Gpu
                ) {
                    let s = sensors::sample_once();
                    (
                        s.acpi_temp_c,
                        if s.gpu_available {
                            Some(s.gpu_util_pct)
                        } else {
                            None
                        },
                    )
                } else {
                    (None, None)
                };
                let primary_opt = metric_value(cfg.settings.tray_icon.metric, cpu, ram, temp, gpu);
                if let Some(p) = primary_opt {
                    tray_hist.push_back(p);
                    if tray_hist.len() > 32 {
                        tray_hist.pop_front();
                    }
                }

                if let Ok(mut st) = live_status.lock() {
                    st.guard_enabled = guard_enabled;
                    st.probalance_enabled = cfg.probalance.enabled;
                    st.game_mode_active = rt.game_mode.active || cfg.game_mode.manual_active;
                    st.keep_awake = cfg.settings.keep_awake;
                    st.hotkeys_enabled = cfg.settings.hotkeys_enabled;
                    st.cpu_pct = cpu;
                    st.ram_pct = ram as u32;
                    st.restrained_count = rt.probalance.restrained_list().len();
                    st.rules_count = cfg.rules.len();
                    st.tray_mode = cfg.settings.tray_icon.mode;
                    st.tray_metric = cfg.settings.tray_icon.metric;
                }

                if let Some(ref ic) = tray {
                    let hist_slice: Vec<f32> = tray_hist.iter().copied().collect();
                    let sig = render_signature(&cfg.settings.tray_icon, primary_opt, ram, &hist_slice);
                    if sig != tray_sig {
                        tray_sig = sig;
                        if cfg.settings.tray_icon.mode == TrayIconMode::Logo {
                            if let Some((rgba, w, h)) = load_logo_rgba()
                                && let Ok(img) = TrayIconImage::from_rgba(rgba, w, h)
                            {
                                let _ = ic.set_icon(Some(img));
                            }
                        } else if let Some(primary) = primary_opt {
                            if let Some(rgba) =
                                render_tray_rgba(&cfg.settings.tray_icon, primary, ram, &hist_slice)
                                && let Ok(img) = TrayIconImage::from_rgba(rgba, ICON_SIZE, ICON_SIZE)
                            {
                                let _ = ic.set_icon(Some(img));
                            }
                        } else {
                            let rgba = render_unavailable_rgba(&cfg.settings.tray_icon);
                            if let Ok(img) = TrayIconImage::from_rgba(rgba, ICON_SIZE, ICON_SIZE) {
                                let _ = ic.set_icon(Some(img));
                            }
                        }
                        let mut tip = if cfg.settings.tray_icon.mode == TrayIconMode::Logo {
                            rt.tray_tooltip()
                        } else {
                            let val_str = primary_opt
                                .map(|v| format!("{v:.0}"))
                                .unwrap_or_else(|| "--".into());
                            format!(
                                "ThreadLodge | {} {} | RAM {:.0}% | {}",
                                cfg.settings.tray_icon.metric.short(),
                                val_str,
                                ram,
                                if guard_enabled { "Guard ON" } else { "Guard OFF" }
                            )
                        };
                        if let Some(ref ver) = available_update_ver {
                            tip.push_str(&format!(" | Update v{ver}"));
                        }
                        let _ = ic.set_tooltip(Some(tip));
                    }
                }
            }

            unsafe {
                MsgWaitForMultipleObjects(0, std::ptr::null(), 0, 200, QS_ALLINPUT);
            }
        }

        let _ = config_path();
        close_ui_child_gracefully(&mut ui_child);
        drop(hotkeys);
        drop(ipc_server);
        drop(tray);
        rt.shutdown(&mut cfg);
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn run_tray_host(_start_guard: bool) -> Result<()> {
        anyhow::bail!("Tray host is only supported on Windows")
    }
}

pub use imp::run_tray_host;
