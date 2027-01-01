//! Matching Fluent Dark `eframe` GUI for ThreadLodge on Linux.
//! Reuses `threadlodge_core::theme`, `threadlodge_core::config`, and
//! `threadlodge_core::tray_render`, integrates with the native
//! `StatusNotifierItem` panel tray (`crate::tray`), optional `cgroups v2`
//! (`crate::cgroups`), and `asusctl` (`crate::power`), and omits Windows-only
//! tabs (IFEO, ETW, Tweaks, Interrupts/MSI, Windows Memory Purges).

use crate::autostart;
use crate::cgroups::{self, CgroupStatus};
use crate::engine::apply_pass;
use crate::ipc::{IpcRequest, IpcResponse, IpcServer, LiveStatusPayload, acquire_single_instance};
use crate::network::list_connections;
use crate::ops::{set_process_priority, terminate_verified};
use crate::power::{
    AsusStatus, detect_asus_status, list_profiles, set_asus_charge_limit, set_asus_profile,
    set_profile,
};
use crate::procfs::{ProcessEntry, memory_status, total_cpu_pct};
use crate::runtime::RuntimeEngine;
use crate::sensors::sample_once;
use crate::services::{list_services, set_unit_running};
use crate::topology::CpuTopology;
use crate::tray::{TrayAction, TrayServiceHandle, TrayState, rgba_to_argb};
use crate::updater::{UpdateInfo, check_latest_release, download_verify_and_install};
use anyhow::Result;
use chrono::Utc;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, RichText, Sense, Stroke, Vec2, pos2,
};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use threadlodge_core::config::{
    AppAction, Config, CpuPreset, IoPriority, PriorityClass, Rule, RuleOs, TrayBgStyle,
    TrayColorMode, TrayIconMode, TrayMetric, config_path, export_portable_rules,
    import_portable_rules, load_config, make_rule_id, normalize_proc_name, update_config,
    wildcard_match,
};
use threadlodge_core::platform::{
    PlatformCapabilities, PortableSensorSnapshot, PortableServiceInfo, PortableSocketInfo,
    PowerProfileInfo,
};
use threadlodge_core::theme;
use threadlodge_core::tray_render::{ICON_SIZE, metric_value, render_tray_rgba};

const fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

const BG_APP: Color32 = rgb(theme::BG_APP_RGB);
const BG_RAIL: Color32 = rgb(theme::BG_RAIL_RGB);
const BG_CARD: Color32 = rgb(theme::BG_CARD_RGB);
const BG_INPUT: Color32 = rgb(theme::BG_INPUT_RGB);
const BORDER_SUBTLE: Color32 = rgb(theme::BORDER_SUBTLE_RGB);
const TEXT_PRIMARY: Color32 = rgb(theme::TEXT_PRIMARY_RGB);
const TEXT_SECONDARY: Color32 = rgb(theme::TEXT_SECONDARY_RGB);
const TEXT_MUTED: Color32 = rgb(theme::TEXT_MUTED_RGB);
const ACCENT_BLUE: Color32 = rgb(theme::ACCENT_BLUE_RGB);
const ACCENT_BTN: Color32 = rgb(theme::ACCENT_BTN_RGB);
const STATUS_GREEN: Color32 = rgb(theme::STATUS_GREEN_RGB);
const STATUS_AMBER: Color32 = rgb(theme::STATUS_AMBER_RGB);
const STATUS_RED: Color32 = rgb(theme::STATUS_RED_RGB);

fn fluent_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let font = egui::FontId::proportional(11.0);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let width = (galley.size().x + theme::BADGE_PAD_X * 2.0).ceil();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, theme::BADGE_H), Sense::hover());
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0x22);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0x55);
    ui.painter().rect_filled(rect, CornerRadius::same(4), bg);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(
        pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        color,
    );
}

fn fluent_card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, add);
}

fn draw_sparkline(ui: &mut egui::Ui, values: &VecDeque<f32>, color: Color32, height: f32) {
    let desired = Vec2::new(ui.available_width().max(120.0), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(6), BG_INPUT);
    p.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        egui::StrokeKind::Inside,
    );
    // Horizontal reference guides at 25 / 50 / 75%.
    let guide = Color32::from_rgba_unmultiplied(255, 255, 255, 0x10);
    for pct in [0.25_f32, 0.5, 0.75] {
        let y = rect.bottom() - rect.height() * pct;
        p.line_segment([pos2(rect.left() + 4.0, y), pos2(rect.right() - 4.0, y)], Stroke::new(1.0_f32, guide));
    }
    if values.len() < 2 {
        return;
    }
    let n = (values.len() - 1) as f32;
    let pts: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = rect.left() + (i as f32 / n) * rect.width();
            let y = rect.bottom() - (v.clamp(0.0, 100.0) / 100.0) * (rect.height() - 6.0) - 3.0;
            pos2(x, y)
        })
        .collect();
    let stroke = Stroke::new(2.0_f32, color);
    p.add(egui::Shape::line(pts, stroke));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Processes,
    Rules,
    Performance,
    Network,
    Services,
    Settings,
}

impl Tab {
    const ALL: &[Tab] = &[
        Tab::Overview,
        Tab::Processes,
        Tab::Rules,
        Tab::Performance,
        Tab::Network,
        Tab::Services,
        Tab::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Processes => "Processes",
            Tab::Rules => "Rules",
            Tab::Performance => "Performance",
            Tab::Network => "Network",
            Tab::Services => "Services",
            Tab::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcSort {
    Cpu,
    Memory,
    Name,
    Pid,
    Nice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetSort {
    Process,
    Proto,
    State,
    LocalPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleOsFilter {
    All,
    Any,
    Linux,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvcFilter {
    All,
    Running,
    Stopped,
    Protected,
}

#[derive(Debug, Clone)]
struct RuleDraft {
    original_id: Option<String>,
    name: String,
    process_name: String,
    os: RuleOs,
    enabled: bool,
    priority: Option<PriorityClass>,
    io_priority: Option<IoPriority>,
    cpu_preset: Option<CpuPreset>,
    cpu_cap_enabled: bool,
    cpu_cap_pct: f32,
    disallowed: bool,
    description: String,
}

impl RuleDraft {
    fn blank(proc_name: &str) -> Self {
        let norm = normalize_proc_name(proc_name);
        Self {
            original_id: None,
            name: if norm.is_empty() {
                String::new()
            } else {
                format!("{norm} rule")
            },
            process_name: norm,
            os: RuleOs::Any,
            enabled: true,
            priority: Some(PriorityClass::BelowNormal),
            io_priority: None,
            cpu_preset: None,
            cpu_cap_enabled: false,
            cpu_cap_pct: 50.0,
            disallowed: false,
            description: String::new(),
        }
    }

    fn from_rule(r: &Rule) -> Self {
        Self {
            original_id: Some(r.id.clone()),
            name: r.name.clone(),
            process_name: r.process_name.clone(),
            os: r.os,
            enabled: r.enabled,
            priority: r.priority,
            io_priority: r.io_priority,
            cpu_preset: r.cpu_preset,
            cpu_cap_enabled: r.cpu_cap_pct.is_some(),
            cpu_cap_pct: r.cpu_cap_pct.unwrap_or(50) as f32,
            disallowed: r.disallowed.unwrap_or(false),
            description: r.description.clone().unwrap_or_default(),
        }
    }

    fn into_rule(self) -> Rule {
        let norm = normalize_proc_name(&self.process_name);
        let id = self.original_id.unwrap_or_else(|| make_rule_id(&norm));
        let name = if self.name.trim().is_empty() {
            format!("{norm} rule")
        } else {
            self.name.trim().to_string()
        };
        Rule {
            id,
            name,
            process_name: norm,
            os: self.os,
            executable_path: None,
            enabled: self.enabled,
            priority: self.priority,
            affinity_mask: None,
            cpu_sets: None,
            cpu_preset: self.cpu_preset,
            cpu_cap_pct: self.cpu_cap_enabled.then_some(self.cpu_cap_pct.clamp(5.0, 99.0).round() as u32),
            ideal_processor: None,
            io_priority: self.io_priority,
            memory_priority: None,
            page_priority: None,
            gpu_priority: None,
            gpu_preference: None,
            keep_precise_timers: None,
            efficiency_mode: None,
            power_plan_guid: None,
            instance_balancer: None,
            inherit_children: None,
            keep_awake: None,
            pinned: None,
            watchdog: None,
            watchdog_args: None,
            disallowed: self.disallowed.then_some(true),
            max_instances: None,
            overflow_priority: None,
            overflow_io_priority: None,
            group_mem_limit_mb: None,
            leak_alert_mb: None,
            leak_duration_secs: None,
            group_extender: None,
            ifeo_persist: None,
            description: (!self.description.trim().is_empty()).then(|| self.description.trim().to_string()),
            updated_at: Utc::now(),
        }
    }
}

fn rule_matches_name(rule: &Rule, norm_name: &str) -> bool {
    let pat = rule.normalized_process_name();
    if pat.contains('*') || pat.contains('?') {
        wildcard_match(&pat, norm_name)
    } else {
        pat == norm_name
    }
}

struct ThreadLodgeLinuxApp {
    tab: Tab,
    cfg: Config,
    load_error: Option<String>,
    rt: RuntimeEngine,
    topo: CpuTopology,
    cgroups_status: CgroupStatus,
    asus_status: AsusStatus,
    asus_charge_draft: u8,
    procs: Vec<ProcessEntry>,
    sockets: Vec<PortableSocketInfo>,
    services: Vec<PortableServiceInfo>,
    profiles: Vec<PowerProfileInfo>,
    sensor: PortableSensorSnapshot,
    cpu_hist: VecDeque<f32>,
    guard_enabled: bool,
    status_line: String,
    proc_filter: String,
    proc_sort: ProcSort,
    proc_sort_desc: bool,
    svc_search: String,
    svc_filter: SvcFilter,
    net_filter: String,
    net_sort: NetSort,
    rule_filter: String,
    rule_os_filter: RuleOsFilter,
    rule_draft: Option<RuleDraft>,
    pb_exclusions_text: String,
    sync_path: String,
    last_tick: Instant,
    last_sensor: Instant,
    live_status: Arc<Mutex<LiveStatusPayload>>,
    quit_flag: Arc<AtomicBool>,
    ipc_server: Option<IpcServer>,
    tray: Option<TrayServiceHandle>,
    tray_tex: Option<egui::TextureHandle>,
    update_info: Option<UpdateInfo>,
    update_status: String,
    _single: Option<crate::ipc::SingleInstanceGuard>,
}

impl ThreadLodgeLinuxApp {
    fn new(start_guard: bool, _single: Option<crate::ipc::SingleInstanceGuard>) -> Self {
        let (cfg, load_error) = match load_config() {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let guard_enabled = start_guard && load_error.is_none();
        let topo = CpuTopology::detect();
        let cgroups_status = cgroups::detect_status();
        let asus_status = detect_asus_status();
        let asus_charge_draft = asus_status.charge_limit_pct.unwrap_or(80).clamp(40, 100);
        let mut rt = RuntimeEngine::default();
        let procs = rt.snapshot_with_cpu();
        let mem = memory_status();
        let pb_exclusions_text = cfg.probalance.exclusions.join(", ");
        let live_status = Arc::new(Mutex::new(LiveStatusPayload {
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            guard_enabled,
            probalance_enabled: cfg.probalance.enabled,
            game_mode_active: cfg.game_mode.manual_active,
            keep_awake: cfg.settings.keep_awake,
            hotkeys_enabled: false,
            cpu_pct: 0.0,
            ram_pct: mem.load_pct,
            restrained_count: 0,
            rules_count: cfg.rules.len(),
            tray_mode: cfg.settings.tray_icon.mode,
            tray_metric: cfg.settings.tray_icon.metric,
        }));
        let quit_flag = Arc::new(AtomicBool::new(false));
        let ipc_server = if _single.is_some() {
            Some(IpcServer::start(Arc::clone(&live_status), Arc::clone(&quit_flag)))
        } else {
            None
        };
        let tray = if _single.is_some() {
            TrayServiceHandle::start(TrayState {
                tooltip_title: "ThreadLodge".into(),
                tooltip_body: "Ready".into(),
                argb_icon: None,
                guard_enabled,
                probalance_enabled: cfg.probalance.enabled,
                game_mode_active: cfg.game_mode.manual_active,
            })
        } else {
            None
        };
        let default_sync = config_path()
            .parent()
            .map(|p| p.join("rules-portable.json").display().to_string())
            .unwrap_or_else(|| "rules-portable.json".into());

        Self {
            tab: Tab::Overview,
            cfg,
            load_error,
            rt,
            topo,
            cgroups_status,
            asus_status,
            asus_charge_draft,
            procs,
            sockets: Vec::new(),
            services: Vec::new(),
            profiles: list_profiles(),
            sensor: sample_once(),
            cpu_hist: VecDeque::with_capacity(60),
            guard_enabled,
            status_line: "Ready (Linux)".into(),
            proc_filter: String::new(),
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            svc_search: String::new(),
            svc_filter: SvcFilter::All,
            net_filter: String::new(),
            net_sort: NetSort::Process,
            rule_filter: String::new(),
            rule_os_filter: RuleOsFilter::All,
            rule_draft: None,
            pb_exclusions_text,
            sync_path: default_sync,
            last_tick: Instant::now() - Duration::from_secs(10),
            last_sensor: Instant::now() - Duration::from_secs(10),
            live_status,
            quit_flag,
            ipc_server,
            tray,
            tray_tex: None,
            update_info: None,
            update_status: String::new(),
            _single,
        }
    }

    fn save_cfg(&mut self, f: impl FnOnce(&mut Config) -> Result<()>) -> bool {
        if self.load_error.is_some() {
            self.status_line = "Config load error — writes blocked".into();
            return false;
        }
        match update_config(f) {
            Ok((updated, _)) => {
                self.cfg = updated;
                true
            }
            Err(e) => {
                self.status_line = e.to_string();
                false
            }
        }
    }

    fn drain_tray(&mut self, ctx: &egui::Context) {
        let mut actions = Vec::new();
        if let Some(ref tray) = self.tray {
            while let Some(a) = tray.try_recv() {
                actions.push(a);
            }
        }
        for act in actions {
            match act {
                TrayAction::OpenWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::ToggleGuard => {
                    self.guard_enabled = !self.guard_enabled;
                    self.status_line = if self.guard_enabled {
                        "Guard enabled".into()
                    } else {
                        "Guard paused".into()
                    };
                }
                TrayAction::ToggleProBalance => {
                    let _ = self.save_cfg(|c| {
                        c.probalance.enabled = !c.probalance.enabled;
                        Ok(())
                    });
                }
                TrayAction::ToggleGameMode => {
                    let _ = self.save_cfg(|c| {
                        c.game_mode.enabled = true;
                        c.game_mode.manual_active = !c.game_mode.manual_active;
                        Ok(())
                    });
                }
                TrayAction::ApplyNow => {
                    let rep = apply_pass(&self.cfg, false, None);
                    self.status_line = format!("Applied {} (errors {})", rep.applied_count, rep.error_count);
                }
                TrayAction::Quit => {
                    self.quit_flag.store(true, Ordering::Release);
                }
            }
        }
    }

    fn drain_ipc(&mut self) {
        let mut msgs = Vec::new();
        if let Some(ref srv) = self.ipc_server {
            while let Ok(m) = srv.rx.try_recv() {
                msgs.push(m);
            }
        }
        for incoming in msgs {
            let resp = match incoming.req {
                IpcRequest::Ping => IpcResponse::ok("pong"),
                IpcRequest::Status => {
                    let st = self
                        .live_status
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_else(|e| e.into_inner().clone());
                    IpcResponse::with_status(st)
                }
                IpcRequest::SetGuard { enabled } => {
                    self.guard_enabled = enabled;
                    IpcResponse::ok(format!("Guard {}", if enabled { "ON" } else { "OFF" }))
                }
                IpcRequest::SetGameMode { active } => {
                    if self.save_cfg(|c| {
                        c.game_mode.enabled = true;
                        c.game_mode.manual_active = active;
                        Ok(())
                    }) {
                        IpcResponse::ok(format!("Game Mode {}", if active { "ON" } else { "OFF" }))
                    } else {
                        IpcResponse::err(self.status_line.clone())
                    }
                }
                IpcRequest::ReloadConfig => match load_config() {
                    Ok(c) => {
                        let n = c.rules.len();
                        self.pb_exclusions_text = c.probalance.exclusions.join(", ");
                        self.cfg = c;
                        self.load_error = None;
                        IpcResponse::ok(format!("Reloaded ({n} rules)"))
                    }
                    Err(e) => {
                        self.load_error = Some(e.to_string());
                        IpcResponse::err(e.to_string())
                    }
                },
                IpcRequest::Action { action } => match action {
                    AppAction::ApplyNow => {
                        let rep = apply_pass(&self.cfg, false, None);
                        IpcResponse::ok(format!("Applied {} (errors {})", rep.applied_count, rep.error_count))
                    }
                    AppAction::ToggleGuard => {
                        self.guard_enabled = !self.guard_enabled;
                        IpcResponse::ok(format!("Guard {}", if self.guard_enabled { "ON" } else { "OFF" }))
                    }
                    AppAction::ToggleProBalance => {
                        let _ = self.save_cfg(|c| {
                            c.probalance.enabled = !c.probalance.enabled;
                            Ok(())
                        });
                        IpcResponse::ok(format!(
                            "ProBalance {}",
                            if self.cfg.probalance.enabled { "ON" } else { "OFF" }
                        ))
                    }
                    AppAction::ToggleGameMode => {
                        let _ = self.save_cfg(|c| {
                            c.game_mode.enabled = true;
                            c.game_mode.manual_active = !c.game_mode.manual_active;
                            Ok(())
                        });
                        IpcResponse::ok(format!(
                            "Game Mode {}",
                            if self.cfg.game_mode.manual_active { "ON" } else { "OFF" }
                        ))
                    }
                    AppAction::ReloadConfig => match load_config() {
                        Ok(c) => {
                            let n = c.rules.len();
                            self.pb_exclusions_text = c.probalance.exclusions.join(", ");
                            self.cfg = c;
                            self.load_error = None;
                            IpcResponse::ok(format!("Reloaded ({n} rules)"))
                        }
                        Err(e) => IpcResponse::err(e.to_string()),
                    },
                    _ => IpcResponse::ok("Action handled"),
                },
                IpcRequest::Quit => {
                    self.quit_flag.store(true, Ordering::Release);
                    IpcResponse::ok("Quitting")
                }
                _ => IpcResponse::ok("OK"),
            };
            let _ = incoming.reply.send(resp);
        }
    }

    fn update_tray_preview_and_sni(&mut self, ctx: &egui::Context) {
        let cpu = self.cpu_hist.back().copied().unwrap_or(0.0);
        let ram = memory_status().load_pct as f32;
        let primary = metric_value(
            self.cfg.settings.tray_icon.metric,
            cpu,
            ram,
            self.sensor.cpu_temp_c,
            self.sensor.gpu_util_pct,
        )
        .unwrap_or(cpu);
        let hist: Vec<f32> = self.cpu_hist.iter().copied().collect();
        if let Some(rgba) = render_tray_rgba(&self.cfg.settings.tray_icon, primary, ram, &hist) {
            let img = egui::ColorImage::from_rgba_unmultiplied(
                [ICON_SIZE as usize, ICON_SIZE as usize],
                &rgba,
            );
            self.tray_tex = Some(ctx.load_texture("tl_tray_preview", img, egui::TextureOptions::NEAREST));
            if let Some(ref tray) = self.tray {
                tray.update(TrayState {
                    tooltip_title: format!(
                        "ThreadLodge ({} {:.0}%)",
                        self.cfg.settings.tray_icon.metric.short(),
                        primary
                    ),
                    tooltip_body: format!(
                        "CPU {cpu:.1}% | RAM {ram:.0}% | Guard {}",
                        if self.guard_enabled { "ON" } else { "OFF" }
                    ),
                    argb_icon: Some((ICON_SIZE as i32, ICON_SIZE as i32, rgba_to_argb(&rgba))),
                    guard_enabled: self.guard_enabled,
                    probalance_enabled: self.cfg.probalance.enabled,
                    game_mode_active: self.cfg.game_mode.manual_active,
                });
            }
        }
    }
}

impl eframe::App for ThreadLodgeLinuxApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_tray(ctx);
        self.drain_ipc();
        if self.quit_flag.load(Ordering::Acquire) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let poll = Duration::from_millis(self.cfg.settings.poll_interval_ms.max(500));
        if self.last_tick.elapsed() >= poll {
            self.last_tick = Instant::now();
            if self.guard_enabled && self.load_error.is_none() {
                let (p, _, _) = self.rt.tick(&self.cfg);
                self.procs = p;
            } else {
                self.procs = self.rt.snapshot_with_cpu();
            }
            let cpu = total_cpu_pct(&self.procs) as f32;
            self.cpu_hist.push_back(cpu);
            if self.cpu_hist.len() > 60 {
                self.cpu_hist.pop_front();
            }
            let mem = memory_status();
            if let Ok(mut st) = self.live_status.lock() {
                st.guard_enabled = self.guard_enabled;
                st.probalance_enabled = self.cfg.probalance.enabled;
                st.game_mode_active = self.cfg.game_mode.manual_active;
                st.cpu_pct = cpu;
                st.ram_pct = mem.load_pct;
                st.restrained_count = self.rt.restrained_count();
                st.rules_count = self.cfg.rules.len();
                st.tray_mode = self.cfg.settings.tray_icon.mode;
                st.tray_metric = self.cfg.settings.tray_icon.metric;
            }
        }
        if self.last_sensor.elapsed() >= Duration::from_secs(2) {
            self.last_sensor = Instant::now();
            self.sensor = sample_once();
            self.update_tray_preview_and_sni(ctx);
        }

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_APP;
        visuals.window_fill = BG_CARD;
        visuals.widgets.noninteractive.bg_fill = BG_CARD;
        visuals.widgets.inactive.bg_fill = BG_INPUT;
        ctx.set_visuals(visuals);

        egui::SidePanel::left("nav_rail")
            .exact_width(185.0)
            .frame(egui::Frame::new().fill(BG_RAIL).inner_margin(Margin::same(12)))
            .show(ctx, |ui| {
                ui.label(RichText::new("ThreadLodge").strong().size(17.0).color(TEXT_PRIMARY));
                ui.horizontal(|ui| {
                    fluent_badge(ui, "Linux", ACCENT_BLUE);
                    fluent_badge(ui, &format!("v{}", env!("CARGO_PKG_VERSION")), TEXT_MUTED);
                });
                ui.add_space(16.0);
                for &t in Tab::ALL {
                    let active = self.tab == t;
                    let fill = if active { Color32::from_rgb(0x28, 0x28, 0x28) } else { Color32::TRANSPARENT };
                    let fg = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };
                    let btn = egui::Button::new(RichText::new(t.label()).color(fg).size(13.5))
                        .fill(fill)
                        .min_size(Vec2::new(160.0, 34.0))
                        .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        self.tab = t;
                        if t == Tab::Network && self.sockets.is_empty() {
                            self.sockets = list_connections();
                        }
                        if t == Tab::Services && self.services.is_empty() {
                            self.services = list_services().unwrap_or_default();
                        }
                        if t == Tab::Performance {
                            self.profiles = list_profiles();
                            self.cgroups_status = cgroups::detect_status();
                            self.asus_status = detect_asus_status();
                        }
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    let (txt, col) = if self.guard_enabled {
                        ("Guard ON", STATUS_GREEN)
                    } else {
                        ("Guard PAUSED", STATUS_AMBER)
                    };
                    if ui.button(RichText::new(txt).color(col)).clicked() {
                        self.guard_enabled = !self.guard_enabled;
                    }
                    ui.label(RichText::new(&self.status_line).small().color(TEXT_MUTED));
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_APP).inner_margin(Margin::same(18)))
            .show(ctx, |ui| {
                if let Some(ref err) = self.load_error {
                    fluent_card(ui, |ui| {
                        ui.label(RichText::new(format!("Config load error (writes blocked): {err}")).color(STATUS_RED));
                    });
                    ui.add_space(10.0);
                }
                match self.tab {
                    Tab::Overview => self.render_overview(ui),
                    Tab::Processes => self.render_processes(ui),
                    Tab::Rules => self.render_rules(ui),
                    Tab::Performance => self.render_performance(ui),
                    Tab::Network => self.render_network(ui),
                    Tab::Services => self.render_services(ui),
                    Tab::Settings => self.render_settings(ui, ctx),
                }
            });

        self.render_rule_editor_modal(ctx);
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl ThreadLodgeLinuxApp {
    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let mem = memory_status();
        let cpu = self.cpu_hist.back().copied().unwrap_or(0.0);
        let restrained = self.rt.restrained_count();
        ui.heading(RichText::new("Overview").color(TEXT_PRIMARY));
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            fluent_card(ui, |ui| {
                ui.set_min_width(155.0);
                ui.label(RichText::new("CPU Usage").color(TEXT_SECONDARY));
                ui.label(RichText::new(format!("{cpu:.1}%")).strong().size(24.0).color(ACCENT_BLUE));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(175.0);
                ui.label(RichText::new("Memory").color(TEXT_SECONDARY));
                ui.label(RichText::new(format!("{}% ({} MB)", mem.load_pct, mem.used_mb)).strong().size(20.0).color(TEXT_PRIMARY));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(145.0);
                ui.label(RichText::new("Active Rules").color(TEXT_SECONDARY));
                let active_os = self.cfg.rules.iter().filter(|r| r.enabled && r.applies_to_current_os()).count();
                ui.label(RichText::new(format!("{active_os} / {}", self.cfg.rules.len())).strong().size(24.0).color(STATUS_GREEN));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(135.0);
                ui.label(RichText::new("CPU Temp").color(TEXT_SECONDARY));
                let t = self.sensor.cpu_temp_c.map(|v| format!("{v:.1} °C")).unwrap_or_else(|| "--".into());
                ui.label(RichText::new(t).strong().size(24.0).color(STATUS_AMBER));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(130.0);
                ui.label(RichText::new("Restrained").color(TEXT_SECONDARY));
                let col = if restrained > 0 { STATUS_AMBER } else { TEXT_PRIMARY };
                ui.label(RichText::new(format!("{restrained}")).strong().size(24.0).color(col));
            });
        });
        ui.add_space(10.0);
        fluent_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("CPU History").strong().color(TEXT_PRIMARY));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    fluent_badge(
                        ui,
                        if self.cgroups_status.writable && self.cfg.settings.cgroups_v2_enabled {
                            "cgroups v2 ON"
                        } else if self.cgroups_status.unified_v2 {
                            "cgroups v2 Ready"
                        } else {
                            "cgroups v2 N/A"
                        },
                        if self.cgroups_status.writable && self.cfg.settings.cgroups_v2_enabled {
                            STATUS_GREEN
                        } else {
                            TEXT_MUTED
                        },
                    );
                    if self.asus_status.asusctl_available {
                        fluent_badge(
                            ui,
                            &format!(
                                "ROG {}",
                                self.asus_status.active_profile.as_deref().unwrap_or("asusctl")
                            ),
                            ACCENT_BLUE,
                        );
                    }
                    fluent_badge(
                        ui,
                        if self.tray.is_some() { "SNI Tray ON" } else { "No Panel Tray" },
                        if self.tray.is_some() { STATUS_GREEN } else { TEXT_MUTED },
                    );
                });
            });
            ui.add_space(6.0);
            draw_sparkline(ui, &self.cpu_hist, ACCENT_BLUE, 84.0);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let mut pb = self.cfg.probalance.enabled;
                if ui.checkbox(&mut pb, "ProBalance").changed() {
                    let _ = self.save_cfg(|c| {
                        c.probalance.enabled = pb;
                        Ok(())
                    });
                }
                let mut gm = self.cfg.game_mode.manual_active;
                if ui.checkbox(&mut gm, "Game Mode").changed() {
                    let _ = self.save_cfg(|c| {
                        c.game_mode.enabled = true;
                        c.game_mode.manual_active = gm;
                        Ok(())
                    });
                }
                ui.checkbox(&mut self.guard_enabled, "Auto-Apply (Guard)");
            });
        });
        ui.add_space(10.0);
        fluent_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Top CPU Processes").strong().color(TEXT_PRIMARY));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new("Apply Rules Now").fill(ACCENT_BTN)).clicked() {
                        let rep = apply_pass(&self.cfg, false, None);
                        self.status_line = format!("Applied {} (errors {})", rep.applied_count, rep.error_count);
                    }
                    if ui.button("Dry Run").clicked() {
                        let rep = apply_pass(&self.cfg, true, None);
                        self.status_line = format!(
                            "Dry-run: matched {} / would apply {}",
                            rep.matched_processes, rep.applied_count
                        );
                    }
                });
            });
            ui.separator();
            let mut top = self.procs.clone();
            top.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
            for p in top.into_iter().take(10) {
                ui.horizontal(|ui| {
                    ui.set_min_height(26.0);
                    ui.label(RichText::new(format!("{:>6}", p.pid)).color(TEXT_MUTED).monospace());
                    ui.label(RichText::new(&p.name).color(TEXT_PRIMARY));
                    fluent_badge(ui, &format!("nice {}", p.nice), TEXT_SECONDARY);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format!("{:>5.1}%", p.cpu_pct)).color(ACCENT_BLUE).monospace());
                        ui.label(RichText::new(format!("{:>7.1} MB", p.working_set_mb)).color(TEXT_SECONDARY).monospace());
                    });
                });
            }
        });
    }

    fn render_processes(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Processes").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.proc_filter).hint_text("Filter name or PID..."));
            if ui.button("Refresh").clicked() {
                self.procs = self.rt.snapshot_with_cpu();
            }
            ui.separator();
            ui.label(RichText::new("Sort:").color(TEXT_SECONDARY));
            for (s, label) in [
                (ProcSort::Cpu, "CPU"),
                (ProcSort::Memory, "RAM"),
                (ProcSort::Name, "Name"),
                (ProcSort::Pid, "PID"),
                (ProcSort::Nice, "Nice"),
            ] {
                let arrow = if self.proc_sort == s {
                    if self.proc_sort_desc { " ▼" } else { " ▲" }
                } else {
                    ""
                };
                if ui.selectable_label(self.proc_sort == s, format!("{label}{arrow}")).clicked() {
                    if self.proc_sort == s {
                        self.proc_sort_desc = !self.proc_sort_desc;
                    } else {
                        self.proc_sort = s;
                        self.proc_sort_desc = matches!(s, ProcSort::Cpu | ProcSort::Memory);
                    }
                }
            }
        });
        ui.add_space(8.0);
        let q = self.proc_filter.to_ascii_lowercase();
        let active_rules: Vec<&Rule> = self
            .cfg
            .rules
            .iter()
            .filter(|r| r.enabled && r.applies_to_current_os())
            .collect();
        let matched_set: HashSet<u32> = self
            .procs
            .iter()
            .filter(|p| active_rules.iter().any(|r| rule_matches_name(r, &p.normalized_name)))
            .map(|p| p.pid)
            .collect();

        let mut list: Vec<ProcessEntry> = self
            .procs
            .iter()
            .filter(|p| q.is_empty() || p.normalized_name.contains(&q) || p.pid.to_string().contains(&q))
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            let ord = match self.proc_sort {
                ProcSort::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
                ProcSort::Memory => a.working_set_mb.total_cmp(&b.working_set_mb),
                ProcSort::Name => a.normalized_name.cmp(&b.normalized_name),
                ProcSort::Pid => a.pid.cmp(&b.pid),
                ProcSort::Nice => a.nice.cmp(&b.nice),
            };
            if self.proc_sort_desc { ord.reverse() } else { ord }
        });

        let mut new_draft: Option<RuleDraft> = None;
        let mut set_prio: Option<(u32, PriorityClass)> = None;
        let mut kill_target: Option<(u32, u64, String)> = None;
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for p in list.into_iter().take(250) {
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H - 4.0);
                        ui.label(RichText::new(format!("{:>6}", p.pid)).monospace().color(TEXT_MUTED));
                        ui.label(RichText::new(&p.name).color(TEXT_PRIMARY));
                        fluent_badge(ui, &format!("nice {}", p.nice), TEXT_SECONDARY);
                        if matched_set.contains(&p.pid) {
                            fluent_badge(ui, "Rule", STATUS_GREEN);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if p.pid > 1 && p.pid != std::process::id() {
                                if ui.small_button("Kill").clicked() {
                                    kill_target = Some((p.pid, p.start_ticks, p.name.clone()));
                                }
                                if ui.small_button("+ Rule").clicked() {
                                    new_draft = Some(RuleDraft::blank(&p.name));
                                }
                                ui.menu_button("Nice", |ui| {
                                    for pr in [
                                        PriorityClass::Idle,
                                        PriorityClass::BelowNormal,
                                        PriorityClass::Normal,
                                        PriorityClass::AboveNormal,
                                        PriorityClass::High,
                                    ] {
                                        if ui.button(format!("{pr:?}")).clicked() {
                                            set_prio = Some((p.pid, pr));
                                            ui.close_menu();
                                        }
                                    }
                                });
                            }
                            ui.label(RichText::new(format!("{:>5.1}%", p.cpu_pct)).monospace().color(ACCENT_BLUE));
                            ui.label(RichText::new(format!("{:>7.1} MB", p.working_set_mb)).monospace().color(TEXT_SECONDARY));
                        });
                    });
                }
            });
        });

        if let Some(d) = new_draft {
            self.rule_draft = Some(d);
        }
        if let Some((pid, pr)) = set_prio {
            match set_process_priority(pid, pr) {
                Ok(()) => self.status_line = format!("Set PID {pid} priority to {pr:?}"),
                Err(e) => self.status_line = e.to_string(),
            }
        }
        if let Some((pid, st, name)) = kill_target {
            match terminate_verified(pid, st, false) {
                Ok(()) => self.status_line = format!("Sent SIGTERM to {name} ({pid})"),
                Err(e) => self.status_line = e.to_string(),
            }
        }
    }

    fn render_rules(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Rules (OS-Scoped & GitHub-Syncable)").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        fluent_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.rule_filter).hint_text("Search rules..."));
                for (f, label) in [
                    (RuleOsFilter::All, "All"),
                    (RuleOsFilter::Any, "Any"),
                    (RuleOsFilter::Linux, "Linux"),
                    (RuleOsFilter::Windows, "Windows"),
                ] {
                    ui.selectable_value(&mut self.rule_os_filter, f, label);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new("+ New Rule").fill(ACCENT_BTN)).clicked() {
                        self.rule_draft = Some(RuleDraft::blank(""));
                    }
                    if ui.button("Apply Now").clicked() {
                        let rep = apply_pass(&self.cfg, false, None);
                        self.status_line = format!("Applied {} (errors {})", rep.applied_count, rep.error_count);
                    }
                    if ui.button("Dry Run").clicked() {
                        let rep = apply_pass(&self.cfg, true, None);
                        self.status_line = format!(
                            "Dry-run: matched {} / would apply {}",
                            rep.matched_processes, rep.applied_count
                        );
                    }
                });
            });
        });
        ui.add_space(10.0);

        let q = self.rule_filter.to_ascii_lowercase();
        let mut toggle_id: Option<(String, bool)> = None;
        let mut edit_draft: Option<RuleDraft> = None;
        let mut dup_rule: Option<Rule> = None;
        let mut to_remove: Option<String> = None;

        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for r in &self.cfg.rules {
                    let os_ok = match self.rule_os_filter {
                        RuleOsFilter::All => true,
                        RuleOsFilter::Any => r.os == RuleOs::Any,
                        RuleOsFilter::Linux => r.os == RuleOs::Linux,
                        RuleOsFilter::Windows => r.os == RuleOs::Windows,
                    };
                    if !os_ok {
                        continue;
                    }
                    if !q.is_empty()
                        && !r.process_name.to_ascii_lowercase().contains(&q)
                        && !r.name.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H);
                        let mut en = r.enabled;
                        if ui.checkbox(&mut en, "").changed() {
                            toggle_id = Some((r.id.clone(), en));
                        }
                        let os_col = match r.os {
                            RuleOs::Any => ACCENT_BLUE,
                            RuleOs::Linux => STATUS_GREEN,
                            RuleOs::Windows => TEXT_MUTED,
                        };
                        fluent_badge(ui, r.os.label(), os_col);
                        ui.label(RichText::new(&r.process_name).strong().color(TEXT_PRIMARY));
                        if let Some(p) = r.priority {
                            fluent_badge(ui, &format!("{p:?}"), TEXT_SECONDARY);
                        }
                        if let Some(io) = r.io_priority {
                            fluent_badge(ui, &format!("IO {io:?}"), TEXT_SECONDARY);
                        }
                        if let Some(preset) = r.cpu_preset {
                            fluent_badge(ui, &preset.label(), ACCENT_BLUE);
                        }
                        if let Some(cap) = r.cpu_cap_pct {
                            fluent_badge(ui, &format!("Cap {cap}%"), STATUS_AMBER);
                        }
                        if r.disallowed.unwrap_or(false) {
                            fluent_badge(ui, "Disallowed", STATUS_RED);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Delete").clicked() {
                                to_remove = Some(r.id.clone());
                            }
                            if ui.small_button("Copy").clicked() {
                                dup_rule = Some(r.clone());
                            }
                            if ui.small_button("Edit").clicked() {
                                edit_draft = Some(RuleDraft::from_rule(r));
                            }
                        });
                    });
                }
            });
        });

        if let Some((id, en)) = toggle_id {
            let _ = self.save_cfg(|c| {
                if let Some(r) = c.rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = en;
                    r.updated_at = Utc::now();
                }
                Ok(())
            });
        }
        if let Some(d) = edit_draft {
            self.rule_draft = Some(d);
        }
        if let Some(mut copy) = dup_rule {
            copy.id = make_rule_id(&format!("{}-copy", copy.normalized_process_name()));
            copy.name = format!("{} (copy)", copy.name);
            copy.updated_at = Utc::now();
            if self.save_cfg(|c| {
                c.rules.push(copy);
                Ok(())
            }) {
                self.status_line = "Duplicated rule".into();
            }
        }
        if let Some(id) = to_remove
            && self.save_cfg(|c| {
                c.rules.retain(|r| r.id != id);
                Ok(())
            })
        {
            self.status_line = "Removed rule".into();
        }
    }

    fn render_rule_editor_modal(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.rule_draft.take() else {
            return;
        };
        let mut keep_open = true;
        let mut save_clicked = false;
        let title = if draft.original_id.is_some() {
            "Edit Rule"
        } else {
            "New Rule"
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .min_width(440.0)
            .show(ctx, |ui| {
                egui::Grid::new("rule_editor_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Process pattern:");
                        ui.add(egui::TextEdit::singleline(&mut draft.process_name).hint_text("e.g. rustc, brave, *.game"));
                        ui.end_row();

                        ui.label("Rule name:");
                        ui.text_edit_singleline(&mut draft.name);
                        ui.end_row();

                        ui.label("OS scope:");
                        egui::ComboBox::from_id_salt("ed_os")
                            .selected_text(draft.os.label())
                            .show_ui(ui, |ui| {
                                for o in [RuleOs::Any, RuleOs::Linux, RuleOs::Windows] {
                                    ui.selectable_value(&mut draft.os, o, o.label());
                                }
                            });
                        ui.end_row();

                        ui.label("CPU priority:");
                        egui::ComboBox::from_id_salt("ed_prio")
                            .selected_text(draft.priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "Unchanged".into()))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut draft.priority, None, "Unchanged");
                                for p in [
                                    PriorityClass::Idle,
                                    PriorityClass::BelowNormal,
                                    PriorityClass::Normal,
                                    PriorityClass::AboveNormal,
                                    PriorityClass::High,
                                ] {
                                    ui.selectable_value(&mut draft.priority, Some(p), format!("{p:?}"));
                                }
                            });
                        ui.end_row();

                        ui.label("IO priority:");
                        egui::ComboBox::from_id_salt("ed_io")
                            .selected_text(draft.io_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "Unchanged".into()))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut draft.io_priority, None, "Unchanged");
                                for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                                    ui.selectable_value(&mut draft.io_priority, Some(io), format!("{io:?}"));
                                }
                            });
                        ui.end_row();

                        ui.label("CPU preset:");
                        egui::ComboBox::from_id_salt("ed_preset")
                            .selected_text(draft.cpu_preset.map(|p| p.label()).unwrap_or_else(|| "Unchanged".into()))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut draft.cpu_preset, None, "Unchanged");
                                for preset in [CpuPreset::All, CpuPreset::PCores, CpuPreset::ECores, CpuPreset::NoSmt] {
                                    ui.selectable_value(&mut draft.cpu_preset, Some(preset), preset.label());
                                }
                            });
                        ui.end_row();

                        ui.label("CPU cap (cgroups v2):");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut draft.cpu_cap_enabled, "Enable");
                            if draft.cpu_cap_enabled {
                                ui.add(egui::Slider::new(&mut draft.cpu_cap_pct, 5.0..=95.0).suffix("%"));
                            }
                        });
                        ui.end_row();

                        ui.label("Flags:");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut draft.enabled, "Enabled");
                            ui.checkbox(&mut draft.disallowed, "Disallow (terminate)");
                        });
                        ui.end_row();

                        ui.label("Notes:");
                        ui.text_edit_singleline(&mut draft.description);
                        ui.end_row();
                    });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new("Save Rule").fill(ACCENT_BTN)).clicked()
                        && !draft.process_name.trim().is_empty()
                    {
                        save_clicked = true;
                        keep_open = false;
                    }
                    if ui.button("Cancel").clicked() {
                        keep_open = false;
                    }
                });
            });

        if save_clicked {
            let rule = draft.into_rule();
            let proc_label = rule.process_name.clone();
            if self.save_cfg(|c| {
                if let Some(pos) = c.rules.iter().position(|r| r.id == rule.id) {
                    c.rules[pos] = rule;
                } else {
                    c.rules.push(rule);
                }
                Ok(())
            }) {
                self.status_line = format!("Saved rule for '{proc_label}'");
            }
        } else if keep_open {
            self.rule_draft = Some(draft);
        }
    }

    fn render_performance(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Performance, ProBalance & Hardware").color(TEXT_PRIMARY));
        ui.add_space(10.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            fluent_card(ui, |ui| {
                ui.label(RichText::new("CPU Topology").strong().color(TEXT_PRIMARY));
                ui.label(RichText::new(format!(
                    "Logical: {} | Physical: {} | Hybrid: {} | P-cores: {:?} | E-cores: {:?}",
                    self.topo.logical_cpus,
                    self.topo.physical_cores,
                    self.topo.is_hybrid,
                    self.topo.p_core_cpus,
                    self.topo.e_core_cpus
                )).color(TEXT_SECONDARY));
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("ProBalance Adaptive Restraint").strong().color(TEXT_PRIMARY));
                    fluent_badge(
                        ui,
                        if self.cfg.probalance.enabled { "ON" } else { "OFF" },
                        if self.cfg.probalance.enabled { STATUS_GREEN } else { TEXT_MUTED },
                    );
                });
                let mut pb = self.cfg.probalance.clone();
                let mut dirty = false;
                dirty |= ui.checkbox(&mut pb.enabled, "Enable ProBalance").changed();
                ui.horizontal(|ui| {
                    ui.label("Restrain above %:");
                    dirty |= ui.add(egui::DragValue::new(&mut pb.cpu_threshold_pct).range(5.0..=95.0).speed(0.5)).changed();
                    ui.label("Restore below %:");
                    dirty |= ui.add(egui::DragValue::new(&mut pb.restore_below_pct).range(1.0..=90.0).speed(0.5)).changed();
                });
                ui.horizontal(|ui| {
                    ui.label("Min total CPU %:");
                    dirty |= ui.add(egui::DragValue::new(&mut pb.min_total_cpu_pct).range(0.0..=95.0).speed(0.5)).changed();
                    ui.label("Samples:");
                    dirty |= ui.add(egui::DragValue::new(&mut pb.consecutive_samples).range(1..=30)).changed();
                    ui.label("Priority:");
                    egui::ComboBox::from_id_salt("pb_prio")
                        .selected_text(format!("{:?}", pb.restraint_priority))
                        .show_ui(ui, |ui| {
                            for p in [PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal] {
                                dirty |= ui.selectable_value(&mut pb.restraint_priority, p, format!("{p:?}")).changed();
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label("Exclusions:");
                    ui.add(egui::TextEdit::singleline(&mut self.pb_exclusions_text).desired_width(300.0));
                    if ui.button("Save Exclusions").clicked() {
                        pb.exclusions = self
                            .pb_exclusions_text
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        dirty = true;
                    }
                });
                if dirty {
                    let _ = self.save_cfg(|c| {
                        c.probalance = pb;
                        Ok(())
                    });
                }
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("cgroups v2 Integration (Optional)").strong().color(TEXT_PRIMARY));
                    fluent_badge(
                        ui,
                        if self.cgroups_status.writable { "Writable" } else if self.cgroups_status.unified_v2 { "Read-Only" } else { "Unavailable" },
                        if self.cgroups_status.writable { STATUS_GREEN } else if self.cgroups_status.unified_v2 { STATUS_AMBER } else { TEXT_MUTED },
                    );
                });
                ui.label(RichText::new(&self.cgroups_status.detail).color(TEXT_SECONDARY));
                if !self.cgroups_status.controllers.is_empty() {
                    ui.label(RichText::new(format!("Controllers: {}", self.cgroups_status.controllers.join(", "))).small().color(TEXT_MUTED));
                }
                ui.horizontal(|ui| {
                    let mut cg_en = self.cfg.settings.cgroups_v2_enabled;
                    if ui.checkbox(&mut cg_en, "Apply cpu.weight / io.weight / cpu.max / cpuset via cgroups v2").changed() {
                        let _ = self.save_cfg(|c| {
                            c.settings.cgroups_v2_enabled = cg_en;
                            Ok(())
                        });
                    }
                    if ui.button("Re-check").clicked() {
                        self.cgroups_status = cgroups::detect_status();
                    }
                });
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("ASUS ROG (`asusctl`) Integration").strong().color(TEXT_PRIMARY));
                    fluent_badge(
                        ui,
                        if self.asus_status.asusctl_available { "Detected" } else { "Not Installed" },
                        if self.asus_status.asusctl_available { STATUS_GREEN } else { TEXT_MUTED },
                    );
                });
                if let Some(ref prof) = self.asus_status.active_profile {
                    ui.label(RichText::new(format!("Active profile: {prof}")).color(TEXT_SECONDARY));
                }
                if let Some(limit) = self.asus_status.charge_limit_pct {
                    ui.label(RichText::new(format!("Battery charge limit: {limit}%")).color(TEXT_SECONDARY));
                }
                if self.asus_status.asusctl_available {
                    ui.horizontal(|ui| {
                        for p in ["Quiet", "Balanced", "Performance"] {
                            if ui.button(p).clicked() {
                                match set_asus_profile(p) {
                                    Ok(()) => {
                                        self.status_line = format!("ASUS profile -> {p}");
                                        self.asus_status = detect_asus_status();
                                    }
                                    Err(e) => self.status_line = e.to_string(),
                                }
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Charge limit:");
                        ui.add(egui::Slider::new(&mut self.asus_charge_draft, 40..=100).suffix("%"));
                        if ui.button("Apply Limit").clicked() {
                            match set_asus_charge_limit(self.asus_charge_draft) {
                                Ok(()) => {
                                    self.status_line = format!("Charge limit -> {}%", self.asus_charge_draft);
                                    self.asus_status = detect_asus_status();
                                }
                                Err(e) => self.status_line = e.to_string(),
                            }
                        }
                    });
                } else {
                    ui.label(RichText::new("Install `asusctl` on ROG laptops for Quiet/Balanced/Performance profiles & charge limits.").small().color(TEXT_MUTED));
                }
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.label(RichText::new(format!("Thermal Sensors ({})", self.sensor.source)).strong().color(TEXT_PRIMARY));
                ui.horizontal(|ui| {
                    ui.label(format!("CPU: {}", self.sensor.cpu_temp_c.map(|v| format!("{v:.1} °C")).unwrap_or_else(|| "--".into())));
                    ui.label(format!("GPU: {}", self.sensor.gpu_temp_c.map(|v| format!("{v:.1} °C")).unwrap_or_else(|| "--".into())));
                });
            });
            ui.add_space(10.0);

            let mut activate_profile: Option<String> = None;
            fluent_card(ui, |ui| {
                ui.label(RichText::new("Power Profiles").strong().color(TEXT_PRIMARY));
                for p in &self.profiles {
                    ui.horizontal(|ui| {
                        fluent_badge(ui, if p.active { "Active" } else { "Idle" }, if p.active { STATUS_GREEN } else { TEXT_MUTED });
                        ui.label(&p.name);
                        if !p.active && ui.button("Activate").clicked() {
                            activate_profile = Some(p.id.clone());
                        }
                    });
                }
            });
            if let Some(id) = activate_profile {
                match set_profile(&id) {
                    Ok(()) => {
                        self.status_line = format!("Switched profile to {id}");
                        self.profiles = list_profiles();
                    }
                    Err(e) => self.status_line = e.to_string(),
                }
            }
        });
    }

    fn render_network(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Network (/proc/net)").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        let tcp_n = self.sockets.iter().filter(|s| s.proto.starts_with("TCP")).count();
        let udp_n = self.sockets.len().saturating_sub(tcp_n);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.net_filter).hint_text("Filter process/port/state..."));
            if ui.button("Refresh").clicked() {
                self.sockets = list_connections();
            }
            fluent_badge(ui, &format!("TCP {tcp_n}"), ACCENT_BLUE);
            fluent_badge(ui, &format!("UDP {udp_n}"), TEXT_SECONDARY);
            ui.separator();
            ui.label(RichText::new("Sort:").color(TEXT_SECONDARY));
            for (s, label) in [
                (NetSort::Process, "Process"),
                (NetSort::Proto, "Proto"),
                (NetSort::State, "State"),
                (NetSort::LocalPort, "Port"),
            ] {
                ui.selectable_value(&mut self.net_sort, s, label);
            }
        });
        ui.add_space(8.0);
        let q = self.net_filter.to_ascii_lowercase();
        let mut filtered: Vec<&PortableSocketInfo> = self
            .sockets
            .iter()
            .filter(|s| {
                q.is_empty()
                    || s.process_name.to_ascii_lowercase().contains(&q)
                    || s.state.to_ascii_lowercase().contains(&q)
                    || s.local_port.to_string().contains(&q)
            })
            .collect();
        filtered.sort_by(|a, b| match self.net_sort {
            NetSort::Process => a.process_name.cmp(&b.process_name),
            NetSort::Proto => a.proto.cmp(&b.proto),
            NetSort::State => a.state.cmp(&b.state),
            NetSort::LocalPort => a.local_port.cmp(&b.local_port),
        });
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for s in filtered.into_iter().take(250) {
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H - 4.0);
                        fluent_badge(ui, &s.proto, if s.proto.starts_with("TCP") { ACCENT_BLUE } else { TEXT_SECONDARY });
                        let st_col = match s.state.as_str() {
                            "ESTABLISHED" => STATUS_GREEN,
                            "LISTEN" => ACCENT_BLUE,
                            "TIME_WAIT" | "CLOSE_WAIT" => STATUS_AMBER,
                            _ => TEXT_MUTED,
                        };
                        fluent_badge(ui, &s.state, st_col);
                        ui.label(RichText::new(&s.process_name).color(TEXT_PRIMARY));
                        ui.label(RichText::new(format!("{}:{} -> {}:{}", s.local_addr, s.local_port, s.remote_addr, s.remote_port)).monospace().color(TEXT_SECONDARY));
                    });
                }
            });
        });
    }

    fn render_services(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Services (systemd)").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.svc_search).hint_text("Filter units..."));
            for (f, label) in [
                (SvcFilter::All, "All"),
                (SvcFilter::Running, "Running"),
                (SvcFilter::Stopped, "Stopped"),
                (SvcFilter::Protected, "Protected"),
            ] {
                ui.selectable_value(&mut self.svc_filter, f, label);
            }
            if ui.button("Refresh").clicked() {
                match list_services() {
                    Ok(list) => self.services = list,
                    Err(e) => self.status_line = e.to_string(),
                }
            }
        });
        ui.add_space(8.0);
        let q = self.svc_search.to_ascii_lowercase();
        let mut action: Option<(String, bool)> = None;
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for s in self.services.iter().filter(|s| {
                    let st_ok = match self.svc_filter {
                        SvcFilter::All => true,
                        SvcFilter::Running => s.state == "Running",
                        SvcFilter::Stopped => s.state != "Running",
                        SvcFilter::Protected => s.critical,
                    };
                    st_ok
                        && (q.is_empty()
                            || s.name.to_ascii_lowercase().contains(&q)
                            || s.display_name.to_ascii_lowercase().contains(&q))
                }).take(250) {
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H);
                        fluent_badge(ui, &s.state, if s.state == "Running" { STATUS_GREEN } else { TEXT_MUTED });
                        fluent_badge(ui, &s.startup, TEXT_SECONDARY);
                        if s.critical {
                            fluent_badge(ui, "Protected", STATUS_AMBER);
                        }
                        ui.label(RichText::new(&s.name).strong().color(TEXT_PRIMARY));
                        if !s.critical {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if s.state == "Running" {
                                    if ui.button("Stop").clicked() {
                                        action = Some((s.name.clone(), false));
                                    }
                                } else if ui.button("Start").clicked() {
                                    action = Some((s.name.clone(), true));
                                }
                            });
                        }
                    });
                }
            });
        });
        if let Some((unit, start)) = action {
            match set_unit_running(&unit, start) {
                Ok(()) => {
                    self.status_line = format!("{} {unit}", if start { "Started" } else { "Stopped" });
                    self.services = list_services().unwrap_or_default();
                }
                Err(e) => self.status_line = e.to_string(),
            }
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let caps = PlatformCapabilities::linux();
        ui.heading(RichText::new("Settings & Portable GitHub Sync").color(TEXT_PRIMARY));
        ui.add_space(10.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            fluent_card(ui, |ui| {
                ui.label(RichText::new("Portable Rules Bundle (shared with Windows HPLAPTOP)").strong().color(TEXT_PRIMARY));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.sync_path).desired_width(420.0));
                    if ui.button("Export").clicked() {
                        match export_portable_rules(&PathBuf::from(&self.sync_path)) {
                            Ok(n) => self.status_line = format!("Exported {n} portable rules"),
                            Err(e) => self.status_line = e.to_string(),
                        }
                    }
                    if ui.button("Import / Merge").clicked() {
                        match import_portable_rules(&PathBuf::from(&self.sync_path)) {
                            Ok(n) => {
                                self.status_line = format!("Merged {n} portable rules");
                                if let Ok(c) = load_config() {
                                    self.pb_exclusions_text = c.probalance.exclusions.join(", ");
                                    self.cfg = c;
                                }
                            }
                            Err(e) => self.status_line = e.to_string(),
                        }
                    }
                });
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                let st = autostart::status();
                ui.label(RichText::new("systemd --user Autostart").strong().color(TEXT_PRIMARY));
                ui.label(RichText::new(format!("{} ({})", st.detail, st.unit_path)).color(TEXT_SECONDARY));
                ui.horizontal(|ui| {
                    if ui.button("Enable").clicked() {
                        match autostart::install(None) {
                            Ok(s) => self.status_line = s.detail,
                            Err(e) => self.status_line = e.to_string(),
                        }
                    }
                    if ui.button("Disable").clicked() {
                        match autostart::remove() {
                            Ok(s) => self.status_line = s.detail,
                            Err(e) => self.status_line = e.to_string(),
                        }
                    }
                });
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                let pst = autostart::path_status();
                ui.label(RichText::new("PATH Registration").strong().color(TEXT_PRIMARY));
                ui.label(RichText::new(pst.detail).color(TEXT_SECONDARY));
                ui.horizontal(|ui| {
                    if !pst.registered && ui.button("Add to PATH (~/.local/bin)").clicked() {
                        match autostart::register_path() {
                            Ok(s) => self.status_line = s.detail,
                            Err(e) => self.status_line = e.to_string(),
                        }
                    } else if pst.registered && ui.button("Remove symlink").clicked() {
                        match autostart::unregister_path() {
                            Ok(s) => self.status_line = s.detail,
                            Err(e) => self.status_line = e.to_string(),
                        }
                    }
                });
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.label(RichText::new(format!("Updates (v{})", env!("CARGO_PKG_VERSION"))).strong().color(TEXT_PRIMARY));
                let mut chk_start = self.cfg.settings.check_updates_on_startup;
                let mut inc_pre = self.cfg.settings.include_prerelease_updates;
                let mut upd_dirty = false;
                ui.horizontal(|ui| {
                    upd_dirty |= ui.checkbox(&mut chk_start, "Check on startup").changed();
                    upd_dirty |= ui.checkbox(&mut inc_pre, "Include prereleases").changed();
                });
                if upd_dirty {
                    let _ = self.save_cfg(|c| {
                        c.settings.check_updates_on_startup = chk_start;
                        c.settings.include_prerelease_updates = inc_pre;
                        Ok(())
                    });
                }
                ui.horizontal(|ui| {
                    if ui.button("Check for Updates").clicked() {
                        match check_latest_release(self.cfg.settings.include_prerelease_updates) {
                            Ok(info) => {
                                self.update_status = if info.update_available {
                                    format!("Update available: v{} -> v{}", info.current_version, info.latest_version)
                                } else {
                                    format!("Up to date (v{})", info.current_version)
                                };
                                self.update_info = Some(info);
                            }
                            Err(e) => self.update_status = format!("Update check failed: {e}"),
                        }
                    }
                    if let Some(info) = self.update_info.clone()
                        && info.update_available
                        && ui.add(egui::Button::new("Download & Install").fill(ACCENT_BTN)).clicked()
                    {
                        match download_verify_and_install(&info) {
                            Ok((path, sha)) => {
                                self.update_status = format!(
                                    "Installed v{} at {} (SHA-256: {}...) — restart GUI to switch.",
                                    info.latest_version,
                                    path.display(),
                                    &sha[..sha.len().min(12)]
                                );
                            }
                            Err(e) => self.update_status = format!("Install failed: {e}"),
                        }
                    }
                });
                if !self.update_status.is_empty() {
                    ui.label(RichText::new(&self.update_status).color(ACCENT_BLUE));
                }
            });
            ui.add_space(10.0);

            fluent_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Panel Tray Icon (StatusNotifierItem)").strong().color(TEXT_PRIMARY));
                    fluent_badge(
                        ui,
                        if self.tray.is_some() { "Connected" } else { "Preview Only" },
                        if self.tray.is_some() { STATUS_GREEN } else { TEXT_MUTED },
                    );
                });
                let mut tc = self.cfg.settings.tray_icon.clone();
                let mut tc_dirty = false;
                ui.horizontal(|ui| {
                    if let Some(ref tex) = self.tray_tex {
                        ui.image((tex.id(), Vec2::new(48.0, 48.0)));
                    }
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("tr_mode")
                                .selected_text(tc.mode.label())
                                .show_ui(ui, |ui| {
                                    for m in [
                                        TrayIconMode::Logo,
                                        TrayIconMode::Number,
                                        TrayIconMode::Bar,
                                        TrayIconMode::DualBar,
                                        TrayIconMode::Graph,
                                    ] {
                                        tc_dirty |= ui.selectable_value(&mut tc.mode, m, m.label()).changed();
                                    }
                                });
                            egui::ComboBox::from_id_salt("tr_metric")
                                .selected_text(tc.metric.label())
                                .show_ui(ui, |ui| {
                                    for m in [
                                        TrayMetric::Cpu,
                                        TrayMetric::Ram,
                                        TrayMetric::CpuTemp,
                                        TrayMetric::Gpu,
                                    ] {
                                        tc_dirty |= ui.selectable_value(&mut tc.metric, m, m.label()).changed();
                                    }
                                });
                        });
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("tr_color")
                                .selected_text(tc.color_mode.label())
                                .show_ui(ui, |ui| {
                                    for cm in [
                                        TrayColorMode::AutoThreshold,
                                        TrayColorMode::Custom,
                                        TrayColorMode::MonochromeLight,
                                        TrayColorMode::MonochromeDark,
                                    ] {
                                        tc_dirty |= ui.selectable_value(&mut tc.color_mode, cm, cm.label()).changed();
                                    }
                                });
                            egui::ComboBox::from_id_salt("tr_bg")
                                .selected_text(tc.bg_style.label())
                                .show_ui(ui, |ui| {
                                    for bg in [
                                        TrayBgStyle::DarkPill,
                                        TrayBgStyle::Transparent,
                                        TrayBgStyle::LightPill,
                                    ] {
                                        tc_dirty |= ui.selectable_value(&mut tc.bg_style, bg, bg.label()).changed();
                                    }
                                });
                        });
                    });
                });
                if tc_dirty {
                    if self.save_cfg(|c| {
                        c.settings.tray_icon = tc;
                        Ok(())
                    }) {
                        self.update_tray_preview_and_sni(ctx);
                    }
                }
                ui.label(RichText::new(format!(
                    "OS: {} | IPC: {} | Tray: {} | Services: {} | Network: {} | Windows-only tabs hidden",
                    caps.os.as_str(),
                    caps.ipc,
                    caps.tray_icon,
                    caps.services,
                    caps.network
                )).small().color(TEXT_MUTED));
            });
        });
    }
}

pub fn run_gui(start_guard: bool) -> Result<()> {
    let single = acquire_single_instance();
    let app = ThreadLodgeLinuxApp::new(start_guard, single);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("ThreadLodge")
            .with_inner_size([1160.0, 740.0])
            .with_min_inner_size([840.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ThreadLodge",
        options,
        Box::new(move |_cc| Ok(Box::new(app))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))
}
