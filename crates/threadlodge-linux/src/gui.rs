//! Matching Fluent Dark `eframe` GUI for ThreadLodge on Linux.
//! Reuses `threadlodge_core::theme`, `threadlodge_core::config`, and
//! `threadlodge_core::tray_render`, and intentionally omits Windows-only tabs
//! (IFEO, ETW, Tweaks, Interrupts/MSI, Windows Memory Purges).

use crate::autostart;
use crate::engine::apply_pass;
use crate::ipc::{IpcRequest, IpcResponse, IpcServer, LiveStatusPayload, acquire_single_instance};
use crate::network::list_connections;
use crate::power::{list_profiles, set_profile};
use crate::procfs::{ProcessEntry, memory_status, total_cpu_pct};
use crate::runtime::RuntimeEngine;
use crate::sensors::sample_once;
use crate::services::{list_services, set_unit_running};
use crate::topology::CpuTopology;
use crate::updater::{UpdateInfo, check_latest_release, download_verify_and_install};
use anyhow::Result;
use chrono::Utc;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, RichText, Sense, Stroke, Vec2, pos2,
};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use threadlodge_core::config::{
    AppAction, Config, IoPriority, PriorityClass, Rule, RuleOs, config_path,
    export_portable_rules, import_portable_rules, load_config, make_rule_id, normalize_proc_name,
    update_config,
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

struct ThreadLodgeLinuxApp {
    tab: Tab,
    cfg: Config,
    load_error: Option<String>,
    rt: RuntimeEngine,
    topo: CpuTopology,
    procs: Vec<ProcessEntry>,
    sockets: Vec<PortableSocketInfo>,
    services: Vec<PortableServiceInfo>,
    profiles: Vec<PowerProfileInfo>,
    sensor: PortableSensorSnapshot,
    cpu_hist: VecDeque<f32>,
    guard_enabled: bool,
    status_line: String,
    proc_filter: String,
    svc_filter: String,
    net_filter: String,
    new_rule_proc: String,
    new_rule_prio: PriorityClass,
    new_rule_io: Option<IoPriority>,
    new_rule_os: RuleOs,
    sync_path: String,
    last_tick: Instant,
    last_sensor: Instant,
    live_status: Arc<Mutex<LiveStatusPayload>>,
    quit_flag: Arc<AtomicBool>,
    ipc_server: Option<IpcServer>,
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
        let mut rt = RuntimeEngine::default();
        let procs = rt.snapshot_with_cpu();
        let mem = memory_status();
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
            procs,
            sockets: Vec::new(),
            services: Vec::new(),
            profiles: list_profiles(),
            sensor: sample_once(),
            cpu_hist: VecDeque::with_capacity(60),
            guard_enabled,
            status_line: "Ready (Linux)".into(),
            proc_filter: String::new(),
            svc_filter: String::new(),
            net_filter: String::new(),
            new_rule_proc: String::new(),
            new_rule_prio: PriorityClass::BelowNormal,
            new_rule_io: None,
            new_rule_os: RuleOs::Any,
            sync_path: default_sync,
            last_tick: Instant::now() - Duration::from_secs(10),
            last_sensor: Instant::now() - Duration::from_secs(10),
            live_status,
            quit_flag,
            ipc_server,
            tray_tex: None,
            update_info: None,
            update_status: String::new(),
            _single,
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
                IpcRequest::ReloadConfig => match load_config() {
                    Ok(c) => {
                        let n = c.rules.len();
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
                    AppAction::ReloadConfig => match load_config() {
                        Ok(c) => {
                            let n = c.rules.len();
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

    fn update_tray_preview(&mut self, ctx: &egui::Context) {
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
        }
    }
}

impl eframe::App for ThreadLodgeLinuxApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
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
                st.cpu_pct = cpu;
                st.ram_pct = mem.load_pct;
                st.restrained_count = self.rt.restrained_count();
                st.rules_count = self.cfg.rules.len();
            }
        }
        if self.last_sensor.elapsed() >= Duration::from_secs(2) {
            self.last_sensor = Instant::now();
            self.sensor = sample_once();
            self.update_tray_preview(ctx);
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
                    Tab::Settings => self.render_settings(ui),
                }
            });

        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl ThreadLodgeLinuxApp {
    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let mem = memory_status();
        let cpu = self.cpu_hist.back().copied().unwrap_or(0.0);
        ui.heading(RichText::new("Overview").color(TEXT_PRIMARY));
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            fluent_card(ui, |ui| {
                ui.set_min_width(170.0);
                ui.label(RichText::new("CPU Usage").color(TEXT_SECONDARY));
                ui.label(RichText::new(format!("{cpu:.1}%")).strong().size(24.0).color(ACCENT_BLUE));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(170.0);
                ui.label(RichText::new("Memory").color(TEXT_SECONDARY));
                ui.label(RichText::new(format!("{}% ({} MB)", mem.load_pct, mem.used_mb)).strong().size(20.0).color(TEXT_PRIMARY));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(170.0);
                ui.label(RichText::new("Active Rules").color(TEXT_SECONDARY));
                let active_os = self.cfg.rules.iter().filter(|r| r.enabled && r.applies_to_current_os()).count();
                ui.label(RichText::new(format!("{active_os} / {}", self.cfg.rules.len())).strong().size(24.0).color(STATUS_GREEN));
            });
            fluent_card(ui, |ui| {
                ui.set_min_width(170.0);
                ui.label(RichText::new("CPU Temp").color(TEXT_SECONDARY));
                let t = self.sensor.cpu_temp_c.map(|v| format!("{v:.1} °C")).unwrap_or_else(|| "--".into());
                ui.label(RichText::new(t).strong().size(24.0).color(STATUS_AMBER));
            });
        });
        ui.add_space(12.0);
        fluent_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Top CPU Processes").strong().color(TEXT_PRIMARY));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(egui::Button::new("Apply Rules Now").fill(ACCENT_BTN)).clicked() {
                        let rep = apply_pass(&self.cfg, false, None);
                        self.status_line = format!("Applied {} (errors {})", rep.applied_count, rep.error_count);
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
            ui.add(egui::TextEdit::singleline(&mut self.proc_filter).hint_text("Filter processes..."));
            if ui.button("Refresh").clicked() {
                self.procs = self.rt.snapshot_with_cpu();
            }
        });
        ui.add_space(8.0);
        let q = self.proc_filter.to_ascii_lowercase();
        let mut list: Vec<&ProcessEntry> = self
            .procs
            .iter()
            .filter(|p| q.is_empty() || p.normalized_name.contains(&q) || p.pid.to_string().contains(&q))
            .collect();
        list.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for p in list.into_iter().take(200) {
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H - 6.0);
                        ui.label(RichText::new(format!("{:>6}", p.pid)).monospace().color(TEXT_MUTED));
                        ui.label(RichText::new(&p.name).color(TEXT_PRIMARY));
                        fluent_badge(ui, &format!("nice {}", p.nice), TEXT_SECONDARY);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{:>5.1}%", p.cpu_pct)).monospace().color(ACCENT_BLUE));
                            ui.label(RichText::new(format!("{:>7.1} MB", p.working_set_mb)).monospace().color(TEXT_SECONDARY));
                        });
                    });
                }
            });
        });
    }

    fn render_rules(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Rules (OS-Scoped & GitHub-Syncable)").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        fluent_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_rule_proc).hint_text("process name (e.g. rustc)"));
                egui::ComboBox::from_id_salt("lnx_prio")
                    .selected_text(format!("{:?}", self.new_rule_prio))
                    .show_ui(ui, |ui| {
                        for p in [PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal, PriorityClass::AboveNormal, PriorityClass::High] {
                            ui.selectable_value(&mut self.new_rule_prio, p, format!("{p:?}"));
                        }
                    });
                egui::ComboBox::from_id_salt("lnx_os")
                    .selected_text(self.new_rule_os.label())
                    .show_ui(ui, |ui| {
                        for o in [RuleOs::Any, RuleOs::Linux, RuleOs::Windows] {
                            ui.selectable_value(&mut self.new_rule_os, o, o.label());
                        }
                    });
                if ui.add(egui::Button::new("Add Rule").fill(ACCENT_BTN)).clicked() && !self.new_rule_proc.trim().is_empty() && self.load_error.is_none() {
                    let norm = normalize_proc_name(&self.new_rule_proc);
                    let rule = Rule {
                        id: make_rule_id(&norm),
                        name: format!("{norm} rule"),
                        process_name: norm.clone(),
                        os: self.new_rule_os,
                        executable_path: None,
                        enabled: true,
                        priority: Some(self.new_rule_prio),
                        affinity_mask: None,
                        cpu_sets: None,
                        cpu_preset: None,
                        cpu_cap_pct: None,
                        ideal_processor: None,
                        io_priority: self.new_rule_io,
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
                        disallowed: None,
                        max_instances: None,
                        overflow_priority: None,
                        overflow_io_priority: None,
                        group_mem_limit_mb: None,
                        leak_alert_mb: None,
                        leak_duration_secs: None,
                        group_extender: None,
                        ifeo_persist: None,
                        description: None,
                        updated_at: Utc::now(),
                    };
                    if let Ok((updated, _)) = update_config(|c| {
                        c.rules.retain(|r| !(r.normalized_process_name() == norm && r.os == rule.os));
                        c.rules.push(rule);
                        Ok(())
                    }) {
                        self.cfg = updated;
                        self.new_rule_proc.clear();
                        self.status_line = format!("Saved rule for '{norm}'");
                    }
                }
            });
        });
        ui.add_space(10.0);
        let mut to_remove: Option<String> = None;
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for r in &self.cfg.rules {
                    ui.horizontal(|ui| {
                        ui.set_min_height(theme::ROW_H);
                        let os_col = match r.os {
                            RuleOs::Any => ACCENT_BLUE,
                            RuleOs::Linux => STATUS_GREEN,
                            RuleOs::Windows => TEXT_MUTED,
                        };
                        fluent_badge(ui, r.os.label(), os_col);
                        fluent_badge(ui, if r.enabled { "Enabled" } else { "Disabled" }, if r.enabled { STATUS_GREEN } else { TEXT_MUTED });
                        ui.label(RichText::new(&r.process_name).strong().color(TEXT_PRIMARY));
                        if let Some(p) = r.priority {
                            fluent_badge(ui, &format!("{p:?}"), TEXT_SECONDARY);
                        }
                        if let Some(io) = r.io_priority {
                            fluent_badge(ui, &format!("IO {io:?}"), TEXT_SECONDARY);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Delete").clicked() {
                                to_remove = Some(r.id.clone());
                            }
                        });
                    });
                }
            });
        });
        if let Some(id) = to_remove && self.load_error.is_none()
            && let Ok((updated, _)) = update_config(|c| {
                c.rules.retain(|r| r.id != id);
                Ok(())
            })
        {
            self.cfg = updated;
            self.status_line = "Removed rule".into();
        }
    }

    fn render_performance(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Performance & Hardware").color(TEXT_PRIMARY));
        ui.add_space(10.0);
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
    }

    fn render_network(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Network (/proc/net)").color(TEXT_PRIMARY));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.net_filter).hint_text("Filter process/port/state..."));
            if ui.button("Refresh").clicked() {
                self.sockets = list_connections();
            }
        });
        ui.add_space(8.0);
        let q = self.net_filter.to_ascii_lowercase();
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for s in self.sockets.iter().filter(|s| q.is_empty() || s.process_name.to_ascii_lowercase().contains(&q) || s.state.to_ascii_lowercase().contains(&q) || s.local_port.to_string().contains(&q)).take(250) {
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
            ui.add(egui::TextEdit::singleline(&mut self.svc_filter).hint_text("Filter units..."));
            if ui.button("Refresh").clicked() {
                match list_services() {
                    Ok(list) => self.services = list,
                    Err(e) => self.status_line = e.to_string(),
                }
            }
        });
        ui.add_space(8.0);
        let q = self.svc_filter.to_ascii_lowercase();
        let mut action: Option<(String, bool)> = None;
        fluent_card(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for s in self.services.iter().filter(|s| q.is_empty() || s.name.to_ascii_lowercase().contains(&q) || s.display_name.to_ascii_lowercase().contains(&q)).take(250) {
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

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        let caps = PlatformCapabilities::linux();
        ui.heading(RichText::new("Settings & Portable GitHub Sync").color(TEXT_PRIMARY));
        ui.add_space(10.0);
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
            ui.label(RichText::new(format!("Updates (v{})", env!("CARGO_PKG_VERSION"))).strong().color(TEXT_PRIMARY));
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
            ui.label(RichText::new("Shared Tray Icon Renderer Preview").strong().color(TEXT_PRIMARY));
            ui.horizontal(|ui| {
                if let Some(ref tex) = self.tray_tex {
                    ui.image((tex.id(), Vec2::new(48.0, 48.0)));
                }
                ui.label(RichText::new(format!(
                    "OS: {} | IPC: {} | Services: {} | Network: {} | Windows-only tabs hidden (IFEO/ETW/Tweaks)",
                    caps.os.as_str(),
                    caps.ipc,
                    caps.services,
                    caps.network
                )).color(TEXT_SECONDARY));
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
