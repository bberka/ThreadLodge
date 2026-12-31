use crate::autostart;
use crate::config::{
    BackupEntry, Config, IoPriority, PriorityClass, Rule, config_path,
    default_threadpilot_rules_path, export_backup, import_threadpilot_rules, list_backups,
    load_config, make_rule_id, normalize_proc_name, restore_backup, save_config,
};
use crate::engine::{PidCache, apply_pass};
use crate::win::{ProcessEntry, list_processes, system_stats};
use anyhow::Result;
use chrono::Utc;
use eframe::egui;
use std::time::{Duration, Instant};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Rules,
    Processes,
    Backups,
    SettingsMcp,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ProcSort {
    PrivateMem,
    WorkingSet,
    Threads,
    Name,
}

struct ThreadLodgeApp {
    tab: Tab,
    cfg: Config,
    procs: Vec<ProcessEntry>,
    backups: Vec<BackupEntry>,
    proc_filter: String,
    rule_filter: String,
    proc_sort: ProcSort,
    new_proc_name: String,
    new_priority: PriorityClass,
    new_io: Option<IoPriority>,
    new_affinity: String,
    new_eco: bool,
    status_line: String,
    activity_log: Vec<String>,
    guard_enabled: bool,
    cache: PidCache,
    last_guard_tick: Instant,
    last_proc_refresh: Instant,
    denylist_draft: String,
    backup_label: String,
    dirty: bool,
    autostart_on: bool,
    tray: Option<TrayHandle>,
}

struct TrayHandle {
    _icon: TrayIcon,
    id_open: String,
    id_apply: String,
    item_guard: CheckMenuItem,
    id_guard: String,
    id_quit: String,
}

fn load_icon_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(ICON_PNG).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some((img.into_raw(), w, h))
}

fn build_tray(start_guard: bool) -> Option<TrayHandle> {
    let (rgba, w, h) = load_icon_rgba()?;
    let icon = TrayIconImage::from_rgba(rgba, w, h).ok()?;
    let menu = Menu::new();
    let item_open = MenuItem::new("Open ThreadLodge", true, None);
    let item_guard = CheckMenuItem::new("Guard Enabled", true, start_guard, None);
    let item_apply = MenuItem::new("Apply Rules Now", true, None);
    let item_quit = MenuItem::new("Quit", true, None);
    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();
    let _ = menu.append(&item_open);
    let _ = menu.append(&sep1);
    let _ = menu.append(&item_guard);
    let _ = menu.append(&item_apply);
    let _ = menu.append(&sep2);
    let _ = menu.append(&item_quit);

    let tray = TrayIconBuilder::new()
        .with_tooltip("ThreadLodge")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .ok()?;

    Some(TrayHandle {
        _icon: tray,
        id_open: item_open.id().0.clone(),
        id_apply: item_apply.id().0.clone(),
        id_guard: item_guard.id().0.clone(),
        item_guard,
        id_quit: item_quit.id().0.clone(),
    })
}

impl ThreadLodgeApp {
    fn new(start_guard: bool) -> Self {
        let cfg = load_config().unwrap_or_default();
        let denylist_draft = cfg.settings.short_lived_denylist.join(", ");
        let procs = list_processes(true);
        let backups = list_backups().unwrap_or_default();
        let autostart_on = autostart::status().enabled;
        let tray = build_tray(start_guard);
        Self {
            tab: Tab::Rules,
            cfg,
            procs,
            backups,
            proc_filter: String::new(),
            rule_filter: String::new(),
            proc_sort: ProcSort::PrivateMem,
            new_proc_name: String::new(),
            new_priority: PriorityClass::BelowNormal,
            new_io: None,
            new_affinity: String::new(),
            new_eco: false,
            status_line: "Ready — zero WMI".into(),
            activity_log: Vec::new(),
            guard_enabled: start_guard,
            cache: PidCache::default(),
            last_guard_tick: Instant::now() - Duration::from_secs(10),
            last_proc_refresh: Instant::now(),
            denylist_draft,
            backup_label: String::new(),
            dirty: false,
            autostart_on,
            tray,
        }
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Utc::now().format("%H:%M:%S");
        self.activity_log.insert(0, format!("[{ts}] {}", msg.into()));
        if self.activity_log.len() > 200 {
            self.activity_log.truncate(200);
        }
    }

    fn save(&mut self) {
        if let Err(e) = save_config(&mut self.cfg) {
            self.status_line = format!("Save error: {e}");
        } else {
            self.dirty = false;
            self.status_line = format!("Saved {} rules", self.cfg.rules.len());
        }
    }

    fn run_apply(&mut self, dry_run: bool, use_cache: bool) {
        let report = if use_cache {
            apply_pass(&self.cfg, dry_run, Some(&mut self.cache))
        } else {
            apply_pass(&self.cfg, dry_run, None)
        };
        if !use_cache || report.applied_count > 0 || report.error_count > 0 {
            let msg = format!(
                "{}scanned={} matched={} applied={} skipped={} errors={}",
                if dry_run { "[dry-run] " } else { "" },
                report.scanned_processes,
                report.matched_processes,
                report.applied_count,
                report.skipped_count,
                report.error_count
            );
            self.status_line = msg.clone();
            self.push_log(msg);
        }
    }

    fn refresh_procs(&mut self) {
        self.procs = list_processes(true);
        self.last_proc_refresh = Instant::now();
    }

    fn refresh_backups(&mut self) {
        self.backups = list_backups().unwrap_or_default();
    }
}

impl eframe::App for ThreadLodgeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut tray_open = false;
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                tray_open = true;
            }
        }
        if tray_open {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        let mut tray_actions = Vec::new();
        if let Some(ref tray) = self.tray {
            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                let id = ev.id.0.as_str();
                if id == tray.id_open {
                    tray_actions.push(0u8);
                } else if id == tray.id_apply {
                    tray_actions.push(1);
                } else if id == tray.id_guard {
                    tray_actions.push(2);
                } else if id == tray.id_quit {
                    tray_actions.push(3);
                }
            }
        }
        for act in tray_actions {
            match act {
                0 => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                1 => self.run_apply(false, false),
                2 => {
                    self.guard_enabled = !self.guard_enabled;
                    if let Some(ref tray) = self.tray {
                        tray.item_guard.set_checked(self.guard_enabled);
                    }
                    self.push_log(format!("guard={}", self.guard_enabled));
                }
                3 => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                _ => {}
            }
        }

        let poll = Duration::from_millis(self.cfg.settings.poll_interval_ms.max(500));
        if self.guard_enabled && self.last_guard_tick.elapsed() >= poll {
            self.run_apply(false, true);
            self.last_guard_tick = Instant::now();
        }
        if self.tab == Tab::Processes && self.last_proc_refresh.elapsed() >= Duration::from_secs(3) {
            self.refresh_procs();
        }
        ctx.request_repaint_after(Duration::from_millis(1000));

        // Top toolbar
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("ThreadLodge");
                ui.separator();
                let enabled = self.cfg.rules.iter().filter(|r| r.enabled).count();
                let stats = system_stats();
                ui.label(format!(
                    "{enabled}/{} rules | {:.1} MB private | {} CPUs",
                    self.cfg.rules.len(),
                    stats.self_private_mb,
                    stats.logical_cpus
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Apply Now").clicked() {
                        self.run_apply(false, false);
                    }
                    if ui.button("Dry-Run").clicked() {
                        self.run_apply(true, false);
                    }
                    let guard_label = if self.guard_enabled {
                        "● Guard ON"
                    } else {
                        "○ Guard OFF"
                    };
                    let guard_color = if self.guard_enabled {
                        egui::Color32::from_rgb(80, 200, 120)
                    } else {
                        egui::Color32::from_rgb(220, 120, 100)
                    };
                    let btn = egui::Button::new(egui::RichText::new(guard_label).color(guard_color));
                    if ui.add(btn).clicked() {
                        self.guard_enabled = !self.guard_enabled;
                        if let Some(ref tray) = self.tray {
                            tray.item_guard.set_checked(self.guard_enabled);
                        }
                        self.push_log(format!("guard={}", self.guard_enabled));
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Rules, "Rules");
                ui.selectable_value(&mut self.tab, Tab::Processes, "Processes");
                ui.selectable_value(&mut self.tab, Tab::Backups, "Backups");
                ui.selectable_value(&mut self.tab, Tab::SettingsMcp, "Settings & MCP");
            });
            ui.add_space(2.0);
        });

        // Bottom status bar
        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.status_line);
                if self.dirty {
                    ui.colored_label(egui::Color32::YELLOW, "(unsaved)");
                    if ui.button("Save").clicked() {
                        self.save();
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Rules => self.ui_rules(ui),
            Tab::Processes => self.ui_processes(ui),
            Tab::Backups => self.ui_backups(ui),
            Tab::SettingsMcp => self.ui_settings_mcp(ui),
        });
    }
}

impl ThreadLodgeApp {
    fn ui_rules(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Add:");
            ui.add(egui::TextEdit::singleline(&mut self.new_proc_name).hint_text("process name").desired_width(140.0));
            egui::ComboBox::from_id_salt("new_prio")
                .selected_text(format!("{:?}", self.new_priority))
                .show_ui(ui, |ui| {
                    for p in [
                        PriorityClass::Idle,
                        PriorityClass::BelowNormal,
                        PriorityClass::Normal,
                        PriorityClass::AboveNormal,
                        PriorityClass::High,
                        PriorityClass::Realtime,
                    ] {
                        ui.selectable_value(&mut self.new_priority, p, format!("{p:?}"));
                    }
                });
            egui::ComboBox::from_id_salt("new_io")
                .selected_text(self.new_io.map(|i| format!("IO: {i:?}")).unwrap_or_else(|| "IO: -".into()))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.new_io, None, "None");
                    for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                        ui.selectable_value(&mut self.new_io, Some(io), format!("{io:?}"));
                    }
                });
            ui.add(egui::TextEdit::singleline(&mut self.new_affinity).hint_text("mask e.g. 0xffffc").desired_width(110.0));
            ui.checkbox(&mut self.new_eco, "Eco");
            if ui.button("+ Add").clicked() && !self.new_proc_name.trim().is_empty() {
                let norm = normalize_proc_name(&self.new_proc_name);
                let mask = parse_mask_opt(&self.new_affinity);
                let rule = Rule {
                    id: make_rule_id(&norm),
                    name: format!("{norm} rule"),
                    process_name: norm.clone(),
                    executable_path: None,
                    enabled: true,
                    priority: Some(self.new_priority),
                    affinity_mask: mask,
                    io_priority: self.new_io,
                    memory_priority: None,
                    efficiency_mode: self.new_eco.then_some(true),
                    description: None,
                    updated_at: Utc::now(),
                };
                if let Some(slot) = self.cfg.rules.iter_mut().find(|r| r.normalized_process_name() == norm) {
                    *slot = rule;
                } else {
                    self.cfg.rules.push(rule);
                }
                self.new_proc_name.clear();
                self.save();
            }
        });

        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.rule_filter);
            if ui.button("Import ThreadPilot").clicked() {
                if let Some(p) = default_threadpilot_rules_path() {
                    match import_threadpilot_rules(&p, true, false) {
                        Ok(s) => {
                            self.cfg = load_config().unwrap_or_default();
                            self.status_line = format!("Imported {}/{} rules from ThreadPilot", s.imported, s.total_in_source);
                            self.push_log(self.status_line.clone());
                            self.refresh_backups();
                        }
                        Err(e) => self.status_line = format!("Import failed: {e}"),
                    }
                } else {
                    self.status_line = "ThreadPilot persistent_rules.json not found".into();
                }
            }
        });

        let fl = self.rule_filter.to_ascii_lowercase();
        let mut to_remove: Option<usize> = None;
        let mut changed = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rules_grid").striped(true).num_columns(7).show(ui, |ui| {
                ui.strong("On");
                ui.strong("Process");
                ui.strong("Priority");
                ui.strong("IO");
                ui.strong("Affinity");
                ui.strong("Eco");
                ui.strong("");
                ui.end_row();

                for (idx, rule) in self.cfg.rules.iter_mut().enumerate() {
                    if !fl.is_empty() && !rule.normalized_process_name().contains(&fl) {
                        continue;
                    }
                    if ui.checkbox(&mut rule.enabled, "").changed() {
                        rule.updated_at = Utc::now();
                        changed = true;
                    }
                    ui.label(&rule.process_name);
                    egui::ComboBox::from_id_salt(("rp", idx))
                        .selected_text(rule.priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "-".into()))
                        .show_ui(ui, |ui| {
                            if ui.selectable_value(&mut rule.priority, None, "-").changed() {
                                changed = true;
                            }
                            for p in [
                                PriorityClass::Idle,
                                PriorityClass::BelowNormal,
                                PriorityClass::Normal,
                                PriorityClass::AboveNormal,
                                PriorityClass::High,
                                PriorityClass::Realtime,
                            ] {
                                if ui.selectable_value(&mut rule.priority, Some(p), format!("{p:?}")).changed() {
                                    changed = true;
                                }
                            }
                        });
                    egui::ComboBox::from_id_salt(("rio", idx))
                        .selected_text(rule.io_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "-".into()))
                        .show_ui(ui, |ui| {
                            if ui.selectable_value(&mut rule.io_priority, None, "-").changed() {
                                changed = true;
                            }
                            for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                                if ui.selectable_value(&mut rule.io_priority, Some(io), format!("{io:?}")).changed() {
                                    changed = true;
                                }
                            }
                        });
                    ui.label(
                        rule.affinity_mask
                            .map(|m| format!("0x{m:x}"))
                            .unwrap_or_else(|| "-".into()),
                    );
                    let mut eco = rule.efficiency_mode.unwrap_or(false);
                    if ui.checkbox(&mut eco, "").changed() {
                        rule.efficiency_mode = eco.then_some(true);
                        changed = true;
                    }
                    if ui.small_button("Delete").clicked() {
                        to_remove = Some(idx);
                    }
                    ui.end_row();
                }
            });
        });

        if let Some(idx) = to_remove {
            self.cfg.rules.remove(idx);
            changed = true;
        }
        if changed {
            self.save();
        }
    }

    fn ui_processes(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.proc_filter);
            ui.separator();
            ui.selectable_value(&mut self.proc_sort, ProcSort::PrivateMem, "Priv RAM");
            ui.selectable_value(&mut self.proc_sort, ProcSort::WorkingSet, "WS RAM");
            ui.selectable_value(&mut self.proc_sort, ProcSort::Threads, "Threads");
            ui.selectable_value(&mut self.proc_sort, ProcSort::Name, "Name");
            if ui.button("Refresh").clicked() {
                self.refresh_procs();
            }
        });

        let fl = self.proc_filter.to_ascii_lowercase();
        let mut rows: Vec<&ProcessEntry> = self
            .procs
            .iter()
            .filter(|p| fl.is_empty() || p.normalized_name.contains(&fl))
            .collect();

        match self.proc_sort {
            ProcSort::PrivateMem => rows.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb)),
            ProcSort::WorkingSet => rows.sort_by(|a, b| b.working_set_mb.total_cmp(&a.working_set_mb)),
            ProcSort::Threads => rows.sort_by(|a, b| b.threads.cmp(&a.threads)),
            ProcSort::Name => rows.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name)),
        }
        rows.truncate(120);

        let mut add_for: Option<String> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("procs_grid").striped(true).num_columns(6).show(ui, |ui| {
                ui.strong("PID");
                ui.strong("Priv MB");
                ui.strong("WS MB");
                ui.strong("Threads");
                ui.strong("Name");
                ui.strong("");
                ui.end_row();
                for p in rows {
                    ui.label(p.pid.to_string());
                    ui.label(format!("{:.1}", p.private_mb));
                    ui.label(format!("{:.1}", p.working_set_mb));
                    ui.label(p.threads.to_string());
                    ui.label(&p.name);
                    if ui.small_button("+ Rule").clicked() {
                        add_for = Some(p.normalized_name.clone());
                    }
                    ui.end_row();
                }
            });
        });

        if let Some(name) = add_for {
            self.new_proc_name = name;
            self.tab = Tab::Rules;
        }
    }

    fn ui_backups(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Label:");
            ui.add(egui::TextEdit::singleline(&mut self.backup_label).hint_text("optional").desired_width(160.0));
            if ui.button("Export Backup").clicked() {
                let lbl = (!self.backup_label.trim().is_empty()).then_some(self.backup_label.trim());
                match export_backup(lbl) {
                    Ok(p) => {
                        self.status_line = format!("Exported {}", p.display());
                        self.backup_label.clear();
                        self.refresh_backups();
                    }
                    Err(e) => self.status_line = format!("Backup failed: {e}"),
                }
            }
            if ui.button("Refresh").clicked() {
                self.refresh_backups();
            }
        });
        ui.separator();

        let mut restore_target: Option<String> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("backups_grid").striped(true).num_columns(4).show(ui, |ui| {
                ui.strong("Name");
                ui.strong("Size");
                ui.strong("Modified (UTC)");
                ui.strong("");
                ui.end_row();
                for b in &self.backups {
                    ui.label(&b.name);
                    ui.label(format!("{} B", b.size_bytes));
                    ui.label(&b.modified_utc);
                    if ui.small_button("Restore").clicked() {
                        restore_target = Some(b.name.clone());
                    }
                    ui.end_row();
                }
            });
        });

        if let Some(name) = restore_target {
            match restore_backup(&name) {
                Ok(cfg) => {
                    self.cfg = cfg;
                    self.denylist_draft = self.cfg.settings.short_lived_denylist.join(", ");
                    self.status_line = format!("Restored {} rules from {name}", self.cfg.rules.len());
                    self.refresh_backups();
                }
                Err(e) => self.status_line = format!("Restore failed: {e}"),
            }
        }
    }

    fn ui_settings_mcp(&mut self, ui: &mut egui::Ui) {
        ui.heading("Daemon & Guard");
        ui.horizontal(|ui| {
            ui.label("Poll interval (ms):");
            if ui
                .add(egui::Slider::new(&mut self.cfg.settings.poll_interval_ms, 500..=15000))
                .changed()
            {
                self.dirty = true;
            }
        });
        if ui
            .checkbox(&mut self.cfg.settings.skip_denylist, "Skip short-lived CLI denylist")
            .changed()
        {
            self.dirty = true;
        }
        ui.label("Short-lived denylist (comma separated):");
        if ui.text_edit_singleline(&mut self.denylist_draft).changed() {
            self.cfg.settings.short_lived_denylist = self
                .denylist_draft
                .split(',')
                .map(|s| normalize_proc_name(s))
                .filter(|s| !s.is_empty())
                .collect();
            self.dirty = true;
        }
        if ui.button("Save Settings").clicked() {
            self.save();
        }
        if ui
            .checkbox(&mut self.autostart_on, "Start daemon on Windows sign-in")
            .changed()
        {
            let res = if self.autostart_on {
                autostart::install(None)
            } else {
                autostart::remove()
            };
            match res {
                Ok(s) => {
                    self.autostart_on = s.enabled;
                    self.status_line = format!("Autostart {}", if s.enabled { "enabled" } else { "disabled" });
                }
                Err(e) => {
                    self.autostart_on = autostart::status().enabled;
                    self.status_line = format!("Autostart error: {e}");
                }
            }
        }
        ui.label(format!("Config: {}", config_path().display()));

        ui.separator();
        ui.heading("MCP Server Config (for AI agents)");
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().replace('\\', "\\\\"))
            .unwrap_or_else(|_| "threadlodge.exe".into());
        let snippet = format!(
            "{{\n  \"mcpServers\": {{\n    \"threadlodge\": {{\n      \"command\": \"{exe}\",\n      \"args\": [\"mcp\"]\n    }}\n  }}\n}}"
        );
        ui.code(&snippet);
        if ui.button("Copy MCP JSON").clicked() {
            ui.ctx().copy_text(snippet);
            self.status_line = "Copied MCP config JSON to clipboard".into();
        }

        ui.separator();
        ui.heading("Recent Activity");
        egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
            for line in &self.activity_log {
                ui.monospace(line);
            }
        });
    }
}

fn parse_mask_opt(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn run_gui(start_guard: bool) -> Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ThreadLodge")
        .with_inner_size([980.0, 620.0])
        .with_min_inner_size([720.0, 460.0]);
    if let Some((rgba, width, height)) = load_icon_rgba() {
        viewport = viewport.with_icon(egui::IconData {
            rgba,
            width,
            height,
        });
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "ThreadLodge",
        options,
        Box::new(move |_cc| Ok(Box::new(ThreadLodgeApp::new(start_guard)))),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;
    Ok(())
}
