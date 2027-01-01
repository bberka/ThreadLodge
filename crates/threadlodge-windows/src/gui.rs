use crate::autostart;
use crate::config::{
    AppAction, BackupEntry, Config, CpuPreset, DaemonSettings, GameBoostMode, GpuPreference,
    GpuPriority, HotkeyBinding, ImportSource, IoPriority, MemoryPriority, PresetKind,
    PriorityClass, Rule, RuleOs, StartPage, TrayBgStyle, TrayColorMode, TrayIconMode, TrayMetric,
    UpdateSpeed, apply_preset, config_path, config_revision, default_process_lasso_path,
    default_threadpilot_rules_path, delete_backup, export_backup, import_rules,
    import_rules_from_str, list_backups, load_config, make_rule_id, normalize_proc_name,
    parse_cpu_sets, restore_backup, save_config_if_revision, update_config,
};
use crate::engine::apply_pass;
use crate::hotkeys::HotkeyManager;
use crate::ipc::{
    IpcRequest, IpcResponse, IpcServer, LiveStatusPayload, SingleInstanceGuard,
    acquire_single_instance, send_request,
};
use crate::tray_render::{metric_value, render_signature, render_tray_rgba, render_unavailable_rgba};
use crate::power::{
    PowerPlan, activate_anti_stutter_plan, list_power_plans, restore_anti_stutter_plan,
    set_active_plan,
};
use crate::runtime::{RuntimeEngine, SchedulerMode};
use crate::sensors::{SensorMonitor, SensorSnapshot};
use crate::startup::{
    StartupEntry, delete_startup_entry, list_startup_entries, set_startup_enabled,
};
use crate::telemetry::{clear_usage_log, prune_usage_log, summarize_usage, telemetry_status};
use crate::tweaks::{TweakItem, list_tweaks, open_uri, set_tweak};
use crate::win::{
    MemoryCleanAction, MemoryStatus, ProcessEntry, StandbyInfo, SystemStats, TimerResInfo,
    foreground_pid, is_elevated, memory_status, open_file_location, pick_open_file,
    relaunch_elevated, restart_process, run_memory_clean, set_app_gpu_preference,
    set_process_cpu_set_ids, set_process_eco_mode, set_process_ignore_timer_res,
    set_process_priority, show_own_window, standby_memory_info, system_stats,
    terminate_process_tree, terminate_process_verified, timer_resolution_ms, trim_working_set,
};
use anyhow::Result;
use chrono::Utc;
use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, Layout, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2, pos2,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{
    Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

const ICON_PNG: &[u8] = include_bytes!("../../../assets/icon.png");

// Windows 11 Fluent Dark Palette (sourced from threadlodge_core::theme)
use threadlodge_core::theme;
const fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}
pub(crate) const BG_APP: Color32 = rgb(theme::BG_APP_RGB);
const BG_RAIL: Color32 = rgb(theme::BG_RAIL_RGB);
pub(crate) const BG_CARD: Color32 = rgb(theme::BG_CARD_RGB);
pub(crate) const BG_INPUT: Color32 = rgb(theme::BG_INPUT_RGB);
pub(crate) const BG_BTN: Color32 = rgb(theme::BG_BTN_RGB);
pub(crate) const BG_HOVER: Color32 = rgb(theme::BG_HOVER_RGB);
pub(crate) const BG_POPUP: Color32 = rgb(theme::BG_POPUP_RGB);
pub(crate) const BORDER_SUBTLE: Color32 = rgb(theme::BORDER_SUBTLE_RGB);
pub(crate) const BORDER_INPUT: Color32 = rgb(theme::BORDER_INPUT_RGB);
pub(crate) const ROW_DIVIDER: Color32 = rgb(theme::ROW_DIVIDER_RGB);
pub(crate) const ROW_ALT: Color32 = rgb(theme::ROW_ALT_RGB);
pub(crate) const ROW_HOVER: Color32 = rgb(theme::ROW_HOVER_RGB);
pub(crate) const TEXT_PRIMARY: Color32 = rgb(theme::TEXT_PRIMARY_RGB);
pub(crate) const TEXT_SECONDARY: Color32 = rgb(theme::TEXT_SECONDARY_RGB);
pub(crate) const TEXT_MUTED: Color32 = rgb(theme::TEXT_MUTED_RGB);
pub(crate) const ACCENT_BLUE: Color32 = rgb(theme::ACCENT_BLUE_RGB);
pub(crate) const ACCENT_BTN: Color32 = rgb(theme::ACCENT_BTN_RGB);
pub(crate) const ACCENT_BTN_HOVER: Color32 = rgb(theme::ACCENT_BTN_HOVER_RGB);
pub(crate) const STATUS_GREEN: Color32 = rgb(theme::STATUS_GREEN_RGB);
pub(crate) const STATUS_AMBER: Color32 = rgb(theme::STATUS_AMBER_RGB);
pub(crate) const STATUS_RED: Color32 = rgb(theme::STATUS_RED_RGB);
const GRAPH_MEM: Color32 = rgb(theme::GRAPH_MEM_RGB);

const HISTORY_LEN: usize = 60;
pub(crate) const SCROLL_GUTTER: f32 = theme::SCROLL_GUTTER;
pub(crate) const INPUT_H: f32 = theme::INPUT_H;

pub(crate) fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub(crate) fn font_bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub(crate) fn font_regular(size: f32) -> FontId {
    FontId::proportional(size)
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Performance,
    Processes,
    Rules,
    ProBalance,
    PowerGame,
    Network,
    Services,
    Hardware,
    Tweaks,
    Startup,
    Telemetry,
    Backups,
    Settings,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum ProcSort {
    Pid,
    Cpu,
    Gpu,
    Vram,
    Io,
    Faults,
    Handles,
    PrivateMem,
    WorkingSet,
    Threads,
    Name,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum RuleSort {
    Enabled,
    Name,
    Priority,
    Io,
    Mem,
    Affinity,
    Eco,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum BackupSort {
    Name,
    Size,
    Modified,
}

#[derive(Clone, Copy)]
pub(crate) enum MenuIcon {
    Plus,
    Trim,
    Priority,
    List,
    Copy,
    Trash,
    Power,
    Restore,
}

struct RuleDraft {
    editing_id: Option<String>,
    process_name: String,
    name: String,
    enabled: bool,
    priority: Option<PriorityClass>,
    io_priority: Option<IoPriority>,
    memory_priority: Option<MemoryPriority>,
    cpu_preset: Option<CpuPreset>,
    affinity_mask: String,
    cpu_sets: String,
    cpu_cap_pct: String,
    ideal_processor: String,
    page_priority: Option<u32>,
    gpu_priority: Option<GpuPriority>,
    gpu_preference: Option<GpuPreference>,
    keep_precise_timers: Option<bool>,
    efficiency_mode: bool,
    power_plan_guid: Option<String>,
    instance_balancer: bool,
    inherit_children: bool,
    keep_awake: bool,
    pinned: bool,
    watchdog: bool,
    watchdog_args: String,
    disallowed: bool,
    max_instances: String,
    overflow_priority: Option<PriorityClass>,
    overflow_io_priority: Option<IoPriority>,
    group_mem_limit_mb: String,
    leak_alert_mb: String,
    leak_duration_secs: String,
    group_extender: bool,
    ifeo_persist: bool,
    description: String,
}

impl RuleDraft {
    fn from_rule(r: &Rule) -> Self {
        Self {
            editing_id: Some(r.id.clone()),
            process_name: r.process_name.clone(),
            name: r.name.clone(),
            enabled: r.enabled,
            priority: r.priority,
            io_priority: r.io_priority,
            memory_priority: r.memory_priority,
            cpu_preset: r.cpu_preset,
            affinity_mask: r.affinity_mask.map(|m| format!("0x{m:x}")).unwrap_or_default(),
            cpu_sets: r
                .cpu_sets
                .as_ref()
                .map(|v| v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(","))
                .unwrap_or_default(),
            cpu_cap_pct: r.cpu_cap_pct.map(|c| c.to_string()).unwrap_or_default(),
            ideal_processor: r.ideal_processor.map(|c| c.to_string()).unwrap_or_default(),
            page_priority: r.page_priority,
            gpu_priority: r.gpu_priority,
            gpu_preference: r.gpu_preference,
            keep_precise_timers: r.keep_precise_timers,
            efficiency_mode: r.efficiency_mode.unwrap_or(false),
            power_plan_guid: r.power_plan_guid.clone(),
            instance_balancer: r.instance_balancer.unwrap_or(false),
            inherit_children: r.inherit_children.unwrap_or(false),
            keep_awake: r.keep_awake.unwrap_or(false),
            pinned: r.pinned.unwrap_or(false),
            watchdog: r.watchdog.unwrap_or(false),
            watchdog_args: r.watchdog_args.clone().unwrap_or_default(),
            disallowed: r.disallowed.unwrap_or(false),
            max_instances: r.max_instances.map(|v| v.to_string()).unwrap_or_default(),
            overflow_priority: r.overflow_priority,
            overflow_io_priority: r.overflow_io_priority,
            group_mem_limit_mb: r.group_mem_limit_mb.map(|v| v.to_string()).unwrap_or_default(),
            leak_alert_mb: r.leak_alert_mb.map(|v| v.to_string()).unwrap_or_default(),
            leak_duration_secs: r.leak_duration_secs.map(|v| v.to_string()).unwrap_or_default(),
            group_extender: r.group_extender.unwrap_or(false),
            ifeo_persist: r.ifeo_persist.unwrap_or(false),
            description: r.description.clone().unwrap_or_default(),
        }
    }

    fn apply_to_rule(&self, existing: Option<&Rule>) -> Result<Rule, String> {
        let norm = normalize_proc_name(&self.process_name);
        if norm.is_empty() {
            return Err("Process name cannot be empty.".into());
        }
        let affinity_mask = if self.affinity_mask.trim().is_empty() {
            None
        } else {
            parse_mask_opt(&self.affinity_mask)
                .ok_or_else(|| "Invalid affinity mask (use hex like 0xffffc or decimal).".to_string())
                .map(Some)?
        };
        let cpu_sets = if self.cpu_sets.trim().is_empty() {
            None
        } else {
            Some(parse_cpu_sets(&self.cpu_sets).map_err(|e| format!("Invalid CPU sets: {e}"))?)
        };
        let cpu_cap_pct = if self.cpu_cap_pct.trim().is_empty() {
            None
        } else {
            let v: u32 = self
                .cpu_cap_pct
                .trim()
                .parse()
                .map_err(|_| "CPU cap must be 1–100.".to_string())?;
            if !(1..=100).contains(&v) {
                return Err("CPU cap must be 1–100.".into());
            }
            Some(v)
        };
        let ideal_processor = if self.ideal_processor.trim().is_empty() {
            None
        } else {
            let v: u32 = self
                .ideal_processor
                .trim()
                .parse()
                .map_err(|_| "Ideal processor must be a non-negative integer.".to_string())?;
            Some(v)
        };
        Ok(Rule {
            id: self.editing_id.clone().unwrap_or_else(|| make_rule_id(&norm)),
            name: if self.name.trim().is_empty() {
                format!("{norm} rule")
            } else {
                self.name.trim().to_string()
            },
            process_name: norm,
            os: existing.map(|r| r.os).unwrap_or(RuleOs::Any),
            executable_path: existing.and_then(|r| r.executable_path.clone()),
            enabled: self.enabled,
            priority: self.priority,
            affinity_mask,
            cpu_sets,
            cpu_preset: self.cpu_preset,
            cpu_cap_pct,
            ideal_processor,
            io_priority: self.io_priority,
            memory_priority: self.memory_priority,
            page_priority: self.page_priority,
            gpu_priority: self.gpu_priority,
            gpu_preference: self.gpu_preference,
            keep_precise_timers: self.keep_precise_timers,
            efficiency_mode: self.efficiency_mode.then_some(true),
            power_plan_guid: self.power_plan_guid.clone().filter(|s| !s.is_empty()),
            instance_balancer: self.instance_balancer.then_some(true),
            inherit_children: self.inherit_children.then_some(true),
            keep_awake: self.keep_awake.then_some(true),
            pinned: self.pinned.then_some(true),
            watchdog: self.watchdog.then_some(true),
            watchdog_args: (!self.watchdog_args.trim().is_empty())
                .then(|| self.watchdog_args.trim().to_string()),
            disallowed: self.disallowed.then_some(true),
            max_instances: self.max_instances.trim().parse::<u32>().ok().filter(|&v| v > 0),
            overflow_priority: self.overflow_priority,
            overflow_io_priority: self.overflow_io_priority,
            group_mem_limit_mb: self.group_mem_limit_mb.trim().parse::<u64>().ok().filter(|&v| v > 0),
            leak_alert_mb: self.leak_alert_mb.trim().parse::<u64>().ok().filter(|&v| v > 0),
            leak_duration_secs: self.leak_duration_secs.trim().parse::<u64>().ok().filter(|&v| v > 0),
            group_extender: self.group_extender.then_some(true),
            ifeo_persist: self.ifeo_persist.then_some(true),
            description: (!self.description.trim().is_empty())
                .then(|| self.description.trim().to_string()),
            updated_at: Utc::now(),
        })
    }
}

struct ThreadLodgeApp {
    tab: Tab,
    cfg: Config,
    procs: Vec<ProcessEntry>,
    backups: Vec<BackupEntry>,
    power_plans: Vec<PowerPlan>,
    tweaks: Vec<TweakItem>,
    startup_entries: Vec<StartupEntry>,
    cpu_history: VecDeque<f32>,
    mem_history: VecDeque<f32>,
    gpu_history: VecDeque<f32>,
    proc_filter: String,
    rule_filter: String,
    proc_sort: ProcSort,
    proc_sort_desc: bool,
    rule_sort: RuleSort,
    rule_sort_desc: bool,
    backup_sort: BackupSort,
    backup_sort_desc: bool,
    // New rule form
    new_proc_name: String,
    new_priority: PriorityClass,
    new_io: Option<IoPriority>,
    new_mem_prio: Option<MemoryPriority>,
    new_affinity: String,
    new_cpu_sets: String,
    new_cpu_preset: Option<CpuPreset>,
    new_eco: bool,
    rule_draft: Option<RuleDraft>,
    rule_draft_err: Option<String>,
    // Chip list add drafts
    denylist_add: String,
    pb_excl_add: String,
    game_add: String,
    backup_label: String,
    // Runtime state
    status_line: String,
    guard_enabled: bool,
    rt: RuntimeEngine,
    last_guard_tick: Instant,
    last_proc_refresh: Instant,
    cached_mem: MemoryStatus,
    cached_standby: Option<StandbyInfo>,
    cached_timer: Option<TimerResInfo>,
    cached_stats: SystemStats,
    cached_sensors: SensorSnapshot,
    diag_shared: Arc<Mutex<DiagSnapshot>>,
    diag_tab: Arc<AtomicU8>,
    diag_force: Arc<AtomicBool>,
    diag_seq: u64,
    window_visible: Arc<AtomicBool>,
    heartbeat_stop: Arc<AtomicBool>,
    dirty: bool,
    autostart_on: bool,
    admin_autostart_on: bool,
    registered: bool,
    path_registered: bool,
    path_dir: String,
    quitting: bool,
    start_minimized_pending: bool,
    last_always_on_top: bool,
    last_low_impact: bool,
    pending_eco: Option<(u32, String, bool)>,
    pending_kill: Option<(u32, u64, String, bool)>,
    pending_restart: Option<(u32, u64, String, String)>,
    import_dialog: Option<ImportDialog>,
    confirm_action: Option<ConfirmAction>,
    elevation_dialog: Option<ElevationDialog>,
    hotkeys: Option<HotkeyManager>,
    hotkeys_failed: bool,
    hotkeys_dirty: bool,
    hotkey_draft_combo: String,
    hotkey_draft_action: AppAction,
    config_load_error: Option<String>,
    last_config_rev: Option<(u64, u128)>,
    ipc_server: Option<IpcServer>,
    ipc_live_status: Arc<Mutex<LiveStatusPayload>>,
    ipc_quit_flag: Arc<AtomicBool>,
    ui_child: bool,
    handover_to_tray: bool,
    _single_instance: Option<SingleInstanceGuard>,
    tray_sig: u64,
    tray_cpu_hist: VecDeque<f32>,
    last_tray_update: Instant,
    tray_preview_tex: Option<egui::TextureHandle>,
    tray_preview_sig: u64,
    usage_cache_rev: Option<(u64, u128)>,
    usage_cache: Option<(crate::telemetry::TelemetryStatus, crate::telemetry::UsageSummary)>,
    bg_tx: mpsc::Sender<BgResult>,
    bg_rx: Receiver<BgResult>,
    bg_busy: bool,
    apply_busy: bool,
    apply_busy_flag: Arc<AtomicBool>,
    is_admin: bool,
    tray: Option<TrayHandle>,
    extra: crate::gui_extra::ExtraUiState,
    icon_cache: crate::icons::IconCache,
    scroll_cfg: (u32, u32, Instant),
}

#[derive(Clone)]
struct DiagSnapshot {
    seq: u64,
    mem: MemoryStatus,
    standby: Option<StandbyInfo>,
    timer: Option<TimerResInfo>,
    stats: SystemStats,
    sensors: SensorSnapshot,
}

enum ConfirmAction {
    DeleteRule(String, String),
    DeleteStartup(usize, String),
    DeleteBackup(String),
    RestoreBackup(String),
    ClearUsageLog,
    UnregisterApp,
    ResetSettings,
    MemoryClean(MemoryCleanAction),
}

struct ElevationDialog {
    title: String,
    reason: String,
    ps_script: String,
}

struct ImportDialog {
    source: ImportSource,
    path: String,
    paste_mode: bool,
    paste_text: String,
    include_disabled: bool,
    replace: bool,
    error: Option<String>,
    picking: bool,
}

struct TrayHandle {
    icon: TrayIcon,
    id_open: String,
    item_guard: CheckMenuItem,
    id_guard: String,
    item_pb: CheckMenuItem,
    id_pb: String,
    item_game: CheckMenuItem,
    id_game: String,
    item_awake: CheckMenuItem,
    id_awake: String,
    id_apply: String,
    id_trim: String,
    id_quit: String,
    open_flag: Arc<AtomicBool>,
    menu_rx: Receiver<String>,
}

fn load_icon_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory(ICON_PNG).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some((img.into_raw(), w, h))
}

fn build_tray(start_guard: bool, cfg: &Config, ctx: &egui::Context) -> Option<TrayHandle> {
    let (rgba, w, h) = load_icon_rgba()?;
    let icon = TrayIconImage::from_rgba(rgba, w, h).ok()?;
    let menu = Menu::new();
    let item_open = MenuItem::new("Open ThreadLodge", true, None);
    let item_guard = CheckMenuItem::new("Auto-Apply Rules (Guard)", true, start_guard, None);
    let item_pb = CheckMenuItem::new("ProBalance Smooth Mode", true, cfg.probalance.enabled, None);
    let item_game = CheckMenuItem::new("Game Mode (Force Active)", true, cfg.game_mode.manual_active, None);
    let item_awake = CheckMenuItem::new("Keep System Awake", true, cfg.settings.keep_awake, None);
    let item_apply = MenuItem::new("Apply Rules Now", true, None);
    let item_trim = MenuItem::new("Trim Bloated RAM Now", true, None);
    let item_quit = MenuItem::new("Quit ThreadLodge", true, None);

    let _ = menu.append(&item_open);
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

    let id_open = item_open.id().0.clone();
    let tray = TrayIconBuilder::new()
        .with_tooltip("ThreadLodge — Zero-WMI Scheduler")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .ok()?;

    // Wake winit/eframe immediately AND unhide via Win32 when the window is hidden in tray.
    let open_flag = Arc::new(AtomicBool::new(false));
    let open_flag_cb = open_flag.clone();
    let ctx_tray = ctx.clone();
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
            let _ = show_own_window("ThreadLodge");
            ctx_tray.request_repaint();
        }
    }));

    let (menu_tx, menu_rx) = mpsc::channel::<String>();
    let id_open_cb = id_open.clone();
    let open_flag_menu = open_flag.clone();
    let ctx_menu = ctx.clone();
    MenuEvent::set_event_handler(Some(move |ev: tray_icon::menu::MenuEvent| {
        if ev.id.0 == id_open_cb {
            open_flag_menu.store(true, Ordering::SeqCst);
            let _ = show_own_window("ThreadLodge");
        }
        let _ = menu_tx.send(ev.id.0);
        ctx_menu.request_repaint();
    }));

    Some(TrayHandle {
        icon: tray,
        id_open,
        id_guard: item_guard.id().0.clone(),
        item_guard,
        id_pb: item_pb.id().0.clone(),
        item_pb,
        id_game: item_game.id().0.clone(),
        item_game,
        id_awake: item_awake.id().0.clone(),
        item_awake,
        id_apply: item_apply.id().0.clone(),
        id_trim: item_trim.id().0.clone(),
        id_quit: item_quit.id().0.clone(),
        open_flag,
        menu_rx,
    })
}

fn load_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let mut load_font = |key: &str, paths: &[&str]| -> bool {
        for path in paths {
            if let Ok(bytes) = std::fs::read(path) {
                fonts
                    .font_data
                    .insert(key.into(), Arc::new(FontData::from_owned(bytes)));
                return true;
            }
        }
        false
    };

    let has_reg = load_font("segoe_reg", &["C:\\Windows\\Fonts\\segoeui.ttf"]);
    let has_semi = load_font("segoe_semi", &["C:\\Windows\\Fonts\\seguisb.ttf"]);
    let has_bold = load_font("segoe_bold", &["C:\\Windows\\Fonts\\segoeuib.ttf"]);
    let has_mono = load_font(
        "win_mono",
        &[
            "C:\\Windows\\Fonts\\CascadiaMono.ttf",
            "C:\\Windows\\Fonts\\consola.ttf",
        ],
    );

    if has_reg {
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_reg".into());
    }

    let semi_family = if has_semi {
        "segoe_semi"
    } else if has_bold {
        "segoe_bold"
    } else if has_reg {
        "segoe_reg"
    } else {
        "Ubuntu-Light"
    };
    let mut semi_list = vec![semi_family.to_string()];
    if has_reg && semi_family != "segoe_reg" {
        semi_list.push("segoe_reg".into());
    }
    fonts
        .families
        .insert(FontFamily::Name("semibold".into()), semi_list);

    let bold_family = if has_bold {
        "segoe_bold"
    } else if has_semi {
        "segoe_semi"
    } else if has_reg {
        "segoe_reg"
    } else {
        "Ubuntu-Light"
    };
    let mut bold_list = vec![bold_family.to_string()];
    if has_reg && bold_family != "segoe_reg" {
        bold_list.push("segoe_reg".into());
    }
    fonts
        .families
        .insert(FontFamily::Name("bold".into()), bold_list);

    if has_mono {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "win_mono".into());
    }

    ctx.set_fonts(fonts);
}

fn apply_fluent_theme(ctx: &egui::Context) {
    load_system_fonts(ctx);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_APP;
    visuals.window_fill = BG_POPUP;
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_INPUT);
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.popup_shadow = egui::Shadow {
        offset: [0, 8],
        blur: 20,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 160),
    };
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = Color32::from_rgb(0x20, 0x20, 0x20);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x00, 0x78, 0xD4, 0xB8);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = BG_BTN;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_INPUT);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0x58, 0x58, 0x58));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = ACCENT_BTN;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    visuals.widgets.open.bg_fill = BG_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.open.corner_radius = CornerRadius::same(5);

    visuals.striped = false;
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size = Vec2::new(36.0, 28.0);
    style.spacing.combo_height = 240.0;
    style.spacing.combo_width = 128.0;
    style.spacing.window_margin = Margin::same(10);
    style.spacing.menu_margin = Margin::same(6);
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.spacing.slider_width = 180.0;
    style.spacing.icon_width = 20.0;
    style.spacing.icon_width_inner = 10.0;
    style.spacing.icon_spacing = 8.0;

    style.text_styles.insert(egui::TextStyle::Heading, font_semibold(18.0));
    style.text_styles.insert(egui::TextStyle::Body, font_regular(13.5));
    style.text_styles.insert(egui::TextStyle::Button, font_regular(13.0));
    style.text_styles.insert(egui::TextStyle::Small, font_regular(12.0));
    style.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(12.0));

    ctx.set_style(style);
}

// --- Crisp vector icons (zero missing glyphs) ---

fn draw_nav_icon(painter: &egui::Painter, c: Pos2, tab: Tab, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    match tab {
        Tab::Performance => {
            painter.line_segment([pos2(c.x - 6.0, c.y + 5.0), pos2(c.x + 6.0, c.y + 5.0)], s);
            let pts = vec![
                pos2(c.x - 6.0, c.y + 2.0),
                pos2(c.x - 2.0, c.y - 2.0),
                pos2(c.x + 1.5, c.y + 1.5),
                pos2(c.x + 6.0, c.y - 5.0),
            ];
            painter.add(Shape::line(pts, s));
        }
        Tab::Processes => {
            for dy in [-4.0_f32, 0.0, 4.0] {
                painter.line_segment([pos2(c.x - 6.0, c.y + dy), pos2(c.x + 6.0, c.y + dy)], s);
            }
        }
        Tab::Rules => {
            for (dy, kx) in [(-4.0_f32, -2.0_f32), (0.0, 2.5), (4.0, -1.0)] {
                painter.line_segment([pos2(c.x - 6.0, c.y + dy), pos2(c.x + 6.0, c.y + dy)], s);
                painter.circle_filled(pos2(c.x + kx, c.y + dy), 2.1, color);
            }
        }
        Tab::ProBalance => {
            let pts = vec![
                pos2(c.x, c.y - 6.0),
                pos2(c.x + 5.5, c.y - 2.5),
                pos2(c.x + 4.5, c.y + 3.0),
                pos2(c.x, c.y + 6.0),
                pos2(c.x - 4.5, c.y + 3.0),
                pos2(c.x - 5.5, c.y - 2.5),
                pos2(c.x, c.y - 6.0),
            ];
            painter.add(Shape::line(pts, s));
        }
        Tab::PowerGame => {
            let r = Rect::from_center_size(pos2(c.x - 0.8, c.y), Vec2::new(11.0, 7.5));
            painter.rect_stroke(r, CornerRadius::same(1), s, egui::StrokeKind::Inside);
            painter.rect_filled(
                Rect::from_center_size(pos2(c.x + 6.0, c.y), Vec2::new(2.0, 3.6)),
                CornerRadius::same(0),
                color,
            );
            painter.rect_filled(r.shrink(2.0), CornerRadius::same(0), color);
        }
        Tab::Network => {
            painter.circle_stroke(c, 5.5, s);
            painter.line_segment([pos2(c.x - 5.5, c.y), pos2(c.x + 5.5, c.y)], s);
            painter.line_segment([pos2(c.x, c.y - 5.5), pos2(c.x, c.y + 5.5)], s);
        }
        Tab::Services => {
            for dy in [-4.0_f32, 0.0, 4.0] {
                painter.circle_filled(pos2(c.x - 4.5, c.y + dy), 1.3, color);
                painter.line_segment([pos2(c.x - 1.5, c.y + dy), pos2(c.x + 5.5, c.y + dy)], s);
            }
        }
        Tab::Hardware => {
            let r = Rect::from_center_size(c, Vec2::new(8.5, 8.5));
            painter.rect_stroke(r, CornerRadius::same(1), s, egui::StrokeKind::Inside);
            for d in [-2.5_f32, 2.5] {
                painter.line_segment([pos2(c.x + d, r.top() - 2.2), pos2(c.x + d, r.top())], s);
                painter.line_segment([pos2(c.x + d, r.bottom()), pos2(c.x + d, r.bottom() + 2.2)], s);
            }
        }
        Tab::Tweaks => {
            painter.line_segment([pos2(c.x - 5.5, c.y - 3.5), pos2(c.x + 5.5, c.y - 3.5)], s);
            painter.circle_filled(pos2(c.x - 2.0, c.y - 3.5), 2.1, color);
            painter.line_segment([pos2(c.x - 5.5, c.y + 3.5), pos2(c.x + 5.5, c.y + 3.5)], s);
            painter.circle_filled(pos2(c.x + 2.5, c.y + 3.5), 2.1, color);
        }
        Tab::Startup => {
            painter.circle_stroke(c, 5.0, s);
            painter.line_segment([pos2(c.x, c.y - 5.5), pos2(c.x, c.y - 1.0)], s);
        }
        Tab::Telemetry => {
            for (dx, h) in [(-4.5_f32, 4.0_f32), (0.0, 9.0), (4.5, 6.5)] {
                let r = Rect::from_min_max(
                    pos2(c.x + dx - 1.5, c.y + 5.0 - h),
                    pos2(c.x + dx + 1.5, c.y + 5.0),
                );
                painter.rect_filled(r, CornerRadius::same(1), color);
            }
        }
        Tab::Backups => {
            let r = Rect::from_center_size(c, Vec2::new(12.0, 10.0));
            painter.rect_stroke(r, CornerRadius::same(1), s, egui::StrokeKind::Inside);
            painter.line_segment(
                [pos2(r.left() + 1.0, r.top() + 3.5), pos2(r.right() - 1.0, r.top() + 3.5)],
                s,
            );
        }
        Tab::Settings => {
            painter.circle_stroke(c, 4.0, s);
            painter.circle_filled(c, 1.4, color);
            for i in 0..8 {
                let ang = (i as f32) * std::f32::consts::FRAC_PI_4;
                let p0 = pos2(c.x + ang.cos() * 4.4, c.y + ang.sin() * 4.4);
                let p1 = pos2(c.x + ang.cos() * 6.3, c.y + ang.sin() * 6.3);
                painter.line_segment([p0, p1], s);
            }
        }
    }
}

fn draw_menu_icon(painter: &egui::Painter, c: Pos2, icon: MenuIcon, color: Color32) {
    let s = Stroke::new(1.3_f32, color);
    match icon {
        MenuIcon::Plus => {
            painter.line_segment([pos2(c.x - 4.5, c.y), pos2(c.x + 4.5, c.y)], s);
            painter.line_segment([pos2(c.x, c.y - 4.5), pos2(c.x, c.y + 4.5)], s);
        }
        MenuIcon::Trim => {
            // Down-arrow compress
            painter.line_segment([pos2(c.x, c.y - 5.0), pos2(c.x, c.y + 2.5)], s);
            painter.line_segment([pos2(c.x - 3.5, c.y - 0.5), pos2(c.x, c.y + 3.0)], s);
            painter.line_segment([pos2(c.x + 3.5, c.y - 0.5), pos2(c.x, c.y + 3.0)], s);
            painter.line_segment([pos2(c.x - 4.5, c.y + 5.0), pos2(c.x + 4.5, c.y + 5.0)], s);
        }
        MenuIcon::Priority => {
            // Speed gauge arc + needle
            painter.circle_stroke(pos2(c.x, c.y + 1.0), 4.8, s);
            painter.line_segment([pos2(c.x, c.y + 1.0), pos2(c.x + 3.0, c.y - 2.0)], s);
        }
        MenuIcon::List => {
            for dy in [-3.5_f32, 0.0, 3.5] {
                painter.circle_filled(pos2(c.x - 4.0, c.y + dy), 1.0, color);
                painter.line_segment([pos2(c.x - 1.5, c.y + dy), pos2(c.x + 4.5, c.y + dy)], s);
            }
        }
        MenuIcon::Copy => {
            let r1 = Rect::from_min_size(pos2(c.x - 4.5, c.y - 4.5), Vec2::new(6.5, 7.0));
            let r2 = Rect::from_min_size(pos2(c.x - 2.0, c.y - 2.0), Vec2::new(6.5, 7.0));
            painter.rect_stroke(r1, CornerRadius::same(1), s, egui::StrokeKind::Inside);
            painter.rect_filled(r2, CornerRadius::same(1), BG_POPUP);
            painter.rect_stroke(r2, CornerRadius::same(1), s, egui::StrokeKind::Inside);
        }
        MenuIcon::Trash => {
            painter.line_segment([pos2(c.x - 4.5, c.y - 3.0), pos2(c.x + 4.5, c.y - 3.0)], s);
            painter.line_segment([pos2(c.x - 1.8, c.y - 4.8), pos2(c.x + 1.8, c.y - 4.8)], s);
            let r = Rect::from_min_max(pos2(c.x - 3.5, c.y - 3.0), pos2(c.x + 3.5, c.y + 4.8));
            painter.rect_stroke(r, CornerRadius::same(1), s, egui::StrokeKind::Inside);
        }
        MenuIcon::Power => {
            painter.circle_stroke(pos2(c.x, c.y + 0.5), 4.5, s);
            painter.line_segment([pos2(c.x, c.y - 5.2), pos2(c.x, c.y + 0.2)], s);
        }
        MenuIcon::Restore => {
            painter.circle_stroke(c, 4.5, s);
            painter.line_segment([pos2(c.x - 4.5, c.y - 3.5), pos2(c.x - 4.5, c.y + 0.2)], s);
            painter.line_segment([pos2(c.x - 4.5, c.y + 0.2), pos2(c.x - 1.0, c.y + 0.2)], s);
        }
    }
}

fn draw_search_icon(painter: &egui::Painter, c: Pos2, color: Color32) {
    let s = Stroke::new(1.5_f32, color);
    painter.circle_stroke(pos2(c.x - 1.2, c.y - 1.2), 4.2, s);
    painter.line_segment([pos2(c.x + 1.8, c.y + 1.8), pos2(c.x + 5.2, c.y + 5.2)], s);
}

fn draw_sort_triangle(painter: &egui::Painter, c: Pos2, desc: bool, color: Color32) {
    let pts = if desc {
        vec![pos2(c.x - 3.5, c.y - 1.8), pos2(c.x + 3.5, c.y - 1.8), pos2(c.x, c.y + 2.5)]
    } else {
        vec![pos2(c.x - 3.5, c.y + 2.0), pos2(c.x + 3.5, c.y + 2.0), pos2(c.x, c.y - 2.3)]
    };
    painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
}

pub(crate) fn draw_chevron_right(painter: &egui::Painter, c: Pos2, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    painter.line_segment([pos2(c.x - 2.0, c.y - 3.5), pos2(c.x + 2.0, c.y)], s);
    painter.line_segment([pos2(c.x + 2.0, c.y), pos2(c.x - 2.0, c.y + 3.5)], s);
}

pub(crate) fn draw_chevron_down(painter: &egui::Painter, c: Pos2, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    painter.line_segment([pos2(c.x - 3.5, c.y - 2.0), pos2(c.x, c.y + 2.0)], s);
    painter.line_segment([pos2(c.x, c.y + 2.0), pos2(c.x + 3.5, c.y - 2.0)], s);
}

pub(crate) fn draw_check(painter: &egui::Painter, c: Pos2, color: Color32) {
    let s = Stroke::new(1.9_f32, color);
    painter.line_segment([pos2(c.x - 4.8, c.y + 0.3), pos2(c.x - 1.2, c.y + 4.0)], s);
    painter.line_segment([pos2(c.x - 1.2, c.y + 4.0), pos2(c.x + 5.0, c.y - 3.8)], s);
}

fn draw_dots_icon(painter: &egui::Painter, c: Pos2, color: Color32) {
    for dx in [-4.5_f32, 0.0, 4.5] {
        painter.circle_filled(pos2(c.x + dx, c.y), 1.5, color);
    }
}

pub(crate) fn draw_close_x(painter: &egui::Painter, c: Pos2, r: f32, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    painter.line_segment([pos2(c.x - r, c.y - r), pos2(c.x + r, c.y + r)], s);
    painter.line_segment([pos2(c.x + r, c.y - r), pos2(c.x - r, c.y + r)], s);
}

pub(crate) fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Subtle Fluent rounded pill badge matching ThreadLodge's dark palette.
/// Custom-painted with a fixed height so it stays compact and vertically centered
/// inside table `cell()` containers (unlike `Frame::show`, which inherits min-height).
pub(crate) fn fluent_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let font = font_semibold(10.8);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let pad_x = 7.0_f32;
    let width = (galley.size().x + pad_x * 2.0).ceil();
    let height = 20.0_f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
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

/// Windows 11 segmented pill switcher matching INPUT_H.
pub(crate) fn fluent_segmented<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    current: &mut T,
    options: &[(&str, T)],
) -> bool {
    let mut changed = false;
    egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (lbl, val) in options {
                    let active = *current == *val;
                    let font = if active { font_semibold(12.5) } else { font_regular(12.5) };
                    let fg = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };
                    let galley = ui.painter().layout_no_wrap((*lbl).to_string(), font, fg);
                    let size = Vec2::new(galley.size().x + 20.0, INPUT_H - 6.0);
                    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    if active {
                        ui.painter().rect_filled(rect, CornerRadius::same(4), BG_HOVER);
                        ui.painter().rect_stroke(
                            rect,
                            CornerRadius::same(4),
                            Stroke::new(1.0_f32, Color32::from_rgb(0x4E, 0x4E, 0x4E)),
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().line_segment(
                            [pos2(rect.left() + 8.0, rect.bottom() - 1.0), pos2(rect.right() - 8.0, rect.bottom() - 1.0)],
                            Stroke::new(2.0_f32, ACCENT_BLUE),
                        );
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(4), Color32::from_rgb(0x26, 0x26, 0x26));
                    }
                    ui.painter().galley(
                        pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0 - if active { 1.0 } else { 0.0 }),
                        galley,
                        if !active && resp.hovered() { TEXT_PRIMARY } else { fg },
                    );
                    let label_owned = (*lbl).to_string();
                    resp.widget_info(move || egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, label_owned.clone()));
                    paint_focus_ring(ui, rect, 4, &resp);
                    if (resp.clicked() || activate_by_keyboard(ui, &resp)) && !active {
                        *current = *val;
                        changed = true;
                    }
                }
            });
        });
    changed
}

pub(crate) fn close_any_menu(ui: &mut egui::Ui) {
    let active_key = egui::Id::new("tl_active_submenu");
    ui.ctx().data_mut(|d| d.remove::<egui::Id>(active_key));
    ui.memory_mut(|m| m.close_popup());
    ui.close_menu();
}

/// Paints a Fluent zebra-striped table row background + hover highlight + bottom divider.
pub(crate) fn paint_table_row(ui: &egui::Ui, row_rect: Rect, hovered: bool, idx: usize) {
    if hovered {
        ui.painter().rect_filled(row_rect, CornerRadius::same(4), ROW_HOVER);
    } else if idx % 2 == 1 {
        ui.painter().rect_filled(row_rect, CornerRadius::same(0), ROW_ALT);
    }
    ui.painter().line_segment(
        [pos2(row_rect.left(), row_rect.bottom()), pos2(row_rect.right(), row_rect.bottom())],
        Stroke::new(1.0_f32, ROW_DIVIDER),
    );
}

// --- Fluent UI Primitives ---

pub(crate) fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).font(font_bold(22.0)).color(TEXT_PRIMARY));
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).font(font_regular(12.5)).color(TEXT_SECONDARY));
    }
    ui.add_space(10.0);
}

pub(crate) fn section_title(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title).font(font_semibold(14.5)).color(TEXT_PRIMARY));
}

pub(crate) fn fluent_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn paint_focus_ring(ui: &egui::Ui, rect: Rect, rounding: u8, resp: &egui::Response) {
    if resp.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(1.0),
            CornerRadius::same(rounding.saturating_add(1)),
            Stroke::new(1.5_f32, ACCENT_BLUE),
            egui::StrokeKind::Outside,
        );
    }
}

fn activate_by_keyboard(ui: &egui::Ui, resp: &egui::Response) -> bool {
    resp.has_focus()
        && ui.input(|i| i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space))
}

pub(crate) fn primary_btn(ui: &mut egui::Ui, label: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_semibold(13.0), Color32::WHITE);
    let size = Vec2::new(galley.size().x + 28.0, INPUT_H);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let bg = if resp.is_pointer_button_down_on() {
        Color32::from_rgb(0x00, 0x62, 0xB0)
    } else if resp.hovered() {
        ACCENT_BTN_HOVER
    } else {
        ACCENT_BTN
    };
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    paint_focus_ring(ui, rect, 5, &resp);
    ui.painter().galley(
        pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0),
        galley,
        Color32::WHITE,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

pub(crate) fn secondary_btn(ui: &mut egui::Ui, label: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let size = Vec2::new(galley.size().x + 24.0, INPUT_H);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let (bg, border) = if resp.hovered() {
        (BG_HOVER, Color32::from_rgb(0x55, 0x55, 0x55))
    } else {
        (BG_BTN, BORDER_INPUT)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    ui.painter().rect_stroke(rect, CornerRadius::same(5), Stroke::new(1.0_f32, border), egui::StrokeKind::Inside);
    paint_focus_ring(ui, rect, 5, &resp);
    ui.painter().galley(
        pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT_PRIMARY,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

fn secondary_btn_tip(ui: &mut egui::Ui, label: &str, tip: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let size = Vec2::new(galley.size().x + 24.0, INPUT_H);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let (bg, border) = if resp.hovered() {
        (BG_HOVER, Color32::from_rgb(0x55, 0x55, 0x55))
    } else {
        (BG_BTN, BORDER_INPUT)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    ui.painter().rect_stroke(rect, CornerRadius::same(5), Stroke::new(1.0_f32, border), egui::StrokeKind::Inside);
    paint_focus_ring(ui, rect, 5, &resp);
    ui.painter().galley(
        pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT_PRIMARY,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_text(tip).on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

pub(crate) fn danger_btn(ui: &mut egui::Ui, label: &str) -> bool {
    let col = STATUS_RED;
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), col);
    let size = Vec2::new(galley.size().x + 24.0, INPUT_H);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let (bg, border) = if resp.hovered() {
        (Color32::from_rgba_unmultiplied(0xFF, 0x7B, 0x72, 0x26), STATUS_RED)
    } else {
        (BG_BTN, BORDER_INPUT)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    ui.painter().rect_stroke(rect, CornerRadius::same(5), Stroke::new(1.0_f32, border), egui::StrokeKind::Inside);
    paint_focus_ring(ui, rect, 5, &resp);
    ui.painter().galley(
        pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0),
        galley,
        col,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

/// Crisp Windows 11 checkbox (20x20 box + pointer cursor on box and label).
fn fluent_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> bool {
    let mut changed = false;
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let total_w = 20.0 + if label.is_empty() { 0.0 } else { 10.0 + galley.size().x };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, 26.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if resp.clicked() || activate_by_keyboard(ui, &resp) {
        *checked = !*checked;
        changed = true;
    }
    let state = *checked;
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, state, label_owned.clone()));
    let box_rect = Rect::from_center_size(pos2(rect.left() + 10.0, rect.center().y), Vec2::new(20.0, 20.0));
    if *checked {
        let bg = if resp.hovered() { ACCENT_BTN_HOVER } else { ACCENT_BTN };
        ui.painter().rect_filled(box_rect, CornerRadius::same(4), bg);
        draw_check(ui.painter(), box_rect.center(), Color32::WHITE);
    } else {
        let bg = if resp.hovered() { BG_HOVER } else { BG_INPUT };
        let border = if resp.hovered() {
            Color32::from_rgb(0x88, 0x88, 0x88)
        } else {
            Color32::from_rgb(0x66, 0x66, 0x66)
        };
        ui.painter().rect_filled(box_rect, CornerRadius::same(4), bg);
        ui.painter().rect_stroke(
            box_rect,
            CornerRadius::same(4),
            Stroke::new(1.3_f32, border),
            egui::StrokeKind::Inside,
        );
    }
    paint_focus_ring(ui, box_rect, 4, &resp);
    if !label.is_empty() {
        ui.painter().galley(
            pos2(box_rect.right() + 10.0, rect.center().y - galley.size().y / 2.0),
            galley,
            TEXT_PRIMARY,
        );
    }
    changed
}

/// Crisp Windows 11 radio button (18x18 ring + pointer cursor on ring and label).
fn fluent_radio<T: PartialEq>(ui: &mut egui::Ui, current: &mut T, value: T, label: &str) -> bool {
    let selected = *current == value;
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let total_w = 18.0 + 10.0 + galley.size().x;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, 26.0), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, selected, label_owned.clone()));
    let c = pos2(rect.left() + 9.0, rect.center().y);
    if selected {
        let bg = if resp.hovered() { ACCENT_BTN_HOVER } else { ACCENT_BTN };
        ui.painter().circle_filled(c, 9.0, bg);
        ui.painter().circle_filled(c, 4.2, Color32::WHITE);
    } else {
        let bg = if resp.hovered() { BG_HOVER } else { BG_INPUT };
        let border = if resp.hovered() {
            Color32::from_rgb(0x88, 0x88, 0x88)
        } else {
            Color32::from_rgb(0x66, 0x66, 0x66)
        };
        ui.painter().circle_filled(c, 9.0, bg);
        ui.painter().circle_stroke(c, 9.0, Stroke::new(1.3_f32, border));
    }
    if resp.has_focus() {
        ui.painter().circle_stroke(c, 11.0, Stroke::new(1.5_f32, ACCENT_BLUE));
    }
    ui.painter().galley(
        pos2(rect.left() + 28.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT_PRIMARY,
    );
    if (resp.clicked() || activate_by_keyboard(ui, &resp)) && !selected {
        *current = value;
        true
    } else {
        false
    }
}

/// Crisp Windows 11 pill toggle switch.
pub(crate) fn fluent_toggle(ui: &mut egui::Ui, on: &mut bool, label: &str) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let size = Vec2::new(38.0, 20.0);
        let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
        if resp.clicked() || activate_by_keyboard(ui, &resp) {
            *on = !*on;
            changed = true;
        }
        let state = *on;
        let a11y_label = if label.is_empty() { "Toggle".to_string() } else { label.to_string() };
        resp.widget_info(move || egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, state, a11y_label.clone()));
        let bg = if *on {
            if resp.hovered() { ACCENT_BTN_HOVER } else { ACCENT_BTN }
        } else if resp.hovered() {
            BG_HOVER
        } else {
            BG_INPUT
        };
        let border = if *on { ACCENT_BTN } else { Color32::from_rgb(0x66, 0x66, 0x66) };
        ui.painter().rect_filled(rect, CornerRadius::same(10), bg);
        ui.painter().rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0_f32, border), egui::StrokeKind::Inside);
        paint_focus_ring(ui, rect, 10, &resp);
        let thumb_x = if *on { rect.right() - 10.0 } else { rect.left() + 10.0 };
        let thumb_col = if *on { Color32::WHITE } else { TEXT_SECONDARY };
        ui.painter().circle_filled(pos2(thumb_x, rect.center().y), 6.5, thumb_col);

        if !label.is_empty() {
            let lbl_resp = ui
                .add(egui::Label::new(RichText::new(label).font(font_regular(13.0)).color(TEXT_PRIMARY)).sense(Sense::click()))
                .on_hover_cursor(CursorIcon::PointingHand);
            if lbl_resp.clicked() {
                *on = !*on;
                changed = true;
            }
        }
    });
    changed
}

pub(crate) fn fluent_text_input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> egui::Response {
    let mut inner_resp: Option<egui::Response> = None;
    egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(10, 0))
        .show(ui, |ui| {
            ui.set_width(width);
            ui.set_height(INPUT_H);
            ui.horizontal_centered(|ui| {
                let r = ui
                    .add(
                        egui::TextEdit::singleline(value)
                            .frame(false)
                            .hint_text(RichText::new(hint).color(TEXT_MUTED))
                            .desired_width((width - 20.0).max(40.0))
                            .font(font_regular(13.0)),
                    )
                    .on_hover_cursor(CursorIcon::Text);
                inner_resp = Some(r);
            });
        });
    inner_resp.unwrap()
}

pub(crate) fn fluent_search_box(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
    let w = width.min(ui.available_width().max(180.0));
    egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 0))
        .show(ui, |ui| {
            ui.set_width(w);
            ui.set_height(INPUT_H);
            ui.horizontal_centered(|ui| {
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
                draw_search_icon(ui.painter(), icon_rect.center(), TEXT_SECONDARY);
                let clear_w = if value.is_empty() { 0.0 } else { 22.0 };
                let text_w = (w - 44.0 - clear_w).max(60.0);
                ui.add(
                    egui::TextEdit::singleline(value)
                        .frame(false)
                        .hint_text(RichText::new(hint).color(TEXT_MUTED))
                        .desired_width(text_w)
                        .font(font_regular(13.0)),
                )
                .on_hover_cursor(CursorIcon::Text);
                if !value.is_empty() {
                    let (x_rect, x_resp) = ui.allocate_exact_size(Vec2::new(18.0, 18.0), Sense::click());
                    let x_col = if x_resp.hovered() { TEXT_PRIMARY } else { TEXT_SECONDARY };
                    draw_close_x(ui.painter(), x_rect.center(), 4.0, x_col);
                    if x_resp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text("Clear").clicked() {
                        value.clear();
                    }
                }
            });
        });
}

fn chip_list_editor(
    ui: &mut egui::Ui,
    title: &str,
    items: &mut Vec<String>,
    draft: &mut String,
    hint: &str,
) -> bool {
    let mut changed = false;
    ui.label(RichText::new(format!("{title} ({})", items.len())).font(font_semibold(13.0)).color(TEXT_PRIMARY));
    ui.add_space(6.0);
    let input_w = (ui.available_width() - 90.0).clamp(140.0, 260.0);
    ui.horizontal(|ui| {
        let resp = fluent_text_input(ui, draft, hint, input_w);
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let clicked = secondary_btn(ui, "Add");
        if (clicked || enter) && !draft.trim().is_empty() {
            let norm = normalize_proc_name(draft);
            if !norm.is_empty() && !items.iter().any(|x| normalize_proc_name(x) == norm) {
                items.push(norm);
                changed = true;
            }
            draft.clear();
        }
    });
    ui.add_space(8.0);
    if items.is_empty() {
        ui.label(RichText::new("No entries yet.").font(font_regular(12.5)).color(TEXT_MUTED));
    } else {
        let mut remove_idx: Option<usize> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            for (i, item) in items.iter().enumerate() {
                egui::Frame::new()
                    .fill(BG_BTN)
                    .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(RichText::new(item).font(font_regular(12.5)).color(TEXT_PRIMARY));
                            let (xr, xresp) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::click());
                            let col = if xresp.hovered() { STATUS_RED } else { TEXT_SECONDARY };
                            draw_close_x(ui.painter(), xr.center(), 3.2, col);
                            if xresp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text("Remove").clicked() {
                                remove_idx = Some(i);
                            }
                        });
                    });
            }
        });
        if let Some(i) = remove_idx {
            items.remove(i);
            changed = true;
        }
    }
    changed
}

// --- Rich Context & 3-Dot Menu Helpers (icons, checkboxes, submenus) ---

pub(crate) fn menu_item_icon(ui: &mut egui::Ui, icon: Option<MenuIcon>, label: &str, danger: bool) -> bool {
    let color = if danger { STATUS_RED } else { TEXT_PRIMARY };
    let icon_col = if danger { STATUS_RED } else { TEXT_SECONDARY };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), color);
    let w = ui.available_width().max(galley.size().x + 44.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 30.0), Sense::click());
    let in_sub = ui.ctx().data(|d| d.get_temp::<bool>(egui::Id::new("tl_in_submenu")).unwrap_or(false));
    if resp.hovered() && !in_sub {
        let active_key = egui::Id::new("tl_active_submenu");
        ui.ctx().data_mut(|d| d.remove::<egui::Id>(active_key));
    }
    if resp.hovered() {
        let bg = if danger {
            Color32::from_rgba_unmultiplied(0xFF, 0x7B, 0x72, 0x24)
        } else {
            BG_HOVER
        };
        ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    }
    if let Some(ic) = icon {
        draw_menu_icon(ui.painter(), pos2(rect.left() + 16.0, rect.center().y), ic, if resp.hovered() { color } else { icon_col });
    }
    ui.painter().galley(
        pos2(rect.left() + 32.0, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

pub(crate) fn menu_checkbox(ui: &mut egui::Ui, checked: bool, label: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let w = ui.available_width().max(galley.size().x + 44.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), Sense::click());
    let in_sub = ui.ctx().data(|d| d.get_temp::<bool>(egui::Id::new("tl_in_submenu")).unwrap_or(false));
    if resp.hovered() && !in_sub {
        let active_key = egui::Id::new("tl_active_submenu");
        ui.ctx().data_mut(|d| d.remove::<egui::Id>(active_key));
    }
    if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(5), BG_HOVER);
    }
    let box_rect = Rect::from_center_size(pos2(rect.left() + 17.0, rect.center().y), Vec2::new(18.0, 18.0));
    if checked {
        ui.painter().rect_filled(box_rect, CornerRadius::same(4), ACCENT_BTN);
        draw_check(ui.painter(), box_rect.center(), Color32::WHITE);
    } else {
        ui.painter().rect_stroke(box_rect, CornerRadius::same(4), Stroke::new(1.3_f32, TEXT_SECONDARY), egui::StrokeKind::Inside);
    }
    ui.painter().galley(
        pos2(rect.left() + 36.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT_PRIMARY,
    );
    let label_owned = label.to_string();
    resp.widget_info(move || egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, checked, label_owned.clone()));
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

pub(crate) fn menu_submenu(
    ui: &mut egui::Ui,
    icon: MenuIcon,
    label: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let active_key = egui::Id::new("tl_active_submenu");
    let menu_id = ui.make_persistent_id(("sub", label));
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_regular(13.0), TEXT_PRIMARY);
    let w = ui.available_width().max(galley.size().x + 62.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 30.0), Sense::click());
    let active_sub = ui.ctx().data(|d| d.get_temp::<egui::Id>(active_key));
    let is_open = active_sub == Some(menu_id);
    if resp.hovered() || is_open {
        ui.painter().rect_filled(rect, CornerRadius::same(5), BG_HOVER);
    }
    let ic_col = if resp.hovered() || is_open { TEXT_PRIMARY } else { TEXT_SECONDARY };
    draw_menu_icon(ui.painter(), pos2(rect.left() + 16.0, rect.center().y), icon, ic_col);
    ui.painter().galley(
        pos2(rect.left() + 32.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT_PRIMARY,
    );
    draw_chevron_right(ui.painter(), pos2(rect.right() - 12.0, rect.center().y), ic_col);

    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if resp.clicked() || resp.hovered() {
        ui.ctx().data_mut(|d| d.insert_temp(active_key, menu_id));
    }
    if !is_open && !(resp.clicked() || resp.hovered()) {
        return;
    }

    // Render submenu cleanly to the right (or flip left near viewport edge).
    let screen = ui.ctx().screen_rect();
    let est_w = 195.0_f32;
    let sub_x = if rect.right() + 4.0 + est_w > screen.right() - 8.0 {
        (rect.left() - est_w - 4.0).max(screen.left() + 8.0)
    } else {
        rect.right() + 4.0
    };
    let sub_y = (rect.top() - 4.0).clamp(screen.top() + 8.0, (screen.bottom() - 180.0).max(screen.top() + 8.0));
    let area_resp = egui::Area::new(menu_id)
        .order(egui::Order::Tooltip)
        .fixed_pos(pos2(sub_x, sub_y))
        .show(ui.ctx(), |ui| {
            egui::Frame::new()
                .fill(BG_POPUP)
                .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                .corner_radius(CornerRadius::same(8))
                .shadow(ui.visuals().popup_shadow)
                .inner_margin(Margin::same(6))
                .show(ui, |ui| {
                    ui.set_min_width(172.0);
                    let in_key = egui::Id::new("tl_in_submenu");
                    ui.ctx().data_mut(|d| d.insert_temp(in_key, true));
                    add_contents(ui);
                    ui.ctx().data_mut(|d| d.insert_temp(in_key, false));
                });
        });

    let pointer_in_sub = ui.ctx().pointer_interact_pos().is_some_and(|p| area_resp.response.rect.expand(8.0).contains(p));
    let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
    if esc || (ui.input(|i| i.pointer.any_click()) && !pointer_in_sub && !resp.hovered()) {
        ui.ctx().data_mut(|d| {
            if d.get_temp::<egui::Id>(active_key) == Some(menu_id) {
                d.remove::<egui::Id>(active_key);
            }
        });
    }
}

pub(crate) fn three_dot_menu(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash,
    add_items: impl FnOnce(&mut egui::Ui),
) {
    let menu_id = ui.make_persistent_id(id);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(30.0, 24.0), Sense::click());
    let is_open = ui.memory(|m| m.is_popup_open(menu_id));
    if resp.hovered() || is_open {
        ui.painter().rect_filled(rect, CornerRadius::same(5), BG_HOVER);
    }
    let dot_col = if resp.hovered() || is_open { TEXT_PRIMARY } else { TEXT_SECONDARY };
    draw_dots_icon(ui.painter(), rect.center(), dot_col);
    paint_focus_ring(ui, rect, 5, &resp);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "More actions".to_string()));
    let resp = resp
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text("More actions");
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(menu_id));
    }
    egui::popup_below_widget(
        ui,
        menu_id,
        &resp,
        egui::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_min_width(195.0);
            add_items(ui);
        },
    );
}

pub(crate) fn cell(
    ui: &mut egui::Ui,
    width: f32,
    height: f32,
    align: Align,
    add: impl FnOnce(&mut egui::Ui),
) {
    let layout = if align == Align::Max {
        Layout::right_to_left(Align::Center)
    } else if align == Align::Center {
        Layout::centered_and_justified(egui::Direction::LeftToRight)
    } else {
        Layout::left_to_right(Align::Center)
    };
    ui.allocate_ui_with_layout(Vec2::new(width, height), layout, |ui| {
        ui.set_min_width(width);
        ui.set_max_width(width);
        ui.set_min_height(height);
        add(ui);
    });
}

pub(crate) fn sort_header_cell(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    active: bool,
    desc: bool,
    align_right: bool,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(4), ROW_HOVER);
    }
    let color = if active { ACCENT_BLUE } else { TEXT_SECONDARY };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_semibold(12.0), color);
    let arrow_space = if active { 12.0 } else { 0.0 };
    let text_x = if align_right {
        rect.right() - 10.0 - arrow_space - galley.size().x
    } else {
        rect.left() + 8.0
    };
    let text_y = rect.center().y - galley.size().y / 2.0;
    ui.painter().galley(pos2(text_x, text_y), galley.clone(), color);
    if active {
        draw_sort_triangle(ui.painter(), pos2(text_x + galley.size().x + 7.0, rect.center().y), desc, ACCENT_BLUE);
    }
    paint_focus_ring(ui, rect, 4, &resp);
    let label_owned = label.trim().to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

pub(crate) fn sort_header_cell_tip(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    active: bool,
    desc: bool,
    align_right: bool,
    tip: &str,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(4), ROW_HOVER);
    }
    let color = if active { ACCENT_BLUE } else { TEXT_SECONDARY };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_semibold(12.0), color);
    let arrow_space = if active { 12.0 } else { 0.0 };
    let text_x = if align_right {
        rect.right() - 10.0 - arrow_space - galley.size().x
    } else {
        rect.left() + 8.0
    };
    let text_y = rect.center().y - galley.size().y / 2.0;
    ui.painter().galley(pos2(text_x, text_y), galley.clone(), color);
    if active {
        draw_sort_triangle(ui.painter(), pos2(text_x + galley.size().x + 7.0, rect.center().y), desc, ACCENT_BLUE);
    }
    paint_focus_ring(ui, rect, 4, &resp);
    let label_owned = label.trim().to_string();
    resp.widget_info(move || egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label_owned.clone()));
    let hit = resp.on_hover_text(tip).on_hover_cursor(CursorIcon::PointingHand);
    hit.clicked() || activate_by_keyboard(ui, &hit)
}

fn draw_sparkline(
    ui: &mut egui::Ui,
    values: &VecDeque<f32>,
    max_val: f32,
    line_color: Color32,
    height: f32,
) {
    let width = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(rect, CornerRadius::same(6), BG_INPUT);
    painter.rect_stroke(rect, CornerRadius::same(6), Stroke::new(1.0_f32, BORDER_SUBTLE), egui::StrokeKind::Inside);
    let grid_col = Color32::from_rgba_unmultiplied(0xFF, 0xFF, 0xFF, 0x0E);
    for i in 1..4 {
        let y = rect.top() + rect.height() * (i as f32 / 4.0);
        painter.line_segment([pos2(rect.left(), y), pos2(rect.right(), y)], Stroke::new(1.0_f32, grid_col));
    }
    for i in 1..6 {
        let x = rect.left() + rect.width() * (i as f32 / 6.0);
        painter.line_segment([pos2(x, rect.top()), pos2(x, rect.bottom())], Stroke::new(1.0_f32, grid_col));
    }
    if values.len() < 2 {
        return;
    }
    let denom = max_val.max(1.0);
    let step = rect.width() / (HISTORY_LEN.saturating_sub(1)) as f32;
    let offset = HISTORY_LEN.saturating_sub(values.len());
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = rect.left() + (offset + i) as f32 * step;
            let frac = (v / denom).clamp(0.0, 1.0);
            let y = rect.bottom() - 2.0 - frac * (rect.height() - 4.0);
            pos2(x, y)
        })
        .collect();
    let fill_col = Color32::from_rgba_unmultiplied(line_color.r(), line_color.g(), line_color.b(), 0x2E);
    let mut mesh = egui::Mesh::default();
    let bottom_y = rect.bottom() - 1.0;
    for pair in points.windows(2) {
        let p0 = pair[0];
        let p1 = pair[1];
        let base = mesh.vertices.len() as u32;
        mesh.colored_vertex(p0, fill_col);
        mesh.colored_vertex(p1, fill_col);
        mesh.colored_vertex(pos2(p1.x, bottom_y), fill_col);
        mesh.colored_vertex(pos2(p0.x, bottom_y), fill_col);
        mesh.add_triangle(base, base + 1, base + 2);
        mesh.add_triangle(base, base + 2, base + 3);
    }
    painter.add(mesh);
    painter.add(Shape::line(points, Stroke::new(1.8_f32, line_color)));
}

/// Normalizes modal dimensions safely so `clamp` never panics even when `desired_*`
/// is smaller than the default minimum or the viewport is tiny.
pub(crate) fn normalize_modal_bounds(screen_w: f32, screen_h: f32, desired_w: f32, desired_h: f32) -> (f32, f32) {
    let avail_w = (screen_w - 48.0).max(160.0);
    let avail_h = (screen_h - 64.0).max(120.0);
    let target_w = desired_w.max(160.0);
    let target_h = desired_h.max(120.0);
    let min_w = target_w.min(320.0).min(avail_w);
    let min_h = target_h.min(220.0).min(avail_h);
    let max_w = avail_w.clamp(min_w, target_w.max(min_w));
    let max_h = avail_h.clamp(min_h, target_h.max(min_h));
    (max_w, max_h)
}

pub(crate) fn fluent_modal_layer(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    desired_w: f32,
    desired_h: f32,
    order: egui::Order,
    body: impl FnOnce(&mut egui::Ui, f32),
    footer: impl FnOnce(&mut egui::Ui),
) -> bool {
    let screen = ctx.screen_rect();
    let (max_w, max_h) = normalize_modal_bounds(screen.width(), screen.height(), desired_w, desired_h);
    let inner_w = (max_w - 32.0).max(140.0);
    let body_max_h = (max_h - 116.0).max(60.0);
    let mut closed = ctx.input(|i| i.key_pressed(egui::Key::Escape));

    // Full-screen translucent dim backdrop blocking stray clicks behind the modal.
    egui::Area::new(egui::Id::new(format!("{id}_backdrop")))
        .order(order)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, Color32::from_black_alpha(150));
            let _ = resp;
        });

    egui::Area::new(egui::Id::new(format!("{id}_card")))
        .order(order)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                .corner_radius(CornerRadius::same(10))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: Color32::from_black_alpha(170),
                })
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);

                    // Pinned Header with explicit X close button
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(title).font(font_semibold(15.0)).color(TEXT_PRIMARY));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (x_rect, x_resp) = ui.allocate_exact_size(Vec2::new(26.0, 26.0), Sense::click());
                            if x_resp.hovered() {
                                ui.painter().rect_filled(x_rect, CornerRadius::same(4), BG_HOVER);
                            }
                            let col = if x_resp.hovered() { TEXT_PRIMARY } else { TEXT_SECONDARY };
                            draw_close_x(ui.painter(), x_rect.center(), 5.0, col);
                            paint_focus_ring(ui, x_rect, 4, &x_resp);
                            x_resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Close dialog".to_string()));
                            let x_hit = x_resp.on_hover_cursor(CursorIcon::PointingHand).on_hover_text("Close (Esc)");
                            if x_hit.clicked() || activate_by_keyboard(ui, &x_hit) {
                                closed = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(8.0);

                    // Strictly bounded scrollable body
                    egui::ScrollArea::vertical()
                        .id_salt(format!("{id}_scroll"))
                        .max_height(body_max_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.set_width((inner_w - 14.0).max(200.0));
                            ui.set_max_width((inner_w - 14.0).max(200.0));
                            body(ui, (inner_w - 14.0).max(200.0));
                        });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(8.0);

                    // Pinned Footer (always visible inside viewport)
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        footer(ui);
                    });
                });
        });

    !closed
}

pub(crate) fn fluent_modal(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    desired_w: f32,
    desired_h: f32,
    body: impl FnOnce(&mut egui::Ui, f32),
    footer: impl FnOnce(&mut egui::Ui),
) -> bool {
    fluent_modal_layer(ctx, id, title, desired_w, desired_h, egui::Order::Foreground, body, footer)
}

pub(crate) fn modal_field(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.label(RichText::new(label).font(font_regular(12.0)).color(TEXT_SECONDARY));
    add(ui);
    ui.add_space(4.0);
}

fn form_row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let avail = ui.available_width();
    if avail < 420.0 {
        ui.label(RichText::new(label).font(font_regular(12.5)).color(TEXT_SECONDARY));
        add(ui);
        ui.add_space(4.0);
    } else {
        ui.horizontal(|ui| {
            cell(ui, 165.0, INPUT_H, Align::Min, |ui| {
                ui.label(RichText::new(label).font(font_regular(13.0)).color(TEXT_SECONDARY));
            });
            add(ui);
        });
    }
}

fn responsive_slider(ui: &mut egui::Ui, val: &mut f64, range: std::ops::RangeInclusive<f64>) -> bool {
    let w = (ui.available_width() - 80.0).clamp(90.0, 260.0);
    ui.spacing_mut().slider_width = w;
    ui.add(egui::Slider::new(val, range)).changed()
}

fn responsive_slider_u64(ui: &mut egui::Ui, val: &mut u64, range: std::ops::RangeInclusive<u64>) -> bool {
    let w = (ui.available_width() - 80.0).clamp(90.0, 260.0);
    ui.spacing_mut().slider_width = w;
    ui.add(egui::Slider::new(val, range)).changed()
}

fn responsive_slider_u32(ui: &mut egui::Ui, val: &mut u32, range: std::ops::RangeInclusive<u32>) -> bool {
    let w = (ui.available_width() - 80.0).clamp(90.0, 260.0);
    ui.spacing_mut().slider_width = w;
    ui.add(egui::Slider::new(val, range)).changed()
}

pub(crate) enum BgResult {
    RestartDone(String, Result<(), String>),
    MemoryCleanDone(MemoryCleanAction, Result<f64, String>),
    AntiStutterActivated(Result<(Option<String>, PowerPlan), String>),
    AntiStutterRestored(Result<Option<String>, String>),
    ImportFilePicked(Option<String>),
    ApplyDone(crate::engine::ApplyReport, u128),
    InspectDone(crate::inspector::ProcessInspection),
    HandlesDone(Result<Vec<crate::handles::HandleMatch>, String>),
    UpdateCheckDone(Result<crate::updater::UpdateInfo, String>),
    UpdateStageDone(Result<(std::path::PathBuf, String), String>),
    NetLoaded(Vec<crate::network::NetConnection>),
    ServicesLoaded(Result<Vec<crate::services::ServiceEntry>, String>),
    PciLoaded(Vec<crate::interrupts::PciInterruptDevice>),
    IfeoLoaded(Vec<crate::ifeo::IfeoEntry>),
    ActionMsg(String, &'static str), // (status_msg, refresh_kind: ""|"net"|"svc"|"pci"|"ifeo")
}

pub(crate) enum ProcAction {
    AddRule(String),
    Inspect(u32, u64, Option<String>),
    Trim(u32, String),
    Eco(u32, String, bool),
    Priority(u32, String, PriorityClass),
    CpuPreset(u32, String, CpuPreset),
    GpuPref(u32, String, String, GpuPreference),
    KeepTimers(u32, String, bool),
    OpenLocation(String),
    Restart(u32, u64, String, String),
    Kill(u32, u64, String, bool), // bool = kill tree
    AddGame(String),
    AddPbExcl(String),
    AddDeny(String),
    CopyText(String),
}

pub(crate) fn render_process_menu(
    ui: &mut egui::Ui,
    pid: u32,
    creation_time_100ns: u64,
    name: &str,
    norm: &str,
    title: Option<&str>,
    exe_path: Option<&str>,
    l3_groups: &[u8],
    action: &mut Option<ProcAction>,
    close_on_pick: bool,
) {
    if menu_item_icon(ui, Some(MenuIcon::Plus), "Create Rule...", false) {
        *action = Some(ProcAction::AddRule(norm.to_string()));
        if close_on_pick { ui.close_menu(); }
    }
    if menu_item_icon(ui, Some(MenuIcon::Trim), "Trim Working Set", false) {
        *action = Some(ProcAction::Trim(pid, name.to_string()));
        if close_on_pick { ui.close_menu(); }
    }
    if menu_checkbox(ui, false, "Enable EcoQoS") {
        *action = Some(ProcAction::Eco(pid, name.to_string(), true));
        if close_on_pick { ui.close_menu(); }
    }
    if menu_item_icon(ui, Some(MenuIcon::Power), "Keep Precise Timers (BG)", false) {
        *action = Some(ProcAction::KeepTimers(pid, name.to_string(), true));
        if close_on_pick { ui.close_menu(); }
    }
    ui.separator();
    menu_submenu(ui, MenuIcon::Priority, "Set Priority", |ui| {
        for (lbl, p) in [
            ("Idle", PriorityClass::Idle),
            ("Below Normal", PriorityClass::BelowNormal),
            ("Normal", PriorityClass::Normal),
            ("Above Normal", PriorityClass::AboveNormal),
            ("High", PriorityClass::High),
        ] {
            if menu_item_icon(ui, None, lbl, false) {
                *action = Some(ProcAction::Priority(pid, name.to_string(), p));
                ui.memory_mut(|m| m.close_popup());
                if close_on_pick { ui.close_menu(); }
            }
        }
    });
    menu_submenu(ui, MenuIcon::Priority, "Set CPU Preset", |ui| {
        for preset in [CpuPreset::All, CpuPreset::PCores, CpuPreset::ECores, CpuPreset::NoSmt] {
            if menu_item_icon(ui, None, &preset.label(), false) {
                *action = Some(ProcAction::CpuPreset(pid, name.to_string(), preset));
                ui.memory_mut(|m| m.close_popup());
                if close_on_pick { ui.close_menu(); }
            }
        }
        for g in l3_groups {
            let preset = CpuPreset::L3Group(*g);
            if menu_item_icon(ui, None, &preset.label(), false) {
                *action = Some(ProcAction::CpuPreset(pid, name.to_string(), preset));
                ui.memory_mut(|m| m.close_popup());
                if close_on_pick { ui.close_menu(); }
            }
        }
    });
    if let Some(exe) = exe_path {
        menu_submenu(ui, MenuIcon::Power, "GPU Preference", |ui| {
            for pref in [
                GpuPreference::Auto,
                GpuPreference::PowerSaving,
                GpuPreference::HighPerformance,
            ] {
                if menu_item_icon(ui, None, pref.label(), false) {
                    *action = Some(ProcAction::GpuPref(pid, name.to_string(), exe.to_string(), pref));
                    ui.memory_mut(|m| m.close_popup());
                    if close_on_pick { ui.close_menu(); }
                }
            }
        });
    }
    menu_submenu(ui, MenuIcon::List, "Add to List", |ui| {
        if menu_item_icon(ui, None, "Game Mode List", false) {
            *action = Some(ProcAction::AddGame(norm.to_string()));
            ui.memory_mut(|m| m.close_popup());
            if close_on_pick { ui.close_menu(); }
        }
        if menu_item_icon(ui, None, "ProBalance Exclusions", false) {
            *action = Some(ProcAction::AddPbExcl(norm.to_string()));
            ui.memory_mut(|m| m.close_popup());
            if close_on_pick { ui.close_menu(); }
        }
        if menu_item_icon(ui, None, "CLI Denylist", false) {
            *action = Some(ProcAction::AddDeny(norm.to_string()));
            ui.memory_mut(|m| m.close_popup());
            if close_on_pick { ui.close_menu(); }
        }
    });
    if menu_item_icon(ui, Some(MenuIcon::List), "Inspect (Threads / DLLs / Net)", false) {
        *action = Some(ProcAction::Inspect(pid, creation_time_100ns, exe_path.map(String::from)));
        if close_on_pick { ui.close_menu(); }
    }
    if let Some(exe) = exe_path {
        ui.separator();
        if menu_item_icon(ui, Some(MenuIcon::List), "Open File Location", false) {
            *action = Some(ProcAction::OpenLocation(exe.to_string()));
            if close_on_pick { ui.close_menu(); }
        }
        if menu_item_icon(ui, Some(MenuIcon::Restore), "Restart Process", false) {
            *action = Some(ProcAction::Restart(pid, creation_time_100ns, name.to_string(), exe.to_string()));
            if close_on_pick { ui.close_menu(); }
        }
    }
    ui.separator();
    menu_submenu(ui, MenuIcon::Copy, "Copy", |ui| {
        if menu_item_icon(ui, None, "Copy PID", false) {
            *action = Some(ProcAction::CopyText(pid.to_string()));
            ui.memory_mut(|m| m.close_popup());
            if close_on_pick { ui.close_menu(); }
        }
        if menu_item_icon(ui, None, "Copy Name", false) {
            *action = Some(ProcAction::CopyText(name.to_string()));
            ui.memory_mut(|m| m.close_popup());
            if close_on_pick { ui.close_menu(); }
        }
        if let Some(t) = title {
            if menu_item_icon(ui, None, "Copy Window Title", false) {
                *action = Some(ProcAction::CopyText(t.to_string()));
                ui.memory_mut(|m| m.close_popup());
                if close_on_pick { ui.close_menu(); }
            }
        }
        if let Some(exe) = exe_path {
            if menu_item_icon(ui, None, "Copy Full Path", false) {
                *action = Some(ProcAction::CopyText(exe.to_string()));
                ui.memory_mut(|m| m.close_popup());
                if close_on_pick { ui.close_menu(); }
            }
        }
    });
    ui.separator();
    if menu_item_icon(ui, Some(MenuIcon::Trash), "End Process", true) {
        *action = Some(ProcAction::Kill(pid, creation_time_100ns, name.to_string(), false));
        if close_on_pick { ui.close_menu(); }
    }
    if menu_item_icon(ui, Some(MenuIcon::Trash), "End Process Tree", true) {
        *action = Some(ProcAction::Kill(pid, creation_time_100ns, name.to_string(), true));
        if close_on_pick { ui.close_menu(); }
    }
}

impl ThreadLodgeApp {
    fn new(
        start_guard: bool,
        start_minimized: bool,
        ui_child: bool,
        single_instance: Option<SingleInstanceGuard>,
        ctx: &egui::Context,
    ) -> Self {
        let (cfg, config_load_error) = match load_config() {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let last_config_rev = config_revision();
        let mut rt = RuntimeEngine::default();
        let procs = rt.snapshot_with_cpu();
        let backups = list_backups().unwrap_or_default();
        let power_plans = list_power_plans();
        let tweaks = list_tweaks();
        let startup_entries = list_startup_entries();
        let is_admin = is_elevated();
        let (bg_tx, bg_rx) = mpsc::channel();
        let (hotkeys, hotkeys_failed, init_status) = if ui_child {
            (None, false, "Connected to background tray host".into())
        } else if let Some(ref err) = config_load_error {
            (None, false, format!("Config load error (saves blocked): {err}"))
        } else if cfg.settings.hotkeys_enabled {
            let ctx_hk = ctx.clone();
            let hk = HotkeyManager::start_with_bindings(
                cfg.settings.hotkeys.bindings.clone(),
                move || ctx_hk.request_repaint(),
            );
            let summary = hk.status.summary();
            if hk.status.any_ok() {
                (Some(hk), false, summary)
            } else {
                (None, true, summary)
            }
        } else {
            (None, false, "Ready — zero WMI".into())
        };
        let ipc_live_status = Arc::new(Mutex::new(LiveStatusPayload {
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            guard_enabled: start_guard,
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
        let ipc_quit_flag = Arc::new(AtomicBool::new(false));
        let ipc_server = if ui_child {
            None
        } else {
            let ctx_ipc = ctx.clone();
            Some(IpcServer::start(
                Arc::clone(&ipc_live_status),
                Arc::clone(&ipc_quit_flag),
                move || ctx_ipc.request_repaint(),
            ))
        };
        let autostart_on = autostart::status().enabled;
        let admin_autostart_on = autostart::admin_status().enabled;
        let registered = autostart::is_registered();
        let p_st = autostart::path_status(None);
        let path_registered = p_st.registered;
        let path_dir = p_st.dir;
        let tray = if ui_child {
            None
        } else {
            build_tray(start_guard, &cfg, ctx)
        };
        let initial_tab = match cfg.settings.default_start_page {
            StartPage::Performance => Tab::Performance,
            StartPage::Processes => Tab::Processes,
            StartPage::Rules => Tab::Rules,
            StartPage::ProBalance => Tab::ProBalance,
            StartPage::PowerGame => Tab::PowerGame,
            StartPage::Tweaks => Tab::Tweaks,
            StartPage::Telemetry => Tab::Telemetry,
            StartPage::Backups => Tab::Backups,
            StartPage::Settings => Tab::Settings,
        };
        let init_top = cfg.settings.always_on_top;
        let cached_mem = memory_status();
        let cached_standby = standby_memory_info();
        let cached_timer = timer_resolution_ms();
        let cached_stats = system_stats();
        let cached_sensors = SensorSnapshot::default();
        let init_tab_code = match initial_tab {
            Tab::Performance => 1u8,
            Tab::ProBalance => 2u8,
            _ => 0u8,
        };
        let diag_shared = Arc::new(Mutex::new(DiagSnapshot {
            seq: 0,
            mem: cached_mem.clone(),
            standby: cached_standby.clone(),
            timer: cached_timer.clone(),
            stats: cached_stats.clone(),
            sensors: cached_sensors.clone(),
        }));
        let diag_tab = Arc::new(AtomicU8::new(init_tab_code));
        let diag_force = Arc::new(AtomicBool::new(true));
        let window_visible = Arc::new(AtomicBool::new(!start_minimized));
        let heartbeat_stop = Arc::new(AtomicBool::new(false));
        {
            let hb_vis = Arc::clone(&window_visible);
            let hb_stop = Arc::clone(&heartbeat_stop);
            let hb_shared = Arc::clone(&diag_shared);
            let hb_tab = Arc::clone(&diag_tab);
            let hb_force = Arc::clone(&diag_force);
            let hb_ctx = ctx.clone();
            let _ = std::thread::Builder::new()
                .name("tl-telemetry".into())
                .spawn(move || {
                    let mut mon = SensorMonitor::new();
                    let mut last_sample = Instant::now() - Duration::from_secs(10);
                    let mut seq = 0u64;
                    while !hb_stop.load(Ordering::Relaxed) {
                        let visible = hb_vis.load(Ordering::Relaxed);
                        let force = hb_force.swap(false, Ordering::Relaxed);
                        if visible && (force || last_sample.elapsed() >= Duration::from_millis(2000)) {
                            let tab_code = hb_tab.load(Ordering::Relaxed);
                            let stats = system_stats();
                            let (mem, standby, timer, sensors) = match tab_code {
                                1 => (
                                    memory_status(),
                                    standby_memory_info(),
                                    timer_resolution_ms(),
                                    mon.sample(),
                                ),
                                2 => (
                                    memory_status(),
                                    standby_memory_info(),
                                    None,
                                    SensorSnapshot::default(),
                                ),
                                _ => (
                                    MemoryStatus { load_pct: 0, total_mb: 0.0, avail_mb: 0.0 },
                                    None,
                                    None,
                                    SensorSnapshot::default(),
                                ),
                            };
                            seq += 1;
                            if let Ok(mut guard) = hb_shared.lock() {
                                guard.seq = seq;
                                guard.stats = stats;
                                if tab_code == 1 || tab_code == 2 {
                                    guard.mem = mem;
                                    guard.standby = standby;
                                }
                                if tab_code == 1 {
                                    guard.timer = timer;
                                    guard.sensors = sensors;
                                }
                            }
                            last_sample = Instant::now();
                            hb_ctx.request_repaint();
                        } else if visible {
                            hb_ctx.request_repaint();
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                });
        }
        let mut extra = crate::gui_extra::ExtraUiState::default();
        if cfg.settings.check_updates_on_startup {
            crate::gui_extra::spawn_update_check(
                cfg.settings.include_prerelease_updates,
                &mut extra,
                bg_tx.clone(),
                ctx,
            );
        }
        Self {
            tab: initial_tab,
            cfg,
            procs,
            backups,
            power_plans,
            tweaks,
            startup_entries,
            cpu_history: VecDeque::with_capacity(HISTORY_LEN),
            mem_history: VecDeque::with_capacity(HISTORY_LEN),
            gpu_history: VecDeque::with_capacity(HISTORY_LEN),
            proc_filter: String::new(),
            rule_filter: String::new(),
            proc_sort: ProcSort::Cpu,
            proc_sort_desc: true,
            rule_sort: RuleSort::Name,
            rule_sort_desc: false,
            backup_sort: BackupSort::Modified,
            backup_sort_desc: true,
            new_proc_name: String::new(),
            new_priority: PriorityClass::BelowNormal,
            new_io: None,
            new_mem_prio: None,
            new_affinity: String::new(),
            new_cpu_sets: String::new(),
            new_cpu_preset: None,
            new_eco: false,
            rule_draft: None,
            rule_draft_err: None,
            denylist_add: String::new(),
            pb_excl_add: String::new(),
            game_add: String::new(),
            backup_label: String::new(),
            status_line: init_status,
            guard_enabled: start_guard,
            rt,
            last_guard_tick: Instant::now() - Duration::from_secs(10),
            last_proc_refresh: Instant::now(),
            cached_mem,
            cached_standby,
            cached_timer,
            cached_stats,
            cached_sensors,
            diag_shared,
            diag_tab,
            diag_force,
            diag_seq: 0,
            window_visible,
            heartbeat_stop,
            dirty: false,
            autostart_on,
            admin_autostart_on,
            registered,
            path_registered,
            path_dir,
            quitting: false,
            start_minimized_pending: start_minimized,
            last_always_on_top: !init_top,
            last_low_impact: false,
            pending_eco: None,
            pending_kill: None,
            pending_restart: None,
            import_dialog: None,
            confirm_action: None,
            elevation_dialog: None,
            hotkeys,
            hotkeys_failed,
            hotkeys_dirty: false,
            hotkey_draft_combo: "Ctrl+Alt+T".into(),
            hotkey_draft_action: AppAction::TrimNow,
            config_load_error,
            last_config_rev,
            ipc_server,
            ipc_live_status,
            ipc_quit_flag,
            ui_child,
            handover_to_tray: false,
            _single_instance: single_instance,
            tray_sig: 0,
            tray_cpu_hist: VecDeque::with_capacity(32),
            last_tray_update: Instant::now() - Duration::from_secs(10),
            tray_preview_tex: None,
            tray_preview_sig: 0,
            usage_cache_rev: None,
            usage_cache: None,
            bg_tx,
            bg_rx,
            bg_busy: false,
            apply_busy: false,
            apply_busy_flag: Arc::new(AtomicBool::new(false)),
            is_admin,
            tray,
            extra,
            icon_cache: crate::icons::IconCache::new(),
            scroll_cfg: {
                let (l, c) = query_win_wheel_scroll();
                (l, c, Instant::now())
            },
        }
    }

    fn sync_tray(&self) {
        if let Some(ref tray) = self.tray {
            tray.item_guard.set_checked(self.guard_enabled);
            tray.item_pb.set_checked(self.cfg.probalance.enabled);
            tray.item_game.set_checked(self.cfg.game_mode.manual_active);
            tray.item_awake.set_checked(self.cfg.settings.keep_awake);
        }
    }

    fn record_history(&mut self) {
        let total_cpu = crate::runtime::total_cpu_pct(&self.procs) as f32;
        let total_mem_gb: f32 =
            (self.procs.iter().map(|p| p.private_mb).sum::<f64>() / 1024.0) as f32;
        self.cpu_history.push_back(total_cpu);
        if self.cpu_history.len() > HISTORY_LEN {
            self.cpu_history.pop_front();
        }
        self.mem_history.push_back(total_mem_gb);
        if self.mem_history.len() > HISTORY_LEN {
            self.mem_history.pop_front();
        }
    }

    fn reload_from_disk(&mut self) -> Result<()> {
        let loaded = load_config()?;
        self.cfg = loaded;
        self.config_load_error = None;
        self.last_config_rev = config_revision();
        self.dirty = false;
        self.hotkeys_dirty = true;
        self.tray_sig = 0;
        self.sync_tray();
        self.status_line = format!("Reloaded config ({} rules)", self.cfg.rules.len());
        Ok(())
    }

    fn save(&mut self) {
        if let Some(ref err) = self.config_load_error {
            self.status_line = format!("Save blocked (fix or reload invalid config first): {err}");
            return;
        }
        match save_config_if_revision(&mut self.cfg, self.last_config_rev) {
            Ok((_path, new_rev)) => {
                self.last_config_rev = new_rev;
                self.dirty = false;
                self.sync_tray();
                self.status_line = format!("Saved ({} rules)", self.cfg.rules.len());
            }
            Err(e) => {
                self.status_line = format!("Save error: {e}");
            }
        }
    }

    fn run_apply(&mut self, dry_run: bool, use_cache: bool) {
        // When running as UI child under tray host, serialize live Apply through the host.
        if self.ui_child && !dry_run {
            match send_request(&IpcRequest::Action {
                action: AppAction::ApplyNow,
            }) {
                Ok(resp) => self.status_line = resp.message,
                Err(e) => self.status_line = format!("Host apply failed: {e}"),
            }
            return;
        }
        if self.apply_busy || self.apply_busy_flag.load(Ordering::Acquire) {
            return;
        }
        if use_cache && !dry_run {
            let (procs, applied, errors) = self.rt.tick(&self.cfg);
            self.procs = procs;
            self.record_history();
            self.last_proc_refresh = Instant::now();
            if applied > 0 || errors > 0 {
                self.status_line = format!(
                    "Applied {applied} | Errors {errors} | Restrained {}",
                    self.rt.probalance.restrained_list().len()
                );
            }
            if let Some(ref tray) = self.tray {
                let _ = tray.icon.set_tooltip(Some(self.rt.tray_tooltip()));
            }
            return;
        }
        self.apply_busy = true;
        self.apply_busy_flag.store(true, Ordering::Release);
        self.status_line = if dry_run {
            "Running rule dry-run...".into()
        } else {
            "Applying rules...".into()
        };
        let cfg = self.cfg.clone();
        let tx = self.bg_tx.clone();
        let busy_flag = Arc::clone(&self.apply_busy_flag);
        if let Err(e) = std::thread::Builder::new()
            .name("tl-apply".into())
            .spawn(move || {
                struct ResetFlag(Arc<AtomicBool>);
                impl Drop for ResetFlag {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _guard = ResetFlag(busy_flag);
                let started = Instant::now();
                let report = apply_pass(&cfg, dry_run, None);
                let elapsed_ms = started.elapsed().as_millis();
                let _ = tx.send(BgResult::ApplyDone(report, elapsed_ms));
            })
        {
            self.apply_busy = false;
            self.apply_busy_flag.store(false, Ordering::Release);
            self.status_line = format!("Failed to spawn apply worker: {e}");
        }
    }

    fn execute_app_action(&mut self, act: AppAction, ctx: &egui::Context) -> String {
        match act {
            AppAction::ToggleWindow => {
                if self.dirty {
                    let msg = "Unsaved edits — save or discard before closing to tray".to_string();
                    self.status_line = msg.clone();
                    return msg;
                }
                if self.ui_child {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    "Window closed to tray".into()
                } else {
                    self.handover_to_tray = true;
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    "Switching to tray host".into()
                }
            }
            AppAction::ShowWindow => {
                self.window_visible.store(true, Ordering::Relaxed);
                let _ = show_own_window("ThreadLodge");
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                self.refresh_diag(true);
                "Window shown".into()
            }
            AppAction::HideWindow => {
                if self.dirty {
                    let msg = "Unsaved edits — save or discard before closing to tray".to_string();
                    self.status_line = msg.clone();
                    return msg;
                }
                if self.ui_child {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    "Window closed to tray".into()
                } else {
                    self.handover_to_tray = true;
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    "Switching to tray host".into()
                }
            }
            AppAction::ToggleGuard => {
                let next = !self.guard_enabled;
                if self.ui_child {
                    match send_request(&IpcRequest::SetGuard { enabled: next }) {
                        Ok(r) => {
                            self.guard_enabled = next;
                            self.status_line = r.message.clone();
                            r.message
                        }
                        Err(e) => format!("Failed to toggle Guard on host: {e}"),
                    }
                } else {
                    self.guard_enabled = next;
                    self.sync_tray();
                    let msg = format!(
                        "Auto-Apply {}",
                        if self.guard_enabled { "enabled" } else { "paused" }
                    );
                    self.status_line = msg.clone();
                    msg
                }
            }
            AppAction::ToggleGameMode => {
                self.cfg.game_mode.enabled = true;
                self.cfg.game_mode.manual_active = !self.cfg.game_mode.manual_active;
                self.save();
                format!(
                    "Game Mode {}",
                    if self.cfg.game_mode.manual_active { "ON" } else { "OFF" }
                )
            }
            AppAction::ToggleProBalance => {
                self.cfg.probalance.enabled = !self.cfg.probalance.enabled;
                self.save();
                format!(
                    "ProBalance {}",
                    if self.cfg.probalance.enabled { "enabled" } else { "disabled" }
                )
            }
            AppAction::ApplyNow => {
                self.run_apply(false, false);
                "Rule apply triggered".into()
            }
            AppAction::TrimNow => {
                let fg = foreground_pid();
                let (cnt, mb) =
                    self.rt
                        .smart_trim
                        .run_now(&self.cfg, &self.procs, fg, &mut self.rt.probalance);
                let msg = format!("SmartTrim: trimmed {cnt} process(es), reclaimed {mb:.1} MB");
                self.status_line = msg.clone();
                msg
            }
            AppAction::ReloadConfig => {
                if self.dirty {
                    let msg = "Refusing reload while GUI has unsaved edits".to_string();
                    self.status_line = msg.clone();
                    msg
                } else {
                    match self.reload_from_disk() {
                        Ok(()) => format!("Reloaded config ({} rules)", self.cfg.rules.len()),
                        Err(e) => format!("Reload failed: {e}"),
                    }
                }
            }
            AppAction::CycleTrayMode => {
                self.cfg.settings.tray_icon.mode = self.cfg.settings.tray_icon.mode.next();
                self.tray_sig = 0;
                self.save();
                format!("Tray mode: {}", self.cfg.settings.tray_icon.mode.label())
            }
            AppAction::CycleTrayMetric => {
                self.cfg.settings.tray_icon.metric = self.cfg.settings.tray_icon.metric.next();
                self.tray_sig = 0;
                self.save();
                format!("Tray metric: {}", self.cfg.settings.tray_icon.metric.label())
            }
        }
    }

    fn current_tray_values(&self) -> (Option<f32>, f32, f32) {
        let cpu = self.cpu_history.back().copied().unwrap_or(0.0);
        let ram = self.cached_mem.load_pct as f32;
        let temp = self.cached_sensors.acpi_temp_c;
        let gpu = if self.cached_sensors.gpu_available {
            Some(self.cached_sensors.gpu_util_pct)
        } else {
            None
        };
        let primary = metric_value(self.cfg.settings.tray_icon.metric, cpu, ram, temp, gpu);
        (primary, ram, cpu)
    }

    fn update_dynamic_tray(&mut self) {
        let interval = Duration::from_millis(self.cfg.settings.tray_icon.refresh_ms.clamp(500, 10_000));
        if self.last_tray_update.elapsed() < interval && self.tray_sig != 0 {
            return;
        }
        self.last_tray_update = Instant::now();
        let (primary_opt, ram, _cpu) = self.current_tray_values();
        if let Some(p) = primary_opt {
            self.tray_cpu_hist.push_back(p);
            if self.tray_cpu_hist.len() > 32 {
                self.tray_cpu_hist.pop_front();
            }
        }
        let Some(ref tray) = self.tray else { return };
        let hist_slice: Vec<f32> = self.tray_cpu_hist.iter().copied().collect();
        let sig = render_signature(&self.cfg.settings.tray_icon, primary_opt, ram, &hist_slice);
        if sig == self.tray_sig {
            return;
        }
        self.tray_sig = sig;
        if self.cfg.settings.tray_icon.mode == TrayIconMode::Logo {
            if let Some((rgba, w, h)) = load_icon_rgba()
                && let Ok(icon) = TrayIconImage::from_rgba(rgba, w, h)
            {
                let _ = tray.icon.set_icon(Some(icon));
            }
        } else if let Some(primary) = primary_opt {
            if let Some(rgba) =
                render_tray_rgba(&self.cfg.settings.tray_icon, primary, ram, &hist_slice)
                && let Ok(icon) = TrayIconImage::from_rgba(
                    rgba,
                    crate::tray_render::ICON_SIZE,
                    crate::tray_render::ICON_SIZE,
                )
            {
                let _ = tray.icon.set_icon(Some(icon));
            }
        } else {
            let rgba = render_unavailable_rgba(&self.cfg.settings.tray_icon);
            if let Ok(icon) = TrayIconImage::from_rgba(
                rgba,
                crate::tray_render::ICON_SIZE,
                crate::tray_render::ICON_SIZE,
            ) {
                let _ = tray.icon.set_icon(Some(icon));
            }
        }
        let metric_lbl = self.cfg.settings.tray_icon.metric.short();
        let tip = if self.cfg.settings.tray_icon.mode == TrayIconMode::Logo {
            self.rt.tray_tooltip()
        } else {
            let val_str = primary_opt
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| "--".into());
            format!(
                "ThreadLodge | {metric_lbl} {val_str} | RAM {:.0}% | {}",
                ram,
                if self.guard_enabled { "Guard ON" } else { "Guard OFF" }
            )
        };
        let _ = tray.icon.set_tooltip(Some(tip));
    }

    fn refresh_procs(&mut self) {
        self.procs = self.rt.snapshot_with_cpu();
        self.record_history();
        self.last_proc_refresh = Instant::now();
    }

    fn refresh_backups(&mut self) {
        self.backups = list_backups().unwrap_or_default();
    }

    fn refresh_power_plans(&mut self) {
        self.power_plans = list_power_plans();
    }

    fn refresh_diag(&mut self, force: bool) {
        let need_sensors_for_tray = self.tray.is_some()
            && self.cfg.settings.tray_icon.mode != TrayIconMode::Logo
            && matches!(
                self.cfg.settings.tray_icon.metric,
                TrayMetric::CpuTemp | TrayMetric::Gpu
            );
        let tab_code = if need_sensors_for_tray || matches!(self.tab, Tab::Performance) {
            1u8
        } else if matches!(self.tab, Tab::ProBalance) {
            2u8
        } else {
            0u8
        };
        self.diag_tab.store(tab_code, Ordering::Relaxed);
        if force {
            self.diag_force.store(true, Ordering::Relaxed);
        }
        // Non-blocking snapshot pull from tl-telemetry background worker:
        // zero syscalls on mouse move, guaranteed updates on a 2s timer.
        if let Ok(guard) = self.diag_shared.try_lock()
            && guard.seq != self.diag_seq
        {
            self.diag_seq = guard.seq;
            self.cached_stats = guard.stats.clone();
            if tab_code == 1 || tab_code == 2 {
                self.cached_mem = guard.mem.clone();
                self.cached_standby = guard.standby.clone();
            }
            if tab_code == 1 {
                self.cached_timer = guard.timer.clone();
                self.cached_sensors = guard.sensors.clone();
                if self.cached_sensors.gpu_available {
                    self.gpu_history.push_back(self.cached_sensors.gpu_util_pct);
                    if self.gpu_history.len() > HISTORY_LEN {
                        self.gpu_history.pop_front();
                    }
                }
            }
        }
    }

    fn require_admin_prompt(&mut self, title: &str, reason: &str, ps_script: String) {
        self.elevation_dialog = Some(ElevationDialog {
            title: title.to_string(),
            reason: reason.to_string(),
            ps_script,
        });
    }

    fn open_import_dialog(&mut self, initial_source: Option<ImportSource>) {
        let source = initial_source.unwrap_or_else(|| {
            if default_threadpilot_rules_path().is_some() {
                ImportSource::ThreadPilot
            } else if default_process_lasso_path().is_some() {
                ImportSource::ProcessLasso
            } else {
                ImportSource::Auto
            }
        });
        let path = source
            .default_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.import_dialog = Some(ImportDialog {
            source,
            path,
            paste_mode: false,
            paste_text: String::new(),
            include_disabled: true,
            replace: false,
            error: None,
            picking: false,
        });
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, target: Tab, label: &str) {
        let selected = self.tab == target;
        let text_col = if selected { TEXT_PRIMARY } else { TEXT_SECONDARY };
        let desired = Vec2::new(ui.available_width(), 38.0);
        let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
        if selected {
            ui.painter().rect_filled(rect, CornerRadius::same(6), Color32::from_rgb(0x28, 0x28, 0x28));
            let pill = Rect::from_min_size(
                pos2(rect.left() + 2.0, rect.top() + 10.0),
                Vec2::new(3.0, rect.height() - 20.0),
            );
            ui.painter().rect_filled(pill, CornerRadius::same(2), ACCENT_BLUE);
        } else if resp.hovered() {
            ui.painter().rect_filled(rect, CornerRadius::same(6), Color32::from_rgb(0x1F, 0x1F, 0x1F));
        }

        let icon_color = if selected { ACCENT_BLUE } else { TEXT_SECONDARY };
        draw_nav_icon(ui.painter(), pos2(rect.left() + 20.0, rect.center().y), target, icon_color);

        let galley = ui.painter().layout_no_wrap(
            label.to_string(),
            if selected { font_semibold(13.5) } else { font_regular(13.5) },
            text_col,
        );
        ui.painter().galley(
            pos2(rect.left() + 39.0, rect.center().y - galley.size().y / 2.0),
            galley,
            text_col,
        );
        if resp.on_hover_cursor(CursorIcon::PointingHand).clicked() {
            self.tab = target;
            if target == Tab::PowerGame {
                self.refresh_power_plans();
            } else if target == Tab::Tweaks {
                self.tweaks = list_tweaks();
            } else if target == Tab::Startup {
                self.startup_entries = list_startup_entries();
            } else if target == Tab::Backups {
                self.refresh_backups();
            } else if matches!(target, Tab::Performance | Tab::ProBalance) {
                self.refresh_diag(true);
            }
        }
    }
}

impl eframe::App for ThreadLodgeApp {
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        let has_line_wheel = raw_input.events.iter().any(|ev| {
            matches!(
                ev,
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Line,
                    ..
                }
            )
        });
        if !has_line_wheel {
            return;
        }
        if self.scroll_cfg.2.elapsed() >= Duration::from_secs(2) {
            let (l, c) = query_win_wheel_scroll();
            self.scroll_cfg = (l, c, Instant::now());
        }
        let line_speed = ctx.options(|o| o.line_scroll_speed);
        scale_win_mouse_wheel_events(
            &mut raw_input.events,
            self.scroll_cfg.0,
            self.scroll_cfg.1,
            line_speed,
        );
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.heartbeat_stop.store(true, Ordering::Relaxed);
        // Drop IPC server and hotkeys before shutdown restoration.
        self.ipc_server = None;
        self.hotkeys = None;
        // Wait briefly for any in-flight Apply worker to finish before restoring priorities.
        let wait_start = Instant::now();
        while self.apply_busy_flag.load(Ordering::Acquire)
            && wait_start.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(25));
        }
        if !self.ui_child {
            self.rt.shutdown(&mut self.cfg);
            if self.handover_to_tray {
                let guard = self.guard_enabled;
                self._single_instance = None;
                if let Ok(exe) = std::env::current_exe() {
                    let mut cmd = std::process::Command::new(exe);
                    cmd.arg("gui").arg("--minimized");
                    if guard {
                        cmd.arg("--guard");
                    }
                    let _ = cmd.spawn();
                }
            }
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.start_minimized_pending {
            self.start_minimized_pending = false;
            if self.tray.is_some() {
                self.window_visible.store(false, Ordering::Relaxed);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        // Sync Task Manager-style window behavior flags.
        if self.cfg.settings.always_on_top != self.last_always_on_top {
            self.last_always_on_top = self.cfg.settings.always_on_top;
            let level = if self.cfg.settings.always_on_top {
                egui::WindowLevel::AlwaysOnTop
            } else {
                egui::WindowLevel::Normal
            };
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(level));
        }
        let is_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let want_low_impact = self.cfg.settings.low_impact_in_background
            && (is_minimized || !ctx.input(|i| i.viewport().focused.unwrap_or(true)));
        if want_low_impact != self.last_low_impact {
            self.last_low_impact = want_low_impact;
            let target = if want_low_impact {
                PriorityClass::BelowNormal
            } else {
                PriorityClass::Normal
            };
            let _ = set_process_priority(std::process::id(), target);
        }

        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && !self.ui_child
            && !self.ipc_quit_flag.load(Ordering::Acquire)
            && self.cfg.settings.minimize_to_tray_on_close
            && self.tray.is_some()
        {
            // Mark handover so on_exit shuts down runtime, drops mutex/IPC, and THEN spawns tray host.
            self.handover_to_tray = true;
            self.quitting = true;
        }

        // Drain background worker results (restart, memory clean, power plan ops, file picker).
        while let Ok(res) = self.bg_rx.try_recv() {
            match res {
                BgResult::ImportFilePicked(picked) => {
                    if let Some(dlg) = self.import_dialog.as_mut() {
                        dlg.picking = false;
                        if let Some(p) = picked {
                            dlg.path = p;
                            dlg.error = None;
                        }
                    }
                }
                BgResult::RestartDone(name, Ok(())) => {
                    self.bg_busy = false;
                    self.status_line = format!("Restarted {name}");
                    self.refresh_procs();
                }
                BgResult::RestartDone(_name, Err(e)) => {
                    self.bg_busy = false;
                    self.status_line = format!("Restart failed: {e}");
                }
                BgResult::MemoryCleanDone(act, Ok(mb)) => {
                    self.bg_busy = false;
                    self.status_line = format!("{}: +{mb:.1} MB available", act.label());
                    self.refresh_diag(true);
                }
                BgResult::ApplyDone(report, elapsed_ms) => {
                    self.apply_busy = false;
                    self.status_line = format!(
                        "{}Scanned {} | Matched {} | Applied {} | Errors {} ({elapsed_ms} ms)",
                        if report.dry_run { "[dry-run] " } else { "" },
                        report.scanned_processes,
                        report.matched_processes,
                        report.applied_count,
                        report.error_count
                    );
                }
                BgResult::InspectDone(data) => {
                    self.extra.inspector_loading = false;
                    self.extra.inspector_data = Some(data);
                }
                BgResult::HandlesDone(res) => {
                    self.extra.handles_busy = false;
                    match res {
                        Ok(list) => self.extra.handles_results = list,
                        Err(e) => self.extra.handles_err = Some(e),
                    }
                }
                BgResult::UpdateCheckDone(res) => {
                    self.extra.update_busy = false;
                    match res {
                        Ok(info) => {
                            self.extra.update_status = if info.update_available {
                                format!("Update available: {} (current v{})", info.tag_name, info.current_version)
                            } else {
                                format!("Up to date (v{})", info.current_version)
                            };
                            self.extra.update_info = Some(info);
                        }
                        Err(e) => {
                            self.extra.update_status = format!("Update check failed: {e}");
                        }
                    }
                }
                BgResult::UpdateStageDone(res) => {
                    self.extra.update_busy = false;
                    match res {
                        Ok((path, sha)) => {
                            let msg = format!(
                                "Staged verified update at {} (SHA-256: {}...)",
                                path.display(),
                                &sha[..sha.len().min(12)]
                            );
                            self.extra.staged_update_path = Some(path);
                            self.extra.update_status = msg.clone();
                            self.status_line = msg;
                        }
                        Err(e) => {
                            self.extra.update_status = format!("Download failed: {e}");
                            self.status_line = format!("Update download failed: {e}");
                        }
                    }
                }
                BgResult::NetLoaded(list) => {
                    self.extra.net_connections = list;
                    self.extra.net_loading = false;
                    self.extra.net_loaded = true;
                }
                BgResult::ServicesLoaded(res) => {
                    self.extra.svc_loading = false;
                    self.extra.svc_loaded = true;
                    match res {
                        Ok(list) => {
                            self.extra.services = list;
                            self.extra.svc_err = None;
                        }
                        Err(e) => self.extra.svc_err = Some(e),
                    }
                }
                BgResult::PciLoaded(list) => {
                    self.extra.pci_devices = list;
                    self.extra.pci_loading = false;
                    self.extra.pci_loaded = true;
                }
                BgResult::IfeoLoaded(list) => {
                    self.extra.ifeo_entries = list;
                    self.extra.ifeo_loading = false;
                    self.extra.ifeo_loaded = true;
                }
                BgResult::ActionMsg(msg, kind) => {
                    self.status_line = msg;
                    match kind {
                        "net" => self.extra.net_loaded = false,
                        "svc" => self.extra.svc_loaded = false,
                        "pci" => self.extra.pci_loaded = false,
                        "ifeo" => self.extra.ifeo_loaded = false,
                        _ => {}
                    }
                }
                BgResult::MemoryCleanDone(_act, Err(e)) => {
                    self.bg_busy = false;
                    self.status_line = format!("Memory tool error: {e}");
                }
                BgResult::AntiStutterActivated(Ok((prev, p))) => {
                    self.bg_busy = false;
                    self.cfg.settings.anti_stutter_owned_guid = Some(p.guid.clone());
                    if self.cfg.settings.anti_stutter_prev_guid.is_none() {
                        self.cfg.settings.anti_stutter_prev_guid = prev.clone();
                    }
                    let prev_rev = self.last_config_rev;
                    let owned_g = p.guid.clone();
                    if let Ok((_, rev_matched)) = update_config(|c| {
                        let matched = config_revision() == prev_rev;
                        c.settings.anti_stutter_owned_guid = Some(owned_g);
                        if c.settings.anti_stutter_prev_guid.is_none() {
                            c.settings.anti_stutter_prev_guid = prev;
                        }
                        Ok(matched)
                    }) && rev_matched
                    {
                        self.last_config_rev = config_revision();
                    }
                    self.status_line = format!("Activated {} (EPP=0, Boost=2, ParkingMin=100%)", p.name);
                    self.refresh_power_plans();
                }
                BgResult::AntiStutterActivated(Err(e)) => {
                    self.bg_busy = false;
                    self.status_line = format!("Anti-Stutter plan error: {e}");
                }
                BgResult::AntiStutterRestored(Ok(name)) => {
                    self.bg_busy = false;
                    self.cfg.settings.anti_stutter_prev_guid = None;
                    self.cfg.settings.anti_stutter_owned_guid = None;
                    let prev_rev = self.last_config_rev;
                    if let Ok((_, rev_matched)) = update_config(|c| {
                        let matched = config_revision() == prev_rev;
                        c.settings.anti_stutter_prev_guid = None;
                        c.settings.anti_stutter_owned_guid = None;
                        Ok(matched)
                    }) && rev_matched
                    {
                        self.last_config_rev = config_revision();
                    }
                    self.status_line = match name {
                        Some(n) => format!("Restored power plan: {n}"),
                        None => "Previous power plan already active".into(),
                    };
                    self.refresh_power_plans();
                }
                BgResult::AntiStutterRestored(Err(e)) => {
                    self.bg_busy = false;
                    self.status_line = format!("Restore plan error: {e}");
                }
            }
        }

        // Drain IPC commands from CLI / second instances.
        let mut ipc_msgs = Vec::new();
        if let Some(ref srv) = self.ipc_server {
            while let Ok(msg) = srv.rx.try_recv() {
                ipc_msgs.push(msg);
            }
        }
        for incoming in ipc_msgs {
            let resp = match incoming.req {
                IpcRequest::Ping => IpcResponse::ok("pong"),
                IpcRequest::Status => IpcResponse::with_status(LiveStatusPayload {
                    version: env!("CARGO_PKG_VERSION").into(),
                    pid: std::process::id(),
                    guard_enabled: self.guard_enabled,
                    probalance_enabled: self.cfg.probalance.enabled,
                    game_mode_active: self.rt.game_mode.active || self.cfg.game_mode.manual_active,
                    keep_awake: self.cfg.settings.keep_awake,
                    hotkeys_enabled: self.cfg.settings.hotkeys_enabled,
                    cpu_pct: self.cpu_history.back().copied().unwrap_or(0.0),
                    ram_pct: self.cached_mem.load_pct,
                    restrained_count: self.rt.probalance.restrained_list().len(),
                    rules_count: self.cfg.rules.len(),
                    tray_mode: self.cfg.settings.tray_icon.mode,
                    tray_metric: self.cfg.settings.tray_icon.metric,
                }),
                IpcRequest::Action { action } => {
                    let msg = self.execute_app_action(action, ctx);
                    IpcResponse::ok(msg)
                }
                IpcRequest::SetTray {
                    mode,
                    metric,
                    color_mode,
                    custom_color,
                    bg_style,
                } => {
                    if let Some(m) = mode {
                        self.cfg.settings.tray_icon.mode = m;
                    }
                    if let Some(mt) = metric {
                        self.cfg.settings.tray_icon.metric = mt;
                    }
                    if let Some(cm) = color_mode {
                        self.cfg.settings.tray_icon.color_mode = cm;
                    }
                    if let Some(cc) = custom_color {
                        self.cfg.settings.tray_icon.custom_color = cc;
                    }
                    if let Some(bg) = bg_style {
                        self.cfg.settings.tray_icon.bg_style = bg;
                    }
                    self.tray_sig = 0;
                    self.save();
                    self.update_dynamic_tray();
                    IpcResponse::ok(format!(
                        "Tray set to {} / {}",
                        self.cfg.settings.tray_icon.mode.label(),
                        self.cfg.settings.tray_icon.metric.label()
                    ))
                }
                IpcRequest::SetGuard { enabled } => {
                    self.guard_enabled = enabled;
                    self.sync_tray();
                    IpcResponse::ok(format!("Auto-Apply {}", if enabled { "enabled" } else { "paused" }))
                }
                IpcRequest::SetGameMode { active } => {
                    self.cfg.game_mode.enabled = true;
                    self.cfg.game_mode.manual_active = active;
                    self.save();
                    IpcResponse::ok(format!("Game Mode {}", if active { "ON" } else { "OFF" }))
                }
                IpcRequest::ReloadConfig => {
                    if self.dirty {
                        IpcResponse::err("Refusing IPC reload while GUI has unsaved edits")
                    } else {
                        match self.reload_from_disk() {
                            Ok(()) => IpcResponse::ok(format!("Reloaded ({} rules)", self.cfg.rules.len())),
                            Err(e) => IpcResponse::err(e.to_string()),
                        }
                    }
                }
                IpcRequest::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    IpcResponse::ok("Quitting ThreadLodge")
                }
            };
            let _ = incoming.reply.send(resp);
        }

        // Sync optional global hotkeys manager.
        if !self.ui_child && self.hotkeys_dirty {
            self.hotkeys = None;
            self.hotkeys_failed = false;
            self.hotkeys_dirty = false;
        }
        if !self.ui_child && self.cfg.settings.hotkeys_enabled && self.hotkeys.is_none() && !self.hotkeys_failed {
            let ctx_hk = ctx.clone();
            let hk = HotkeyManager::start_with_bindings(
                self.cfg.settings.hotkeys.bindings.clone(),
                move || ctx_hk.request_repaint(),
            );
            self.status_line = hk.status.summary();
            if hk.status.any_ok() {
                self.hotkeys = Some(hk);
            } else {
                self.hotkeys_failed = true;
            }
        } else if !self.cfg.settings.hotkeys_enabled {
            if self.hotkeys.is_some() {
                self.hotkeys = None;
            }
            self.hotkeys_failed = false;
        }
        if let Some(ref hk) = self.hotkeys
            && !hk.is_alive()
        {
            self.hotkeys = None;
            self.hotkeys_failed = true;
            self.status_line = "Global hotkey listener stopped unexpectedly".into();
        }
        let mut hk_events = Vec::new();
        if let Some(ref hk) = self.hotkeys {
            while let Ok(a) = hk.rx.try_recv() {
                hk_events.push(a);
            }
        }
        for act in hk_events {
            self.execute_app_action(act, ctx);
        }

        let mut tray_open = self
            .tray
            .as_ref()
            .map(|t| t.open_flag.swap(false, Ordering::SeqCst))
            .unwrap_or(false);
        let mut tray_actions = Vec::new();
        if let Some(ref tray) = self.tray {
            while let Ok(id) = tray.menu_rx.try_recv() {
                if id == tray.id_open {
                    tray_open = true;
                } else if id == tray.id_guard {
                    tray_actions.push(1u8);
                } else if id == tray.id_pb {
                    tray_actions.push(2);
                } else if id == tray.id_game {
                    tray_actions.push(3);
                } else if id == tray.id_awake {
                    tray_actions.push(4);
                } else if id == tray.id_apply {
                    tray_actions.push(5);
                } else if id == tray.id_trim {
                    tray_actions.push(6);
                } else if id == tray.id_quit {
                    tray_actions.push(7);
                }
            }
        }
        if tray_open {
            self.window_visible.store(true, Ordering::Relaxed);
            let _ = show_own_window("ThreadLodge");
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            self.refresh_diag(true);
        }
        for act in tray_actions {
            match act {
                0 => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                1 => {
                    self.guard_enabled = !self.guard_enabled;
                    self.sync_tray();
                    self.status_line = format!(
                        "Auto-Apply {}",
                        if self.guard_enabled { "enabled" } else { "paused" }
                    );
                }
                2 => {
                    self.cfg.probalance.enabled = !self.cfg.probalance.enabled;
                    self.save();
                }
                3 => {
                    self.cfg.game_mode.enabled = true;
                    self.cfg.game_mode.manual_active = !self.cfg.game_mode.manual_active;
                    self.save();
                }
                4 => {
                    self.cfg.settings.keep_awake = !self.cfg.settings.keep_awake;
                    self.save();
                }
                5 => self.run_apply(false, false),
                6 => {
                    let fg = foreground_pid();
                    let (cnt, mb) = self.rt.smart_trim.run_now(&self.cfg, &self.procs, fg, &mut self.rt.probalance);
                    self.status_line = format!("SmartTrim: trimmed {cnt} process(es), reclaimed {mb:.1} MB");
                }
                7 => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                _ => {}
            }
        }

        let etw_dirty = self.rt.etw.as_ref().map(|m| m.take_dirty()).unwrap_or(false);
        if self.icon_cache.poll_uploads(ctx) {
            ctx.request_repaint();
        }
        let poll = Duration::from_millis(self.cfg.settings.poll_interval_ms.max(500));
        if !self.ui_child
            && self.guard_enabled
            && (self.last_guard_tick.elapsed() >= poll
                || (etw_dirty && self.last_guard_tick.elapsed() >= Duration::from_millis(250)))
        {
            self.run_apply(false, true);
            self.last_guard_tick = Instant::now();
        } else if matches!(self.tab, Tab::Processes | Tab::Performance)
            && let Some(ms) = self.cfg.settings.update_speed.interval_ms()
            && self.last_proc_refresh.elapsed() >= Duration::from_millis(ms)
        {
            self.refresh_procs();
        }
        self.refresh_diag(false);
        self.update_dynamic_tray();
        if let Ok(mut st) = self.ipc_live_status.try_lock() {
            st.guard_enabled = self.guard_enabled;
            st.probalance_enabled = self.cfg.probalance.enabled;
            st.game_mode_active = self.rt.game_mode.active || self.cfg.game_mode.manual_active;
            st.keep_awake = self.cfg.settings.keep_awake;
            st.hotkeys_enabled = self.cfg.settings.hotkeys_enabled;
            st.cpu_pct = self.cpu_history.back().copied().unwrap_or(0.0);
            st.ram_pct = self.cached_mem.load_pct;
            st.restrained_count = self.rt.probalance.restrained_list().len();
            st.rules_count = self.cfg.rules.len();
            st.tray_mode = self.cfg.settings.tray_icon.mode;
            st.tray_metric = self.cfg.settings.tray_icon.metric;
        }
        // Honor IPC quit immediately even when hidden to tray.
        if self.ipc_quit_flag.load(Ordering::Acquire) && !self.quitting {
            self.quitting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Hidden-in-tray fast path: skip full egui layout & GL rendering and throttle
        // eframe/winit's Windows SW_HIDE RedrawRequested loop (fixes 100%-of-1-core spin!).
        if !self.window_visible.load(Ordering::Relaxed) && !self.quitting {
            let sleep_ms = 150u64;
            std::thread::sleep(Duration::from_millis(sleep_ms));
            ctx.request_repaint_after(Duration::from_millis(sleep_ms));
            return;
        }

        let repaint_ms = self.cfg.settings.update_speed.interval_ms().unwrap_or(1000);
        ctx.request_repaint_after(Duration::from_millis(repaint_ms.max(500)));

        // Top Fluent Header
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_RAIL)
                    .inner_margin(Margin::symmetric(16, 10))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x28, 0x28, 0x28))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("ThreadLodge").font(font_bold(17.5)).color(TEXT_PRIMARY));
                    ui.label(RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).font(font_regular(11.5)).color(TEXT_MUTED));
                    ui.add_space(6.0);
                    if let Some(mode) = self.rt.probalance.mode {
                        let (bg, fg, tip) = match mode {
                            SchedulerMode::Active => (
                                Color32::from_rgb(0x1C, 0x35, 0x4A),
                                ACCENT_BLUE,
                                "Active use: boosts the focused app and gently limits background CPU/IO hogs so Windows stays responsive.",
                            ),
                            SchedulerMode::Gaming => (
                                Color32::from_rgb(0x4E, 0x3D, 0x0C),
                                STATUS_AMBER,
                                "Gaming mode: tightest background limits for low latency and steady frame times.",
                            ),
                            SchedulerMode::AfkFullCompute => (
                                Color32::from_rgb(0x36, 0x24, 0x4B),
                                GRAPH_MEM,
                                "AFK full compute: you are idle, so all limits are paused to let builds and batch tasks run at 100%.",
                            ),
                        };
                        let resp = egui::Frame::new()
                            .fill(bg)
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::symmetric(10, 4))
                            .show(ui, |ui| {
                                ui.label(RichText::new(mode.label()).font(font_semibold(11.0)).color(fg));
                            })
                            .response;
                        resp.on_hover_text(tip);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let apply_lbl = if self.apply_busy { "Applying..." } else { "Apply Rules" };
                        if primary_btn(ui, apply_lbl) && !self.apply_busy {
                            self.run_apply(false, false);
                        }
                        if secondary_btn(ui, "Dry-Run") && !self.apply_busy {
                            self.run_apply(true, false);
                        }
                        ui.add_space(6.0);
                        let (label, color) = if self.guard_enabled {
                            ("Auto-Apply ON", STATUS_GREEN)
                        } else {
                            ("Auto-Apply OFF", STATUS_RED)
                        };
                        let mut g = self.guard_enabled;
                        if fluent_toggle(ui, &mut g, "") {
                            if self.ui_child {
                                match send_request(&IpcRequest::SetGuard { enabled: g }) {
                                    Ok(r) => {
                                        self.guard_enabled = g;
                                        self.status_line = r.message;
                                    }
                                    Err(e) => self.status_line = format!("Host guard toggle failed: {e}"),
                                }
                            } else {
                                self.guard_enabled = g;
                                self.sync_tray();
                            }
                        }
                        ui.label(RichText::new(label).font(font_semibold(12.5)).color(color))
                            .on_hover_text("Automatically enforces your rules, ProBalance, SmartTrim, Game Mode, and power triggers every poll interval.");
                    });
                });
            });

        // Bottom Status Strip
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_RAIL)
                    .inner_margin(Margin::symmetric(16, 7))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x28, 0x28, 0x28))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let self_private_mb = self.cached_stats.self_private_mb;
                    let logical_cpus = self.cached_stats.logical_cpus;
                    ui.label(RichText::new(&self.status_line).font(font_regular(12.0)).color(TEXT_SECONDARY));
                    if self.dirty {
                        ui.add_space(8.0);
                        status_dot(ui, STATUS_AMBER);
                        ui.label(RichText::new("Unsaved changes").font(font_semibold(12.0)).color(STATUS_AMBER));
                        if secondary_btn(ui, "Save Changes") {
                            self.save();
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (adm_lbl, adm_col) = if self.is_admin {
                            ("Running with Admin", STATUS_GREEN)
                        } else {
                            ("Standard user (Elevate)", STATUS_AMBER)
                        };
                        let adm_resp = ui.add(
                            egui::Label::new(
                                RichText::new(adm_lbl).font(font_semibold(11.5)).color(adm_col),
                            )
                            .sense(Sense::click()),
                        );
                        if !self.is_admin && adm_resp.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                            self.require_admin_prompt(
                                "Administrator Privileges",
                                "Restart ThreadLodge as Administrator to unlock memory list tools, Anti-Stutter power plans, HKLM startup editing, and protected process controls.",
                                autostart::elevate_once_ps_command(None),
                            );
                        }
                        ui.label(RichText::new("  |  ").font(font_regular(11.0)).color(TEXT_MUTED));
                        ui.label(
                            RichText::new(format!(
                                "Self {:.2} MB private  |  {} CPUs  |  {} procs",
                                self_private_mb,
                                logical_cpus,
                                self.procs.len()
                            ))
                            .font(font_regular(11.5))
                            .color(TEXT_MUTED),
                        );
                    });
                });
            });

        // Left Navigation Rail
        egui::SidePanel::left("nav_rail")
            .exact_width(196.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(BG_RAIL)
                    .inner_margin(Margin::symmetric(10, 12))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x28, 0x28, 0x28))),
            )
            .show(ctx, |ui| {
                self.nav_item(ui, Tab::Performance, "Performance");
                self.nav_item(ui, Tab::Processes, "Processes");
                self.nav_item(ui, Tab::Rules, "Rules");
                self.nav_item(ui, Tab::ProBalance, "ProBalance & Trim");
                self.nav_item(ui, Tab::PowerGame, "Power & Game");
                self.nav_item(ui, Tab::Network, "Network");
                self.nav_item(ui, Tab::Services, "Services");
                self.nav_item(ui, Tab::Hardware, "Hardware & IFEO");
                self.nav_item(ui, Tab::Tweaks, "Tweaks");
                self.nav_item(ui, Tab::Startup, "Startup Apps");
                self.nav_item(ui, Tab::Telemetry, "Usage Log");
                self.nav_item(ui, Tab::Backups, "Backups");
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
                self.nav_item(ui, Tab::Settings, "Settings");
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_APP).inner_margin(Margin::same(18)))
            .show(ctx, |ui| match self.tab {
                Tab::Performance => self.ui_performance(ui),
                Tab::Processes => self.ui_processes(ui),
                Tab::Rules => self.ui_rules(ui),
                Tab::ProBalance => self.ui_probalance(ui),
                Tab::PowerGame => self.ui_power_game(ui),
                Tab::Network => crate::gui_extra::draw_network_tab(ui, &mut self.extra, &self.procs, &mut self.icon_cache, self.bg_tx.clone(), &mut self.status_line),
                Tab::Services => crate::gui_extra::draw_services_tab(ui, &mut self.extra, self.bg_tx.clone(), &mut self.status_line),
                Tab::Hardware => {
                    if crate::gui_extra::draw_hardware_tab(ui, &mut self.extra, &mut self.cfg, self.is_admin, self.bg_tx.clone(), &mut self.status_line) {
                        self.save();
                    }
                }
                Tab::Tweaks => self.ui_tweaks(ui),
                Tab::Startup => self.ui_startup(ui),
                Tab::Telemetry => self.ui_telemetry(ui),
                Tab::Backups => self.ui_backups(ui),
                Tab::Settings => self.ui_settings(ui),
            });

        // Confirmation dialog for Efficiency Mode (Task Manager parity).
        if let Some((pid, name, on)) = self.pending_eco.clone() {
            let mut confirm = false;
            let mut cancel = false;
            let keep = fluent_modal(
                ctx,
                "eco_modal",
                "Efficiency Mode",
                420.0,
                220.0,
                |ui, _w| {
                    ui.label(format!(
                        "Turn {} Efficiency mode (EcoQoS) for {name} (PID {pid})?",
                        if on { "on" } else { "off" }
                    ));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("EcoQoS lowers priority and favors efficiency cores to save power and reduce background impact.")
                            .font(font_regular(12.0))
                            .color(TEXT_SECONDARY),
                    );
                },
                |ui| {
                    if primary_btn(ui, "Confirm") {
                        confirm = true;
                    }
                    if secondary_btn(ui, "Cancel") {
                        cancel = true;
                    }
                },
            );
            if confirm {
                match set_process_eco_mode(pid, on) {
                    Ok(()) => self.status_line = format!("{} EcoQoS on {name} (PID {pid})", if on { "Enabled" } else { "Disabled" }),
                    Err(e) => self.status_line = format!("EcoQoS failed: {e}"),
                }
                self.pending_eco = None;
            } else if cancel || !keep {
                self.pending_eco = None;
            }
        }

        // Confirmation dialog for End Process / End Process Tree.
        if let Some((pid, ct, name, tree)) = self.pending_kill.clone() {
            let mut confirm = false;
            let mut cancel = false;
            let keep = fluent_modal(
                ctx,
                "kill_modal",
                if tree { "End Process Tree" } else { "End Process" },
                430.0,
                200.0,
                |ui, _w| {
                    ui.label(format!(
                        "Terminate {name} (PID {pid}){}? Unsaved work in that app may be lost.",
                        if tree { " and all child processes" } else { "" }
                    ));
                },
                |ui| {
                    if danger_btn(ui, "Terminate") {
                        confirm = true;
                    }
                    if secondary_btn(ui, "Cancel") {
                        cancel = true;
                    }
                },
            );
            if confirm {
                let res = if tree {
                    terminate_process_tree(pid, ct, &self.procs)
                        .map(|n| format!("Terminated {n} process(es) in tree for {name}"))
                } else {
                    terminate_process_verified(pid, ct)
                        .map(|()| format!("Terminated {name} (PID {pid})"))
                };
                match res {
                    Ok(msg) => {
                        self.status_line = msg;
                        self.refresh_procs();
                    }
                    Err(e) => self.status_line = format!("Terminate failed: {e}"),
                }
                self.pending_kill = None;
            } else if cancel || !keep {
                self.pending_kill = None;
            }
        }

        // Confirmation dialog for Restart Process.
        if let Some((pid, ct, name, exe)) = self.pending_restart.clone() {
            let mut confirm = false;
            let mut cancel = false;
            let keep = fluent_modal(
                ctx,
                "restart_modal",
                "Restart Process",
                450.0,
                220.0,
                |ui, _w| {
                    ui.label(format!("Terminate and relaunch {name} (PID {pid})?"));
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(&exe).color(TEXT_MUTED).font(font_regular(11.5))).wrap());
                },
                |ui| {
                    if primary_btn(ui, "Restart") {
                        confirm = true;
                    }
                    if secondary_btn(ui, "Cancel") {
                        cancel = true;
                    }
                },
            );
            if confirm {
                if self.bg_busy {
                    self.status_line = "Another system action is still running...".into();
                } else {
                    self.bg_busy = true;
                    self.status_line = format!("Restarting {name} (PID {pid})...");
                    let tx = self.bg_tx.clone();
                    let ctx_bg = ctx.clone();
                    std::thread::spawn(move || {
                        let res = restart_process(pid, ct, &exe).map_err(|e| e.to_string());
                        let _ = tx.send(BgResult::RestartDone(name, res));
                        ctx_bg.request_repaint();
                    });
                }
                self.pending_restart = None;
            } else if cancel || !keep {
                self.pending_restart = None;
            }
        }

        // Import Rules modal dialog (ThreadPilot / Process Lasso / ThreadLodge JSON / CSV / Auto-detect).
        if self.import_dialog.is_some() {
            let mut open = true;
            let mut do_import = false;
            let mut do_cancel = false;
            let mut do_browse = false;
            let tp_path = default_threadpilot_rules_path();
            let pl_path = default_process_lasso_path();
            let latest_backup = self.backups.first().map(|b| b.path.clone()).or_else(|| {
                list_backups().ok().and_then(|v| v.into_iter().next().map(|b| b.path))
            });
            if let Some(dlg) = self.import_dialog.as_mut() {
                open = fluent_modal(
                    ctx,
                    "import_modal",
                    "Import Rules",
                    580.0,
                    if dlg.paste_mode { 460.0 } else { 430.0 },
                    |ui, inner_w| {
                        let fw = (inner_w - 8.0).clamp(180.0, 360.0);
                        ui.label(
                            RichText::new("Import persistent process rules from another optimizer, backup JSON, CSV, or pasted text. A safety backup is always created first.")
                                .font(font_regular(12.0))
                                .color(TEXT_SECONDARY),
                        );
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                            if secondary_btn(ui, if !dlg.paste_mode { "[x] From File" } else { "From File" }) {
                                dlg.paste_mode = false;
                                dlg.error = None;
                            }
                            if secondary_btn(ui, if dlg.paste_mode { "[x] Paste Text" } else { "Paste Text" }) {
                                dlg.paste_mode = true;
                                dlg.error = None;
                            }
                        });
                        ui.add_space(8.0);

                        if dlg.paste_mode {
                            modal_field(ui, "Format", |ui| {
                                egui::ComboBox::from_id_salt("import_paste_source_combo")
                                    .width(fw)
                                    .selected_text(dlg.source.label())
                                    .show_ui(ui, |ui| {
                                        for src in [
                                            ImportSource::Auto,
                                            ImportSource::ThreadPilot,
                                            ImportSource::ProcessLasso,
                                            ImportSource::ThreadLodgeJson,
                                            ImportSource::Csv,
                                        ] {
                                            ui.selectable_value(&mut dlg.source, src, src.label());
                                        }
                                    });
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::TextEdit::multiline(&mut dlg.paste_text)
                                    .desired_rows(7)
                                    .desired_width(inner_w - 8.0)
                                    .hint_text("Paste ThreadPilot JSON, ThreadLodge JSON, Process Lasso INI, or CSV rows..."),
                            );
                        } else {
                            ui.label(RichText::new("Detected sources").font(font_semibold(12.0)).color(TEXT_SECONDARY));
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                if secondary_btn(
                                    ui,
                                    if tp_path.is_some() { "ThreadPilot (found)" } else { "ThreadPilot" },
                                ) {
                                    dlg.source = ImportSource::ThreadPilot;
                                    dlg.path = tp_path.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                                    dlg.error = if tp_path.is_none() {
                                        Some("ThreadPilot persistent_rules.json not found in %APPDATA% — browse manually.".into())
                                    } else {
                                        None
                                    };
                                }
                                if secondary_btn(
                                    ui,
                                    if pl_path.is_some() { "Process Lasso (found)" } else { "Process Lasso" },
                                ) {
                                    dlg.source = ImportSource::ProcessLasso;
                                    dlg.path = pl_path.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                                    dlg.error = if pl_path.is_none() {
                                        Some("Process Lasso prolasso.ini not found — browse manually.".into())
                                    } else {
                                        None
                                    };
                                }
                                if secondary_btn(
                                    ui,
                                    if latest_backup.is_some() { "Latest Backup (found)" } else { "Latest Backup" },
                                ) {
                                    dlg.source = ImportSource::ThreadLodgeJson;
                                    dlg.path = latest_backup.clone().unwrap_or_default();
                                    dlg.error = if latest_backup.is_none() {
                                        Some("No ThreadLodge backups found yet — browse manually.".into())
                                    } else {
                                        None
                                    };
                                }
                                if secondary_btn(ui, "CSV File") {
                                    dlg.source = ImportSource::Csv;
                                    dlg.error = None;
                                }
                            });
                            if !self.backups.is_empty() {
                                ui.add_space(6.0);
                                modal_field(ui, "Saved backup", |ui| {
                                    egui::ComboBox::from_id_salt("import_backup_combo")
                                        .width(fw)
                                        .selected_text("Pick a snapshot...")
                                        .show_ui(ui, |ui| {
                                            for b in self.backups.iter().take(15) {
                                                if ui.selectable_label(dlg.path == b.path, &b.name).clicked() {
                                                    dlg.source = ImportSource::ThreadLodgeJson;
                                                    dlg.path = b.path.clone();
                                                    dlg.error = None;
                                                }
                                            }
                                        });
                                });
                            }
                            modal_field(ui, "Format", |ui| {
                                let prev = dlg.source;
                                egui::ComboBox::from_id_salt("import_source_combo")
                                    .width(fw)
                                    .selected_text(dlg.source.label())
                                    .show_ui(ui, |ui| {
                                        for src in [
                                            ImportSource::Auto,
                                            ImportSource::ThreadPilot,
                                            ImportSource::ProcessLasso,
                                            ImportSource::ThreadLodgeJson,
                                            ImportSource::Csv,
                                        ] {
                                            ui.selectable_value(&mut dlg.source, src, src.label());
                                        }
                                    });
                                if dlg.source != prev && dlg.path.trim().is_empty()
                                    && let Some(p) = dlg.source.default_path()
                                {
                                    dlg.path = p.to_string_lossy().into_owned();
                                }
                            });
                            modal_field(ui, "File path", |ui| {
                                ui.horizontal(|ui| {
                                    let pw = (inner_w - 114.0).max(150.0);
                                    ui.add_sized(
                                        [pw, 28.0],
                                        egui::TextEdit::singleline(&mut dlg.path)
                                            .hint_text("Select or paste path (.json / .ini / .csv)"),
                                    );
                                    let lbl = if dlg.picking { "Opening..." } else { "Browse..." };
                                    if secondary_btn(ui, lbl) && !dlg.picking {
                                        do_browse = true;
                                    }
                                });
                            });
                        }
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(20.0, 6.0);
                            fluent_checkbox(ui, &mut dlg.include_disabled, "Include disabled rules");
                            fluent_checkbox(ui, &mut dlg.replace, "Replace existing rules");
                        });
                        if let Some(ref err) = dlg.error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).font(font_regular(11.5)).color(STATUS_RED));
                        }
                    },
                    |ui| {
                        if primary_btn(ui, "Import") {
                            do_import = true;
                        }
                        if secondary_btn(ui, "Cancel") {
                            do_cancel = true;
                        }
                    },
                );
            }
            if do_browse {
                if let Some(dlg) = self.import_dialog.as_mut() {
                    dlg.picking = true;
                }
                let tx = self.bg_tx.clone();
                let ctx_bg = ctx.clone();
                std::thread::spawn(move || {
                    let picked = pick_open_file("Select rules file to import");
                    let _ = tx.send(BgResult::ImportFilePicked(picked));
                    ctx_bg.request_repaint();
                });
            }
            if do_import {
                if let Some(dlg) = self.import_dialog.as_mut() {
                    let result = if dlg.paste_mode {
                        let raw = dlg.paste_text.trim();
                        if raw.is_empty() {
                            dlg.error = Some("Paste rules text first.".into());
                            None
                        } else {
                            Some(import_rules_from_str(
                                dlg.source,
                                "clipboard",
                                std::path::Path::new("clipboard.txt"),
                                raw,
                                dlg.include_disabled,
                                dlg.replace,
                            ))
                        }
                    } else {
                        let path_str = dlg.path.trim().trim_matches('"').to_string();
                        if path_str.is_empty() {
                            dlg.error = Some("Choose a file path first (or click a detected source / Browse...).".into());
                            None
                        } else {
                            Some(import_rules(
                                dlg.source,
                                std::path::Path::new(&path_str),
                                dlg.include_disabled,
                                dlg.replace,
                            ))
                        }
                    };
                    if let Some(res) = result {
                        match res {
                            Ok(s) => {
                                if let Ok(loaded) = load_config() {
                                    self.cfg = loaded;
                                    self.config_load_error = None;
                                    self.last_config_rev = config_revision();
                                    self.dirty = false;
                                }
                                let warn_suffix = if s.warnings.is_empty() {
                                    String::new()
                                } else {
                                    format!(" ({} warning(s))", s.warnings.len())
                                };
                                self.status_line = format!(
                                    "Imported {}/{} rules from {}{}",
                                    s.imported, s.total_in_source, s.format_detected, warn_suffix
                                );
                                self.refresh_backups();
                                self.import_dialog = None;
                            }
                            Err(e) => {
                                dlg.error = Some(format!("Import failed: {e}"));
                            }
                        }
                    }
                }
            } else if do_cancel || !open {
                self.import_dialog = None;
            }
        }

        // Unified confirmation dialog for destructive/critical actions.
        if let Some(act) = self.confirm_action.take() {
            let (title, body, detail, confirm_label) = match &act {
                ConfirmAction::DeleteRule(_, name) => (
                    "Delete Rule",
                    format!("Delete rule for '{name}'?"),
                    "The rule will be removed from config.json immediately.",
                    "Delete Rule",
                ),
                ConfirmAction::DeleteStartup(_, name) => (
                    "Delete Startup Entry",
                    format!("Delete startup entry '{name}'?"),
                    "Removes this entry from Windows autostart. You may need to reinstall or recreate it to undo.",
                    "Delete Entry",
                ),
                ConfirmAction::DeleteBackup(name) => (
                    "Delete Backup",
                    format!("Delete backup '{name}'?"),
                    "This snapshot file will be permanently removed.",
                    "Delete Backup",
                ),
                ConfirmAction::RestoreBackup(name) => (
                    "Restore Backup",
                    format!("Restore configuration from '{name}'?"),
                    "A pre_restore safety backup of your current config will be created first.",
                    "Restore",
                ),
                ConfirmAction::ClearUsageLog => (
                    "Clear Usage Log",
                    "Delete all recorded samples in usage.jsonl?".to_string(),
                    "Historical CPU, RAM, and top-process summaries will be cleared.",
                    "Clear All",
                ),
                ConfirmAction::UnregisterApp => (
                    "Unregister ThreadLodge",
                    "Unregister ThreadLodge from Windows?".to_string(),
                    "Removes Add/Remove Programs, App Paths, and standard autostart entries. The executable file remains on disk.",
                    "Unregister",
                ),
                ConfirmAction::ResetSettings => (
                    "Reset Settings",
                    "Reset all app preferences, update speed, and window settings to defaults?".to_string(),
                    "Your saved process rules and backups will be kept.",
                    "Reset Settings",
                ),
                ConfirmAction::MemoryClean(ma) => (
                    "Run Memory Tool",
                    format!("Run '{}' now?", ma.label()),
                    "Kernel memory list purges can cause brief stutter or slower app relaunches while pages reload from disk.",
                    "Run Now",
                ),
            };
            let mut confirm = false;
            let mut cancel = false;
            let keep = fluent_modal(
                ctx,
                "confirm_modal",
                title,
                450.0,
                220.0,
                |ui, _w| {
                    ui.label(RichText::new(body).font(font_semibold(13.0)).color(TEXT_PRIMARY));
                    ui.add_space(6.0);
                    ui.label(RichText::new(detail).color(TEXT_SECONDARY).font(font_regular(12.0)));
                },
                |ui| {
                    if danger_btn(ui, confirm_label) {
                        confirm = true;
                    }
                    if secondary_btn(ui, "Cancel") {
                        cancel = true;
                    }
                },
            );
            let open = keep;
            if confirm {
                match act {
                    ConfirmAction::DeleteRule(id, name) => {
                        if let Some(pos) = self.cfg.rules.iter().position(|r| r.id == id) {
                            self.cfg.rules.remove(pos);
                            self.save();
                            self.status_line = format!("Deleted rule '{name}'");
                        }
                    }
                    ConfirmAction::DeleteStartup(idx, _) => {
                        if let Some(entry) = self.startup_entries.get(idx) {
                            match delete_startup_entry(entry) {
                                Ok(()) => {
                                    self.status_line = format!("Deleted startup entry '{}'", entry.name);
                                    self.startup_entries = list_startup_entries();
                                }
                                Err(e) => self.status_line = format!("Delete failed: {e}"),
                            }
                        }
                    }
                    ConfirmAction::DeleteBackup(name) => match delete_backup(&name) {
                        Ok(()) => {
                            self.status_line = format!("Deleted backup {name}");
                            self.refresh_backups();
                        }
                        Err(e) => self.status_line = format!("Delete failed: {e}"),
                    },
                    ConfirmAction::RestoreBackup(name) => match restore_backup(&name) {
                        Ok(cfg) => {
                            self.cfg = cfg;
                            self.config_load_error = None;
                            self.last_config_rev = config_revision();
                            self.dirty = false;
                            self.hotkeys_dirty = true;
                            self.tray_sig = 0;
                            self.status_line = format!("Restored {} rules from {name}", self.cfg.rules.len());
                            self.refresh_backups();
                        }
                        Err(e) => self.status_line = format!("Restore failed: {e}"),
                    },
                    ConfirmAction::ClearUsageLog => {
                        let _ = clear_usage_log();
                        self.status_line = "Cleared usage.jsonl".into();
                    }
                    ConfirmAction::UnregisterApp => match autostart::uninstall_app() {
                        Ok(_) => {
                            let _ = autostart::remove_admin();
                            self.registered = false;
                            self.autostart_on = false;
                            self.admin_autostart_on = false;
                            let p = autostart::path_status(None);
                            self.path_registered = p.registered;
                            self.path_dir = p.dir;
                            self.status_line = "Unregistered from Windows".into();
                        }
                        Err(e) => self.status_line = format!("Uninstall error: {e}"),
                    },
                    ConfirmAction::ResetSettings => {
                        self.cfg.settings = DaemonSettings::default();
                        self.save();
                        self.status_line = "Reset settings to defaults (rules preserved)".into();
                    }
                    ConfirmAction::MemoryClean(ma) => {
                        if self.bg_busy {
                            self.status_line = "Another system action is still running...".into();
                        } else {
                            self.bg_busy = true;
                            self.status_line = format!("Running {}...", ma.label());
                            let tx = self.bg_tx.clone();
                            let ctx_bg = ctx.clone();
                            std::thread::spawn(move || {
                                let res = run_memory_clean(ma).map_err(|e| e.to_string());
                                let _ = tx.send(BgResult::MemoryCleanDone(ma, res));
                                ctx_bg.request_repaint();
                            });
                        }
                    }
                }
            } else if !cancel && open {
                self.confirm_action = Some(act);
            }
        }

        // Elevation Required modal (Restart as Admin via UAC or copy PowerShell script).
        if let Some(dlg) = self.elevation_dialog.take() {
            let mut do_elevate = false;
            let mut do_copy = false;
            let mut do_cancel = false;
            let open = fluent_modal(
                ctx,
                "elev_modal",
                &dlg.title,
                540.0,
                300.0,
                |ui, _w| {
                    ui.label(RichText::new(&dlg.reason).font(font_regular(12.5)).color(TEXT_PRIMARY));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Admin PowerShell command:").font(font_semibold(11.5)).color(TEXT_SECONDARY));
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(BG_INPUT)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(&dlg.ps_script).monospace().size(11.0).color(ACCENT_BLUE)).wrap());
                        });
                },
                |ui| {
                    if primary_btn(ui, "Restart as Admin") {
                        do_elevate = true;
                    }
                    if secondary_btn(ui, "Copy Admin Script") {
                        do_copy = true;
                    }
                    if secondary_btn(ui, "Cancel") {
                        do_cancel = true;
                    }
                },
            );
            if do_elevate {
                let args = if self.guard_enabled { "gui --guard" } else { "gui" };
                match relaunch_elevated(args) {
                    Ok(()) => {
                        self.quitting = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(e) => {
                        self.status_line = format!("Elevation failed: {e}");
                        self.elevation_dialog = Some(dlg);
                    }
                }
            } else if do_copy {
                ctx.copy_text(dlg.ps_script.clone());
                self.status_line = "Copied admin PowerShell command to clipboard".into();
                self.elevation_dialog = Some(dlg);
            } else if !do_cancel && open {
                self.elevation_dialog = Some(dlg);
            }
        }

        // Ctrl+F opens Open Handles / Locked File finder anywhere in the app.
        if ctx.input_mut(|i| i.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::F))) {
            self.extra.handles_open = true;
        }
        crate::gui_extra::draw_inspector_window(ctx, &mut self.extra);
        crate::gui_extra::draw_handles_window(ctx, &mut self.extra, &self.procs, self.bg_tx.clone(), &mut self.status_line);
    }
}

impl ThreadLodgeApp {
    fn ui_performance(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("perf_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(320.0));
                page_header(
                    ui,
                    "Performance",
                    "Live CPU & memory overview. Hover the mode badge above to see what Active, Gaming, and AFK modes do.",
                );

                let cur_cpu = self.cpu_history.back().copied().unwrap_or(0.0);
                let cur_mem_gb = self.mem_history.back().copied().unwrap_or(0.0);
                let enabled_rules = self.cfg.rules.iter().filter(|r| r.enabled).count();
                let active_plan = self
                    .power_plans
                    .iter()
                    .find(|p| p.active)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "Unknown".into());
                let restrained = self.rt.probalance.restrained_list().len();
                let sens = self.cached_sensors.clone();
                let mem = self.cached_mem.clone();

                let wide = ui.available_width() >= 760.0;
                let cpu_sub = match (sens.cpu_effective_ghz, sens.cpu_base_ghz) {
                    (Some(eff), Some(base)) => format!("{eff:.2} GHz (base {base:.2})"),
                    (Some(eff), None) => format!("{eff:.2} GHz"),
                    _ => self.rt.topology.summary(),
                };
                let kpi2_label = if sens.gpu_available { "GPU" } else { "ACTIVE RULES" };
                let kpi2_val = if sens.gpu_available {
                    format!("{:.0}%", sens.gpu_util_pct)
                } else {
                    format!("{enabled_rules}/{}", self.cfg.rules.len())
                };
                let kpi2_col = if sens.gpu_available {
                    if sens.gpu_temp_c.unwrap_or(0.0) >= 85.0 {
                        STATUS_RED
                    } else {
                        STATUS_GREEN
                    }
                } else {
                    STATUS_GREEN
                };
                let kpi2_sub = if sens.gpu_available {
                    let t = sens.gpu_temp_c.map(|v| format!("{v:.0}°C")).unwrap_or_default();
                    let w = sens.gpu_power_w.map(|v| format!("{v:.0}W")).unwrap_or_default();
                    match (t.is_empty(), w.is_empty()) {
                        (false, false) => format!("{t}  |  {w}"),
                        (false, true) => t,
                        (true, false) => w,
                        _ => sens.gpu_name.clone(),
                    }
                } else {
                    "Rules active".into()
                };
                let ram_sub = if sens.commit_limit_gb > 0.0 {
                    format!("{}% used  |  {:.1}/{:.1} GB commit", mem.load_pct, sens.commit_total_gb, sens.commit_limit_gb)
                } else {
                    format!("{}% used  |  {:.0} MB avail", mem.load_pct, mem.avail_mb)
                };
                let rest_sub = format!("{enabled_rules}/{} rules active", self.cfg.rules.len());

                if wide {
                    ui.columns(4, |cols| {
                        fluent_card(&mut cols[0], |ui| {
                            ui.label(RichText::new("CPU").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(format!("{cur_cpu:.1}%")).font(font_bold(26.0)).color(ACCENT_BLUE));
                            ui.label(RichText::new(&cpu_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                        fluent_card(&mut cols[1], |ui| {
                            ui.label(RichText::new(kpi2_label).font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(&kpi2_val).font(font_bold(26.0)).color(kpi2_col));
                            ui.label(RichText::new(&kpi2_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                        fluent_card(&mut cols[2], |ui| {
                            ui.label(RichText::new("MEMORY").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(format!("{cur_mem_gb:.1} GB")).font(font_bold(26.0)).color(GRAPH_MEM));
                            ui.label(RichText::new(&ram_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                        fluent_card(&mut cols[3], |ui| {
                            ui.label(RichText::new("RESTRAINED").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(restrained.to_string()).font(font_bold(26.0)).color(if restrained > 0 { STATUS_AMBER } else { TEXT_PRIMARY }));
                            ui.label(RichText::new(&rest_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                    });
                } else {
                    ui.columns(2, |cols| {
                        fluent_card(&mut cols[0], |ui| {
                            ui.label(RichText::new("CPU").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(format!("{cur_cpu:.1}%")).font(font_bold(24.0)).color(ACCENT_BLUE));
                            ui.label(RichText::new(&cpu_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                        fluent_card(&mut cols[1], |ui| {
                            ui.label(RichText::new(kpi2_label).font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(&kpi2_val).font(font_bold(24.0)).color(kpi2_col));
                            ui.label(RichText::new(&kpi2_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                    });
                    ui.add_space(8.0);
                    ui.columns(2, |cols| {
                        fluent_card(&mut cols[0], |ui| {
                            ui.label(RichText::new("MEMORY").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(format!("{cur_mem_gb:.1} GB")).font(font_bold(24.0)).color(GRAPH_MEM));
                            ui.label(RichText::new(&ram_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                        fluent_card(&mut cols[1], |ui| {
                            ui.label(RichText::new("RESTRAINED").font(font_semibold(11.0)).color(TEXT_SECONDARY));
                            ui.label(RichText::new(restrained.to_string()).font(font_bold(24.0)).color(if restrained > 0 { STATUS_AMBER } else { TEXT_PRIMARY }));
                            ui.label(RichText::new(&rest_sub).font(font_regular(11.0)).color(TEXT_MUTED));
                        });
                    });
                }

                ui.add_space(12.0);
                let cpu_meta = {
                    let mut parts = Vec::new();
                    if let Some(p) = sens.cpu_perf_pct {
                        parts.push(format!("{p:.0}% perf"));
                    }
                    if let Some(t) = sens.acpi_temp_c {
                        parts.push(format!("ACPI {t:.1}°C"));
                    }
                    parts.push("zero WMI".into());
                    parts.join("  |  ")
                };
                if wide {
                    ui.columns(2, |cols| {
                        fluent_card(&mut cols[0], |ui| {
                            ui.horizontal(|ui| {
                                section_title(ui, "CPU Utilization");
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(format!("{cur_cpu:.1}%")).font(font_semibold(13.0)).color(ACCENT_BLUE));
                                });
                            });
                            ui.add_space(8.0);
                            draw_sparkline(ui, &self.cpu_history, 100.0, ACCENT_BLUE, 145.0);
                            ui.add_space(4.0);
                            ui.label(RichText::new(&cpu_meta).font(font_regular(11.5)).color(TEXT_MUTED))
                                .on_hover_text("CPU clock uses PDH Actual Frequency. ACPI thermal zone reflects the firmware-reported sensor; Windows does not expose direct CPU package temp without a kernel driver.");
                        });
                        fluent_card(&mut cols[1], |ui| {
                            ui.horizontal(|ui| {
                                section_title(ui, "Private Memory");
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(format!("{cur_mem_gb:.1} GB")).font(font_semibold(13.0)).color(GRAPH_MEM));
                                });
                            });
                            ui.add_space(8.0);
                            let mem_max = self.mem_history.iter().copied().fold(16.0f32, f32::max) * 1.15;
                            draw_sparkline(ui, &self.mem_history, mem_max, GRAPH_MEM, 145.0);
                            ui.add_space(4.0);
                            ui.label(RichText::new(format!("Power Plan: {active_plan}")).font(font_regular(11.5)).color(TEXT_MUTED));
                        });
                    });
                } else {
                    fluent_card(ui, |ui| {
                        section_title(ui, "CPU Utilization");
                        ui.add_space(6.0);
                        draw_sparkline(ui, &self.cpu_history, 100.0, ACCENT_BLUE, 130.0);
                        ui.add_space(4.0);
                        ui.label(RichText::new(&cpu_meta).font(font_regular(11.5)).color(TEXT_MUTED));
                    });
                    ui.add_space(10.0);
                    fluent_card(ui, |ui| {
                        section_title(ui, "Private Memory");
                        ui.add_space(6.0);
                        let mem_max = self.mem_history.iter().copied().fold(16.0f32, f32::max) * 1.15;
                        draw_sparkline(ui, &self.mem_history, mem_max, GRAPH_MEM, 130.0);
                    });
                }

                // Dedicated GPU Hardware Telemetry Card (NVML — zero WMI)
                if sens.gpu_available {
                    ui.add_space(12.0);
                    fluent_card(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            section_title(ui, &sens.gpu_name);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if let Some(ref ps) = sens.gpu_pstate {
                                    ui.label(RichText::new(ps).font(font_semibold(11.5)).color(TEXT_MUTED));
                                    ui.label(RichText::new(" | ").color(TEXT_MUTED));
                                }
                                let t_col = match sens.gpu_temp_c {
                                    Some(t) if t >= 85.0 => STATUS_RED,
                                    Some(t) if t >= 75.0 => STATUS_AMBER,
                                    _ => STATUS_GREEN,
                                };
                                if let Some(t) = sens.gpu_temp_c {
                                    ui.label(RichText::new(format!("{t:.0}°C")).font(font_semibold(13.0)).color(t_col));
                                }
                                if let Some(w) = sens.gpu_power_w {
                                    let lim = sens.gpu_power_limit_w.map(|l| format!(" / {l:.0}W")).unwrap_or_default();
                                    ui.label(RichText::new(format!("{w:.1}W{lim}")).font(font_semibold(13.0)).color(ACCENT_BLUE));
                                }
                            });
                        });
                        ui.add_space(8.0);
                        if wide {
                            ui.columns(2, |cols| {
                                draw_sparkline(&mut cols[0], &self.gpu_history, 100.0, STATUS_GREEN, 100.0);
                                cols[1].add_space(2.0);
                                cols[1].horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(18.0, 6.0);
                                    if let Some(c) = sens.gpu_clock_mhz {
                                        ui.label(RichText::new(format!("Core: {:.2} GHz ({c} MHz)", c as f32 / 1000.0)).font(font_regular(12.5)).color(TEXT_PRIMARY));
                                    }
                                    if let Some(mc) = sens.gpu_mem_clock_mhz {
                                        ui.label(RichText::new(format!("Mem Clk: {mc} MHz")).font(font_regular(12.5)).color(TEXT_PRIMARY));
                                    }
                                    ui.label(RichText::new(format!("Mem Ctrl: {:.0}%", sens.gpu_mem_ctrl_pct)).font(font_regular(12.5)).color(TEXT_SECONDARY));
                                    if let Some(fan) = sens.gpu_fan_pct {
                                        ui.label(RichText::new(format!("Fan: {fan}%")).font(font_regular(12.5)).color(TEXT_SECONDARY));
                                    }
                                });
                                cols[1].add_space(8.0);
                                let vram_frac = if sens.gpu_vram_total_mb > 0.0 {
                                    (sens.gpu_vram_used_mb / sens.gpu_vram_total_mb).clamp(0.0, 1.0)
                                } else {
                                    0.0
                                };
                                cols[1].label(
                                    RichText::new(format!(
                                        "VRAM: {:.0} / {:.0} MiB ({:.0}%)",
                                        sens.gpu_vram_used_mb,
                                        sens.gpu_vram_total_mb,
                                        vram_frac * 100.0
                                    ))
                                    .font(font_semibold(12.0))
                                    .color(GRAPH_MEM),
                                );
                                cols[1].add_space(4.0);
                                let (bar_r, _) = cols[1].allocate_exact_size(Vec2::new(cols[1].available_width().max(120.0), 10.0), Sense::hover());
                                cols[1].painter().rect_filled(bar_r, CornerRadius::same(5), BG_INPUT);
                                let fill_r = Rect::from_min_size(bar_r.min, Vec2::new(bar_r.width() * vram_frac, bar_r.height()));
                                cols[1].painter().rect_filled(fill_r, CornerRadius::same(5), GRAPH_MEM);
                            });
                        } else {
                            draw_sparkline(ui, &self.gpu_history, 100.0, STATUS_GREEN, 95.0);
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(14.0, 4.0);
                                if let Some(c) = sens.gpu_clock_mhz {
                                    ui.label(format!("Core: {:.2} GHz", c as f32 / 1000.0));
                                }
                                if let Some(mc) = sens.gpu_mem_clock_mhz {
                                    ui.label(format!("Mem: {mc} MHz"));
                                }
                                ui.label(format!("VRAM: {:.0}/{:.0} MiB", sens.gpu_vram_used_mb, sens.gpu_vram_total_mb));
                            });
                        }
                    });
                }

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        section_title(ui, "Quick Presets & System Diagnostics");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            for (lbl, kind, tip) in [
                                (
                                    "Dev Workstation",
                                    PresetKind::DevWorkstation,
                                    "Higher restraint gate (45% total CPU, 20% per-app) so compilers run smoothly with full compute when AFK.",
                                ),
                                (
                                    "Battery / Silent",
                                    PresetKind::BatterySilent,
                                    "Aggressive EcoQoS on busy background apps, IdleSaver enabled, SmartTrim at 75% RAM.",
                                ),
                                (
                                    "Competitive Gaming",
                                    PresetKind::CompetitiveGaming,
                                    "Tight background limits (20% total CPU gate, EcoQoS + low IO/page priority), Game Mode + prevent sleep, SmartTrim off.",
                                ),
                                (
                                    "Responsive Desktop",
                                    PresetKind::LinuxSmooth,
                                    "Formerly 'Linux Smooth': boosts the focused app and gently limits background CPU/IO hogs while awake, then lifts all limits when AFK. Inspired by Linux interactive desktop scheduling.",
                                ),
                            ] {
                                if secondary_btn_tip(ui, lbl, tip) {
                                    let name = apply_preset(&mut self.cfg, kind);
                                    self.save();
                                    self.status_line = format!("Applied preset: {name}");
                                }
                            }
                        });
                    });
                    ui.add_space(8.0);
                    let timer = &self.cached_timer;
                    let standby = &self.cached_standby;
                    if let Some(s) = standby
                        && mem.total_mb > 0.0
                    {
                        let total = mem.total_mb as f32;
                        let used_mb = (mem.total_mb - mem.avail_mb).max(0.0) as f32;
                        let mod_mb = s.modified_mb.max(0.0) as f32;
                        let sb_mb = s.standby_mb.max(0.0) as f32;
                        let free_mb = (s.free_mb + s.zero_mb).max(0.0) as f32;
                        let (bar_r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(200.0), 10.0), Sense::hover());
                        ui.painter().rect_filled(bar_r, CornerRadius::same(5), BG_INPUT);
                        let mut x = bar_r.left();
                        for (mb, col) in [
                            (used_mb, GRAPH_MEM),
                            (mod_mb, STATUS_AMBER),
                            (sb_mb, ACCENT_BLUE),
                            (free_mb, STATUS_GREEN),
                        ] {
                            let w = (mb / total).clamp(0.0, 1.0) * bar_r.width();
                            if w > 0.5 {
                                let seg = Rect::from_min_size(pos2(x, bar_r.top()), Vec2::new(w.min(bar_r.right() - x), bar_r.height()));
                                ui.painter().rect_filled(seg, CornerRadius::same(2), col);
                                x += w;
                            }
                        }
                        resp.on_hover_text(format!(
                            "Active Used: {used_mb:.0} MB\nModified: {mod_mb:.0} MB\nStandby (cache): {sb_mb:.0} MB\nFree + Zero: {free_mb:.0} MB"
                        ));
                        ui.add_space(6.0);
                    }
                    let uptime_str = {
                        let s = sens.uptime_secs;
                        let d = s / 86400;
                        let h = (s % 86400) / 3600;
                        let m = (s % 3600) / 60;
                        if d > 0 { format!("{d}d {h}h {m}m") } else { format!("{h}h {m}m") }
                    };
                    let pwr_str = if sens.battery_present {
                        let pct = sens.battery_pct.map(|p| format!("{p}%")).unwrap_or_default();
                        let state = if sens.on_ac {
                            if sens.battery_charging { "AC charging" } else { "AC" }
                        } else {
                            "Battery"
                        };
                        let w = sens.battery_power_w.map(|v| format!(" ({v:.1}W)")).unwrap_or_default();
                        format!("{state} {pct}{w}")
                    } else if sens.on_ac {
                        "AC Power".into()
                    } else {
                        "Unknown".into()
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(20.0, 6.0);
                        ui.label(RichText::new(format!("CPU: {}", self.rt.topology.summary())).font(font_regular(12.5)).color(TEXT_SECONDARY));
                        ui.label(
                            RichText::new(format!("RAM Load: {}% ({:.0} MB avail)", mem.load_pct, mem.avail_mb))
                                .font(font_regular(12.5))
                                .color(if mem.load_pct >= 80 { STATUS_AMBER } else { TEXT_SECONDARY }),
                        );
                        if let Some(s) = standby {
                            ui.label(
                                RichText::new(format!(
                                    "Standby {:.0} MB | Mod {:.0} MB | Free {:.0} MB",
                                    s.standby_mb, s.modified_mb, s.free_mb + s.zero_mb
                                ))
                                .font(font_regular(12.5))
                                .color(TEXT_SECONDARY),
                            );
                        }
                        if let Some(t) = timer {
                            ui.label(RichText::new(format!("Timer: {:.2} ms", t.current_ms)).font(font_regular(12.5)).color(TEXT_SECONDARY));
                        }
                        ui.label(RichText::new(format!("Power: {pwr_str}")).font(font_regular(12.5)).color(TEXT_SECONDARY));
                        ui.label(RichText::new(format!("Uptime: {uptime_str}")).font(font_regular(12.5)).color(TEXT_SECONDARY));
                        if sens.handles > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "Handles: {} | Threads: {} | Procs: {}",
                                    sens.handles, sens.threads, sens.processes
                                ))
                                .font(font_regular(12.5))
                                .color(TEXT_SECONDARY),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "Kernel Pool: {:.0} MB paged / {:.0} MB nonpaged",
                                    sens.kernel_paged_mb, sens.kernel_nonpaged_mb
                                ))
                                .font(font_regular(12.5))
                                .color(TEXT_SECONDARY),
                            );
                        }
                        ui.label(RichText::new(format!("Session: {:?}", self.rt.last_session_state)).font(font_regular(12.5)).color(TEXT_SECONDARY));
                    });
                });

                // Per-Core CPU Heatmap + Hybrid P/E Load Bar + DPC/ISR Readout
                if !self.rt.core_perf.core_pcts.is_empty() {
                    ui.add_space(12.0);
                    fluent_card(ui, |ui| {
                        let max_eff = self.rt.topology.max_efficiency_class();
                        let (mut p_sum, mut p_cnt, mut e_sum, mut e_cnt) = (0.0f32, 0usize, 0.0f32, 0usize);
                        for (idx, &pct) in self.rt.core_perf.core_pcts.iter().enumerate() {
                            let is_p = self
                                .rt
                                .topology
                                .sets
                                .iter()
                                .find(|s| s.logical_index as usize == idx)
                                .map(|s| !self.rt.topology.is_hybrid || s.efficiency_class == max_eff)
                                .unwrap_or(true);
                            if is_p {
                                p_sum += pct;
                                p_cnt += 1;
                            } else {
                                e_sum += pct;
                                e_cnt += 1;
                            }
                        }
                        let p_avg = if p_cnt > 0 { p_sum / p_cnt as f32 } else { 0.0 };
                        let e_avg = if e_cnt > 0 { e_sum / e_cnt as f32 } else { 0.0 };

                        ui.horizontal_wrapped(|ui| {
                            section_title(ui, "Per-Core Utilization & Latency");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "DPC {:.2}%  |  ISR {:.2}%  |  {:.0} int/s",
                                        self.rt.core_perf.dpc_pct,
                                        self.rt.core_perf.isr_pct,
                                        self.rt.core_perf.interrupts_per_s
                                    ))
                                    .font(font_regular(12.0))
                                    .color(if self.rt.core_perf.dpc_pct >= 5.0 { STATUS_AMBER } else { TEXT_SECONDARY }),
                                );
                            });
                        });
                        if self.rt.topology.is_hybrid {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(20.0, 4.0);
                                ui.label(RichText::new(format!("P-Cores avg: {p_avg:.1}% ({p_cnt}T)")).font(font_semibold(12.0)).color(ACCENT_BLUE));
                                ui.label(RichText::new(format!("E-Cores avg: {e_avg:.1}% ({e_cnt}T)")).font(font_semibold(12.0)).color(STATUS_GREEN));
                            });
                        }
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
                            for (idx, &pct) in self.rt.core_perf.core_pcts.iter().enumerate() {
                                let is_p = self
                                    .rt
                                    .topology
                                    .sets
                                    .iter()
                                    .find(|s| s.logical_index as usize == idx)
                                    .map(|s| !self.rt.topology.is_hybrid || s.efficiency_class == max_eff)
                                    .unwrap_or(true);
                                let fill = if pct >= 75.0 {
                                    Color32::from_rgb(0x7A, 0x26, 0x22)
                                } else if pct >= 40.0 {
                                    Color32::from_rgb(0x61, 0x4A, 0x10)
                                } else if pct >= 12.0 {
                                    Color32::from_rgb(0x16, 0x44, 0x62)
                                } else {
                                    BG_INPUT
                                };
                                let border = if is_p { ACCENT_BLUE } else { STATUS_GREEN };
                                let (r, resp) = ui.allocate_exact_size(Vec2::new(52.0, 38.0), Sense::hover());
                                ui.painter().rect_filled(r, CornerRadius::same(4), fill);
                                ui.painter().rect_stroke(r, CornerRadius::same(4), Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(border.r(), border.g(), border.b(), 0x55)), egui::StrokeKind::Inside);
                                let tag = if self.rt.topology.is_hybrid {
                                    if is_p { format!("P{idx}") } else { format!("E{idx}") }
                                } else {
                                    format!("C{idx}")
                                };
                                let g_tag = ui.painter().layout_no_wrap(tag, font_regular(10.0), TEXT_SECONDARY);
                                ui.painter().galley(pos2(r.left() + 5.0, r.top() + 3.0), g_tag, TEXT_SECONDARY);
                                let g_val = ui.painter().layout_no_wrap(format!("{pct:.0}%"), font_semibold(12.0), TEXT_PRIMARY);
                                ui.painter().galley(pos2(r.right() - 5.0 - g_val.size().x, r.bottom() - 4.0 - g_val.size().y), g_val, TEXT_PRIMARY);
                                resp.on_hover_text(format!("CPU #{idx} ({}): {pct:.1}%", if is_p { "P-core" } else { "E-core" }));
                            }
                        });
                        if !self.is_admin && self.rt.core_perf.dpc_pct == 0.0 && self.rt.core_perf.isr_pct == 0.0 {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Note: Win11 VBS/HVCI may zero DPC/ISR counters when unelevated.")
                                    .font(font_regular(11.0))
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                }

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "Top CPU Processes");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_btn(ui, "View All") {
                                self.tab = Tab::Processes;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    let w = ui.available_width().max(300.0);
                    let (c_name, c_pid, c_cpu, c_ram) = (w * 0.46, w * 0.14, w * 0.20, w * 0.20);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        cell(ui, c_name, 24.0, Align::Min, |ui| { ui.label(RichText::new("Process").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                        cell(ui, c_pid, 24.0, Align::Max, |ui| { ui.label(RichText::new("PID").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                        cell(ui, c_cpu, 24.0, Align::Max, |ui| { ui.label(RichText::new("CPU").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                        cell(ui, c_ram, 24.0, Align::Max, |ui| { ui.label(RichText::new("RAM").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                    });
                    ui.separator();

                    let mut top: Vec<&ProcessEntry> = self.procs.iter().filter(|p| p.pid > 4).collect();
                    top.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
                    top.truncate(6);
                    for p in top {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            cell(ui, c_name, 28.0, Align::Min, |ui| { ui.add(egui::Label::new(&p.name).truncate()); });
                            cell(ui, c_pid, 28.0, Align::Max, |ui| { ui.label(RichText::new(p.pid.to_string()).color(TEXT_SECONDARY)); });
                            cell(ui, c_cpu, 28.0, Align::Max, |ui| {
                                let col = if p.cpu_pct >= 25.0 { STATUS_RED } else if p.cpu_pct >= 10.0 { STATUS_AMBER } else { ACCENT_BLUE };
                                ui.colored_label(col, format!("{:.1}%", p.cpu_pct));
                            });
                            cell(ui, c_ram, 28.0, Align::Max, |ui| { ui.label(format!("{:.0} MB", p.private_mb)); });
                        });
                    }
                });

                let etw_st = self.rt.etw.as_ref().map(|m| m.status()).unwrap_or_else(|| crate::etw::EtwStatus {
                    active: false,
                    events_received: 0,
                    note: if self.cfg.settings.etw_monitor_enabled {
                        "ETW starts on next guard tick".into()
                    } else {
                        "Polling mode (ETW disabled)".into()
                    },
                });
                if crate::gui_extra::draw_perf_thrash_and_dpc(
                    ui,
                    &mut self.extra,
                    &self.cached_sensors,
                    self.diag_seq,
                    self.cached_mem.load_pct,
                    &self.rt.core_perf,
                    self.cfg.settings.thrash_alerts_enabled,
                    self.cfg.settings.thrash_pages_per_sec,
                    self.cfg.settings.thrash_disk_pct,
                    &etw_st.note,
                    etw_st.active,
                    etw_st.events_received,
                ) {
                    self.tab = Tab::Settings;
                }
            });
    }

    fn ui_processes(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "Processes", "Right-click any row or open the 3-dot menu for priority, EcoQoS, trimming, and lists");

        ui.horizontal(|ui| {
            fluent_search_box(ui, &mut self.proc_filter, "Search by name, title, or PID...", 260.0);
            ui.add_space(6.0);
            fluent_segmented(
                ui,
                &mut self.extra.proc_view,
                &[
                    ("Flat", crate::gui_extra::ProcViewMode::Flat),
                    ("Grouped", crate::gui_extra::ProcViewMode::Grouped),
                    ("Tree", crate::gui_extra::ProcViewMode::Tree),
                ],
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_btn(ui, "Refresh") {
                    self.refresh_procs();
                }
                if secondary_btn(ui, "Find Handles (Ctrl+F)") {
                    self.extra.handles_open = true;
                }
                ui.label(RichText::new(format!("{} running", self.procs.len())).font(font_regular(12.5)).color(TEXT_SECONDARY));
            });
        });
        ui.add_space(10.0);

        if self.extra.proc_view != crate::gui_extra::ProcViewMode::Flat {
            let mut action: Option<ProcAction> = None;
            let mut filter_req: Option<String> = None;
            let mut clear_filter = false;
            let l3_groups = self.rt.topology.l3_groups.clone();
            match self.extra.proc_view {
                crate::gui_extra::ProcViewMode::Grouped => {
                    crate::gui_extra::draw_grouped_processes(
                        ui,
                        &self.procs,
                        &self.proc_filter,
                        &mut self.extra,
                        &mut self.icon_cache,
                        &l3_groups,
                        &mut action,
                        &mut filter_req,
                        &mut clear_filter,
                    );
                }
                crate::gui_extra::ProcViewMode::Tree => {
                    crate::gui_extra::draw_tree_processes(
                        ui,
                        &self.procs,
                        &self.proc_filter,
                        &mut self.extra,
                        &mut self.icon_cache,
                        &l3_groups,
                        &mut action,
                        &mut clear_filter,
                    );
                }
                crate::gui_extra::ProcViewMode::Flat => {}
            }
            if clear_filter {
                self.proc_filter.clear();
            }
            if let Some(act) = action {
                self.handle_proc_action(act, ui.ctx());
            }
            if let Some(name) = filter_req {
                self.proc_filter = name;
                self.extra.proc_view = crate::gui_extra::ProcViewMode::Flat;
            }
            return;
        }

        let fl = self.proc_filter.to_ascii_lowercase();
        let mut rows: Vec<&ProcessEntry> = self
            .procs
            .iter()
            .filter(|p| {
                fl.is_empty()
                    || p.normalized_name.contains(&fl)
                    || p.pid.to_string().contains(&fl)
                    || p.window_title
                        .as_deref()
                        .map(|t| t.to_ascii_lowercase().contains(&fl))
                        .unwrap_or(false)
            })
            .collect();

        let desc = self.proc_sort_desc;
        rows.sort_by(|a, b| {
            let ord = match self.proc_sort {
                ProcSort::Pid => a.pid.cmp(&b.pid),
                ProcSort::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
                ProcSort::Gpu => a.gpu_pct.total_cmp(&b.gpu_pct),
                ProcSort::Vram => a.gpu_vram_mb.total_cmp(&b.gpu_vram_mb),
                ProcSort::Io => a.io_mb_s.total_cmp(&b.io_mb_s),
                ProcSort::Faults => a.page_faults_per_s.total_cmp(&b.page_faults_per_s),
                ProcSort::Handles => a.handles.cmp(&b.handles),
                ProcSort::PrivateMem => a.private_mb.total_cmp(&b.private_mb),
                ProcSort::WorkingSet => a.working_set_mb.total_cmp(&b.working_set_mb),
                ProcSort::Threads => a.threads.cmp(&b.threads),
                ProcSort::Name => a.normalized_name.cmp(&b.normalized_name),
            };
            if desc { ord.reverse() } else { ord }
        });
        let total_rows = rows.len();
        rows.truncate(200);
        let truncated_rows = total_rows > rows.len();

        let mut action: Option<ProcAction> = None;
        let l3_groups = self.rt.topology.l3_groups.clone();

        fluent_card(ui, |ui| {
            let avail_w = (ui.available_width() - SCROLL_GUTTER).max(460.0);
            let w_pid = 60.0_f32;
            let w_cpu = 64.0_f32;
            let w_gpu = 62.0_f32;
            let w_vram = 76.0_f32;
            let w_io = 72.0_f32;
            let w_flt = 74.0_f32;
            let w_hnd = 64.0_f32;
            let w_priv = 72.0_f32;
            let w_ws = 72.0_f32;
            let w_thr = 62.0_f32;
            let w_act = 40.0_f32;
            let fixed = w_pid + w_cpu + w_gpu + w_vram + w_io + w_flt + w_hnd + w_priv + w_ws + w_thr + w_act;
            let w_name = (avail_w - fixed).max(210.0);
            let total_w = fixed + w_name;

            egui::ScrollArea::horizontal()
                .id_salt("procs_hscroll")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        if sort_header_cell(ui, w_pid, "PID", self.proc_sort == ProcSort::Pid, self.proc_sort_desc, true) {
                            if self.proc_sort == ProcSort::Pid { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Pid; self.proc_sort_desc = false; }
                        }
                        if sort_header_cell(ui, w_cpu, "CPU %", self.proc_sort == ProcSort::Cpu, self.proc_sort_desc, true) {
                            if self.proc_sort == ProcSort::Cpu { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Cpu; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_gpu, "GPU %", self.proc_sort == ProcSort::Gpu, self.proc_sort_desc, true) {
                            if self.proc_sort == ProcSort::Gpu { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Gpu; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_vram, "VRAM", self.proc_sort == ProcSort::Vram, self.proc_sort_desc, true) {
                            if self.proc_sort == ProcSort::Vram { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Vram; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell_tip(ui, w_io, "I/O MB/s", self.proc_sort == ProcSort::Io, self.proc_sort_desc, true, "Disk read + write speed in MB per second.") {
                            if self.proc_sort == ProcSort::Io { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Io; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell_tip(ui, w_flt, "Faults/s", self.proc_sort == ProcSort::Faults, self.proc_sort_desc, true, "Memory page faults per second (includes cached reads, not only disk swap).") {
                            if self.proc_sort == ProcSort::Faults { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Faults; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell_tip(ui, w_hnd, "Handles", self.proc_sort == ProcSort::Handles, self.proc_sort_desc, true, "Open OS resources (files, keys, sockets, threads).") {
                            if self.proc_sort == ProcSort::Handles { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Handles; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell_tip(ui, w_priv, "Priv MB", self.proc_sort == ProcSort::PrivateMem, self.proc_sort_desc, true, "Private memory owned exclusively by this app.") {
                            if self.proc_sort == ProcSort::PrivateMem { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::PrivateMem; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell_tip(ui, w_ws, "WS MB", self.proc_sort == ProcSort::WorkingSet, self.proc_sort_desc, true, "Working Set: RAM used right now (includes shared DLLs).") {
                            if self.proc_sort == ProcSort::WorkingSet { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::WorkingSet; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_thr, "Threads", self.proc_sort == ProcSort::Threads, self.proc_sort_desc, true) {
                            if self.proc_sort == ProcSort::Threads { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Threads; self.proc_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_name, "   Name", self.proc_sort == ProcSort::Name, self.proc_sort_desc, false) {
                            if self.proc_sort == ProcSort::Name { self.proc_sort_desc = !self.proc_sort_desc; }
                            else { self.proc_sort = ProcSort::Name; self.proc_sort_desc = false; }
                        }
                        cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                    });
                    ui.add_space(2.0);
                    ui.separator();

                    if rows.is_empty() {
                        crate::gui_extra::draw_empty_state(ui, "No matching processes", "Try clearing your search filter.");
                    } else if truncated_rows {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Showing top 200 of {total_rows} processes — use search to narrow."))
                                .font(font_regular(11.0))
                                .color(TEXT_MUTED),
                        );
                    }

                    egui::ScrollArea::vertical()
                        .id_salt("procs_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for (i, p) in rows.into_iter().enumerate() {
                                let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::click());
                                if row_resp.hovered() {
                                    ui.painter().rect_filled(row_rect, CornerRadius::same(4), ROW_HOVER);
                                } else if i % 2 == 1 {
                                    ui.painter().rect_filled(row_rect, CornerRadius::same(0), ROW_ALT);
                                }
                                ui.painter().line_segment(
                                    [pos2(row_rect.left(), row_rect.bottom()), pos2(row_rect.right(), row_rect.bottom())],
                                    Stroke::new(1.0_f32, ROW_DIVIDER),
                                );

                                let pid = p.pid;
                                let ct = p.creation_time_100ns;
                                let name = p.name.clone();
                                let norm = p.normalized_name.clone();
                                let wtitle = p.window_title.clone();
                                let exe = p.exe_path.clone();

                                row_resp.context_menu(|ui| {
                                    ui.set_min_width(210.0);
                                    render_process_menu(
                                        ui,
                                        pid,
                                        ct,
                                        &name,
                                        &norm,
                                        wtitle.as_deref(),
                                        exe.as_deref(),
                                        &l3_groups,
                                        &mut action,
                                        true,
                                    );
                                });

                                let mut row_ui = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(row_rect)
                                        .layout(Layout::left_to_right(Align::Center)),
                                );
                                row_ui.spacing_mut().item_spacing.x = 0.0;

                                cell(&mut row_ui, w_pid, 34.0, Align::Max, |ui| {
                                    ui.label(RichText::new(format!("{}  ", p.pid)).color(TEXT_SECONDARY).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_cpu, 34.0, Align::Max, |ui| {
                                    let col = if p.cpu_pct >= 25.0 {
                                        STATUS_RED
                                    } else if p.cpu_pct >= 10.0 {
                                        STATUS_AMBER
                                    } else if p.cpu_pct > 0.5 {
                                        ACCENT_BLUE
                                    } else {
                                        TEXT_SECONDARY
                                    };
                                    ui.label(RichText::new(format!("{:.1}%  ", p.cpu_pct)).color(col).font(font_semibold(12.0)));
                                });
                                cell(&mut row_ui, w_gpu, 34.0, Align::Max, |ui| {
                                    let col = if p.gpu_pct >= 40.0 { STATUS_AMBER } else if p.gpu_pct > 0.5 { STATUS_GREEN } else { TEXT_MUTED };
                                    ui.label(RichText::new(format!("{:.1}%  ", p.gpu_pct)).color(col).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_vram, 34.0, Align::Max, |ui| {
                                    let txt = if p.gpu_vram_mb >= 0.5 { format!("{:.0} MB  ", p.gpu_vram_mb) } else { "-  ".into() };
                                    let resp = ui.label(RichText::new(txt).color(TEXT_SECONDARY).font(font_regular(12.0)));
                                    if p.gpu_vram_mb >= 0.5 || p.gpu_shared_mb >= 0.5 {
                                        resp.on_hover_text(format!(
                                            "Dedicated VRAM: {:.1} MB\nShared GPU Memory: {:.1} MB",
                                            p.gpu_vram_mb, p.gpu_shared_mb
                                        ));
                                    }
                                });
                                cell(&mut row_ui, w_io, 34.0, Align::Max, |ui| {
                                    let txt = if p.io_mb_s >= 0.01 { format!("{:.2}  ", p.io_mb_s) } else { "-  ".into() };
                                    ui.label(RichText::new(txt).color(if p.io_mb_s >= 10.0 { STATUS_AMBER } else { TEXT_SECONDARY }).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_flt, 34.0, Align::Max, |ui| {
                                    let txt = if p.page_faults_per_s >= 1.0 { format!("{:.0}  ", p.page_faults_per_s) } else { "-  ".into() };
                                    ui.label(RichText::new(txt).color(TEXT_SECONDARY).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_hnd, 34.0, Align::Max, |ui| {
                                    ui.label(RichText::new(format!("{}  ", p.handles)).color(TEXT_SECONDARY).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_priv, 34.0, Align::Max, |ui| {
                                    ui.label(RichText::new(format!("{:.1}  ", p.private_mb)).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_ws, 34.0, Align::Max, |ui| {
                                    ui.label(RichText::new(format!("{:.1}  ", p.working_set_mb)).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_thr, 34.0, Align::Max, |ui| {
                                    ui.label(RichText::new(format!("{}  ", p.threads)).color(TEXT_SECONDARY).font(font_regular(12.0)));
                                });
                                cell(&mut row_ui, w_name, 34.0, Align::Min, |ui| {
                                    ui.add_space(8.0);
                                    if let Some(ref exe_p) = p.exe_path {
                                        if let Some(tex) = self.icon_cache.get_or_request(exe_p) {
                                            ui.image((tex.id(), Vec2::splat(16.0)));
                                        } else {
                                            ui.add_space(16.0);
                                        }
                                    } else {
                                        ui.add_space(16.0);
                                    }
                                    ui.add_space(6.0);
                                    if let Some(ref title) = p.window_title {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("{}  ", p.name))
                                                    .font(font_regular(13.0))
                                                    .color(TEXT_PRIMARY),
                                            ),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("— {title}"))
                                                    .font(font_regular(12.0))
                                                    .color(TEXT_SECONDARY),
                                            )
                                            .truncate(),
                                        );
                                    } else {
                                        ui.add(egui::Label::new(RichText::new(&p.name).font(font_regular(13.0))).truncate());
                                    }
                                });
                                cell(&mut row_ui, w_act, 34.0, Align::Center, |ui| {
                                    three_dot_menu(ui, ("pmenu", pid, i), |ui| {
                                        render_process_menu(
                                            ui,
                                            pid,
                                            ct,
                                            &name,
                                            &norm,
                                            wtitle.as_deref(),
                                            exe.as_deref(),
                                            &l3_groups,
                                            &mut action,
                                            false,
                                        );
                                    });
                                });
                            }
                        });
                });
        });

        if let Some(act) = action {
            self.handle_proc_action(act, ui.ctx());
        }
    }

    fn handle_proc_action(&mut self, act: ProcAction, ctx: &egui::Context) {
        match act {
            ProcAction::AddRule(n) => {
                self.new_proc_name = n;
                self.tab = Tab::Rules;
            }
            ProcAction::Trim(pid, name) => match trim_working_set(pid) {
                Ok(mb) => self.status_line = format!("Trimmed {name} (PID {pid}): reclaimed {mb:.1} MB"),
                Err(e) => self.status_line = format!("Trim failed: {e}"),
            },
            ProcAction::Eco(pid, name, on) => {
                if self.cfg.settings.confirm_eco_mode {
                    self.pending_eco = Some((pid, name, on));
                } else {
                    match set_process_eco_mode(pid, on) {
                        Ok(()) => self.status_line = format!("{} EcoQoS on {name} (PID {pid})", if on { "Enabled" } else { "Disabled" }),
                        Err(e) => self.status_line = format!("EcoQoS failed: {e}"),
                    }
                }
            }
            ProcAction::Priority(pid, name, p) => match set_process_priority(pid, p) {
                Ok(()) => self.status_line = format!("Set {name} (PID {pid}) priority to {p:?}"),
                Err(e) => self.status_line = format!("Priority failed: {e}"),
            },
            ProcAction::CpuPreset(pid, name, preset) => {
                let (ids, _, _) = self.rt.topology.resolve_preset(preset);
                match set_process_cpu_set_ids(pid, &ids) {
                    Ok(n) => self.status_line = format!("Pinned {name} (PID {pid}) to {} ({n} threads)", preset.label()),
                    Err(e) => self.status_line = format!("CPU preset failed: {e}"),
                }
            }
            ProcAction::GpuPref(_pid, name, exe, pref) => match set_app_gpu_preference(&exe, pref) {
                Ok(()) => self.status_line = format!("Set {name} GPU preference to {} (applies on restart)", pref.label()),
                Err(e) => self.status_line = format!("GPU preference failed: {e}"),
            },
            ProcAction::KeepTimers(pid, name, on) => match set_process_ignore_timer_res(pid, on) {
                Ok(()) => self.status_line = format!("Enabled precise background timers for {name} (PID {pid})"),
                Err(e) => self.status_line = format!("Timer exemption failed: {e}"),
            },
            ProcAction::OpenLocation(exe) => {
                if let Err(e) = open_file_location(&exe) {
                    self.status_line = format!("Open location failed: {e}");
                }
            }
            ProcAction::Restart(pid, ct, name, exe) => {
                self.pending_restart = Some((pid, ct, name, exe));
            }
            ProcAction::Kill(pid, ct, name, tree) => {
                self.pending_kill = Some((pid, ct, name, tree));
            }
            ProcAction::AddGame(n) => {
                if !self.cfg.game_mode.process_list.contains(&n) {
                    self.cfg.game_mode.process_list.push(n.clone());
                    self.save();
                    self.status_line = format!("Added '{n}' to Game Mode list");
                }
            }
            ProcAction::AddPbExcl(n) => {
                if !self.cfg.probalance.exclusions.contains(&n) {
                    self.cfg.probalance.exclusions.push(n.clone());
                    self.save();
                    self.status_line = format!("Excluded '{n}' from ProBalance");
                }
            }
            ProcAction::AddDeny(n) => {
                if !self.cfg.settings.short_lived_denylist.contains(&n) {
                    self.cfg.settings.short_lived_denylist.push(n.clone());
                    self.save();
                    self.status_line = format!("Added '{n}' to CLI denylist");
                }
            }
            ProcAction::CopyText(t) => {
                ctx.copy_text(t.clone());
                self.status_line = format!("Copied '{t}'");
            }
            ProcAction::Inspect(pid, ct, exe) => {
                crate::gui_extra::spawn_inspector(
                    pid,
                    ct,
                    exe,
                    &self.procs,
                    &mut self.extra,
                    self.bg_tx.clone(),
                    ctx,
                );
            }
        }
    }

    fn ui_rules(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "Rules", "Persistent priority, affinity, CPU Sets, IO, memory priority, and EcoQoS rules");

        fluent_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                fluent_text_input(ui, &mut self.new_proc_name, "Process name...", 168.0);
                egui::ComboBox::from_id_salt("new_prio")
                    .height(220.0)
                    .width(126.0)
                    .selected_text(format!("{:?}", self.new_priority))
                    .show_ui(ui, |ui| {
                        for p in [
                            PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal,
                            PriorityClass::AboveNormal, PriorityClass::High, PriorityClass::Realtime,
                        ] {
                            ui.selectable_value(&mut self.new_priority, p, format!("{p:?}"));
                        }
                    });
                egui::ComboBox::from_id_salt("new_io")
                    .width(105.0)
                    .selected_text(self.new_io.map(|i| format!("IO: {i:?}")).unwrap_or_else(|| "IO: None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.new_io, None, "None");
                        for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                            ui.selectable_value(&mut self.new_io, Some(io), format!("{io:?}"));
                        }
                    });
                egui::ComboBox::from_id_salt("new_mem")
                    .width(118.0)
                    .selected_text(self.new_mem_prio.map(|m| format!("Mem: {m:?}")).unwrap_or_else(|| "Mem: None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.new_mem_prio, None, "None");
                        for m in [
                            MemoryPriority::VeryLow, MemoryPriority::Low, MemoryPriority::Medium,
                            MemoryPriority::BelowNormal, MemoryPriority::Normal,
                        ] {
                            ui.selectable_value(&mut self.new_mem_prio, Some(m), format!("{m:?}"));
                        }
                    });
                fluent_text_input(ui, &mut self.new_affinity, "Mask 0xffffc", 104.0);
                fluent_text_input(ui, &mut self.new_cpu_sets, "Sets 0-3", 86.0);
                let l3_groups = self.rt.topology.l3_groups.clone();
                egui::ComboBox::from_id_salt("new_preset")
                    .width(106.0)
                    .selected_text(
                        self.new_cpu_preset
                            .map(|p| p.label())
                            .unwrap_or_else(|| "CPU: Any".into()),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.new_cpu_preset, None, "Any");
                        for p in [
                            CpuPreset::All,
                            CpuPreset::PCores,
                            CpuPreset::ECores,
                            CpuPreset::NoSmt,
                        ] {
                            ui.selectable_value(&mut self.new_cpu_preset, Some(p), p.label());
                        }
                        for g in &l3_groups {
                            let p = CpuPreset::L3Group(*g);
                            ui.selectable_value(&mut self.new_cpu_preset, Some(p), p.label());
                        }
                    });
                fluent_toggle(ui, &mut self.new_eco, "Eco");
                if secondary_btn(ui, "Advanced...") {
                    self.rule_draft = Some(RuleDraft {
                        editing_id: None,
                        process_name: self.new_proc_name.clone(),
                        name: String::new(),
                        enabled: true,
                        priority: Some(self.new_priority),
                        io_priority: self.new_io,
                        memory_priority: self.new_mem_prio,
                        cpu_preset: self.new_cpu_preset,
                        affinity_mask: self.new_affinity.clone(),
                        cpu_sets: self.new_cpu_sets.clone(),
                        cpu_cap_pct: String::new(),
                        ideal_processor: String::new(),
                        page_priority: None,
                        gpu_priority: None,
                        gpu_preference: None,
                        keep_precise_timers: None,
                        efficiency_mode: self.new_eco,
                        power_plan_guid: None,
                        instance_balancer: false,
                        inherit_children: false,
                        keep_awake: false,
                        pinned: false,
                        watchdog: false,
                        watchdog_args: String::new(),
                        disallowed: false,
                        max_instances: String::new(),
                        overflow_priority: None,
                        overflow_io_priority: None,
                        group_mem_limit_mb: String::new(),
                        leak_alert_mb: String::new(),
                        leak_duration_secs: String::new(),
                        group_extender: false,
                        ifeo_persist: false,
                        description: String::new(),
                    });
                    self.rule_draft_err = None;
                }
                if primary_btn(ui, "Add Rule") && !self.new_proc_name.trim().is_empty() {
                    let norm = normalize_proc_name(&self.new_proc_name);
                    let mask = parse_mask_opt(&self.new_affinity);
                    let cpu_sets = if self.new_cpu_sets.trim().is_empty() {
                        None
                    } else {
                        parse_cpu_sets(&self.new_cpu_sets).ok()
                    };
                    let rule = Rule {
                        id: make_rule_id(&norm),
                        name: format!("{norm} rule"),
                        process_name: norm.clone(),
                        os: RuleOs::Any,
                        executable_path: None,
                        enabled: true,
                        priority: Some(self.new_priority),
                        affinity_mask: mask,
                        cpu_sets,
                        cpu_preset: self.new_cpu_preset,
                        cpu_cap_pct: None,
                        ideal_processor: None,
                        io_priority: self.new_io,
                        memory_priority: self.new_mem_prio,
                        page_priority: None,
                        gpu_priority: None,
                        gpu_preference: None,
                        keep_precise_timers: None,
                        efficiency_mode: self.new_eco.then_some(true),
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
                    if let Some(slot) = self.cfg.rules.iter_mut().find(|r| {
                        r.normalized_process_name() == norm
                            && r.executable_path
                                .as_deref()
                                .map(|s| s.to_ascii_lowercase())
                                == rule
                                    .executable_path
                                    .as_deref()
                                    .map(|s| s.to_ascii_lowercase())
                    }) {
                        *slot = rule;
                    } else {
                        self.cfg.rules.push(rule);
                    }
                    self.new_proc_name.clear();
                    self.new_cpu_sets.clear();
                    self.new_cpu_preset = None;
                    self.save();
                }
            });
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            fluent_search_box(ui, &mut self.rule_filter, "Search rules by process name...", 340.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(RichText::new("Import from...").font(font_semibold(12.5)), |ui| {
                    ui.set_min_width(250.0);
                    if menu_item_icon(ui, Some(MenuIcon::Plus), "Browse / Auto-detect file...", false) {
                        self.open_import_dialog(Some(ImportSource::Auto));
                        ui.close_menu();
                    }
                    ui.separator();
                    let tp_lbl = if default_threadpilot_rules_path().is_some() {
                        "ThreadPilot (detected)"
                    } else {
                        "ThreadPilot (persistent_rules.json)"
                    };
                    if menu_item_icon(ui, Some(MenuIcon::List), tp_lbl, false) {
                        self.open_import_dialog(Some(ImportSource::ThreadPilot));
                        ui.close_menu();
                    }
                    let pl_lbl = if default_process_lasso_path().is_some() {
                        "Process Lasso (detected)"
                    } else {
                        "Process Lasso (prolasso.ini)"
                    };
                    if menu_item_icon(ui, Some(MenuIcon::List), pl_lbl, false) {
                        self.open_import_dialog(Some(ImportSource::ProcessLasso));
                        ui.close_menu();
                    }
                    if menu_item_icon(ui, Some(MenuIcon::Restore), "ThreadLodge JSON / Backup", false) {
                        self.open_import_dialog(Some(ImportSource::ThreadLodgeJson));
                        ui.close_menu();
                    }
                    if menu_item_icon(ui, Some(MenuIcon::List), "CSV Rules (.csv)", false) {
                        self.open_import_dialog(Some(ImportSource::Csv));
                        ui.close_menu();
                    }
                });
            });
        });
        ui.add_space(10.0);

        let fl = self.rule_filter.to_ascii_lowercase();
        let mut to_remove: Option<usize> = None;
        let mut to_edit: Option<usize> = None;
        let mut changed = false;

        let mut indices: Vec<usize> = self
            .cfg
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| fl.is_empty() || r.normalized_process_name().contains(&fl))
            .map(|(i, _)| i)
            .collect();

        let sort_col = self.rule_sort;
        let sort_desc = self.rule_sort_desc;
        indices.sort_by(|&a, &b| {
            let ra = &self.cfg.rules[a];
            let rb = &self.cfg.rules[b];
            let ord = match sort_col {
                RuleSort::Enabled => ra.enabled.cmp(&rb.enabled),
                RuleSort::Name => ra.normalized_process_name().cmp(&rb.normalized_process_name()),
                RuleSort::Priority => ra.priority.map(|p| p.to_win32()).unwrap_or(0).cmp(&rb.priority.map(|p| p.to_win32()).unwrap_or(0)),
                RuleSort::Io => ra.io_priority.map(|p| p.to_win32()).unwrap_or(99).cmp(&rb.io_priority.map(|p| p.to_win32()).unwrap_or(99)),
                RuleSort::Mem => ra.memory_priority.map(|p| p.to_win32()).unwrap_or(99).cmp(&rb.memory_priority.map(|p| p.to_win32()).unwrap_or(99)),
                RuleSort::Affinity => ra.affinity_mask.unwrap_or(0).cmp(&rb.affinity_mask.unwrap_or(0)),
                RuleSort::Eco => ra.efficiency_mode.unwrap_or(false).cmp(&rb.efficiency_mode.unwrap_or(false)),
            };
            if sort_desc { ord.reverse() } else { ord }
        });

        // Map normalized process name -> exe path from live processes for rule icons.
        let mut proc_exe_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for p in &self.procs {
            if let Some(ref exe) = p.exe_path {
                proc_exe_map.entry(p.normalized_name.clone()).or_insert_with(|| exe.clone());
            }
        }
        fluent_card(ui, |ui| {            let total_w = (ui.available_width() - SCROLL_GUTTER).max(520.0);
            let w_on = 54.0_f32;
            let w_prio = 128.0_f32;
            let w_io = 108.0_f32;
            let w_mem = 116.0_f32;
            let w_aff = 92.0_f32;
            let w_eco = 54.0_f32;
            let w_act = 42.0_f32;
            let w_name = (total_w - w_on - w_prio - w_io - w_mem - w_aff - w_eco - w_act).max(100.0);

            egui::ScrollArea::horizontal()
                .id_salt("rules_hscroll")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let eff_w = w_on + w_name + w_prio + w_io + w_mem + w_aff + w_eco + w_act;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        if sort_header_cell(ui, w_on, "On", self.rule_sort == RuleSort::Enabled, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Enabled { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Enabled; self.rule_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_name, "Process", self.rule_sort == RuleSort::Name, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Name { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Name; self.rule_sort_desc = false; }
                        }
                        if sort_header_cell(ui, w_prio, "Priority", self.rule_sort == RuleSort::Priority, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Priority { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Priority; self.rule_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_io, "IO", self.rule_sort == RuleSort::Io, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Io { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Io; self.rule_sort_desc = false; }
                        }
                        if sort_header_cell(ui, w_mem, "Memory", self.rule_sort == RuleSort::Mem, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Mem { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Mem; self.rule_sort_desc = false; }
                        }
                        if sort_header_cell(ui, w_aff, "Affinity", self.rule_sort == RuleSort::Affinity, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Affinity { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Affinity; self.rule_sort_desc = true; }
                        }
                        if sort_header_cell(ui, w_eco, "Eco", self.rule_sort == RuleSort::Eco, self.rule_sort_desc, false) {
                            if self.rule_sort == RuleSort::Eco { self.rule_sort_desc = !self.rule_sort_desc; }
                            else { self.rule_sort = RuleSort::Eco; self.rule_sort_desc = true; }
                        }
                        cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
                    });
                    ui.add_space(2.0);
                    ui.separator();

                    egui::ScrollArea::vertical()
                        .id_salt("rules_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for (row_i, idx) in indices.into_iter().enumerate() {
                                let rule = &mut self.cfg.rules[idx];
                                let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(eff_w, 38.0), Sense::click());
                                if row_resp.hovered() {
                                    ui.painter().rect_filled(row_rect, CornerRadius::same(4), ROW_HOVER);
                                } else if row_i % 2 == 1 {
                                    ui.painter().rect_filled(row_rect, CornerRadius::same(0), ROW_ALT);
                                }
                                ui.painter().line_segment(
                                    [pos2(row_rect.left(), row_rect.bottom()), pos2(row_rect.right(), row_rect.bottom())],
                                    Stroke::new(1.0_f32, ROW_DIVIDER),
                                );

                                let cur_en = rule.enabled;
                                let cur_eco = rule.efficiency_mode.unwrap_or(false);
                                if row_resp.double_clicked() {
                                    to_edit = Some(idx);
                                }
                                row_resp.context_menu(|ui| {
                                    ui.set_min_width(190.0);
                                    if menu_item_icon(ui, Some(MenuIcon::List), "Edit Rule...", false) {
                                        to_edit = Some(idx);
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    if menu_checkbox(ui, cur_en, "Enabled") {
                                        rule.enabled = !cur_en;
                                        rule.updated_at = Utc::now();
                                        changed = true;
                                        ui.close_menu();
                                    }
                                    if menu_checkbox(ui, cur_eco, "EcoQoS") {
                                        rule.efficiency_mode = (!cur_eco).then_some(true);
                                        rule.updated_at = Utc::now();
                                        changed = true;
                                        ui.close_menu();
                                    }
                                    menu_submenu(ui, MenuIcon::Priority, "Set Priority", |ui| {
                                        if menu_checkbox(ui, rule.priority.is_none(), "None") {
                                            rule.priority = None;
                                            rule.updated_at = Utc::now();
                                            changed = true;
                                            ui.memory_mut(|m| m.close_popup());
                                            ui.close_menu();
                                        }
                                        for (lbl, p) in [
                                            ("Idle", PriorityClass::Idle),
                                            ("Below Normal", PriorityClass::BelowNormal),
                                            ("Normal", PriorityClass::Normal),
                                            ("Above Normal", PriorityClass::AboveNormal),
                                            ("High", PriorityClass::High),
                                            ("Realtime", PriorityClass::Realtime),
                                        ] {
                                            if menu_checkbox(ui, rule.priority == Some(p), lbl) {
                                                rule.priority = Some(p);
                                                rule.updated_at = Utc::now();
                                                changed = true;
                                                ui.memory_mut(|m| m.close_popup());
                                                ui.close_menu();
                                            }
                                        }
                                    });
                                    ui.separator();
                                    if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Rule", true) {
                                        to_remove = Some(idx);
                                        ui.close_menu();
                                    }
                                });

                                let mut row_ui = ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(row_rect)
                                        .layout(Layout::left_to_right(Align::Center)),
                                );
                                row_ui.spacing_mut().item_spacing.x = 0.0;

                                cell(&mut row_ui, w_on, 38.0, Align::Min, |ui| {
                                    ui.add_space(6.0);
                                    if fluent_toggle(ui, &mut rule.enabled, "") {
                                        rule.updated_at = Utc::now();
                                        changed = true;
                                    }
                                });
                                cell(&mut row_ui, w_name, 38.0, Align::Min, |ui| {
                                    ui.add_space(6.0);
                                    let icon_exe = rule
                                        .executable_path
                                        .as_deref()
                                        .or_else(|| proc_exe_map.get(&rule.normalized_process_name()).map(String::as_str));
                                    if let Some(exe_p) = icon_exe {
                                        if let Some(tex) = self.icon_cache.get_or_request(exe_p) {
                                            ui.image((tex.id(), Vec2::splat(16.0)));
                                        } else {
                                            ui.add_space(16.0);
                                        }
                                    } else {
                                        ui.add_space(16.0);
                                    }
                                    ui.add_space(6.0);
                                    let mut label = rule.process_name.clone();
                                    if let Some(p) = rule.cpu_preset { label.push_str(&format!("  [{}]", p.label())); }
                                    if let Some(c) = rule.cpu_cap_pct { label.push_str(&format!("  [CAP {c}%]")); }
                                    if rule.gpu_priority.is_some() { label.push_str("  [GPU]"); }
                                    if rule.gpu_preference.is_some() { label.push_str("  [GPUPREF]"); }
                                    if rule.keep_precise_timers.unwrap_or(false) { label.push_str("  [TIMER]"); }
                                    if rule.inherit_children.unwrap_or(false) { label.push_str("  [INH]"); }
                                    if rule.pinned.unwrap_or(false) { label.push_str("  [PIN]"); }
                                    if rule.keep_awake.unwrap_or(false) { label.push_str("  [AWAKE]"); }
                                    if rule.disallowed.unwrap_or(false) { label.push_str("  [BLOCK]"); }
                                    if rule.watchdog.unwrap_or(false) { label.push_str("  [WD]"); }
                                    if rule.instance_balancer.unwrap_or(false) { label.push_str("  [BAL]"); }
                                    ui.add(egui::Label::new(RichText::new(label).font(font_regular(13.0))).truncate());
                                });
                                cell(&mut row_ui, w_prio, 38.0, Align::Min, |ui| {
                                    egui::ComboBox::from_id_salt(("rp", idx))
                                        .width(114.0)
                                        .selected_text(rule.priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "None".into()))
                                        .show_ui(ui, |ui| {
                                            if ui.selectable_value(&mut rule.priority, None, "None").changed() { changed = true; }
                                            for p in [
                                                PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal,
                                                PriorityClass::AboveNormal, PriorityClass::High, PriorityClass::Realtime,
                                            ] {
                                                if ui.selectable_value(&mut rule.priority, Some(p), format!("{p:?}")).changed() { changed = true; }
                                            }
                                        });
                                });
                                cell(&mut row_ui, w_io, 38.0, Align::Min, |ui| {
                                    egui::ComboBox::from_id_salt(("rio", idx))
                                        .width(94.0)
                                        .selected_text(rule.io_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "None".into()))
                                        .show_ui(ui, |ui| {
                                            if ui.selectable_value(&mut rule.io_priority, None, "None").changed() { changed = true; }
                                            for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                                                if ui.selectable_value(&mut rule.io_priority, Some(io), format!("{io:?}")).changed() { changed = true; }
                                            }
                                        });
                                });
                                cell(&mut row_ui, w_mem, 38.0, Align::Min, |ui| {
                                    egui::ComboBox::from_id_salt(("rmem", idx))
                                        .width(104.0)
                                        .selected_text(rule.memory_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "None".into()))
                                        .show_ui(ui, |ui| {
                                            if ui.selectable_value(&mut rule.memory_priority, None, "None").changed() { changed = true; }
                                            for m in [
                                                MemoryPriority::VeryLow, MemoryPriority::Low, MemoryPriority::Medium,
                                                MemoryPriority::BelowNormal, MemoryPriority::Normal,
                                            ] {
                                                if ui.selectable_value(&mut rule.memory_priority, Some(m), format!("{m:?}")).changed() { changed = true; }
                                            }
                                        });
                                });
                                cell(&mut row_ui, w_aff, 38.0, Align::Min, |ui| {
                                    ui.add_space(6.0);
                                    let aff_str = if let Some(preset) = rule.cpu_preset {
                                        preset.label()
                                    } else if let Some(m) = rule.affinity_mask {
                                        format!("0x{m:x}")
                                    } else if let Some(ref s) = rule.cpu_sets {
                                        format!("sets:{s:?}")
                                    } else {
                                        "-".into()
                                    };
                                    ui.label(RichText::new(aff_str).color(TEXT_SECONDARY).font(font_regular(12.5)));
                                });
                                cell(&mut row_ui, w_eco, 38.0, Align::Min, |ui| {
                                    ui.add_space(4.0);
                                    let mut eco = rule.efficiency_mode.unwrap_or(false);
                                    if fluent_toggle(ui, &mut eco, "") {
                                        rule.efficiency_mode = eco.then_some(true);
                                        changed = true;
                                    }
                                });
                                cell(&mut row_ui, w_act, 38.0, Align::Center, |ui| {
                                    three_dot_menu(ui, ("rmenu", idx), |ui| {
                                        if menu_item_icon(ui, Some(MenuIcon::List), "Edit Rule...", false) {
                                            to_edit = Some(idx);
                                        }
                                        ui.separator();
                                        if menu_checkbox(ui, cur_en, "Enabled") {
                                            rule.enabled = !cur_en;
                                            rule.updated_at = Utc::now();
                                            changed = true;
                                        }
                                        if menu_checkbox(ui, cur_eco, "EcoQoS") {
                                            rule.efficiency_mode = (!cur_eco).then_some(true);
                                            rule.updated_at = Utc::now();
                                            changed = true;
                                        }
                                        menu_submenu(ui, MenuIcon::Priority, "Set Priority", |ui| {
                                            if menu_checkbox(ui, rule.priority.is_none(), "None") {
                                                rule.priority = None;
                                                rule.updated_at = Utc::now();
                                                changed = true;
                                                ui.memory_mut(|m| m.close_popup());
                                            }
                                            for (lbl, p) in [
                                                ("Idle", PriorityClass::Idle),
                                                ("Below Normal", PriorityClass::BelowNormal),
                                                ("Normal", PriorityClass::Normal),
                                                ("Above Normal", PriorityClass::AboveNormal),
                                                ("High", PriorityClass::High),
                                                ("Realtime", PriorityClass::Realtime),
                                            ] {
                                                if menu_checkbox(ui, rule.priority == Some(p), lbl) {
                                                    rule.priority = Some(p);
                                                    rule.updated_at = Utc::now();
                                                    changed = true;
                                                    ui.memory_mut(|m| m.close_popup());
                                                }
                                            }
                                        });
                                        ui.separator();
                                        if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Rule", true) {
                                            to_remove = Some(idx);
                                        }
                                    });
                                });
                            }
                        });
                });
        });

        if let Some(idx) = to_edit {
            self.rule_draft = Some(RuleDraft::from_rule(&self.cfg.rules[idx]));
            self.rule_draft_err = None;
        }
        if let Some(idx) = to_remove {
            let r = &self.cfg.rules[idx];
            self.confirm_action = Some(ConfirmAction::DeleteRule(
                r.id.clone(),
                r.process_name.clone(),
            ));
        }
        if changed {
            self.save();
        }
        self.ui_rule_editor_modal(ui.ctx());
    }

    fn ui_rule_editor_modal(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.rule_draft.take() else {
            return;
        };
        let mut cancel_clicked = false;
        let mut save_clicked = false;
        let title = if draft.editing_id.is_some() {
            format!("Edit Rule — {}", draft.process_name)
        } else {
            "New Rule (Advanced)".into()
        };
        let l3_groups = self.rt.topology.l3_groups.clone();
        let plans = self.power_plans.clone();
        let err_msg = self.rule_draft_err.clone();

        let draw_identity_cpu = |ui: &mut egui::Ui, draft: &mut RuleDraft, col_w: f32| {
            let fw = (col_w - 8.0).clamp(160.0, 340.0);
            section_title(ui, "Rule Identity");
            ui.add_space(4.0);
            modal_field(ui, "Process name", |ui| {
                fluent_text_input(ui, &mut draft.process_name, "e.g. rustc or chrome*", fw);
            });
            modal_field(ui, "Display name", |ui| {
                fluent_text_input(ui, &mut draft.name, "Optional friendly label", fw);
            });
            fluent_toggle(ui, &mut draft.enabled, "Rule active");

            ui.add_space(10.0);
            section_title(ui, "CPU, Topology & Cap");
            ui.add_space(4.0);
            modal_field(ui, "Priority", |ui| {
                egui::ComboBox::from_id_salt("re_prio")
                    .width(fw)
                    .selected_text(draft.priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.priority, None, "None");
                        for p in [
                            PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal,
                            PriorityClass::AboveNormal, PriorityClass::High, PriorityClass::Realtime,
                        ] {
                            ui.selectable_value(&mut draft.priority, Some(p), format!("{p:?}"));
                        }
                    });
            });
            modal_field(ui, "CPU preset", |ui| {
                egui::ComboBox::from_id_salt("re_preset")
                    .width(fw)
                    .selected_text(draft.cpu_preset.map(|p| p.label()).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.cpu_preset, None, "None");
                        for p in [CpuPreset::All, CpuPreset::PCores, CpuPreset::ECores, CpuPreset::NoSmt] {
                            ui.selectable_value(&mut draft.cpu_preset, Some(p), p.label());
                        }
                        for g in &l3_groups {
                            let p = CpuPreset::L3Group(*g);
                            ui.selectable_value(&mut draft.cpu_preset, Some(p), p.label());
                        }
                    });
            });
            modal_field(ui, "Affinity mask", |ui| {
                fluent_text_input(ui, &mut draft.affinity_mask, "Hex e.g. 0xffffc", fw);
            });
            modal_field(ui, "CPU sets", |ui| {
                fluent_text_input(ui, &mut draft.cpu_sets, "e.g. 0-3,8-11", fw);
            });
            modal_field(ui, "CPU rate cap (%)", |ui| {
                fluent_text_input(ui, &mut draft.cpu_cap_pct, "1–100 (Job Object)", fw);
            });
            modal_field(ui, "Ideal processor", |ui| {
                fluent_text_input(ui, &mut draft.ideal_processor, "CPU index (optional)", fw);
            });
        };

        let draw_io_flags = |ui: &mut egui::Ui, draft: &mut RuleDraft, col_w: f32| {
            let fw = (col_w - 8.0).clamp(160.0, 340.0);
            let half = ((fw - 10.0) * 0.5).max(80.0);
            section_title(ui, "I/O, Memory & GPU");
            ui.add_space(4.0);
            modal_field(ui, "IO priority", |ui| {
                egui::ComboBox::from_id_salt("re_io")
                    .width(fw)
                    .selected_text(draft.io_priority.map(|i| format!("{i:?}")).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.io_priority, None, "None");
                        for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal, IoPriority::High] {
                            ui.selectable_value(&mut draft.io_priority, Some(io), format!("{io:?}"));
                        }
                    });
            });
            modal_field(ui, "Memory priority", |ui| {
                egui::ComboBox::from_id_salt("re_mem")
                    .width(fw)
                    .selected_text(draft.memory_priority.map(|m| format!("{m:?}")).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.memory_priority, None, "None");
                        for m in [
                            MemoryPriority::VeryLow, MemoryPriority::Low, MemoryPriority::Medium,
                            MemoryPriority::BelowNormal, MemoryPriority::Normal,
                        ] {
                            ui.selectable_value(&mut draft.memory_priority, Some(m), format!("{m:?}"));
                        }
                    });
            });
            modal_field(ui, "Page priority", |ui| {
                egui::ComboBox::from_id_salt("re_page")
                    .width(fw)
                    .selected_text(draft.page_priority.map(|p| p.to_string()).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.page_priority, None, "None");
                        for pg in 1..=5u32 {
                            let lbl = match pg {
                                1 => "1 (Lowest)",
                                2 => "2 (Low)",
                                3 => "3 (Medium)",
                                4 => "4 (BelowNormal)",
                                _ => "5 (Normal)",
                            };
                            ui.selectable_value(&mut draft.page_priority, Some(pg), lbl);
                        }
                    });
            });
            modal_field(ui, "GPU priority", |ui| {
                egui::ComboBox::from_id_salt("re_gpu")
                    .width(fw)
                    .selected_text(draft.gpu_priority.map(|g| format!("{g:?}")).unwrap_or_else(|| "None".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.gpu_priority, None, "None");
                        for g in [
                            GpuPriority::Idle, GpuPriority::BelowNormal, GpuPriority::Normal,
                            GpuPriority::AboveNormal, GpuPriority::High, GpuPriority::Realtime,
                        ] {
                            ui.selectable_value(&mut draft.gpu_priority, Some(g), format!("{g:?}"));
                        }
                    });
            });
            modal_field(ui, "GPU preference", |ui| {
                egui::ComboBox::from_id_salt("re_gpupref")
                    .width(fw)
                    .selected_text(draft.gpu_preference.map(|g| g.label()).unwrap_or("None"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.gpu_preference, None, "None");
                        for pref in [
                            GpuPreference::Auto,
                            GpuPreference::PowerSaving,
                            GpuPreference::HighPerformance,
                        ] {
                            ui.selectable_value(&mut draft.gpu_preference, Some(pref), pref.label());
                        }
                    });
            });
            modal_field(ui, "Background timers", |ui| {
                let label = match draft.keep_precise_timers {
                    None => "Unchanged (Windows default)",
                    Some(true) => "Keep precise (ignore throttling)",
                    Some(false) => "Allow Windows timer throttling",
                };
                egui::ComboBox::from_id_salt("re_timers")
                    .width(fw)
                    .selected_text(label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.keep_precise_timers, None, "Unchanged (Windows default)");
                        ui.selectable_value(&mut draft.keep_precise_timers, Some(true), "Keep precise (ignore throttling)");
                        ui.selectable_value(&mut draft.keep_precise_timers, Some(false), "Allow Windows timer throttling");
                    });
            });

            ui.add_space(10.0);
            section_title(ui, "Automation, Caps & Flags");
            ui.add_space(4.0);
            modal_field(ui, "Power plan", |ui| {
                let cur_label = draft
                    .power_plan_guid
                    .as_deref()
                    .and_then(|g| plans.iter().find(|p| p.guid.eq_ignore_ascii_case(g)).map(|p| p.name.clone()))
                    .or_else(|| draft.power_plan_guid.clone())
                    .unwrap_or_else(|| "None".into());
                egui::ComboBox::from_id_salt("re_plan")
                    .width(fw)
                    .selected_text(cur_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut draft.power_plan_guid, None, "None");
                        for p in &plans {
                            ui.selectable_value(&mut draft.power_plan_guid, Some(p.guid.clone()), &p.name);
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Max instances").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    fluent_text_input(ui, &mut draft.max_instances, "e.g. 6", half);
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Group RAM (MB)").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    fluent_text_input(ui, &mut draft.group_mem_limit_mb, "e.g. 6144", half);
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Overflow CPU").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    egui::ComboBox::from_id_salt("re_ov_prio")
                        .width(half)
                        .selected_text(draft.overflow_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "Idle (def)".into()))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut draft.overflow_priority, None, "Idle (default)");
                            for p in [PriorityClass::Idle, PriorityClass::BelowNormal, PriorityClass::Normal] {
                                ui.selectable_value(&mut draft.overflow_priority, Some(p), format!("{p:?}"));
                            }
                        });
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Overflow I/O").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    egui::ComboBox::from_id_salt("re_ov_io")
                        .width(half)
                        .selected_text(draft.overflow_io_priority.map(|p| format!("{p:?}")).unwrap_or_else(|| "VeryLow".into()))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut draft.overflow_io_priority, None, "VeryLow (default)");
                            for io in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal] {
                                ui.selectable_value(&mut draft.overflow_io_priority, Some(io), format!("{io:?}"));
                            }
                        });
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Leak alert (MB)").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    fluent_text_input(ui, &mut draft.leak_alert_mb, "e.g. 4096", half);
                });
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Hold time (secs)").font(font_regular(11.5)).color(TEXT_SECONDARY));
                    fluent_text_input(ui, &mut draft.leak_duration_secs, "e.g. 60", half);
                });
            });
            if draft.watchdog {
                ui.add_space(4.0);
                modal_field(ui, "Watchdog args", |ui| {
                    fluent_text_input(ui, &mut draft.watchdog_args, "Optional launch arguments", fw);
                });
            }
            ui.add_space(4.0);
            modal_field(ui, "Description", |ui| {
                fluent_text_input(ui, &mut draft.description, "Optional notes", fw);
            });
        };

        let keep_open = fluent_modal(
            ctx,
            "rule_editor_modal",
            &title,
            780.0,
            640.0,
            |ui, inner_w| {
                if inner_w >= 620.0 {
                    let gap = 24.0_f32;
                    let col_w = ((inner_w - gap) * 0.5).floor();
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(Vec2::new(col_w, 0.0), Layout::top_down(Align::Min), |ui| {
                            ui.set_max_width(col_w);
                            draw_identity_cpu(ui, &mut draft, col_w);
                        });
                        ui.add_space(gap);
                        ui.allocate_ui_with_layout(Vec2::new(col_w, 0.0), Layout::top_down(Align::Min), |ui| {
                            ui.set_max_width(col_w);
                            draw_io_flags(ui, &mut draft, col_w);
                        });
                    });
                } else {
                    draw_identity_cpu(ui, &mut draft, inner_w);
                    ui.add_space(10.0);
                    draw_io_flags(ui, &mut draft, inner_w);
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(16.0, 8.0);
                    fluent_toggle(ui, &mut draft.efficiency_mode, "EcoQoS");
                    fluent_toggle(ui, &mut draft.inherit_children, "Inherit children");
                    fluent_toggle(ui, &mut draft.keep_awake, "Keep awake");
                    fluent_toggle(ui, &mut draft.pinned, "Pinned (no trim)");
                    fluent_toggle(ui, &mut draft.instance_balancer, "Instance balancer");
                    fluent_toggle(ui, &mut draft.watchdog, "Watchdog");
                    fluent_toggle(ui, &mut draft.disallowed, "Disallowed (terminate)");
                    fluent_toggle(ui, &mut draft.group_extender, "Group extender (>64T)");
                    fluent_toggle(ui, &mut draft.ifeo_persist, "IFEO persist (Admin)");
                });
                if let Some(ref err) = err_msg {
                    ui.add_space(8.0);
                    ui.label(RichText::new(err).color(STATUS_RED).font(font_regular(12.5)));
                }
            },
            |ui| {
                if primary_btn(ui, "Save Rule") {
                    save_clicked = true;
                }
                if secondary_btn(ui, "Cancel") {
                    cancel_clicked = true;
                }
            },
        );

        if save_clicked {
            let existing = draft
                .editing_id
                .as_deref()
                .and_then(|id| self.cfg.rules.iter().find(|r| r.id == id));
            match draft.apply_to_rule(existing) {
                Ok(rule) => {
                    if let Some(ref id) = draft.editing_id {
                        if let Some(slot) = self.cfg.rules.iter_mut().find(|r| &r.id == id) {
                            *slot = rule;
                        } else {
                            self.cfg.rules.push(rule);
                        }
                    } else if let Some(slot) = self.cfg.rules.iter_mut().find(|r| {
                        r.normalized_process_name() == rule.normalized_process_name()
                            && r.executable_path
                                .as_deref()
                                .map(|s| s.to_ascii_lowercase())
                                == rule
                                    .executable_path
                                    .as_deref()
                                    .map(|s| s.to_ascii_lowercase())
                    }) {
                        *slot = rule;
                    } else {
                        self.cfg.rules.push(rule);
                    }
                    self.save();
                    self.rule_draft_err = None;
                }
                Err(msg) => {
                    self.rule_draft_err = Some(msg);
                    self.rule_draft = Some(draft);
                }
            }
        } else if keep_open && !cancel_clicked {
            self.rule_draft = Some(draft);
        } else {
            self.rule_draft_err = None;
        }
    }

    fn ui_probalance(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        egui::ScrollArea::vertical()
            .id_salt("pb_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(300.0));
                page_header(
                    ui,
                    "ProBalance & SmartTrim",
                    "Keeps Windows responsive during active use and unleashes full compute when you go AFK",
                );

                fluent_card(ui, |ui| {
                    section_title(ui, "Adaptive ProBalance Scheduler");
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(20.0, 10.0);
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.enabled, "Enable ProBalance");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.exclude_foreground, "Exclude foreground");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.boost_foreground, "Boost active app");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.lower_io_priority, "Lower IO priority");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.lower_page_priority, "Lower page priority");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.disable_boost_on_restraint, "Disable wake boost");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.eco_on_restraint, "EcoQoS on restraint");
                        changed |= fluent_toggle(ui, &mut self.cfg.probalance.afk_full_compute, "AFK full compute");
                    });
                    ui.add_space(12.0);
                    form_row(ui, "CPU threshold %", |ui| {
                        changed |= responsive_slider(ui, &mut self.cfg.probalance.cpu_threshold_pct, 5.0..=90.0);
                    });
                    form_row(ui, "Min total CPU % (gate)", |ui| {
                        changed |= responsive_slider(ui, &mut self.cfg.probalance.min_total_cpu_pct, 0.0..=90.0);
                    });
                    form_row(ui, "Consecutive samples", |ui| {
                        changed |= responsive_slider_u32(ui, &mut self.cfg.probalance.consecutive_samples, 1..=10);
                    });
                    form_row(ui, "Restore below %", |ui| {
                        changed |= responsive_slider(ui, &mut self.cfg.probalance.restore_below_pct, 1.0..=50.0);
                    });
                    form_row(ui, "Restore delay (s)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.probalance.restore_delay_secs, 1..=60);
                    });
                    form_row(ui, "AFK threshold (s)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.probalance.afk_threshold_secs, 30..=600);
                    });
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(10.0);
                    changed |= chip_list_editor(
                        ui,
                        "Exclusions",
                        &mut self.cfg.probalance.exclusions,
                        &mut self.pb_excl_add,
                        "Add process to exclude...",
                    );
                });

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "SmartTrim");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_btn(ui, "Trim Now") {
                                let fg = foreground_pid();
                                let (cnt, mb) = self.rt.smart_trim.run_now(&self.cfg, &self.procs, fg, &mut self.rt.probalance);
                                self.status_line = format!("SmartTrim: trimmed {cnt} process(es), reclaimed {mb:.1} MB");
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(16.0, 8.0);
                        changed |= fluent_toggle(ui, &mut self.cfg.smart_trim.enabled, "Enable periodic trimming");
                        ui.label(
                            RichText::new(format!(
                                "Total: {} trims  |  {:.1} MB reclaimed",
                                self.rt.smart_trim.total_trims, self.rt.smart_trim.total_trimmed_mb
                            ))
                            .color(TEXT_SECONDARY),
                        );
                    });
                    ui.add_space(8.0);
                    form_row(ui, "Min RAM load % (gate)", |ui| {
                        changed |= responsive_slider_u32(ui, &mut self.cfg.smart_trim.min_ram_load_pct, 40..=98);
                    });
                    form_row(ui, "Min Working Set (MB)", |ui| {
                        changed |= responsive_slider(ui, &mut self.cfg.smart_trim.min_working_set_mb, 64.0..=4096.0);
                    });
                    form_row(ui, "Interval (s)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.smart_trim.interval_secs, 30..=900);
                    });
                });

                // Optional Mem Reduct / ISLC-style Memory Tools (manual buttons + optional auto-standby purge)
                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "Memory Tools (Mem Reduct / ISLC)");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(if self.is_admin { "Admin ready" } else { "Admin required" })
                                    .font(font_semibold(11.5))
                                    .color(if self.is_admin { STATUS_GREEN } else { STATUS_AMBER }),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Optional kernel memory list commands. Most helpful on 8–16 GB systems or leaky games; on 32–64 GB RAM, clearing standby cache can slow app relaunches.")
                            .font(font_regular(12.0))
                            .color(TEXT_SECONDARY),
                    );
                    if let Some(ref sb) = self.cached_standby {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Standby {:.0} MB  |  Modified {:.0} MB  |  Free {:.0} MB  |  Zero {:.0} MB",
                                sb.standby_mb, sb.modified_mb, sb.free_mb, sb.zero_mb
                            ))
                            .font(font_regular(12.0))
                            .color(ACCENT_BLUE),
                        );
                    }
                    ui.add_space(8.0);
                    let mut clean_act: Option<MemoryCleanAction> = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                        for act in [
                            MemoryCleanAction::CombinePages,
                            MemoryCleanAction::LowPriorityStandby,
                            MemoryCleanAction::StandbyList,
                            MemoryCleanAction::FlushModified,
                            MemoryCleanAction::EmptyWorkingSets,
                        ] {
                            if secondary_btn(ui, act.label()) {
                                clean_act = Some(act);
                            }
                        }
                    });
                    if let Some(act) = clean_act {
                        if !self.is_admin {
                            self.require_admin_prompt(
                                "Administrator Required",
                                &format!("'{}' calls NtSetSystemInformation and requires Administrator privileges.", act.label()),
                                autostart::elevate_once_ps_command(None),
                            );
                        } else if matches!(
                            act,
                            MemoryCleanAction::EmptyWorkingSets
                                | MemoryCleanAction::StandbyList
                                | MemoryCleanAction::FlushModified
                        ) {
                            self.confirm_action = Some(ConfirmAction::MemoryClean(act));
                        } else if self.bg_busy {
                            self.status_line = "Another system action is still running...".into();
                        } else {
                            self.bg_busy = true;
                            self.status_line = format!("Running {}...", act.label());
                            let tx = self.bg_tx.clone();
                            let ctx_bg = ui.ctx().clone();
                            std::thread::spawn(move || {
                                let res = run_memory_clean(act).map_err(|e| e.to_string());
                                let _ = tx.send(BgResult::MemoryCleanDone(act, res));
                                ctx_bg.request_repaint();
                            });
                        }
                    }
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    changed |= fluent_toggle(
                        ui,
                        &mut self.cfg.smart_trim.auto_purge_standby,
                        "Optional auto-purge standby list (ISLC mode, requires Admin)",
                    );
                    if self.cfg.smart_trim.auto_purge_standby {
                        let mut avail_u32 = self.cfg.smart_trim.standby_purge_min_avail_mb as u32;
                        form_row(ui, "Trigger free+zero < (MB)", |ui| {
                            if responsive_slider_u32(ui, &mut avail_u32, 512..=8192) {
                                self.cfg.smart_trim.standby_purge_min_avail_mb = avail_u32 as u64;
                                changed = true;
                            }
                        });
                        let mut sb_u32 = self.cfg.smart_trim.standby_purge_min_standby_mb as u32;
                        form_row(ui, "Min standby (MB)", |ui| {
                            if responsive_slider_u32(ui, &mut sb_u32, 1024..=32768) {
                                self.cfg.smart_trim.standby_purge_min_standby_mb = sb_u32 as u64;
                                changed = true;
                            }
                        });
                    }
                });

                if changed {
                    self.dirty = true;
                }
                if self.dirty {
                    ui.add_space(10.0);
                    if primary_btn(ui, "Save ProBalance & SmartTrim") {
                        self.save();
                    }
                }

                ui.add_space(12.0);
                let restrained = self.rt.probalance.restrained_list();
                fluent_card(ui, |ui| {
                    section_title(ui, &format!("Currently Restrained ({})", restrained.len()));
                    ui.add_space(6.0);
                    if restrained.is_empty() {
                        ui.label(RichText::new("No processes currently restrained.").color(TEXT_MUTED));
                    } else {
                        for r in restrained {
                            ui.label(format!(
                                "PID {}  {}  ({:?} -> {:?})  peak {:.1}%  {}s",
                                r.pid, r.process_name, r.original_priority, r.applied_priority, r.peak_cpu_pct, r.restrained_secs
                            ));
                        }
                    }
                });

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    section_title(ui, &format!("Event History ({})", self.rt.probalance.events.len()));
                    ui.add_space(6.0);
                    egui::ScrollArea::horizontal().id_salt("ev_hscroll").show(ui, |ui| {
                        for ev in self.rt.probalance.events.iter().take(60) {
                            ui.monospace(format!(
                                "{} [{:<10}] PID {:<6} {:<18} {:>5.1}%  {}",
                                ev.timestamp.format("%H:%M:%S"),
                                ev.kind,
                                ev.pid,
                                ev.process_name,
                                ev.cpu_pct,
                                ev.detail
                            ));
                        }
                    });
                });
            });
    }

    fn ui_power_game(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        egui::ScrollArea::vertical()
            .id_salt("pg_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(300.0));
                page_header(ui, "Power & Game Mode", "Windows power plans (powrprof), IdleSaver, and Game Mode");

                fluent_card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section_title(ui, "Windows Power Plans");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_btn(ui, "Refresh Plans") {
                                self.refresh_power_plans();
                            }
                            if self.cfg.settings.anti_stutter_prev_guid.is_some() {
                                if secondary_btn(ui, "Restore Previous Plan") {
                                    if self.bg_busy {
                                        self.status_line = "Another system action is still running...".into();
                                    } else {
                                        self.bg_busy = true;
                                        let owned = self.cfg.settings.anti_stutter_owned_guid.clone();
                                        let prev = self.cfg.settings.anti_stutter_prev_guid.clone();
                                        let tx = self.bg_tx.clone();
                                        let ctx_bg = ui.ctx().clone();
                                        std::thread::spawn(move || {
                                            let res = restore_anti_stutter_plan(
                                                owned.as_deref(),
                                                prev.as_deref(),
                                                true,
                                            )
                                            .map_err(|e| e.to_string());
                                            let _ = tx.send(BgResult::AntiStutterRestored(res));
                                            ctx_bg.request_repaint();
                                        });
                                    }
                                }
                            } else if secondary_btn(ui, "Anti-Stutter Plan") {
                                if !self.is_admin {
                                    self.require_admin_prompt(
                                        "Administrator Required",
                                        "Creating and configuring the Anti-Stutter power plan requires Administrator privileges.",
                                        autostart::elevate_once_ps_command(None),
                                    );
                                } else if self.bg_busy {
                                    self.status_line = "Another system action is still running...".into();
                                } else {
                                    self.bg_busy = true;
                                    let owned = self.cfg.settings.anti_stutter_owned_guid.clone();
                                    let tx = self.bg_tx.clone();
                                    let ctx_bg = ui.ctx().clone();
                                    std::thread::spawn(move || {
                                        let res = activate_anti_stutter_plan(owned.as_deref())
                                            .map_err(|e| e.to_string());
                                        let _ = tx.send(BgResult::AntiStutterActivated(res));
                                        ctx_bg.request_repaint();
                                    });
                                }
                            }
                        });
                    });
                    ui.add_space(8.0);
                    let mut switch_to: Option<String> = None;
                    let mut copy_guid: Option<String> = None;
                    let total_w = ui.available_width().max(320.0);
                    for (i, p) in self.power_plans.iter().enumerate() {
                        let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 40.0), Sense::click());
                        if row_resp.hovered() {
                            ui.painter().rect_filled(row_rect, CornerRadius::same(6), ROW_HOVER);
                        }
                        let guid = p.guid.clone();
                        let active = p.active;
                        row_resp.context_menu(|ui| {
                            ui.set_min_width(175.0);
                            if !active && menu_item_icon(ui, Some(MenuIcon::Power), "Activate Plan", false) {
                                switch_to = Some(guid.clone());
                                ui.close_menu();
                            }
                            if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy GUID", false) {
                                copy_guid = Some(guid.clone());
                                ui.close_menu();
                            }
                        });

                        let mut row_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(row_rect)
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        row_ui.spacing_mut().item_spacing.x = 0.0;
                        cell(&mut row_ui, 92.0, 40.0, Align::Min, |ui| {
                            ui.add_space(10.0);
                            status_dot(ui, if active { STATUS_GREEN } else { TEXT_MUTED });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(if active { "Active" } else { "Inactive" })
                                    .font(if active { font_semibold(12.5) } else { font_regular(12.5) })
                                    .color(if active { STATUS_GREEN } else { TEXT_SECONDARY }),
                            );
                        });
                        cell(&mut row_ui, (total_w - 138.0).max(120.0), 40.0, Align::Min, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}   ({})", p.name, p.guid))
                                        .font(font_regular(13.0))
                                        .color(TEXT_PRIMARY),
                                )
                                .truncate(),
                            );
                        });
                        cell(&mut row_ui, 44.0, 40.0, Align::Center, |ui| {
                            three_dot_menu(ui, ("powmenu", i), |ui| {
                                if !active && menu_item_icon(ui, Some(MenuIcon::Power), "Activate Plan", false) {
                                    switch_to = Some(guid.clone());
                                }
                                if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy GUID", false) {
                                    copy_guid = Some(guid.clone());
                                }
                            });
                        });
                    }
                    if let Some(guid) = switch_to {
                        match set_active_plan(&guid) {
                            Ok(p) => {
                                self.status_line = format!("Switched power plan to {}", p.name);
                                self.refresh_power_plans();
                            }
                            Err(e) => self.status_line = format!("Power plan error: {e}"),
                        }
                    }
                    if let Some(g) = copy_guid {
                        ui.ctx().copy_text(g.clone());
                        self.status_line = format!("Copied GUID {g}");
                    }
                });

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    section_title(ui, "Keep-Awake & IdleSaver");
                    ui.add_space(8.0);
                    changed |= fluent_toggle(ui, &mut self.cfg.settings.keep_awake, "Keep system and display awake");
                    ui.add_space(6.0);
                    changed |= fluent_toggle(ui, &mut self.cfg.idle_saver.enabled, "Enable IdleSaver power plan switching");
                    ui.add_space(10.0);
                    form_row(ui, "Idle timeout (s)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.idle_saver.idle_timeout_secs, 30..=3600);
                    });
                    form_row(ui, "Idle power plan", |ui| {
                        let cur = self.cfg.idle_saver.power_plan_guid.clone().unwrap_or_default();
                        egui::ComboBox::from_id_salt("idle_plan")
                            .width(220.0)
                            .selected_text(
                                self.power_plans
                                    .iter()
                                    .find(|p| p.guid == cur)
                                    .map(|p| p.name.as_str())
                                    .unwrap_or("Select idle plan..."),
                            )
                            .show_ui(ui, |ui| {
                                for p in &self.power_plans {
                                    if ui.selectable_value(&mut self.cfg.idle_saver.power_plan_guid, Some(p.guid.clone()), &p.name).changed() {
                                        changed = true;
                                    }
                                }
                            });
                    });
                });

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    section_title(
                        ui,
                        &format!(
                            "Game / Performance Mode — {}",
                            if self.rt.game_mode.active { "ACTIVE" } else { "Inactive" }
                        ),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(20.0, 10.0);
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.enabled, "Enable Game Mode");
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.manual_active, "Force Active Now");
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.auto_detect, "Auto-detect list");
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.auto_detect_fullscreen, "Auto-detect fullscreen");
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.prevent_sleep, "Prevent sleep");
                        changed |= fluent_toggle(ui, &mut self.cfg.game_mode.boost_game_priority, "Boost game priority");
                    });
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(10.0);
                    changed |= chip_list_editor(
                        ui,
                        "Game Process List",
                        &mut self.cfg.game_mode.process_list,
                        &mut self.game_add,
                        "Add game exe (e.g. cs2)...",
                    );
                });

                if changed {
                    self.dirty = true;
                }
                if self.dirty {
                    ui.add_space(10.0);
                    if primary_btn(ui, "Save Power & Game Settings") {
                        self.save();
                    }
                }
            });
    }

    fn ui_startup(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            page_header(ui, "Startup Apps", "Zero-WMI manager for HKCU, HKLM, and Startup folder entries");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if secondary_btn(ui, "Refresh") {
                    self.startup_entries = list_startup_entries();
                }
            });
        });

        let mut toggle_idx: Option<(usize, bool)> = None;
        let mut delete_idx: Option<usize> = None;
        let mut need_hklm_elevate = false;
        let mut copy_cmd: Option<String> = None;

        fluent_card(ui, |ui| {
            let total_w = (ui.available_width() - SCROLL_GUTTER).max(460.0);
            let w_on = 54.0_f32;
            let w_src = 76.0_f32;
            let w_name = 190.0_f32;
            let w_act = 44.0_f32;
            let w_cmd = (total_w - w_on - w_src - w_name - w_act).max(120.0);

            egui::ScrollArea::vertical()
                .id_salt("startup_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, entry) in self.startup_entries.iter().enumerate() {
                        let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 36.0), Sense::click());
                        if row_resp.hovered() {
                            ui.painter().rect_filled(row_rect, CornerRadius::same(4), ROW_HOVER);
                        } else if i % 2 == 1 {
                            ui.painter().rect_filled(row_rect, CornerRadius::same(0), ROW_ALT);
                        }
                        ui.painter().line_segment(
                            [pos2(row_rect.left(), row_rect.bottom()), pos2(row_rect.right(), row_rect.bottom())],
                            Stroke::new(1.0_f32, ROW_DIVIDER),
                        );

                        let cmd = entry.command.clone();
                        let writable = entry.writable;
                        row_resp.context_menu(|ui| {
                            ui.set_min_width(175.0);
                            if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Command", false) {
                                copy_cmd = Some(cmd.clone());
                                ui.close_menu();
                            }
                            if writable {
                                ui.separator();
                                if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Entry", true) {
                                    delete_idx = Some(i);
                                    ui.close_menu();
                                }
                            }
                        });

                        let mut row_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(row_rect)
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        row_ui.spacing_mut().item_spacing.x = 0.0;

                        cell(&mut row_ui, w_on, 36.0, Align::Min, |ui| {
                            ui.add_space(6.0);
                            let mut en = entry.enabled;
                            if fluent_toggle(ui, &mut en, "") {
                                if writable {
                                    toggle_idx = Some((i, en));
                                } else {
                                    need_hklm_elevate = true;
                                }
                            }
                        });
                        cell(&mut row_ui, w_src, 36.0, Align::Min, |ui| {
                            ui.label(
                                RichText::new(entry.source)
                                    .font(font_semibold(11.5))
                                    .color(if entry.source == "HKLM" && !writable { STATUS_AMBER } else { ACCENT_BLUE }),
                            );
                        });
                        cell(&mut row_ui, w_name, 36.0, Align::Min, |ui| {
                            ui.add(egui::Label::new(RichText::new(&entry.name).font(font_regular(13.0))).truncate());
                        });
                        cell(&mut row_ui, w_cmd, 36.0, Align::Min, |ui| {
                            ui.add(egui::Label::new(RichText::new(&entry.command).font(font_regular(11.5)).color(TEXT_SECONDARY)).truncate());
                        });
                        cell(&mut row_ui, w_act, 36.0, Align::Center, |ui| {
                            three_dot_menu(ui, ("stmenu", i), |ui| {
                                if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Command", false) {
                                    copy_cmd = Some(cmd.clone());
                                }
                                if writable {
                                    ui.separator();
                                    if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Entry", true) {
                                        delete_idx = Some(i);
                                    }
                                }
                            });
                        });
                    }
                });
        });

        if need_hklm_elevate {
            self.require_admin_prompt(
                "Administrator Required",
                "Modifying HKLM startup entries requires Administrator privileges.",
                autostart::elevate_once_ps_command(None),
            );
        }
        if let Some((i, en)) = toggle_idx
            && let Some(entry) = self.startup_entries.get(i)
        {
            match set_startup_enabled(entry, en) {
                Ok(()) => {
                    self.status_line = format!("{} startup entry '{}'", if en { "Enabled" } else { "Disabled" }, entry.name);
                    self.startup_entries = list_startup_entries();
                }
                Err(e) => self.status_line = format!("Startup error: {e}"),
            }
        }
        if let Some(i) = delete_idx
            && let Some(entry) = self.startup_entries.get(i)
        {
            self.confirm_action = Some(ConfirmAction::DeleteStartup(i, entry.name.clone()));
        }
        if let Some(c) = copy_cmd {
            ui.ctx().copy_text(c.clone());
            self.status_line = format!("Copied '{c}'");
        }
    }

    fn ui_telemetry(&mut self, ui: &mut egui::Ui) {
        let rev = std::fs::metadata(crate::telemetry::usage_log_path())
            .ok()
            .map(|m| {
                let mt = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                (m.len(), mt)
            });
        if self.usage_cache.is_none() || self.usage_cache_rev != rev {
            let st = telemetry_status(&self.cfg.telemetry);
            let summary = summarize_usage(6, 8);
            self.usage_cache = Some((st, summary));
            self.usage_cache_rev = rev;
        }
        let (st, summary) = self.usage_cache.clone().unwrap();
        let mut changed = false;

        egui::ScrollArea::vertical()
            .id_salt("tel_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(300.0));
                page_header(ui, "Usage Log", "Bounded, auto-cleaning JSONL telemetry for CLI analysis");

                fluent_card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        section_title(ui, "Telemetry Storage");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if danger_btn(ui, "Clear All") {
                                self.confirm_action = Some(ConfirmAction::ClearUsageLog);
                            }
                            if secondary_btn(ui, "Auto-Clean Now") {
                                let n = prune_usage_log(self.cfg.telemetry.max_bytes, self.cfg.telemetry.retention_hours).unwrap_or(0);
                                self.status_line = format!("Pruned {n} old/excess sample(s)");
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(14.0, 8.0);
                        changed |= fluent_toggle(ui, &mut self.cfg.telemetry.enabled, "Record compact JSONL samples");
                        ui.label(
                            RichText::new(format!(
                                "{:.1} KB / {:.0} KB  |  {} samples  |  trims to 75% when full",
                                st.size_bytes as f64 / 1024.0,
                                st.max_bytes as f64 / 1024.0,
                                st.sample_count
                            ))
                            .color(TEXT_SECONDARY),
                        );
                    });
                    ui.add_space(10.0);
                    form_row(ui, "Interval (s)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.telemetry.sample_interval_secs, 10..=300);
                    });
                    form_row(ui, "Retention (h)", |ui| {
                        changed |= responsive_slider_u64(ui, &mut self.cfg.telemetry.retention_hours, 6..=168);
                    });
                    let mut max_kb = self.cfg.telemetry.max_bytes / 1024;
                    form_row(ui, "Max size (KB)", |ui| {
                        if responsive_slider_u64(ui, &mut max_kb, 128..=4096) {
                            self.cfg.telemetry.max_bytes = max_kb * 1024;
                            changed = true;
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Path: {}", st.path)).font(font_regular(11.5)).color(TEXT_MUTED));
                });

                if changed {
                    self.dirty = true;
                }
                if self.dirty {
                    ui.add_space(10.0);
                    if primary_btn(ui, "Save Telemetry Settings") {
                        self.save();
                    }
                }

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    section_title(ui, "Last 6 Hours Summary");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "{} samples  |  CPU avg {:.1}% / peak {:.1}%  |  RAM avg {:.0} MB / peak {:.0} MB  |  Self avg {:.2} MB",
                            summary.samples, summary.avg_cpu, summary.peak_cpu, summary.avg_mem_mb, summary.peak_mem_mb, summary.avg_self_mb
                        ))
                        .color(TEXT_SECONDARY),
                    );
                    if !summary.top_cpu_hogs.is_empty() {
                        ui.add_space(8.0);
                        let w = ui.available_width().max(320.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            cell(ui, w * 0.46, 26.0, Align::Min, |ui| { ui.label(RichText::new("Process").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                            cell(ui, w * 0.18, 26.0, Align::Max, |ui| { ui.label(RichText::new("Avg CPU").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                            cell(ui, w * 0.18, 26.0, Align::Max, |ui| { ui.label(RichText::new("Peak CPU").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                            cell(ui, w * 0.18, 26.0, Align::Max, |ui| { ui.label(RichText::new("Appearances").font(font_semibold(12.0)).color(TEXT_SECONDARY)); });
                        });
                        ui.separator();
                        for h in &summary.top_cpu_hogs {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                cell(ui, w * 0.46, 28.0, Align::Min, |ui| { ui.label(&h.name); });
                                cell(ui, w * 0.18, 28.0, Align::Max, |ui| { ui.label(format!("{:.1}%", h.avg_cpu)); });
                                cell(ui, w * 0.18, 28.0, Align::Max, |ui| { ui.label(format!("{:.1}%", h.peak_cpu)); });
                                cell(ui, w * 0.18, 28.0, Align::Max, |ui| { ui.label(format!("{}x", h.appearances)); });
                            });
                        }
                    }
                });
            });
    }

    fn ui_backups(&mut self, ui: &mut egui::Ui) {
        page_header(ui, "Backups", "Export, inspect, and restore config snapshots");

        fluent_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                fluent_text_input(ui, &mut self.backup_label, "Optional backup label...", 260.0);
                if primary_btn(ui, "Export Backup") {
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
                if secondary_btn(ui, "Refresh") {
                    self.refresh_backups();
                }
            });
        });
        ui.add_space(10.0);

        let desc = self.backup_sort_desc;
        self.backups.sort_by(|a, b| {
            let ord = match self.backup_sort {
                BackupSort::Name => a.name.cmp(&b.name),
                BackupSort::Size => a.size_bytes.cmp(&b.size_bytes),
                BackupSort::Modified => a.modified_utc.cmp(&b.modified_utc),
            };
            if desc { ord.reverse() } else { ord }
        });

        let mut restore_target: Option<String> = None;
        let mut delete_backup_target: Option<String> = None;
        let mut copy_name: Option<String> = None;

        fluent_card(ui, |ui| {
            let total_w = (ui.available_width() - SCROLL_GUTTER).max(400.0);
            let w_size = 108.0_f32;
            let w_mod = 210.0_f32;
            let w_act = 42.0_f32;
            let w_name = (total_w - w_size - w_mod - w_act).max(120.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                if sort_header_cell(ui, w_name, "Name", self.backup_sort == BackupSort::Name, self.backup_sort_desc, false) {
                    if self.backup_sort == BackupSort::Name { self.backup_sort_desc = !self.backup_sort_desc; }
                    else { self.backup_sort = BackupSort::Name; self.backup_sort_desc = false; }
                }
                if sort_header_cell(ui, w_size, "Size", self.backup_sort == BackupSort::Size, self.backup_sort_desc, true) {
                    if self.backup_sort == BackupSort::Size { self.backup_sort_desc = !self.backup_sort_desc; }
                    else { self.backup_sort = BackupSort::Size; self.backup_sort_desc = true; }
                }
                if sort_header_cell(ui, w_mod, "   Modified (UTC)", self.backup_sort == BackupSort::Modified, self.backup_sort_desc, false) {
                    if self.backup_sort == BackupSort::Modified { self.backup_sort_desc = !self.backup_sort_desc; }
                    else { self.backup_sort = BackupSort::Modified; self.backup_sort_desc = true; }
                }
                cell(ui, w_act, 30.0, Align::Center, |ui| { ui.label(""); });
            });
            ui.add_space(2.0);
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("backups_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, b) in self.backups.iter().enumerate() {
                        let (row_rect, row_resp) = ui.allocate_exact_size(Vec2::new(total_w, 34.0), Sense::click());
                        if row_resp.hovered() {
                            ui.painter().rect_filled(row_rect, CornerRadius::same(4), ROW_HOVER);
                        } else if i % 2 == 1 {
                            ui.painter().rect_filled(row_rect, CornerRadius::same(0), ROW_ALT);
                        }
                        ui.painter().line_segment(
                            [pos2(row_rect.left(), row_rect.bottom()), pos2(row_rect.right(), row_rect.bottom())],
                            Stroke::new(1.0_f32, ROW_DIVIDER),
                        );

                        let bname = b.name.clone();
                        row_resp.context_menu(|ui| {
                            ui.set_min_width(175.0);
                            if menu_item_icon(ui, Some(MenuIcon::Restore), "Restore Backup", false) {
                                restore_target = Some(bname.clone());
                                ui.close_menu();
                            }
                            if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Filename", false) {
                                copy_name = Some(bname.clone());
                                ui.close_menu();
                            }
                            ui.separator();
                            if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Backup", true) {
                                delete_backup_target = Some(bname.clone());
                                ui.close_menu();
                            }
                        });

                        let mut row_ui = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(row_rect)
                                .layout(Layout::left_to_right(Align::Center)),
                        );
                        row_ui.spacing_mut().item_spacing.x = 0.0;

                        cell(&mut row_ui, w_name, 34.0, Align::Min, |ui| {
                            ui.add_space(8.0);
                            ui.add(egui::Label::new(RichText::new(&b.name).font(font_regular(13.0))).truncate());
                        });
                        cell(&mut row_ui, w_size, 34.0, Align::Max, |ui| {
                            ui.label(RichText::new(format!("{} B   ", b.size_bytes)).font(font_regular(12.5)));
                        });
                        cell(&mut row_ui, w_mod, 34.0, Align::Min, |ui| {
                            ui.add_space(14.0);
                            ui.label(RichText::new(&b.modified_utc).color(TEXT_SECONDARY).font(font_regular(12.5)));
                        });
                        cell(&mut row_ui, w_act, 34.0, Align::Center, |ui| {
                            three_dot_menu(ui, ("bmenu", i), |ui| {
                                if menu_item_icon(ui, Some(MenuIcon::Restore), "Restore Backup", false) {
                                    restore_target = Some(bname.clone());
                                }
                                if menu_item_icon(ui, Some(MenuIcon::Copy), "Copy Filename", false) {
                                    copy_name = Some(bname.clone());
                                }
                                ui.separator();
                                if menu_item_icon(ui, Some(MenuIcon::Trash), "Delete Backup", true) {
                                    delete_backup_target = Some(bname.clone());
                                }
                            });
                        });
                    }
                });
        });

        if let Some(name) = restore_target {
            self.confirm_action = Some(ConfirmAction::RestoreBackup(name));
        }
        if let Some(name) = delete_backup_target {
            self.confirm_action = Some(ConfirmAction::DeleteBackup(name));
        }
        if let Some(n) = copy_name {
            ui.ctx().copy_text(n.clone());
            self.status_line = format!("Copied '{n}'");
        }
    }

    fn ui_tweaks(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        egui::ScrollArea::vertical()
            .id_salt("tweaks_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(300.0));
                ui.horizontal(|ui| {
                    page_header(
                        ui,
                        "Tweaks",
                        "Game Boost core isolation and Windows settings that affect performance",
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary_btn(ui, "Refresh") {
                            self.tweaks = list_tweaks();
                            self.status_line = "Refreshed Windows tweak states".into();
                        }
                    });
                });

                // Game Boost card (ThreadPilot parity, built on hybrid CPU topology)
                fluent_card(ui, |ui| {
                    let p_threads = self
                        .rt
                        .topology
                        .sets
                        .iter()
                        .filter(|s| s.efficiency_class == self.rt.topology.max_efficiency_class())
                        .count();
                    let e_threads = self.rt.topology.sets.len().saturating_sub(p_threads);
                    ui.horizontal(|ui| {
                        section_title(ui, "Game Boost");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            changed |= fluent_toggle(ui, &mut self.cfg.game_mode.isolate_cores, "");
                            ui.label(
                                RichText::new(if self.cfg.game_mode.isolate_cores { "On" } else { "Off" })
                                    .color(if self.cfg.game_mode.isolate_cores { STATUS_GREEN } else { TEXT_MUTED }),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "While a game runs, pins the game's CPU Sets to P-cores and moves busy background apps to E-cores. Restores everything cleanly when the game closes.",
                        )
                        .font(font_regular(12.5))
                        .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    if self.rt.topology.is_hybrid {
                        ui.label(
                            RichText::new(format!(
                                "Detected hybrid layout: Game on P-cores ({p_threads} CPUs), selected background apps on E-cores ({e_threads} CPUs)."
                            ))
                            .font(font_regular(12.0))
                            .color(ACCENT_BLUE),
                        );
                    } else {
                        ui.label(
                            RichText::new("Non-hybrid CPU detected — core isolation requires P/E efficiency classes.")
                                .font(font_regular(12.0))
                                .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        ui.label(RichText::new("Mode:").font(font_semibold(12.5)).color(TEXT_SECONDARY));
                        for mode in [GameBoostMode::Automatic, GameBoostMode::Isolation] {
                            changed |= fluent_radio(ui, &mut self.cfg.game_mode.boost_mode, mode, mode.label());
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Isolation also moves lighter secondary apps to E-cores and enables Efficiency mode (EcoQoS) while the game runs.",
                        )
                        .font(font_regular(11.5))
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(6.0);
                    changed |= fluent_toggle(
                        ui,
                        &mut self.cfg.game_mode.boost_game_priority,
                        "Raise game priority to Above Normal",
                    );
                });

                if changed {
                    self.cfg.game_mode.enabled = self.cfg.game_mode.enabled || self.cfg.game_mode.isolate_cores;
                    self.save();
                }

                ui.add_space(12.0);
                let mut toggle_action: Option<(&'static str, bool)> = None;
                let mut open_action: Option<&'static str> = None;

                for tw in &self.tweaks {
                    fluent_card(ui, |ui| {
                        ui.horizontal(|ui| {
                            let dot_col = match (tw.enabled, tw.writable) {
                                (Some(true), _) => STATUS_GREEN,
                                (Some(false), _) => TEXT_MUTED,
                                (None, _) => STATUS_AMBER,
                            };
                            status_dot(ui, dot_col);
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(tw.name).font(font_semibold(13.5)).color(TEXT_PRIMARY));
                                    if tw.needs_restart {
                                        ui.label(
                                            RichText::new("Restart required")
                                                .font(font_regular(11.0))
                                                .color(STATUS_AMBER),
                                        );
                                    }
                                });
                                ui.label(RichText::new(tw.description).font(font_regular(12.0)).color(TEXT_SECONDARY));
                                if let Some(ref note) = tw.note {
                                    ui.label(
                                        RichText::new(note)
                                            .font(font_regular(11.5))
                                            .color(if tw.needs_admin && !tw.writable { STATUS_AMBER } else { TEXT_MUTED }),
                                    );
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if tw.writable {
                                    let mut val = tw.enabled.unwrap_or(false);
                                    if fluent_toggle(ui, &mut val, "") {
                                        toggle_action = Some((tw.id, val));
                                    }
                                    ui.label(
                                        RichText::new(if val { "On" } else { "Off" })
                                            .font(font_regular(12.5))
                                            .color(if val { STATUS_GREEN } else { TEXT_MUTED }),
                                    );
                                } else if let Some(uri) = tw.settings_uri {
                                    if secondary_btn(ui, "Open settings") {
                                        open_action = Some(uri);
                                    }
                                } else {
                                    let st = match tw.enabled {
                                        Some(true) => "On (read-only)",
                                        Some(false) => "Off (read-only)",
                                        None => "Unavailable",
                                    };
                                    ui.label(RichText::new(st).font(font_regular(12.0)).color(TEXT_MUTED));
                                }
                                if tw.writable && let Some(uri) = tw.settings_uri {
                                    if secondary_btn(ui, "Open settings") {
                                        open_action = Some(uri);
                                    }
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }

                if let Some((id, on)) = toggle_action {
                    match set_tweak(id, on) {
                        Ok(()) => {
                            self.tweaks = list_tweaks();
                            self.status_line = format!("Updated tweak '{id}' -> {}", if on { "On" } else { "Off" });
                        }
                        Err(e) => {
                            self.status_line = format!("Tweak error: {e}");
                        }
                    }
                }
                if let Some(uri) = open_action
                    && let Err(e) = open_uri(uri)
                {
                    self.status_line = format!("Failed to open {uri}: {e}");
                }
            });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("set_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 6.0).max(300.0));
                page_header(
                    ui,
                    "Settings",
                    "General preferences, window behavior, notifications, tray, startup, and updates",
                );

                // General (Task Manager parity)
                fluent_card(ui, |ui| {
                    section_title(ui, "General");
                    ui.add_space(10.0);
                    form_row(ui, "Default start page", |ui| {
                        egui::ComboBox::from_id_salt("set_start_page")
                            .width(190.0)
                            .selected_text(self.cfg.settings.default_start_page.label())
                            .show_ui(ui, |ui| {
                                for page in [
                                    StartPage::Performance,
                                    StartPage::Processes,
                                    StartPage::Rules,
                                    StartPage::ProBalance,
                                    StartPage::PowerGame,
                                    StartPage::Tweaks,
                                    StartPage::Telemetry,
                                    StartPage::Backups,
                                    StartPage::Settings,
                                ] {
                                    if ui
                                        .selectable_value(
                                            &mut self.cfg.settings.default_start_page,
                                            page,
                                            page.label(),
                                        )
                                        .changed()
                                    {
                                        self.dirty = true;
                                    }
                                }
                            });
                    });
                    form_row(ui, "Real time update speed", |ui| {
                        egui::ComboBox::from_id_salt("set_update_speed")
                            .width(190.0)
                            .selected_text(self.cfg.settings.update_speed.label())
                            .show_ui(ui, |ui| {
                                for sp in [
                                    UpdateSpeed::High,
                                    UpdateSpeed::Normal,
                                    UpdateSpeed::Low,
                                    UpdateSpeed::Paused,
                                ] {
                                    if ui
                                        .selectable_value(
                                            &mut self.cfg.settings.update_speed,
                                            sp,
                                            sp.label(),
                                        )
                                        .changed()
                                    {
                                        self.dirty = true;
                                    }
                                }
                            });
                    });
                    form_row(ui, "Rule poll interval (ms)", |ui| {
                        if responsive_slider_u64(ui, &mut self.cfg.settings.poll_interval_ms, 500..=15000) {
                            self.dirty = true;
                        }
                    });
                });

                ui.add_space(12.0);
                // Window Management & Basic Preferences (Task Manager + ThreadPilot parity)
                fluent_card(ui, |ui| {
                    section_title(ui, "Window, Tray & Startup");
                    ui.add_space(10.0);
                    if fluent_toggle(ui, &mut self.autostart_on, "Start ThreadLodge with Windows (standard, HKCU Run)") {
                        let res = if self.autostart_on { autostart::install(None) } else { autostart::remove() };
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
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.admin_autostart_on,
                        "Start with Windows as Administrator (Task Scheduler, no UAC prompt)",
                    ) {
                        if !self.is_admin {
                            self.admin_autostart_on = false;
                            self.require_admin_prompt(
                                "Admin Autostart Setup",
                                "Registering a Task Scheduler logon task with HIGHEST privileges requires Administrator once. After that, ThreadLodge starts elevated automatically with no UAC prompt.",
                                autostart::admin_autostart_ps_command(None),
                            );
                        } else {
                            let res = if self.admin_autostart_on {
                                autostart::install_admin(None)
                            } else {
                                autostart::remove_admin()
                            };
                            match res {
                                Ok(s) => {
                                    self.admin_autostart_on = s.enabled;
                                    self.autostart_on = autostart::status().enabled;
                                    self.status_line = format!(
                                        "Admin autostart {}",
                                        if s.enabled { "enabled (Task Scheduler)" } else { "disabled" }
                                    );
                                }
                                Err(e) => {
                                    self.admin_autostart_on = autostart::admin_status().enabled;
                                    self.status_line = format!("Admin autostart error: {e}");
                                }
                            }
                        }
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.always_on_top, "Always on top") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.etw_monitor_enabled, "Hybrid ETW process-start monitor (Admin, polling fallback)") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.thrash_alerts_enabled, "Memory / disk thrashing alerts (Performance tab)") {
                        self.dirty = true;
                    }
                    if self.cfg.settings.thrash_alerts_enabled {
                        let mut pgs = self.cfg.settings.thrash_pages_per_sec as u32;
                        let mut dsk = self.cfg.settings.thrash_disk_pct as u32;
                        form_row(ui, "Thrash Pages/sec limit", |ui| {
                            if responsive_slider_u32(ui, &mut pgs, 5_000..=100_000) {
                                self.cfg.settings.thrash_pages_per_sec = pgs as f64;
                                self.dirty = true;
                            }
                        });
                        form_row(ui, "Thrash Disk % limit", |ui| {
                            if responsive_slider_u32(ui, &mut dsk, 50..=100) {
                                self.cfg.settings.thrash_disk_pct = dsk as f64;
                                self.dirty = true;
                            }
                        });
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.hide_when_minimized, "Hide when minimized (send to tray)") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.minimize_to_tray_on_close, "Minimize to system tray on close") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.start_minimized, "Start minimized to system tray") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.cfg.settings.low_impact_in_background,
                        "Low impact mode in background (lower own priority when minimized)",
                    ) {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.cfg.settings.reset_changes_on_exit,
                        "Reset process changes on exit (restore ProBalance & Game Boost)",
                    ) {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.cfg.settings.confirm_eco_mode,
                        "Ask me before applying Efficiency mode",
                    ) {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.skip_denylist, "Skip short-lived CLI denylist") {
                        self.dirty = true;
                    }
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(10.0);
                    if chip_list_editor(
                        ui,
                        "Short-Lived CLI Denylist",
                        &mut self.cfg.settings.short_lived_denylist,
                        &mut self.denylist_add,
                        "Add CLI exe (e.g. git)...",
                    ) {
                        self.dirty = true;
                    }
                });

                ui.add_space(12.0);
                // Notifications & History (ThreadPilot parity)
                fluent_card(ui, |ui| {
                    section_title(ui, "Notifications & History");
                    ui.add_space(10.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.notify_enabled, "Enable notifications") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    form_row(ui, "Notification level", |ui| {
                        egui::ComboBox::from_id_salt("notify_lvl")
                            .width(160.0)
                            .selected_text(self.cfg.settings.notify_level.label())
                            .show_ui(ui, |ui| {
                                for lvl in [
                                    crate::config::NotifyLevel::All,
                                    crate::config::NotifyLevel::Important,
                                    crate::config::NotifyLevel::Errors,
                                ] {
                                    if ui.selectable_value(&mut self.cfg.settings.notify_level, lvl, lvl.label()).changed() {
                                        self.dirty = true;
                                    }
                                }
                            });
                        if secondary_btn(ui, "Test Notification") {
                            self.status_line = format!("Test notification sent (ThreadLodge v{})", env!("CARGO_PKG_VERSION"));
                        }
                    });
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.cfg.settings.notify_silent_in_game,
                        "During Game Boost, silence notifications",
                    ) {
                        self.dirty = true;
                    }
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(20.0, 10.0);
                        self.dirty |= fluent_checkbox(ui, &mut self.cfg.settings.notify_power_plan, "Power plan changes");
                        self.dirty |= fluent_checkbox(ui, &mut self.cfg.settings.notify_monitoring, "Process monitoring events");
                        self.dirty |= fluent_checkbox(ui, &mut self.cfg.settings.notify_errors, "Error notifications");
                        self.dirty |= fluent_checkbox(ui, &mut self.cfg.settings.notify_game_mode, "Game Boost notifications");
                    });
                    ui.add_space(8.0);
                    if secondary_btn(ui, "Open Windows notification settings") {
                        let _ = open_uri("ms-settings:notifications");
                    }
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.enable_event_history, "Enable event history") {
                        self.dirty = true;
                    }
                    let mut max_hist = self.cfg.settings.max_event_history as u32;
                    form_row(ui, "Max history items", |ui| {
                        if responsive_slider_u32(ui, &mut max_hist, 50..=500) {
                            self.cfg.settings.max_event_history = max_hist as usize;
                            self.dirty = true;
                        }
                    });
                    if fluent_toggle(ui, &mut self.cfg.settings.debug_logging, "Enable debug logging") {
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(
                        ui,
                        &mut self.cfg.settings.hotkeys_enabled,
                        "Enable optional built-in global hotkeys (turn OFF if you use AutoHotkey)",
                    ) {
                        self.hotkeys_dirty = true;
                        self.dirty = true;
                    }
                    ui.add_space(6.0);
                    let mut remove_hk: Option<usize> = None;
                    for idx in 0..self.cfg.settings.hotkeys.bindings.len() {
                        ui.horizontal_wrapped(|ui| {
                            let b = &mut self.cfg.settings.hotkeys.bindings[idx];
                            if fluent_checkbox(ui, &mut b.enabled, "") {
                                self.hotkeys_dirty = true;
                                self.dirty = true;
                            }
                            if fluent_text_input(ui, &mut b.combo, "Ctrl+Shift+T", 130.0).changed() {
                                self.hotkeys_dirty = true;
                                self.dirty = true;
                            }
                            ui.label(RichText::new(b.action.label()).color(TEXT_SECONDARY));
                            let cli_hint = format!("threadlodge trigger {}", b.action.cli_name());
                            if secondary_btn(ui, "Copy CLI") {
                                ui.ctx().copy_text(cli_hint.clone());
                                self.status_line = format!("Copied '{cli_hint}'");
                            }
                            if secondary_btn(ui, "Remove") {
                                remove_hk = Some(idx);
                            }
                        });
                    }
                    if let Some(i) = remove_hk {
                        self.cfg.settings.hotkeys.bindings.remove(i);
                        self.hotkeys_dirty = true;
                        self.dirty = true;
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        fluent_text_input(ui, &mut self.hotkey_draft_combo, "Ctrl+Alt+T", 130.0);
                        egui::ComboBox::from_id_salt("hk_new_action")
                            .selected_text(self.hotkey_draft_action.label())
                            .show_ui(ui, |ui| {
                                for &act in AppAction::ALL {
                                    ui.selectable_value(&mut self.hotkey_draft_action, act, act.label());
                                }
                            });
                        if secondary_btn(ui, "Add Hotkey") {
                            let combo = self.hotkey_draft_combo.trim().to_string();
                            match crate::hotkeys::parse_hotkey_combo(&combo) {
                                Ok(_) => {
                                    self.cfg.settings.hotkeys.bindings.push(HotkeyBinding {
                                        combo,
                                        action: self.hotkey_draft_action,
                                        enabled: true,
                                    });
                                    self.hotkeys_dirty = true;
                                    self.dirty = true;
                                }
                                Err(e) => {
                                    self.status_line = format!("Invalid hotkey: {e}");
                                }
                            }
                        }
                    });
                    if let Some(ref hk) = self.hotkeys {
                        ui.label(RichText::new(hk.status.summary()).font(font_regular(11.5)).color(TEXT_MUTED));
                    }
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    section_title(ui, "Dynamic Tray Icon");
                    ui.add_space(6.0);
                    let (cur_val, cur_ram, _) = self.current_tray_values();
                    let hist_vec: Vec<f32> = self.tray_cpu_hist.iter().copied().collect();
                    let preview_sig = render_signature(&self.cfg.settings.tray_icon, cur_val, cur_ram, &hist_vec);
                    if self.tray_preview_tex.is_none() || self.tray_preview_sig != preview_sig {
                        self.tray_preview_sig = preview_sig;
                        let rgba = if self.cfg.settings.tray_icon.mode == TrayIconMode::Logo {
                            load_icon_rgba().map(|(b, _, _)| b)
                        } else if let Some(val) = cur_val {
                            render_tray_rgba(&self.cfg.settings.tray_icon, val, cur_ram, &hist_vec)
                        } else {
                            Some(render_unavailable_rgba(&self.cfg.settings.tray_icon))
                        };
                        if let Some(bytes) = rgba
                            && bytes.len() == (crate::tray_render::ICON_SIZE * crate::tray_render::ICON_SIZE * 4) as usize
                        {
                            let img = egui::ColorImage::from_rgba_unmultiplied(
                                [crate::tray_render::ICON_SIZE as usize, crate::tray_render::ICON_SIZE as usize],
                                &bytes,
                            );
                            self.tray_preview_tex = Some(ui.ctx().load_texture(
                                "tray_icon_preview",
                                img,
                                egui::TextureOptions::NEAREST,
                            ));
                        }
                    }
                    ui.horizontal(|ui| {
                        if let Some(ref tex) = self.tray_preview_tex {
                            ui.image((tex.id(), Vec2::new(40.0, 40.0)));
                        }
                        ui.vertical(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                egui::ComboBox::from_id_salt("tray_mode")
                                    .selected_text(self.cfg.settings.tray_icon.mode.label())
                                    .show_ui(ui, |ui| {
                                        for m in [
                                            TrayIconMode::Logo,
                                            TrayIconMode::Number,
                                            TrayIconMode::Graph,
                                            TrayIconMode::Bar,
                                            TrayIconMode::DualBar,
                                        ] {
                                            if ui.selectable_value(&mut self.cfg.settings.tray_icon.mode, m, m.label()).changed() {
                                                self.tray_sig = 0;
                                                self.dirty = true;
                                            }
                                        }
                                    });
                                egui::ComboBox::from_id_salt("tray_metric")
                                    .selected_text(self.cfg.settings.tray_icon.metric.label())
                                    .show_ui(ui, |ui| {
                                        for m in [
                                            TrayMetric::Cpu,
                                            TrayMetric::Ram,
                                            TrayMetric::CpuTemp,
                                            TrayMetric::Gpu,
                                        ] {
                                            if ui.selectable_value(&mut self.cfg.settings.tray_icon.metric, m, m.label()).changed() {
                                                self.tray_sig = 0;
                                                self.dirty = true;
                                            }
                                        }
                                    });
                                egui::ComboBox::from_id_salt("tray_color_mode")
                                    .selected_text(self.cfg.settings.tray_icon.color_mode.label())
                                    .show_ui(ui, |ui| {
                                        for c in [
                                            TrayColorMode::AutoThreshold,
                                            TrayColorMode::Custom,
                                            TrayColorMode::MonochromeLight,
                                            TrayColorMode::MonochromeDark,
                                        ] {
                                            if ui.selectable_value(&mut self.cfg.settings.tray_icon.color_mode, c, c.label()).changed() {
                                                self.tray_sig = 0;
                                                self.dirty = true;
                                            }
                                        }
                                    });
                                egui::ComboBox::from_id_salt("tray_bg_style")
                                    .selected_text(self.cfg.settings.tray_icon.bg_style.label())
                                    .show_ui(ui, |ui| {
                                        for b in [
                                            TrayBgStyle::DarkPill,
                                            TrayBgStyle::Transparent,
                                            TrayBgStyle::LightPill,
                                        ] {
                                            if ui.selectable_value(&mut self.cfg.settings.tray_icon.bg_style, b, b.label()).changed() {
                                                self.tray_sig = 0;
                                                self.dirty = true;
                                            }
                                        }
                                    });
                            });
                            if self.cfg.settings.tray_icon.color_mode == TrayColorMode::Custom {
                                form_row(ui, "Custom hex", |ui| {
                                    if fluent_text_input(ui, &mut self.cfg.settings.tray_icon.custom_color, "#4DA3FF", 100.0).changed() {
                                        self.tray_sig = 0;
                                        self.dirty = true;
                                    }
                                });
                            }
                        });
                    });
                    if self.cfg.settings.tray_icon.color_mode == TrayColorMode::AutoThreshold {
                        let mut warn = self.cfg.settings.tray_icon.warn_threshold as u32;
                        let mut crit = self.cfg.settings.tray_icon.crit_threshold as u32;
                        form_row(ui, "Amber at %", |ui| {
                            if responsive_slider_u32(ui, &mut warn, 20..=90) {
                                self.cfg.settings.tray_icon.warn_threshold = warn as u8;
                                self.tray_sig = 0;
                                self.dirty = true;
                            }
                        });
                        form_row(ui, "Red at %", |ui| {
                            if responsive_slider_u32(ui, &mut crit, 40..=99) {
                                self.cfg.settings.tray_icon.crit_threshold = crit as u8;
                                self.tray_sig = 0;
                                self.dirty = true;
                            }
                        });
                    }
                    form_row(ui, "Tray refresh (ms)", |ui| {
                        if responsive_slider_u64(ui, &mut self.cfg.settings.tray_icon.refresh_ms, 500..=5000) {
                            self.dirty = true;
                        }
                    });
                    if self.config_load_error.is_some() {
                        ui.add_space(6.0);
                        if secondary_btn(ui, "Reload config from disk") {
                            let _ = self.reload_from_disk();
                        }
                    }
                });

                ui.add_space(12.0);
                // Windows Registration, Updates & Reset
                fluent_card(ui, |ui| {
                    section_title(ui, "Updates, Registration & About");
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("ThreadLodge v{}", env!("CARGO_PKG_VERSION")))
                                .font(font_semibold(13.5))
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(8.0);
                        if !self.extra.update_busy && secondary_btn(ui, "Check for Updates") {
                            crate::gui_extra::spawn_update_check(
                                self.cfg.settings.include_prerelease_updates,
                                &mut self.extra,
                                self.bg_tx.clone(),
                                ui.ctx(),
                            );
                        }
                        if let Some(info) = self.extra.update_info.clone()
                            && info.update_available
                            && info.exe_download_url.is_some()
                            && self.extra.staged_update_path.is_none()
                            && !self.extra.update_busy
                            && primary_btn(ui, "Download & Verify")
                        {
                            crate::gui_extra::spawn_update_stage(
                                info,
                                &mut self.extra,
                                self.bg_tx.clone(),
                                ui.ctx(),
                            );
                        }
                        if let Some(staged) = self.extra.staged_update_path.clone()
                            && !self.extra.update_busy
                            && primary_btn(ui, "Install & Restart")
                        {
                            match crate::updater::apply_staged_update_and_relaunch(&staged) {
                                Ok(()) => {
                                    self.extra.update_status = "Installing update & restarting...".into();
                                    self.handover_to_tray = false;
                                    self.quitting = true;
                                    if self.ui_child {
                                        let _ = send_request(&IpcRequest::Quit);
                                    }
                                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                Err(e) => {
                                    let msg = format!("Update install failed: {e}");
                                    self.extra.update_status = msg.clone();
                                    self.status_line = msg;
                                }
                            }
                        }
                        if secondary_btn(ui, "Open Releases") {
                            let _ = open_uri("https://github.com/bberka/ThreadLodge/releases");
                        }
                        if secondary_btn(ui, "Report an Issue") {
                            let _ = open_uri("https://github.com/bberka/ThreadLodge/issues");
                        }
                    });
                    if !self.extra.update_status.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new(&self.extra.update_status).font(font_regular(11.5)).color(ACCENT_BLUE));
                    }
                    ui.add_space(4.0);
                    if fluent_toggle(ui, &mut self.cfg.settings.check_updates_on_startup, "Check for updates automatically on startup") {
                        self.dirty = true;
                    }
                    if fluent_toggle(ui, &mut self.cfg.settings.include_prerelease_updates, "Include prerelease updates") {
                        self.dirty = true;
                    }
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        status_dot(ui, if self.registered { STATUS_GREEN } else { TEXT_MUTED });
                        ui.label(if self.registered {
                            "Registered in Windows Installed Apps"
                        } else {
                            "Not registered in Windows Installed Apps"
                        });
                        ui.add_space(8.0);
                        if secondary_btn(ui, "Install & Register") {
                            match autostart::install_app(self.autostart_on) {
                                Ok(s) => {
                                    self.registered = s.installed;
                                    self.status_line = format!("Registered at {}", s.exe_path);
                                }
                                Err(e) => self.status_line = format!("Install error: {e}"),
                            }
                        }
                        if !self.is_admin && secondary_btn(ui, "Restart as Admin") {
                            self.require_admin_prompt(
                                "Administrator Privileges",
                                "Restart ThreadLodge as Administrator to unlock memory list tools, Anti-Stutter power plans, HKLM startup editing, and Task Scheduler admin autostart.",
                                autostart::elevate_once_ps_command(None),
                            );
                        }
                        if self.registered && danger_btn(ui, "Unregister") {
                            self.confirm_action = Some(ConfirmAction::UnregisterApp);
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        status_dot(ui, if self.path_registered { STATUS_GREEN } else { TEXT_MUTED });
                        let label = if self.path_dir.is_empty() {
                            if self.path_registered { "In user PATH" } else { "Not in user PATH" }.to_string()
                        } else if self.path_registered {
                            format!("In user PATH ({})", self.path_dir)
                        } else {
                            format!("Not in user PATH ({})", self.path_dir)
                        };
                        ui.label(label);
                        ui.add_space(8.0);
                        if !self.path_registered && secondary_btn(ui, "Add to PATH") {
                            match autostart::register_path(None) {
                                Ok(s) => {
                                    self.path_registered = s.registered;
                                    self.path_dir = s.dir;
                                    self.status_line = s.detail;
                                }
                                Err(e) => self.status_line = format!("PATH error: {e}"),
                            }
                        } else if self.path_registered && secondary_btn(ui, "Remove from PATH") {
                            match autostart::unregister_path(None) {
                                Ok(s) => {
                                    self.path_registered = s.registered;
                                    self.path_dir = s.dir;
                                    self.status_line = s.detail;
                                }
                                Err(e) => self.status_line = format!("PATH error: {e}"),
                            }
                        }
                    });
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if danger_btn(ui, "Reset all settings to default") {
                            self.confirm_action = Some(ConfirmAction::ResetSettings);
                        }
                        if self.dirty && primary_btn(ui, "Save Settings") {
                            self.save();
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("Config: {}", config_path().display())).font(font_regular(11.5)).color(TEXT_MUTED));
                });

                ui.add_space(12.0);
                fluent_card(ui, |ui| {
                    section_title(ui, "CLI Automation (for AI agents)");
                    ui.add_space(4.0);
                    ui.code("threadlodge --json status\nthreadlodge --json diag\nthreadlodge --json ps --sort cpu --top 15\nthreadlodge --json usage summary --hours 6\nthreadlodge --json apply --dry-run");
                });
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

pub fn run_gui_child() -> Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ThreadLodge")
        .with_visible(true)
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([820.0, 540.0]);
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
    let host_guard = send_request(&IpcRequest::Status)
        .ok()
        .and_then(|r| r.status)
        .map(|s| s.guard_enabled)
        .unwrap_or(false);
    eframe::run_native(
        "ThreadLodge",
        options,
        Box::new(move |cc| {
            apply_fluent_theme(&cc.egui_ctx);
            Ok(Box::new(ThreadLodgeApp::new(host_guard, false, true, None, &cc.egui_ctx)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;
    Ok(())
}

pub fn run_gui(start_guard: bool, start_minimized: bool) -> Result<()> {
    if start_minimized {
        return crate::tray_host::run_tray_host(start_guard);
    }
    // Enforce single instance; if already running, signal existing instance via IPC and exit cleanly.
    let single_instance = match acquire_single_instance() {
        Some(g) => Some(g),
        None => {
            let _ = send_request(&IpcRequest::Action {
                action: AppAction::ShowWindow,
            });
            if start_guard {
                let _ = send_request(&IpcRequest::SetGuard { enabled: true });
            }
            return Ok(());
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ThreadLodge")
        .with_visible(true)
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([820.0, 540.0]);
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
        Box::new(move |cc| {
            apply_fluent_theme(&cc.egui_ctx);
            Ok(Box::new(ThreadLodgeApp::new(
                start_guard,
                false,
                false,
                single_instance,
                &cc.egui_ctx,
            )))
        }),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn query_win_wheel_scroll() -> (u32, u32) {
    const SPI_GETWHEELSCROLLLINES: u32 = 0x0068;
    const SPI_GETWHEELSCROLLCHARS: u32 = 0x006C;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut core::ffi::c_void,
            f_win_ini: u32,
        ) -> i32;
    }
    let mut lines: u32 = 3;
    let mut chars: u32 = 3;
    unsafe {
        let ok_l = SystemParametersInfoW(
            SPI_GETWHEELSCROLLLINES,
            0,
            (&mut lines as *mut u32).cast(),
            0,
        );
        if ok_l == 0 {
            lines = 3;
        }
        let ok_c = SystemParametersInfoW(
            SPI_GETWHEELSCROLLCHARS,
            0,
            (&mut chars as *mut u32).cast(),
            0,
        );
        if ok_c == 0 {
            chars = 3;
        }
    }
    (lines, chars)
}

#[cfg(not(windows))]
fn query_win_wheel_scroll() -> (u32, u32) {
    (3, 3)
}

/// Scales `winit`'s raw notched `MouseWheelUnit::Line` events (which ignore Windows
/// `SPI_GETWHEELSCROLLLINES` / `SPI_GETWHEELSCROLLCHARS`) to match the user's Windows
/// mouse-wheel configuration while leaving touchpad `Point` and Ctrl+Wheel zoom events untouched.
fn scale_win_mouse_wheel_events(
    events: &mut [egui::Event],
    wheel_lines: u32,
    wheel_chars: u32,
    egui_line_scroll_speed: f32,
) {
    const PX_PER_WIN_LINE: f32 = 32.0; // ~1 table row (34px), close to Chromium's 33.3px/line on Windows
    const PX_PER_WIN_CHAR: f32 = 12.0;
    let ls = if egui_line_scroll_speed.is_finite() && egui_line_scroll_speed > 0.0 {
        egui_line_scroll_speed
    } else {
        40.0
    };
    let h_scale = (wheel_chars.min(100) as f32 * PX_PER_WIN_CHAR) / ls;
    let v_scale = if wheel_lines == u32::MAX {
        1.0
    } else {
        (wheel_lines.min(100) as f32 * PX_PER_WIN_LINE) / ls
    };

    for ev in events.iter_mut() {
        if let egui::Event::MouseWheel {
            unit,
            delta,
            modifiers,
        } = ev
        {
            if *unit != egui::MouseWheelUnit::Line {
                continue;
            }
            if modifiers.ctrl || modifiers.command || modifiers.mac_cmd {
                continue;
            }
            if wheel_lines == u32::MAX && delta.y != 0.0 && delta.x == 0.0 {
                *unit = egui::MouseWheelUnit::Page;
            } else {
                delta.x *= h_scale;
                delta.y *= v_scale;
            }
        }
    }
}

#[cfg(test)]
mod modal_bounds_tests {
    use super::{normalize_modal_bounds, scale_win_mouse_wheel_events};
    use eframe::egui;

    #[test]
    fn scale_wheel_respects_lines_chars_page_and_zoom() {
        let mut evs = vec![
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Line,
                delta: egui::vec2(0.0, -1.0),
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Line,
                delta: egui::vec2(1.0, 0.0),
                modifiers: egui::Modifiers::NONE,
            },
            // Ctrl+wheel zoom must stay untouched
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Line,
                delta: egui::vec2(0.0, 1.0),
                modifiers: egui::Modifiers::CTRL,
            },
            // Touchpad Point events must stay untouched
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -6.5),
                modifiers: egui::Modifiers::NONE,
            },
        ];
        scale_win_mouse_wheel_events(&mut evs, 5, 3, 40.0);
        match evs[0] {
            egui::Event::MouseWheel { unit, delta, .. } => {
                assert_eq!(unit, egui::MouseWheelUnit::Line);
                assert!((delta.y * 40.0 - -160.0).abs() < 0.01);
            }
            _ => panic!("expected MouseWheel"),
        }
        match evs[1] {
            egui::Event::MouseWheel { delta, .. } => {
                assert!((delta.x * 40.0 - 36.0).abs() < 0.01);
            }
            _ => panic!("expected MouseWheel"),
        }
        match evs[2] {
            egui::Event::MouseWheel { delta, .. } => assert_eq!(delta.y, 1.0),
            _ => panic!("expected MouseWheel"),
        }
        match evs[3] {
            egui::Event::MouseWheel { unit, delta, .. } => {
                assert_eq!(unit, egui::MouseWheelUnit::Point);
                assert_eq!(delta.y, -6.5);
            }
            _ => panic!("expected MouseWheel"),
        }

        // WHEEL_PAGESCROLL (u32::MAX) converts pure vertical wheel ticks to Page
        let mut page_ev = vec![egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Line,
            delta: egui::vec2(0.0, -1.0),
            modifiers: egui::Modifiers::NONE,
        }];
        scale_win_mouse_wheel_events(&mut page_ev, u32::MAX, 3, 40.0);
        match page_ev[0] {
            egui::Event::MouseWheel { unit, delta, .. } => {
                assert_eq!(unit, egui::MouseWheelUnit::Page);
                assert_eq!(delta.y, -1.0);
            }
            _ => panic!("expected MouseWheel"),
        }
    }

    #[test]
    fn modal_bounds_never_panic_for_all_dialog_heights() {
        for (dw, dh) in [
            (460.0, 190.0), // Remove IFEO
            (460.0, 195.0), // Remove All IFEO
            (460.0, 200.0), // End Process / Stop Service / Change MSI Mode
            (480.0, 240.0), // Confirm Close Handle
            (540.0, 420.0),
            (720.0, 620.0),
        ] {
            for (sw, sh) in [(1920.0, 1080.0), (1024.0, 768.0), (360.0, 240.0)] {
                let (mw, mh) = normalize_modal_bounds(sw, sh, dw, dh);
                assert!(mw.is_finite() && mh.is_finite());
                assert!(mw > 0.0 && mh > 0.0);
            }
        }
    }
}
