#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod config;
mod engine;
mod etw;
mod gpu;
mod gui;
mod gui_extra;
mod handles;
mod hotkeys;
mod icons;
mod ifeo;
mod inspector;
mod interrupts;
mod ipc;
mod network;
mod platform_impl;
mod power;
mod runtime;
mod sensors;
mod services;
mod startup;
mod telemetry;
mod topology;
mod tray_host;
mod tray_render;
mod tweaks;
mod updater;
mod win;

use anyhow::{Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use config::{
    AppAction, CpuPreset, GpuPreference, GpuPriority, ImportSource, IoPriority, MemoryPriority,
    PresetKind, PriorityClass, Rule, RuleOs, TrayBgStyle, TrayColorMode, TrayIconMode, TrayMetric,
    apply_preset, config_path, default_threadpilot_rules_path, export_backup,
    export_portable_rules, import_portable_rules, import_rules, import_threadpilot_rules,
    list_backups, load_config, make_rule_id, normalize_proc_name, parse_cpu_sets, restore_backup,
    update_config,
};
use engine::{append_log_bounded, apply_pass};
use power::{list_power_plans, set_active_plan};
use runtime::{RuntimeEngine, load_events};
use serde_json::json;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use telemetry::{clear_usage_log, prune_usage_log, read_samples, summarize_usage, telemetry_status};
use topology::CpuTopology;
use win::{
    detect_session_state, list_processes, memory_status, set_process_eco_mode,
    set_process_memory_priority, standby_memory_info, system_stats, timer_resolution_ms,
    trim_working_set,
};

#[derive(Parser)]
#[command(name = "threadlodge", version, about = "Fast zero-WMI Rust process & adaptive scheduler manager.")]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the native desktop GUI (default when no command is given).
    Gui {
        /// Start with the background guard loop enabled.
        #[arg(long)]
        guard: bool,
        /// Start minimized to the system tray (uses ultra-lightweight tray host with zero OpenGL spin).
        #[arg(long)]
        minimized: bool,
        /// Internal: launch only the visible UI window under an active tray host.
        #[arg(long, hide = true)]
        ui_child: bool,
    },
    /// Show ThreadLodge status, memory footprint, and rule summary.
    Status,
    /// List running processes via native ToolHelp snapshot (zero WMI).
    Ps {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = 25)]
        top: usize,
        #[arg(long, default_value = "mem")]
        sort: String,
    },
    /// Manage persistent process rules.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Apply all enabled rules once to running processes.
    Apply {
        #[arg(long)]
        dry_run: bool,
    },
    /// Run lightweight daemon loop (zero WMI, PID+creation-time cached, bounded logs).
    Daemon {
        #[arg(long)]
        interval_ms: Option<u64>,
        #[arg(long)]
        once: bool,
    },
    /// Export, list, or restore JSON backups.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Manage Windows sign-in autostart for the daemon.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Check GitHub Releases for updates, verify SHA-256, and optionally install & restart.
    Update {
        /// Check only (default if --apply is not passed).
        #[arg(long)]
        check: bool,
        /// Download, verify SHA-256, swap the binary, and relaunch ThreadLodge.
        #[arg(long)]
        apply: bool,
        /// Include prerelease GitHub releases.
        #[arg(long)]
        prerelease: bool,
    },
    /// Import rules from ThreadPilot JSON, Process Lasso INI, ThreadLodge JSON/Backup, or CSV.
    Import {
        /// Source format: auto, threadpilot, process-lasso, json, csv.
        #[arg(long, default_value = "auto")]
        source: String,
        /// Path to the file to import (optional when auto-detecting ThreadPilot / Process Lasso / latest backup).
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        include_disabled: bool,
        #[arg(long)]
        replace: bool,
    },
    /// Import persistent_rules.json from ThreadPilot.
    ImportThreadpilot {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        include_disabled: bool,
        #[arg(long)]
        replace: bool,
    },
    /// Manage Windows power plans via powrprof (zero WMI).
    Power {
        #[command(subcommand)]
        action: PowerAction,
    },
    /// Trim working set memory of a running process (by PID or name).
    Trim {
        target: String,
    },
    /// Toggle Efficiency Mode (EcoQoS) on a running process (by PID or name).
    Eco {
        target: String,
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Set memory priority on a running process (by PID or name).
    MemPrio {
        target: String,
        priority: String,
    },
    /// Persist keep-awake (prevent system/display sleep) preference.
    KeepAwake {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Configure or toggle Game / Performance Mode.
    GameMode {
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        active: Option<bool>,
    },
    /// Configure or inspect ProBalance.
    Probalance {
        #[command(subcommand)]
        action: ProbalanceAction,
    },
    /// Inspect, summarize, or clean the bounded usage telemetry log.
    Usage {
        #[command(subcommand)]
        action: UsageAction,
    },
    /// Install ThreadLodge to %LOCALAPPDATA%\Programs\ThreadLodge and register in Windows.
    Install {
        /// Also enable sign-in autostart (minimized to tray).
        #[arg(long)]
        autostart: bool,
        /// Register autostart as Administrator via Task Scheduler (no UAC prompt at sign-in; requires Admin).
        #[arg(long)]
        admin: bool,
    },
    /// Unregister ThreadLodge from Windows (Add/Remove Programs, App Paths, Autostart, PATH).
    Uninstall,
    /// Add, remove, or inspect ThreadLodge's directory in the user's Windows PATH.
    Path {
        #[command(subcommand)]
        action: PathAction,
    },
    /// Show read-only hardware topology, timer resolution, memory pressure, and standby diagnostics.
    Diag,
    /// Apply a one-click optimization preset (responsive-desktop / linux-smooth, gaming, battery, dev).
    Preset {
        name: String,
    },
    /// Show the running ThreadLodge window via IPC.
    Show,
    /// Hide the running ThreadLodge window to the system tray via IPC.
    Hide,
    /// Toggle visibility of the running ThreadLodge window via IPC.
    Toggle,
    /// Trigger an action on the running ThreadLodge instance via IPC (ideal for AHK / scripts).
    Trigger {
        /// Action: toggle_window, show_window, hide_window, toggle_guard, toggle_game_mode,
        /// toggle_probalance, apply_now, trim_now, reload_config, cycle_tray_mode, cycle_tray_metric.
        action: String,
    },
    /// Communicate directly with the running ThreadLodge instance over named-pipe IPC.
    Ipc {
        #[command(subcommand)]
        action: IpcAction,
    },
    /// Configure the dynamic tray icon (mode, metric, color, background) and push live via IPC.
    Tray {
        /// Mode: logo, number, graph, bar, dual_bar.
        #[arg(long)]
        mode: Option<String>,
        /// Metric: cpu, ram, cpu_temp, gpu.
        #[arg(long)]
        metric: Option<String>,
        /// Color mode: auto_threshold, custom, mono_light, mono_dark.
        #[arg(long)]
        color_mode: Option<String>,
        /// Custom hex color (e.g. #4DA3FF).
        #[arg(long)]
        color: Option<String>,
        /// Background style: dark_pill, transparent, light_pill.
        #[arg(long)]
        bg: Option<String>,
        /// Refresh interval in milliseconds (500..=10000).
        #[arg(long)]
        refresh_ms: Option<u64>,
    },
}

#[derive(Subcommand)]
enum IpcAction {
    /// Ping the running instance.
    Ping,
    /// Query live status from the running instance.
    Status,
    /// Ask the running instance to reload config.json.
    Reload,
    /// Enable or pause Guard/Auto-Apply on the running instance.
    Guard {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Enable or disable manual Game Mode on the running instance.
    GameMode {
        #[arg(action = clap::ArgAction::Set)]
        active: bool,
    },
    /// Ask the running instance to exit cleanly.
    Quit,
}

#[derive(Subcommand)]
enum UsageAction {
    Status,
    Tail {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Summary {
        #[arg(long, default_value_t = 6)]
        hours: u64,
        #[arg(long, default_value_t = 8)]
        top: usize,
    },
    Clean {
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum PowerAction {
    List,
    Set { target: String },
}

#[derive(Subcommand)]
enum ProbalanceAction {
    Status,
    Enable,
    Disable,
    Events {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    List {
        #[arg(long)]
        enabled_only: bool,
        #[arg(long)]
        filter: Option<String>,
    },
    Add {
        process_name: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        affinity: Option<String>,
        #[arg(long)]
        cpu_sets: Option<String>,
        #[arg(long)]
        cpu_preset: Option<String>,
        #[arg(long)]
        cpu_cap: Option<u32>,
        #[arg(long)]
        ideal_processor: Option<u32>,
        #[arg(long)]
        io_priority: Option<String>,
        #[arg(long)]
        memory_priority: Option<String>,
        #[arg(long)]
        page_priority: Option<u32>,
        #[arg(long)]
        gpu_priority: Option<String>,
        #[arg(long)]
        gpu_preference: Option<String>,
        #[arg(long)]
        keep_precise_timers: Option<bool>,
        #[arg(long)]
        eco: Option<bool>,
        #[arg(long)]
        power_plan: Option<String>,
        #[arg(long)]
        instance_balancer: Option<bool>,
        #[arg(long)]
        inherit_children: Option<bool>,
        #[arg(long)]
        keep_awake: Option<bool>,
        #[arg(long)]
        pinned: Option<bool>,
        #[arg(long)]
        executable_path: Option<String>,
        #[arg(long)]
        watchdog: Option<bool>,
        #[arg(long)]
        watchdog_args: Option<String>,
        #[arg(long)]
        disallowed: Option<bool>,
        #[arg(long)]
        os: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    Enable {
        target: String,
    },
    Disable {
        target: String,
    },
    Remove {
        target: String,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    Export {
        #[arg(long)]
        label: Option<String>,
    },
    List,
    Restore {
        backup: String,
    },
    /// Export rules sorted deterministically (no machine-local state) for GitHub sync.
    ExportPortable {
        path: PathBuf,
    },
    /// Merge a portable rules JSON file into the local config transactionally.
    ImportPortable {
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum AutostartAction {
    Status,
    Install {
        #[arg(long)]
        command: Option<String>,
    },
    Remove,
    /// Show Administrator Task Scheduler autostart status.
    AdminStatus,
    /// Register sign-in autostart as Administrator via Task Scheduler (no UAC prompt; requires Admin).
    AdminEnable {
        #[arg(long)]
        exe: Option<String>,
    },
    /// Remove Administrator Task Scheduler autostart entry.
    AdminDisable,
}

#[derive(Subcommand)]
enum PathAction {
    /// Show whether ThreadLodge's directory is on user PATH.
    Status {
        #[arg(long)]
        dir: Option<String>,
    },
    /// Add ThreadLodge's directory to user PATH (HKCU\Environment\Path, no Admin needed).
    Add {
        #[arg(long)]
        dir: Option<String>,
    },
    /// Remove ThreadLodge's directory from user PATH.
    Remove {
        #[arg(long)]
        dir: Option<String>,
    },
}

fn parse_mask(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(t.parse::<u64>()?)
    }
}

#[cfg(windows)]
fn maybe_attach_parent_console() {
    let first_arg = std::env::args().nth(1);
    if matches!(first_arg.as_deref(), None | Some("gui")) {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
    }
    let out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    // Only attach if stdout isn't already redirected to a pipe/file.
    if out == 0 || out == -1 {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    maybe_attach_parent_console();

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Gui {
        guard: true,
        minimized: false,
        ui_child: false,
    }) {
        Commands::Gui {
            guard,
            minimized,
            ui_child,
        } => {
            if ui_child {
                gui::run_gui_child()?;
            } else {
                let cfg = load_config().unwrap_or_default();
                if minimized || cfg.settings.start_minimized {
                    tray_host::run_tray_host(guard)?;
                } else {
                    gui::run_gui(guard, false)?;
                }
            }
        }
        Commands::Status => {
            let cfg = load_config()?;
            let stats = system_stats();
            let enabled = cfg.rules.iter().filter(|r| r.enabled).count();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "config_path": config_path().to_string_lossy(),
                        "total_rules": cfg.rules.len(),
                        "enabled_rules": enabled,
                        "disabled_rules": cfg.rules.len() - enabled,
                        "poll_interval_ms": cfg.settings.poll_interval_ms,
                        "short_lived_denylist": cfg.settings.short_lived_denylist,
                        "system": stats,
                    }))?
                );
            } else {
                println!("ThreadLodge v{}", env!("CARGO_PKG_VERSION"));
                println!("  Config:   {}", config_path().display());
                println!(
                    "  Rules:    {} total ({} enabled, {} disabled)",
                    cfg.rules.len(),
                    enabled,
                    cfg.rules.len() - enabled
                );
                println!("  Poll:     {} ms (zero WMI)", cfg.settings.poll_interval_ms);
                println!(
                    "  Denylist: {} ({})",
                    cfg.settings.short_lived_denylist.len(),
                    cfg.settings.short_lived_denylist.join(", ")
                );
                println!(
                    "  Self:     PID {} | {:.2} MB WS | {:.2} MB private | {} logical CPUs",
                    stats.self_pid,
                    stats.self_working_set_mb,
                    stats.self_private_mb,
                    stats.logical_cpus
                );
            }
        }
        Commands::Ps { filter, top, sort } => {
            let sort_key = sort.trim().to_ascii_lowercase();
            if !matches!(sort_key.as_str(), "mem" | "priv" | "ws" | "cpu" | "threads" | "name") {
                bail!("Unknown --sort key '{sort}'. Expected: cpu, mem, ws, threads, or name.");
            }
            let mut procs = if sort_key == "cpu" {
                let mut tracker = crate::runtime::CpuTracker::default();
                let mut first = list_processes(false);
                tracker.update(&mut first);
                thread::sleep(Duration::from_millis(250));
                let mut second = list_processes(true);
                tracker.update(&mut second);
                second
            } else {
                list_processes(true)
            };
            if let Some(f) = filter {
                let fl = f.to_ascii_lowercase();
                procs.retain(|p| {
                    p.normalized_name.contains(&fl) || p.name.to_ascii_lowercase().contains(&fl)
                });
            }
            match sort_key.as_str() {
                "cpu" => procs.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct)),
                "ws" => procs.sort_by(|a, b| b.working_set_mb.total_cmp(&a.working_set_mb)),
                "threads" => procs.sort_by(|a, b| b.threads.cmp(&a.threads)),
                "name" => procs.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name)),
                _ => procs.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb)),
            }
            procs.truncate(top);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&procs)?);
            } else {
                println!(
                    "{:<8} {:>6} {:>9} {:>9} {:>7}  {}",
                    "PID", "CPU%", "PRIV(MB)", "WS(MB)", "THREADS", "NAME"
                );
                for p in procs {
                    println!(
                        "{:<8} {:>6.1} {:>9.1} {:>9.1} {:>7}  {}",
                        p.pid, p.cpu_pct, p.private_mb, p.working_set_mb, p.threads, p.name
                    );
                }
            }
        }
        Commands::Rules { action } => match action {
            RulesAction::List { enabled_only, filter } => {
                let cfg = load_config()?;
                let fl = filter.map(|s| s.to_ascii_lowercase());
                let rules: Vec<_> = cfg
                    .rules
                    .into_iter()
                    .filter(|r| !enabled_only || r.enabled)
                    .filter(|r| {
                        fl.as_deref()
                            .map(|f| r.normalized_process_name().contains(f))
                            .unwrap_or(true)
                    })
                    .collect();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rules)?);
                } else {
                    println!("{:<5} {:<24} {:<13} {:<10} {:<8}", "ON", "PROCESS", "PRIORITY", "AFFINITY", "IO");
                    for r in rules {
                        let prio = r
                            .priority
                            .map(|p| format!("{p:?}"))
                            .unwrap_or_else(|| "-".into());
                        let aff = r
                            .affinity_mask
                            .map(|m| format!("0x{m:x}"))
                            .unwrap_or_else(|| "-".into());
                        let io = r
                            .io_priority
                            .map(|i| format!("{i:?}"))
                            .unwrap_or_else(|| "-".into());
                        println!(
                            "{:<5} {:<24} {:<13} {:<10} {:<8}",
                            if r.enabled { "yes" } else { "no" },
                            r.process_name,
                            prio,
                            aff,
                            io
                        );
                    }
                }
            }
            RulesAction::Add {
                process_name,
                name,
                priority,
                affinity,
                cpu_sets,
                cpu_preset,
                cpu_cap,
                ideal_processor,
                io_priority,
                memory_priority,
                page_priority,
                gpu_priority,
                gpu_preference,
                keep_precise_timers,
                eco,
                power_plan,
                instance_balancer,
                inherit_children,
                keep_awake,
                pinned,
                executable_path,
                watchdog,
                watchdog_args,
                disallowed,
                os,
                description,
            } => {
                let rule_os = match os {
                    Some(s) => RuleOs::parse_loose(&s)?,
                    None => RuleOs::Any,
                };
                let norm = normalize_proc_name(&process_name);
                let exe_clean = executable_path
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if watchdog.unwrap_or(false) && exe_clean.is_none() {
                    bail!("--watchdog true requires --executable-path <path> so ThreadLodge knows what binary to relaunch.");
                }
                let prio = match priority {
                    Some(s) => Some(PriorityClass::parse_loose(&s)?),
                    None => None,
                };
                let aff = match affinity {
                    Some(s) => Some(parse_mask(&s)?),
                    None => None,
                };
                let sets = match cpu_sets {
                    Some(s) => Some(parse_cpu_sets(&s)?),
                    None => None,
                };
                let preset = match cpu_preset {
                    Some(s) => Some(CpuPreset::parse_loose(&s)?),
                    None => None,
                };
                let io = match io_priority {
                    Some(s) => Some(IoPriority::parse_loose(&s)?),
                    None => None,
                };
                let mem = match memory_priority {
                    Some(s) => Some(MemoryPriority::parse_loose(&s)?),
                    None => None,
                };
                let gpu = match gpu_priority {
                    Some(s) => Some(GpuPriority::parse_loose(&s)?),
                    None => None,
                };
                let gpu_pref = match gpu_preference {
                    Some(s) => Some(GpuPreference::parse_loose(&s)?),
                    None => None,
                };
                let rule = Rule {
                    id: make_rule_id(&norm),
                    name: name.unwrap_or_else(|| format!("{norm} rule")),
                    process_name: norm.clone(),
                    os: rule_os,
                    executable_path: exe_clean,
                    enabled: true,
                    priority: prio,
                    affinity_mask: aff,
                    cpu_sets: sets,
                    cpu_preset: preset,
                    cpu_cap_pct: cpu_cap,
                    ideal_processor,
                    io_priority: io,
                    memory_priority: mem,
                    page_priority,
                    gpu_priority: gpu,
                    gpu_preference: gpu_pref,
                    keep_precise_timers,
                    efficiency_mode: eco,
                    power_plan_guid: power_plan,
                    instance_balancer,
                    inherit_children,
                    keep_awake,
                    pinned,
                    watchdog,
                    watchdog_args,
                    disallowed,
                    max_instances: None,
                    overflow_priority: None,
                    overflow_io_priority: None,
                    group_mem_limit_mb: None,
                    leak_alert_mb: None,
                    leak_duration_secs: None,
                    group_extender: None,
                    ifeo_persist: None,
                    description,
                    updated_at: Utc::now(),
                };
                let rule_clone = rule.clone();
                update_config(|cfg| {
                    let rule_exe = rule_clone
                        .executable_path
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase());
                    if let Some(slot) = cfg.rules.iter_mut().find(|r| {
                        r.normalized_process_name() == norm
                            && r.executable_path
                                .as_deref()
                                .map(|s| s.to_ascii_lowercase())
                                == rule_exe
                    }) {
                        *slot = rule_clone.clone();
                    } else {
                        cfg.rules.push(rule_clone.clone());
                    }
                    Ok(())
                })?;
                ipc::notify_reload_if_running();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rule)?);
                } else {
                    println!("Saved rule for '{}' ({})", rule.process_name, rule.id);
                }
            }
            RulesAction::Enable { target } => set_rule_state(&target, true, cli.json)?,
            RulesAction::Disable { target } => set_rule_state(&target, false, cli.json)?,
            RulesAction::Remove { target } => {
                let norm = normalize_proc_name(&target);
                let (_, removed) = update_config(|cfg| {
                    let before = cfg.rules.len();
                    cfg.rules
                        .retain(|r| r.id != target && r.normalized_process_name() != norm);
                    Ok(before - cfg.rules.len())
                })?;
                ipc::notify_reload_if_running();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed }))?);
                } else {
                    println!("Removed {removed} rule(s) matching '{target}'.");
                }
            }
        },
        Commands::Apply { dry_run } => {
            // Serialize live Apply through the running host when present to prevent concurrent mutations.
            if !dry_run
                && let Ok(resp) = ipc::send_request(&ipc::IpcRequest::Action {
                    action: AppAction::ApplyNow,
                })
            {
                print_ipc_resp(&resp, cli.json)?;
                return Ok(());
            }
            let cfg = load_config()?;
            let report = apply_pass(&cfg, dry_run, None);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Scanned {} processes | matched {} | applied {} | skipped {} | errors {}{}",
                    report.scanned_processes,
                    report.matched_processes,
                    report.applied_count,
                    report.skipped_count,
                    report.error_count,
                    if dry_run { " [dry-run]" } else { "" }
                );
                for o in report.outcomes {
                    if !o.applied.is_empty() || !o.errors.is_empty() {
                        println!(
                            "  PID {:<6} {:<24} {} {}",
                            o.pid,
                            o.name,
                            o.applied.join(", "),
                            if o.errors.is_empty() {
                                String::new()
                            } else {
                                format!("[ERR: {}]", o.errors.join("; "))
                            }
                        );
                    }
                }
            }
        }
        Commands::Daemon { interval_ms, once } => {
            let _single = if once {
                None
            } else {
                match ipc::acquire_single_instance() {
                    Some(g) => Some(g),
                    None => bail!(
                        "Another ThreadLodge instance (GUI/tray/daemon) is already running — refusing to start overlapping daemon."
                    ),
                }
            };
            let mut cfg = load_config()?;
            let poll = Duration::from_millis(interval_ms.unwrap_or(cfg.settings.poll_interval_ms));
            let mut rt = RuntimeEngine::default();
            append_log_bounded(
                cfg.settings.max_log_bytes,
                &format!("daemon start (poll={}ms, rules={})", poll.as_millis(), cfg.rules.len()),
            );
            loop {
                let cfg = load_config()?;
                let (_procs, applied_count, error_count) = rt.tick(&cfg);
                if applied_count > 0 || error_count > 0 {
                    append_log_bounded(
                        cfg.settings.max_log_bytes,
                        &format!(
                            "pass applied={} errors={} cached={} restrained={}",
                            applied_count,
                            error_count,
                            rt.cache.len(),
                            rt.probalance.restrained_list().len()
                        ),
                    );
                }
                if once {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "applied": applied_count,
                                "errors": error_count,
                                "restrained": rt.probalance.restrained_list().len(),
                                "game_mode_active": rt.game_mode.active
                            }))?
                        );
                    }
                    break;
                }
                thread::sleep(poll);
            }
            rt.shutdown(&mut cfg);
        }
        Commands::Backup { action } => match action {
            BackupAction::Export { label } => {
                let path = export_backup(label.as_deref())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "path": path }))?);
                } else {
                    println!("Backup written to {}", path.display());
                }
            }
            BackupAction::List => {
                let list = list_backups()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!("No backups yet.");
                } else {
                    for b in list {
                        println!("{:<40} {:>8} B  {}", b.name, b.size_bytes, b.modified_utc);
                    }
                }
            }
            BackupAction::Restore { backup } => {
                let cfg = restore_backup(&backup)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "restored_rules": cfg.rules.len() }))?
                    );
                } else {
                    println!("Restored {} rules from '{backup}'.", cfg.rules.len());
                }
            }
            BackupAction::ExportPortable { path } => {
                let count = export_portable_rules(&path)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "path": path, "rules": count }))?);
                } else {
                    println!("Exported {count} portable rule(s) to {}", path.display());
                }
            }
            BackupAction::ImportPortable { path } => {
                let count = import_portable_rules(&path)?;
                ipc::notify_reload_if_running();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "imported_rules": count }))?);
                } else {
                    println!("Merged {count} portable rule(s) from {}", path.display());
                }
            }
        },
        Commands::Update {
            check: _,
            apply,
            prerelease,
        } => {
            let info = updater::check_latest_release(prerelease)?;
            if !apply {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&info)?);
                } else if info.update_available {
                    println!(
                        "Update available: v{} -> v{} ({})",
                        info.current_version, info.latest_version, info.html_url
                    );
                } else {
                    println!("ThreadLodge v{} is up to date.", info.current_version);
                }
                return Ok(());
            }
            if !info.update_available {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "updated": false, "info": info }))?);
                } else {
                    println!("Already on latest version (v{}).", info.current_version);
                }
                return Ok(());
            }
            let (staged, sha) = updater::stage_verified_update_path(&info)?;
            let _ = ipc::send_request(&ipc::IpcRequest::Quit);
            updater::apply_staged_update_and_relaunch(&staged)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "updated": true,
                        "version": info.latest_version,
                        "sha256": sha,
                        "staged_path": staged,
                    }))?
                );
            } else {
                println!(
                    "Verified v{} (SHA-256: {}...). Swapping binary and restarting ThreadLodge...",
                    info.latest_version,
                    &sha[..sha.len().min(12)]
                );
            }
        }
        Commands::Autostart { action } => {
            let st = match action {
                AutostartAction::Status => autostart::status(),
                AutostartAction::Install { command } => autostart::install(command.as_deref())?,
                AutostartAction::Remove => autostart::remove()?,
                AutostartAction::AdminStatus => autostart::admin_status(),
                AutostartAction::AdminEnable { exe } => autostart::install_admin(exe.as_deref())?,
                AutostartAction::AdminDisable => autostart::remove_admin()?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("Autostart: {}", if st.enabled { "enabled" } else { "disabled" });
                println!("  Key:     {}", st.registry_key);
                if let Some(cmd) = st.command {
                    println!("  Command: {cmd}");
                }
            }
        }
        Commands::Import {
            source,
            path,
            include_disabled,
            replace,
        } => {
            let src_kind = ImportSource::parse_loose(&source)?;
            let src_path = match path {
                Some(p) => p,
                None => match src_kind.default_path() {
                    Some(p) => p,
                    None => bail!("Could not auto-locate {} file; pass --path", src_kind.label()),
                },
            };
            let summary = import_rules(src_kind, &src_path, include_disabled, replace)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Imported {}/{} rules from {} [{}] (skipped disabled: {}).",
                    summary.imported,
                    summary.total_in_source,
                    summary.source,
                    summary.format_detected,
                    summary.skipped_disabled
                );
                for w in &summary.warnings {
                    println!("  warning: {w}");
                }
                println!("Pre-import backup: {}", summary.backup_created);
            }
        }
        Commands::ImportThreadpilot {
            path,
            include_disabled,
            replace,
        } => {
            let src = match path {
                Some(p) => p,
                None => match default_threadpilot_rules_path() {
                    Some(p) => p,
                    None => bail!("Could not find ThreadPilot persistent_rules.json; pass --path"),
                },
            };
            let summary = import_threadpilot_rules(&src, include_disabled, replace)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Imported {}/{} rules from {} (skipped disabled: {}).",
                    summary.imported, summary.total_in_source, summary.source, summary.skipped_disabled
                );
                println!("Pre-import backup: {}", summary.backup_created);
            }
        }
        Commands::Power { action } => match action {
            PowerAction::List => {
                let plans = list_power_plans();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&plans)?);
                } else {
                    for p in plans {
                        println!(
                            "{} {}  {}",
                            if p.active { "*" } else { " " },
                            p.guid,
                            p.name
                        );
                    }
                }
            }
            PowerAction::Set { target } => {
                let plan = set_active_plan(&target)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                } else {
                    println!("Active power plan: {} ({})", plan.name, plan.guid);
                }
            }
        },
        Commands::Trim { target } => {
            let pids = resolve_pids(&target);
            let mut results = Vec::new();
            for pid in pids {
                match trim_working_set(pid) {
                    Ok(mb) => results.push(json!({ "pid": pid, "reclaimed_mb": mb })),
                    Err(e) => results.push(json!({ "pid": pid, "error": e.to_string() })),
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in results {
                    println!("{r}");
                }
            }
        }
        Commands::Eco { target, enabled } => {
            let pids = resolve_pids(&target);
            let mut results = Vec::new();
            for pid in pids {
                match set_process_eco_mode(pid, enabled) {
                    Ok(()) => results.push(json!({ "pid": pid, "eco_mode": enabled })),
                    Err(e) => results.push(json!({ "pid": pid, "error": e.to_string() })),
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in results {
                    println!("{r}");
                }
            }
        }
        Commands::MemPrio { target, priority } => {
            let mem = MemoryPriority::parse_loose(&priority)?;
            let pids = resolve_pids(&target);
            let mut results = Vec::new();
            for pid in pids {
                match set_process_memory_priority(pid, mem) {
                    Ok(()) => results.push(json!({ "pid": pid, "memory_priority": mem })),
                    Err(e) => results.push(json!({ "pid": pid, "error": e.to_string() })),
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for r in results {
                    println!("{r}");
                }
            }
        }
        Commands::KeepAwake { enabled } => {
            update_config(|cfg| {
                cfg.settings.keep_awake = enabled;
                Ok(())
            })?;
            ipc::notify_reload_if_running();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({ "keep_awake": enabled }))?);
            } else {
                println!("Keep-awake setting saved: {enabled}");
            }
        }
        Commands::GameMode { enabled, active } => {
            let (cfg, _) = update_config(|cfg| {
                if let Some(e) = enabled {
                    cfg.game_mode.enabled = e;
                }
                if let Some(a) = active {
                    cfg.game_mode.manual_active = a;
                }
                Ok(())
            })?;
            ipc::notify_reload_if_running();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&cfg.game_mode)?);
            } else {
                println!(
                    "Game Mode: enabled={}, manual_active={}",
                    cfg.game_mode.enabled, cfg.game_mode.manual_active
                );
            }
        }
        Commands::Probalance { action } => match action {
            ProbalanceAction::Status => {
                let cfg = load_config()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cfg.probalance)?);
                } else {
                    println!(
                        "ProBalance: {} (threshold={:.1}%, samples={}, restore<{:.1}% after {}s)",
                        if cfg.probalance.enabled { "enabled" } else { "disabled" },
                        cfg.probalance.cpu_threshold_pct,
                        cfg.probalance.consecutive_samples,
                        cfg.probalance.restore_below_pct,
                        cfg.probalance.restore_delay_secs
                    );
                }
            }
            ProbalanceAction::Enable => {
                update_config(|cfg| {
                    cfg.probalance.enabled = true;
                    Ok(())
                })?;
                ipc::notify_reload_if_running();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "enabled": true }))?);
                } else {
                    println!("ProBalance enabled.");
                }
            }
            ProbalanceAction::Disable => {
                update_config(|cfg| {
                    cfg.probalance.enabled = false;
                    Ok(())
                })?;
                ipc::notify_reload_if_running();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "enabled": false }))?);
                } else {
                    println!("ProBalance disabled.");
                }
            }
            ProbalanceAction::Events { limit } => {
                let mut events = load_events();
                events.truncate(limit);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&events)?);
                } else if events.is_empty() {
                    println!("No events recorded yet.");
                } else {
                    for e in events {
                        println!(
                            "{} [{:<10}] PID {:<6} {:<20} {:>5.1}%  {}",
                            e.timestamp.format("%H:%M:%S"),
                            e.kind,
                            e.pid,
                            e.process_name,
                            e.cpu_pct,
                            e.detail
                        );
                    }
                }
            }
        },
        Commands::Usage { action } => match action {
            UsageAction::Status => {
                let cfg = load_config()?;
                let st = telemetry_status(&cfg.telemetry);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Usage Telemetry: {}", if cfg.telemetry.enabled { "enabled" } else { "disabled" });
                    println!("  Path:      {}", st.path);
                    println!(
                        "  Size:      {:.1} KB / {:.0} KB ({} samples)",
                        st.size_bytes as f64 / 1024.0,
                        st.max_bytes as f64 / 1024.0,
                        st.sample_count
                    );
                    println!("  Retention: {}h | interval: {}s", st.retention_hours, cfg.telemetry.sample_interval_secs);
                }
            }
            UsageAction::Tail { limit } => {
                let samples = read_samples(Some(limit), None);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&samples)?);
                } else if samples.is_empty() {
                    println!("No usage samples yet.");
                } else {
                    for s in samples {
                        let top = s
                            .top_cpu
                            .first()
                            .map(|p| format!("{} ({:.1}%)", p.n, p.c))
                            .unwrap_or_else(|| "-".into());
                        println!(
                            "{}  CPU {:>5.1}%  MEM {:>7.0} MB  PROCS {:<4} FG {:<16} TOP {top}",
                            s.ts.format("%H:%M:%S"),
                            s.cpu,
                            s.mem_mb,
                            s.procs,
                            s.fg.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
            UsageAction::Summary { hours, top } => {
                let summary = summarize_usage(hours, top);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Usage Summary (last {}h, {} samples)",
                        summary.window_hours, summary.samples
                    );
                    println!(
                        "  CPU:  avg {:.1}% | peak {:.1}%",
                        summary.avg_cpu, summary.peak_cpu
                    );
                    println!(
                        "  MEM:  avg {:.0} MB | peak {:.0} MB | self avg {:.2} MB",
                        summary.avg_mem_mb, summary.peak_mem_mb, summary.avg_self_mb
                    );
                    if !summary.top_cpu_hogs.is_empty() {
                        println!("  Top CPU hogs:");
                        for h in &summary.top_cpu_hogs {
                            println!(
                                "    {:<20} avg {:>5.1}%  peak {:>5.1}%  ({}x)",
                                h.name, h.avg_cpu, h.peak_cpu, h.appearances
                            );
                        }
                    }
                }
            }
            UsageAction::Clean { all } => {
                if all {
                    clear_usage_log()?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "cleared": true }))?);
                    } else {
                        println!("Cleared usage telemetry log.");
                    }
                } else {
                    let cfg = load_config()?;
                    let removed = prune_usage_log(cfg.telemetry.max_bytes, cfg.telemetry.retention_hours)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed }))?);
                    } else {
                        println!("Pruned {removed} old/excess sample(s).");
                    }
                }
            }
        },
        Commands::Install { autostart: auto, admin } => {
            let st = autostart::install_app(auto && !admin)?;
            let admin_st = if admin {
                Some(autostart::install_admin(Some(&st.exe_path))?)
            } else {
                None
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "install": st,
                        "admin_autostart": admin_st,
                    }))?
                );
            } else {
                println!("Installed ThreadLodge v{}", env!("CARGO_PKG_VERSION"));
                println!("  Exe:             {}", st.exe_path);
                println!("  Uninstall:       {}", st.uninstall_key);
                println!("  App Paths:       {}", st.app_paths_key);
                println!("  Autostart:       {}", if st.autostart_enabled { "enabled" } else { "disabled" });
                if let Some(a) = admin_st {
                    println!("  Admin Autostart: {}", if a.enabled { "enabled (Task Scheduler)" } else { "disabled" });
                }
            }
        }
        Commands::Uninstall => {
            let st = autostart::uninstall_app()?;
            let admin_left = autostart::admin_status();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "uninstall": st,
                        "admin_task_remaining": admin_left.enabled,
                        "remove_admin_command": if admin_left.enabled { Some("schtasks /Delete /TN \"ThreadLodge\" /F") } else { None },
                    }))?
                );
            } else {
                println!("Unregistered ThreadLodge from Windows.");
                if admin_left.enabled {
                    println!("  Note: elevated Scheduled Task 'ThreadLodge' still exists.");
                    println!("        Remove it as Admin with: schtasks /Delete /TN \"ThreadLodge\" /F");
                }
                println!("  Exe remains at: {} (delete manually if desired)", st.exe_path);
            }
        }
        Commands::Path { action } => {
            let st = match action {
                PathAction::Status { dir } => autostart::path_status(dir.as_deref()),
                PathAction::Add { dir } => autostart::register_path(dir.as_deref())?,
                PathAction::Remove { dir } => autostart::unregister_path(dir.as_deref())?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("{}", st.detail);
                println!("  Key: {}", st.registry_key);
            }
        }
        Commands::Diag => {
            let topo = CpuTopology::detect();
            let mem = memory_status();
            let timer = timer_resolution_ms();
            let standby = standby_memory_info();
            let session = detect_session_state(None);
            let sens = sensors::sample_once();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "topology": {
                            "summary": topo.summary(),
                            "logical_cpus": topo.logical_cpus,
                            "physical_cores": topo.physical_cores,
                            "p_cores": topo.p_core_count,
                            "e_cores": topo.e_core_count,
                            "is_hybrid": topo.is_hybrid,
                            "l3_groups": topo.l3_groups,
                        },
                        "memory": mem,
                        "standby": standby,
                        "timer_resolution": timer,
                        "session_state": session,
                        "sensors": sens,
                    }))?
                );
            } else {
                println!("ThreadLodge v{} Diagnostics (zero WMI)", env!("CARGO_PKG_VERSION"));
                println!("  CPU Topology: {}", topo.summary());
                if let Some(eff) = sens.cpu_effective_ghz {
                    let base = sens.cpu_base_ghz.map(|b| format!(" (base {b:.2} GHz)")).unwrap_or_default();
                    println!("  CPU Clock:    {eff:.2} GHz{base}");
                }
                if let Some(t) = sens.acpi_temp_c {
                    println!("  ACPI Thermal: {t:.1} C");
                }
                if sens.gpu_available {
                    let gt = sens.gpu_temp_c.map(|v| format!(" {v:.0}C")).unwrap_or_default();
                    let gp = sens.gpu_power_w.map(|v| format!(" {v:.1}W")).unwrap_or_default();
                    let gc = sens.gpu_clock_mhz.map(|v| format!(" {v} MHz")).unwrap_or_default();
                    println!(
                        "  GPU:          {} ({:.0}%{}{}{}, {:.0}/{:.0} MB VRAM)",
                        sens.gpu_name, sens.gpu_util_pct, gt, gp, gc, sens.gpu_vram_used_mb, sens.gpu_vram_total_mb
                    );
                }
                println!(
                    "  Memory:       {}% used ({:.0} MB avail / {:.0} MB total, commit {:.1}/{:.1} GB)",
                    mem.load_pct, mem.avail_mb, mem.total_mb, sens.commit_total_gb, sens.commit_limit_gb
                );
                if let Some(s) = standby {
                    println!(
                        "  Mem Lists:    standby {:.0} MB | modified {:.0} MB | free {:.0} MB | zero {:.0} MB",
                        s.standby_mb, s.modified_mb, s.free_mb, s.zero_mb
                    );
                }
                if let Some(t) = timer {
                    println!(
                        "  Timer Res:    current {:.3} ms (range {:.3} – {:.3} ms)",
                        t.current_ms, t.max_ms, t.min_ms
                    );
                }
                println!("  Session:      {session:?}");
            }
        }
        Commands::Preset { name } => {
            let kind = PresetKind::parse_loose(&name)?;
            let (_, label) = update_config(|cfg| Ok(apply_preset(cfg, kind)))?;
            ipc::notify_reload_if_running();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({ "preset": label }))?);
            } else {
                println!("Applied preset: {label}");
            }
        }
        Commands::Show => {
            let resp = ipc::send_request(&ipc::IpcRequest::Action {
                action: AppAction::ShowWindow,
            })?;
            print_ipc_resp(&resp, cli.json)?;
        }
        Commands::Hide => {
            let resp = ipc::send_request(&ipc::IpcRequest::Action {
                action: AppAction::HideWindow,
            })?;
            print_ipc_resp(&resp, cli.json)?;
        }
        Commands::Toggle => {
            let resp = ipc::send_request(&ipc::IpcRequest::Action {
                action: AppAction::ToggleWindow,
            })?;
            print_ipc_resp(&resp, cli.json)?;
        }
        Commands::Trigger { action } => {
            let act = AppAction::parse_loose(&action)?;
            let resp = ipc::send_request(&ipc::IpcRequest::Action { action: act })?;
            print_ipc_resp(&resp, cli.json)?;
        }
        Commands::Ipc { action } => {
            let req = match action {
                IpcAction::Ping => ipc::IpcRequest::Ping,
                IpcAction::Status => ipc::IpcRequest::Status,
                IpcAction::Reload => ipc::IpcRequest::ReloadConfig,
                IpcAction::Guard { enabled } => ipc::IpcRequest::SetGuard { enabled },
                IpcAction::GameMode { active } => ipc::IpcRequest::SetGameMode { active },
                IpcAction::Quit => ipc::IpcRequest::Quit,
            };
            let resp = ipc::send_request(&req)?;
            print_ipc_resp(&resp, cli.json)?;
        }
        Commands::Tray {
            mode,
            metric,
            color_mode,
            color,
            bg,
            refresh_ms,
        } => {
            let mode_p = mode.as_deref().map(TrayIconMode::parse_loose).transpose()?;
            let metric_p = metric.as_deref().map(TrayMetric::parse_loose).transpose()?;
            let color_mode_p = color_mode
                .as_deref()
                .map(TrayColorMode::parse_loose)
                .transpose()?;
            let bg_p = bg.as_deref().map(TrayBgStyle::parse_loose).transpose()?;
            let (cfg, _) = update_config(|cfg| {
                if let Some(m) = mode_p {
                    cfg.settings.tray_icon.mode = m;
                }
                if let Some(mt) = metric_p {
                    cfg.settings.tray_icon.metric = mt;
                }
                if let Some(cm) = color_mode_p {
                    cfg.settings.tray_icon.color_mode = cm;
                }
                if let Some(ref c) = color {
                    cfg.settings.tray_icon.custom_color = c.trim().to_string();
                }
                if let Some(b) = bg_p {
                    cfg.settings.tray_icon.bg_style = b;
                }
                if let Some(ms) = refresh_ms {
                    cfg.settings.tray_icon.refresh_ms = ms.clamp(500, 10_000);
                }
                Ok(())
            })?;
            let live_pushed = ipc::send_request(&ipc::IpcRequest::SetTray {
                mode: mode_p,
                metric: metric_p,
                color_mode: color_mode_p,
                custom_color: color,
                bg_style: bg_p,
            })
            .is_ok();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tray_icon": cfg.settings.tray_icon,
                        "live_updated": live_pushed,
                    }))?
                );
            } else {
                println!(
                    "Tray icon: {} | metric={} | color={:?} | bg={:?}{}",
                    cfg.settings.tray_icon.mode.label(),
                    cfg.settings.tray_icon.metric.label(),
                    cfg.settings.tray_icon.color_mode,
                    cfg.settings.tray_icon.bg_style,
                    if live_pushed { " (updated live)" } else { " (saved)" }
                );
            }
        }
    }

    Ok(())
}

fn print_ipc_resp(resp: &ipc::IpcResponse, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
    } else if let Some(ref st) = resp.status {
        println!(
            "ThreadLodge v{} (PID {}) | guard={} | pb={} | game={} | cpu={:.1}% | ram={}% | tray={:?}/{:?}",
            st.version,
            st.pid,
            st.guard_enabled,
            st.probalance_enabled,
            st.game_mode_active,
            st.cpu_pct,
            st.ram_pct,
            st.tray_mode,
            st.tray_metric
        );
    } else {
        println!("{}", resp.message);
    }
    if !resp.ok {
        bail!("{}", resp.message);
    }
    Ok(())
}

fn resolve_pids(target: &str) -> Vec<u32> {
    if let Ok(pid) = target.trim().parse::<u32>() {
        return vec![pid];
    }
    let norm = normalize_proc_name(target);
    list_processes(false)
        .into_iter()
        .filter(|p| p.normalized_name == norm)
        .map(|p| p.pid)
        .collect()
}

fn set_rule_state(target: &str, enabled: bool, as_json: bool) -> Result<()> {
    let norm = normalize_proc_name(target);
    let (_, updated) = update_config(|cfg| {
        let mut count = 0usize;
        for r in &mut cfg.rules {
            if r.id == target || r.normalized_process_name() == norm {
                r.enabled = enabled;
                r.updated_at = Utc::now();
                count += 1;
            }
        }
        Ok(count)
    })?;
    ipc::notify_reload_if_running();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "target": target, "enabled": enabled, "updated": updated }))?
        );
    } else {
        println!(
            "{} {updated} rule(s) matching '{target}'.",
            if enabled { "Enabled" } else { "Disabled" }
        );
    }
    Ok(())
}
