//! ThreadLodge Linux binary (`threadlodge`).
//! Shares `threadlodge-core` config/OS-scoping, IPC protocol, tray renderer, and theme
//! with `threadlodge-windows`.

mod autostart;
mod cgroups;
mod engine;
mod gui;
mod ipc;
mod network;
mod ops;
mod power;
mod procfs;
mod runtime;
mod sensors;
mod services;
mod topology;
mod tray;
mod updater;

use anyhow::{Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use engine::apply_pass;
use ipc::{IpcRequest, IpcServer, LiveStatusPayload, acquire_single_instance, send_request};
use procfs::{list_processes, memory_status, total_cpu_pct};
use runtime::RuntimeEngine;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use threadlodge_core::config::{
    AppAction, IoPriority, PriorityClass, Rule, RuleOs, config_path, export_portable_rules,
    import_portable_rules, load_config, make_rule_id, normalize_proc_name, update_config,
};
use threadlodge_core::platform::PlatformCapabilities;

#[derive(Parser)]
#[command(name = "threadlodge", version, about = "Cross-platform adaptive process scheduler (Linux)")]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Gui {
        #[arg(long)]
        guard: bool,
    },
    Ps {
        #[arg(long, default_value = "cpu")]
        sort: String,
    },
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    Apply {
        #[arg(long)]
        dry_run: bool,
    },
    Daemon {
        #[arg(long)]
        interval_ms: Option<u64>,
        #[arg(long)]
        once: bool,
    },
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Link or unlink `threadlodge` in ~/.local/bin (PATH).
    Path {
        #[command(subcommand)]
        action: PathAction,
    },
    /// Check GitHub Releases for updates, verify SHA-256, and optionally install & restart.
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        prerelease: bool,
    },
    Ipc {
        #[command(subcommand)]
        action: IpcAction,
    },
    Trigger {
        action: String,
    },
    /// Inspect or control ASUS ROG laptop settings via `asusctl` (optional).
    Asus {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        charge_limit: Option<u8>,
    },
    Status,
}

#[derive(Subcommand)]
enum RulesAction {
    List,
    Add {
        process_name: String,
        #[arg(long)]
        priority: Option<String>,
        #[arg(long)]
        io_priority: Option<String>,
        #[arg(long, default_value = "any")]
        os: String,
    },
    Remove {
        target: String,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    ExportPortable { path: PathBuf },
    ImportPortable { path: PathBuf },
}

#[derive(Subcommand)]
enum AutostartAction {
    Status,
    Install {
        #[arg(long)]
        exe: Option<String>,
    },
    Remove,
}

#[derive(Subcommand)]
enum PathAction {
    Status,
    Add,
    Remove,
}

#[derive(Subcommand)]
enum IpcAction {
    Ping,
    Status,
    Reload,
    Quit,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let Some(cmd) = cli.command else {
        return gui::run_gui(true);
    };

    match cmd {
        Commands::Gui { guard } => return gui::run_gui(guard),
        Commands::Ps { sort } => {
            let mut rt = RuntimeEngine::default();
            let _ = rt.snapshot_with_cpu();
            std::thread::sleep(Duration::from_millis(250));
            let mut procs = rt.snapshot_with_cpu();
            match sort.to_ascii_lowercase().as_str() {
                "mem" | "ram" => procs.sort_by(|a, b| b.working_set_mb.total_cmp(&a.working_set_mb)),
                "pid" => procs.sort_by_key(|p| p.pid),
                "name" => procs.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name)),
                _ => procs.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct)),
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&procs)?);
            } else {
                for p in procs.iter().take(40) {
                    println!("{:>6}  {:>5.1}%  {:>7.1} MB  nice {:>3}  {}", p.pid, p.cpu_pct, p.working_set_mb, p.nice, p.name);
                }
            }
        }
        Commands::Rules { action } => match action {
            RulesAction::List => {
                let cfg = load_config()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cfg.rules)?);
                } else {
                    for r in &cfg.rules {
                        println!(
                            "{:<5} {:<7} {:<24} prio={:?} io={:?}",
                            if r.enabled { "on" } else { "off" },
                            r.os.label(),
                            r.process_name,
                            r.priority,
                            r.io_priority
                        );
                    }
                }
            }
            RulesAction::Add {
                process_name,
                priority,
                io_priority,
                os,
            } => {
                let norm = normalize_proc_name(&process_name);
                let prio = match priority {
                    Some(s) => Some(PriorityClass::parse_loose(&s)?),
                    None => None,
                };
                let io = match io_priority {
                    Some(s) => Some(IoPriority::parse_loose(&s)?),
                    None => None,
                };
                let rule_os = RuleOs::parse_loose(&os)?;
                let rule = Rule {
                    id: make_rule_id(&norm),
                    name: format!("{norm} rule"),
                    process_name: norm.clone(),
                    os: rule_os,
                    executable_path: None,
                    enabled: true,
                    priority: prio,
                    affinity_mask: None,
                    cpu_sets: None,
                    cpu_preset: None,
                    cpu_cap_pct: None,
                    ideal_processor: None,
                    io_priority: io,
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
                update_config(|cfg| {
                    cfg.rules.retain(|r| !(r.normalized_process_name() == norm && r.os == rule.os));
                    cfg.rules.push(rule);
                    Ok(())
                })?;
                ipc::notify_reload_if_running();
                println!("Saved rule for '{norm}' (os={})", rule_os.label());
            }
            RulesAction::Remove { target } => {
                let norm = normalize_proc_name(&target);
                let (_, removed) = update_config(|cfg| {
                    let before = cfg.rules.len();
                    cfg.rules.retain(|r| r.id != target && r.normalized_process_name() != norm);
                    Ok(before - cfg.rules.len())
                })?;
                ipc::notify_reload_if_running();
                println!("Removed {removed} rule(s).");
            }
        },
        Commands::Apply { dry_run } => {
            let cfg = load_config()?;
            let rep = apply_pass(&cfg, dry_run, None);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Scanned {} | matched {} | applied {} | skipped {} | errors {}{}",
                    rep.scanned_processes,
                    rep.matched_processes,
                    rep.applied_count,
                    rep.skipped_count,
                    rep.error_count,
                    if dry_run { " [dry-run]" } else { "" }
                );
            }
        }
        Commands::Daemon { interval_ms, once } => {
            let _single = if once {
                None
            } else {
                match acquire_single_instance() {
                    Some(g) => Some(g),
                    None => bail!("Another ThreadLodge instance is already running."),
                }
            };
            let cfg = load_config()?;
            let poll = Duration::from_millis(interval_ms.unwrap_or(cfg.settings.poll_interval_ms).max(500));
            let live_status = Arc::new(Mutex::new(LiveStatusPayload {
                version: env!("CARGO_PKG_VERSION").into(),
                pid: std::process::id(),
                guard_enabled: true,
                probalance_enabled: cfg.probalance.enabled,
                game_mode_active: cfg.game_mode.manual_active,
                keep_awake: cfg.settings.keep_awake,
                hotkeys_enabled: false,
                cpu_pct: 0.0,
                ram_pct: memory_status().load_pct,
                restrained_count: 0,
                rules_count: cfg.rules.len(),
                tray_mode: cfg.settings.tray_icon.mode,
                tray_metric: cfg.settings.tray_icon.metric,
            }));
            let quit = Arc::new(AtomicBool::new(false));
            let _srv = if once { None } else { Some(IpcServer::start(Arc::clone(&live_status), Arc::clone(&quit))) };
            let mut rt = RuntimeEngine::default();
            while !quit.load(Ordering::Acquire) {
                let cfg = load_config()?;
                let (procs, applied, errors) = rt.tick(&cfg);
                if let Ok(mut st) = live_status.lock() {
                    st.cpu_pct = total_cpu_pct(&procs) as f32;
                    st.ram_pct = memory_status().load_pct;
                    st.restrained_count = rt.restrained_count();
                    st.rules_count = cfg.rules.len();
                }
                if once {
                    println!("{}", serde_json::to_string_pretty(&json!({ "applied": applied, "errors": errors, "procs": procs.len() }))?);
                    break;
                }
                std::thread::sleep(poll);
            }
        }
        Commands::Backup { action } => match action {
            BackupAction::ExportPortable { path } => {
                let n = export_portable_rules(&path)?;
                println!("Exported {n} portable rule(s) to {}", path.display());
            }
            BackupAction::ImportPortable { path } => {
                let n = import_portable_rules(&path)?;
                ipc::notify_reload_if_running();
                println!("Merged {n} portable rule(s) from {}", path.display());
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
                println!("Already on latest version (v{}).", info.current_version);
                return Ok(());
            }
            let (path, sha) = updater::download_verify_and_install(&info)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "updated": true,
                        "version": info.latest_version,
                        "sha256": sha,
                        "path": path,
                    }))?
                );
            } else {
                println!(
                    "Installed verified v{} at {} (SHA-256: {}...).",
                    info.latest_version,
                    path.display(),
                    &sha[..sha.len().min(12)]
                );
            }
        }
        Commands::Autostart { action } => {
            let st = match action {
                AutostartAction::Status => autostart::status(),
                AutostartAction::Install { exe } => autostart::install(exe.as_deref())?,
                AutostartAction::Remove => autostart::remove()?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("{} ({})", st.detail, st.unit_path);
            }
        }
        Commands::Path { action } => {
            let st = match action {
                PathAction::Status => autostart::path_status(),
                PathAction::Add => autostart::register_path()?,
                PathAction::Remove => autostart::unregister_path()?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("{}", st.detail);
            }
        }
        Commands::Ipc { action } => {
            let req = match action {
                IpcAction::Ping => IpcRequest::Ping,
                IpcAction::Status => IpcRequest::Status,
                IpcAction::Reload => IpcRequest::ReloadConfig,
                IpcAction::Quit => IpcRequest::Quit,
            };
            let resp = send_request(&req)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("{}", resp.message);
            }
        }
        Commands::Trigger { action } => {
            let act = AppAction::parse_loose(&action)?;
            let resp = send_request(&IpcRequest::Action { action: act })?;
            println!("{}", resp.message);
        }
        Commands::Asus {
            profile,
            charge_limit,
        } => {
            if let Some(ref p) = profile {
                power::set_asus_profile(p)?;
            }
            if let Some(pct) = charge_limit {
                power::set_asus_charge_limit(pct)?;
            }
            let st = power::detect_asus_status();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else if st.asusctl_available {
                println!(
                    "asusctl: profile={} | charge_limit={}",
                    st.active_profile.as_deref().unwrap_or("unknown"),
                    st.charge_limit_pct
                        .map(|v| format!("{v}%"))
                        .unwrap_or_else(|| "unknown".into())
                );
            } else {
                println!(
                    "asusctl not found (charge_limit={})",
                    st.charge_limit_pct
                        .map(|v| format!("{v}%"))
                        .unwrap_or_else(|| "n/a".into())
                );
            }
        }
        Commands::Status => {
            let cfg = load_config()?;
            let mem = memory_status();
            let procs = list_processes(false);
            let caps = PlatformCapabilities::linux();
            let cg = cgroups::detect_status();
            let asus = power::detect_asus_status();
            let payload = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config_path": config_path(),
                "rules_total": cfg.rules.len(),
                "rules_active_linux": cfg.rules.iter().filter(|r| r.enabled && r.applies_to_current_os()).count(),
                "procs": procs.len(),
                "mem_load_pct": mem.load_pct,
                "capabilities": caps,
                "cgroups_v2": cg,
                "asusctl": asus,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    Ok(())
}
