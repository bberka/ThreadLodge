mod autostart;
mod config;
mod engine;
mod gui;
mod mcp;
mod win;

use anyhow::{Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use config::{
    IoPriority, PriorityClass, Rule, config_path, default_threadpilot_rules_path, export_backup,
    import_threadpilot_rules, list_backups, load_config, make_rule_id, normalize_proc_name,
    restore_backup, save_config,
};
use engine::{PidCache, append_log_bounded, apply_pass};
use serde_json::json;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use win::{list_processes, system_stats};

#[derive(Parser)]
#[command(name = "threadlodge", version, about = "Fast zero-WMI Rust process rule manager with CLI & MCP.")]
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
    /// Import persistent_rules.json from ThreadPilot.
    ImportThreadpilot {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = true)]
        include_disabled: bool,
        #[arg(long)]
        replace: bool,
    },
    /// Run stdio JSON-RPC 2.0 MCP server for AI agents.
    Mcp,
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
        io_priority: Option<String>,
        #[arg(long)]
        eco: Option<bool>,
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
}

#[derive(Subcommand)]
enum AutostartAction {
    Status,
    Install {
        #[arg(long)]
        command: Option<String>,
    },
    Remove,
}

fn parse_mask(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(u64::from_str_radix(hex, 16)?)
    } else {
        Ok(t.parse::<u64>()?)
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Gui { guard: true }) {
        Commands::Gui { guard } => gui::run_gui(guard)?,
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
            let mut procs = list_processes(true);
            if let Some(f) = filter {
                let fl = f.to_ascii_lowercase();
                procs.retain(|p| {
                    p.normalized_name.contains(&fl) || p.name.to_ascii_lowercase().contains(&fl)
                });
            }
            match sort.as_str() {
                "threads" => procs.sort_by(|a, b| b.threads.cmp(&a.threads)),
                "name" => procs.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name)),
                _ => procs.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb)),
            }
            procs.truncate(top);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&procs)?);
            } else {
                println!("{:<8} {:>9} {:>9} {:>7}  {}", "PID", "PRIV(MB)", "WS(MB)", "THREADS", "NAME");
                for p in procs {
                    println!(
                        "{:<8} {:>9.1} {:>9.1} {:>7}  {}",
                        p.pid, p.private_mb, p.working_set_mb, p.threads, p.name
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
                io_priority,
                eco,
                description,
            } => {
                let norm = normalize_proc_name(&process_name);
                let mut cfg = load_config()?;
                let prio = match priority {
                    Some(s) => Some(PriorityClass::parse_loose(&s)?),
                    None => None,
                };
                let aff = match affinity {
                    Some(s) => Some(parse_mask(&s)?),
                    None => None,
                };
                let io = match io_priority {
                    Some(s) => Some(IoPriority::parse_loose(&s)?),
                    None => None,
                };
                let rule = Rule {
                    id: make_rule_id(&norm),
                    name: name.unwrap_or_else(|| format!("{norm} rule")),
                    process_name: norm.clone(),
                    executable_path: None,
                    enabled: true,
                    priority: prio,
                    affinity_mask: aff,
                    io_priority: io,
                    memory_priority: None,
                    efficiency_mode: eco,
                    description,
                    updated_at: Utc::now(),
                };
                if let Some(slot) = cfg
                    .rules
                    .iter_mut()
                    .find(|r| r.normalized_process_name() == norm && r.executable_path.is_none())
                {
                    *slot = rule.clone();
                } else {
                    cfg.rules.push(rule.clone());
                }
                save_config(&mut cfg)?;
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
                let mut cfg = load_config()?;
                let before = cfg.rules.len();
                cfg.rules
                    .retain(|r| r.id != target && r.normalized_process_name() != norm);
                let removed = before - cfg.rules.len();
                save_config(&mut cfg)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed }))?);
                } else {
                    println!("Removed {removed} rule(s) matching '{target}'.");
                }
            }
        },
        Commands::Apply { dry_run } => {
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
            let cfg = load_config()?;
            let poll = Duration::from_millis(interval_ms.unwrap_or(cfg.settings.poll_interval_ms));
            let mut cache = PidCache::default();
            append_log_bounded(
                cfg.settings.max_log_bytes,
                &format!("daemon start (poll={}ms, rules={})", poll.as_millis(), cfg.rules.len()),
            );
            loop {
                let cfg = load_config()?;
                let report = apply_pass(&cfg, false, Some(&mut cache));
                if report.applied_count > 0 || report.error_count > 0 {
                    append_log_bounded(
                        cfg.settings.max_log_bytes,
                        &format!(
                            "pass applied={} skipped={} errors={} cached={}",
                            report.applied_count,
                            report.skipped_count,
                            report.error_count,
                            cache.len()
                        ),
                    );
                }
                if once {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    }
                    break;
                }
                thread::sleep(poll);
            }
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
        },
        Commands::Autostart { action } => {
            let st = match action {
                AutostartAction::Status => autostart::status(),
                AutostartAction::Install { command } => autostart::install(command.as_deref())?,
                AutostartAction::Remove => autostart::remove()?,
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
        Commands::Mcp => mcp::run_stdio_server()?,
    }

    Ok(())
}

fn set_rule_state(target: &str, enabled: bool, as_json: bool) -> Result<()> {
    let norm = normalize_proc_name(target);
    let mut cfg = load_config()?;
    let mut updated = 0usize;
    for r in &mut cfg.rules {
        if r.id == target || r.normalized_process_name() == norm {
            r.enabled = enabled;
            r.updated_at = Utc::now();
            updated += 1;
        }
    }
    save_config(&mut cfg)?;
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
