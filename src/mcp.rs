use crate::config::{
    IoPriority, MemoryPriority, PriorityClass, Rule, config_path, default_threadpilot_rules_path,
    export_backup, import_threadpilot_rules, list_backups, load_config, make_rule_id,
    normalize_proc_name, restore_backup, save_config,
};
use crate::engine::apply_pass;
use crate::win::{list_processes, system_stats};
use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn tool_definitions() -> Value {
    json!([
        {
            "name": "tl_status",
            "description": "Get ThreadLodge status, memory usage, CPU count, config path, and rule counts.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "tl_list_processes",
            "description": "List running Windows processes via native ToolHelp snapshot (zero WMI).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "description": "Optional case-insensitive substring filter." },
                    "top": { "type": "integer", "description": "Max processes to return (default 25)." },
                    "sort": { "type": "string", "enum": ["mem", "threads", "name"], "description": "Sort field (default mem)." }
                }
            }
        },
        {
            "name": "tl_list_rules",
            "description": "List configured ThreadLodge rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "enabled_only": { "type": "boolean" },
                    "filter": { "type": "string" }
                }
            }
        },
        {
            "name": "tl_upsert_rule",
            "description": "Create or update a persistent process rule.",
            "inputSchema": {
                "type": "object",
                "required": ["process_name"],
                "properties": {
                    "process_name": { "type": "string" },
                    "name": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "priority": { "type": "string", "enum": ["idle", "below_normal", "normal", "above_normal", "high", "realtime"] },
                    "affinity_mask": { "type": "integer" },
                    "io_priority": { "type": "string", "enum": ["very_low", "low", "normal", "high"] },
                    "memory_priority": { "type": "string", "enum": ["very_low", "low", "medium", "below_normal", "normal"] },
                    "efficiency_mode": { "type": "boolean" },
                    "executable_path": { "type": "string" },
                    "description": { "type": "string" }
                }
            }
        },
        {
            "name": "tl_set_rule_enabled",
            "description": "Enable or disable a rule by process name or rule id.",
            "inputSchema": {
                "type": "object",
                "required": ["target", "enabled"],
                "properties": {
                    "target": { "type": "string" },
                    "enabled": { "type": "boolean" }
                }
            }
        },
        {
            "name": "tl_delete_rule",
            "description": "Delete a rule by process name or rule id.",
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": { "type": "string" }
                }
            }
        },
        {
            "name": "tl_apply_rules",
            "description": "Apply all enabled rules to currently running processes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dry_run": { "type": "boolean" }
                }
            }
        },
        {
            "name": "tl_backup_export",
            "description": "Export a timestamped JSON backup of the current ThreadLodge config.",
            "inputSchema": {
                "type": "object",
                "properties": { "label": { "type": "string" } }
            }
        },
        {
            "name": "tl_backup_list",
            "description": "List available ThreadLodge config backups.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "tl_backup_restore",
            "description": "Restore ThreadLodge config from a backup filename or full path (auto-saves pre_restore backup).",
            "inputSchema": {
                "type": "object",
                "required": ["backup"],
                "properties": { "backup": { "type": "string" } }
            }
        },
        {
            "name": "tl_import_threadpilot",
            "description": "Import persistent rules from ThreadPilot persistent_rules.json into ThreadLodge.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "include_disabled": { "type": "boolean" },
                    "replace": { "type": "boolean" }
                }
            }
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value> {
    match name {
        "tl_status" => {
            let cfg = load_config()?;
            let stats = system_stats();
            let enabled = cfg.rules.iter().filter(|r| r.enabled).count();
            Ok(json!({
                "config_path": config_path().to_string_lossy(),
                "total_rules": cfg.rules.len(),
                "enabled_rules": enabled,
                "disabled_rules": cfg.rules.len() - enabled,
                "poll_interval_ms": cfg.settings.poll_interval_ms,
                "denylist_count": cfg.settings.short_lived_denylist.len(),
                "system": stats
            }))
        }
        "tl_list_processes" => {
            let filter = args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
            let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let sort = args.get("sort").and_then(|v| v.as_str()).unwrap_or("mem");
            let mut procs = list_processes(true);
            if let Some(ref f) = filter {
                procs.retain(|p| p.normalized_name.contains(f) || p.name.to_ascii_lowercase().contains(f));
            }
            match sort {
                "threads" => procs.sort_by(|a, b| b.threads.cmp(&a.threads)),
                "name" => procs.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name)),
                _ => procs.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb)),
            }
            procs.truncate(top);
            Ok(serde_json::to_value(procs)?)
        }
        "tl_list_rules" => {
            let cfg = load_config()?;
            let enabled_only = args.get("enabled_only").and_then(|v| v.as_bool()).unwrap_or(false);
            let filter = args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
            let rules: Vec<_> = cfg
                .rules
                .into_iter()
                .filter(|r| !enabled_only || r.enabled)
                .filter(|r| {
                    filter
                        .as_deref()
                        .map(|f| r.normalized_process_name().contains(f) || r.name.to_ascii_lowercase().contains(f))
                        .unwrap_or(true)
                })
                .collect();
            Ok(serde_json::to_value(rules)?)
        }
        "tl_upsert_rule" => {
            let proc_name = args
                .get("process_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("process_name is required"))?;
            let norm = normalize_proc_name(proc_name);
            let mut cfg = load_config()?;
            let priority = match args.get("priority").and_then(|v| v.as_str()) {
                Some(s) => Some(PriorityClass::parse_loose(s)?),
                None => None,
            };
            let io_priority = match args.get("io_priority").and_then(|v| v.as_str()) {
                Some(s) => Some(IoPriority::parse_loose(s)?),
                None => None,
            };
            let memory_priority = match args.get("memory_priority").and_then(|v| v.as_str()) {
                Some(s) => Some(serde_json::from_value::<MemoryPriority>(json!(s))?),
                None => None,
            };
            let affinity_mask = args.get("affinity_mask").and_then(|v| v.as_u64());
            let efficiency_mode = args.get("efficiency_mode").and_then(|v| v.as_bool());
            let enabled = args.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let rule_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("{norm} rule"));
            let executable_path = args.get("executable_path").and_then(|v| v.as_str()).map(String::from);
            let description = args.get("description").and_then(|v| v.as_str()).map(String::from);

            let saved = if let Some(existing) = cfg.rules.iter_mut().find(|r| r.normalized_process_name() == norm) {
                existing.name = rule_name;
                existing.enabled = enabled;
                if priority.is_some() { existing.priority = priority; }
                if affinity_mask.is_some() { existing.affinity_mask = affinity_mask; }
                if io_priority.is_some() { existing.io_priority = io_priority; }
                if memory_priority.is_some() { existing.memory_priority = memory_priority; }
                if efficiency_mode.is_some() { existing.efficiency_mode = efficiency_mode; }
                if executable_path.is_some() { existing.executable_path = executable_path; }
                if description.is_some() { existing.description = description; }
                existing.updated_at = Utc::now();
                existing.clone()
            } else {
                let r = Rule {
                    id: make_rule_id(&norm),
                    name: rule_name,
                    process_name: norm,
                    executable_path,
                    enabled,
                    priority,
                    affinity_mask,
                    io_priority,
                    memory_priority,
                    efficiency_mode,
                    description,
                    updated_at: Utc::now(),
                };
                cfg.rules.push(r.clone());
                r
            };
            save_config(&mut cfg)?;
            Ok(serde_json::to_value(saved)?)
        }
        "tl_set_rule_enabled" => {
            let target = args.get("target").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("target required"))?;
            let enabled = args.get("enabled").and_then(|v| v.as_bool()).ok_or_else(|| anyhow::anyhow!("enabled required"))?;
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
            Ok(json!({ "target": target, "enabled": enabled, "updated": updated }))
        }
        "tl_delete_rule" => {
            let target = args.get("target").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("target required"))?;
            let norm = normalize_proc_name(target);
            let mut cfg = load_config()?;
            let before = cfg.rules.len();
            cfg.rules.retain(|r| r.id != target && r.normalized_process_name() != norm);
            let removed = before - cfg.rules.len();
            save_config(&mut cfg)?;
            Ok(json!({ "target": target, "removed": removed }))
        }
        "tl_apply_rules" => {
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            let cfg = load_config()?;
            let report = apply_pass(&cfg, dry_run, None);
            Ok(serde_json::to_value(report)?)
        }
        "tl_backup_export" => {
            let label = args.get("label").and_then(|v| v.as_str());
            let path = export_backup(label)?;
            Ok(json!({ "backup_path": path.to_string_lossy() }))
        }
        "tl_backup_list" => Ok(serde_json::to_value(list_backups()?)?),
        "tl_backup_restore" => {
            let backup = args.get("backup").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("backup required"))?;
            let cfg = restore_backup(backup)?;
            Ok(json!({ "restored_rules": cfg.rules.len() }))
        }
        "tl_import_threadpilot" => {
            let path = match args.get("path").and_then(|v| v.as_str()) {
                Some(p) => PathBuf::from(p),
                None => default_threadpilot_rules_path()
                    .ok_or_else(|| anyhow::anyhow!("ThreadPilot persistent_rules.json not found; pass path"))?,
            };
            let include_disabled = args.get("include_disabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let replace = args.get("replace").and_then(|v| v.as_bool()).unwrap_or(false);
            let summary = import_threadpilot_rules(&path, include_disabled, replace)?;
            Ok(serde_json::to_value(summary)?)
        }
        other => Err(anyhow::anyhow!("Unknown tool: {other}")),
    }
}

pub fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id and expect no response.
        if id.is_none() {
            continue;
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "threadlodge",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match dispatch_tool(tool_name, &tool_args) {
                    Ok(value) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&value)? }]
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": e.to_string() }]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(out, "{resp}")?;
        out.flush()?;
    }
    Ok(())
}
