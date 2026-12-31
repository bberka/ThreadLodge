use crate::config::{Config, Rule, log_path, normalize_proc_name};
use crate::win::{ApplyOutcome, ProcessEntry, apply_rule_to_process, list_processes};
use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;

#[derive(Debug, Default)]
pub struct PidCache {
    /// Maps PID -> creation_time_100ns so recycled PIDs are re-applied cleanly.
    applied: HashMap<u32, u64>,
}

impl PidCache {
    pub fn prune(&mut self, live: &HashMap<u32, u64>) {
        self.applied
            .retain(|pid, created| live.get(pid) == Some(created));
    }

    pub fn already_applied(&self, pid: u32, created: u64) -> bool {
        created != 0 && self.applied.get(&pid) == Some(&created)
    }

    pub fn mark_applied(&mut self, pid: u32, created: u64) {
        if created != 0 {
            self.applied.insert(pid, created);
        }
    }

    pub fn len(&self) -> usize {
        self.applied.len()
    }
}

#[derive(Debug, Serialize)]
pub struct ApplyReport {
    pub scanned_processes: usize,
    pub matched_processes: usize,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub error_count: usize,
    pub dry_run: bool,
    pub outcomes: Vec<ApplyOutcome>,
}

fn find_matching_rule<'a>(proc_entry: &ProcessEntry, cfg: &'a Config, deny: &HashSet<String>) -> Option<&'a Rule> {
    if cfg.settings.skip_denylist && deny.contains(&proc_entry.normalized_name) {
        return None;
    }
    let exe_lower = proc_entry
        .exe_path
        .as_deref()
        .map(|s| s.to_ascii_lowercase());

    // Prefer exact executable_path match over name-only match.
    let mut name_match: Option<&'a Rule> = None;
    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }
        if rule.normalized_process_name() != proc_entry.normalized_name {
            continue;
        }
        if let Some(rule_path) = rule.executable_path.as_deref() {
            if let Some(ref actual_path) = exe_lower
                && actual_path == &rule_path.to_ascii_lowercase()
            {
                return Some(rule);
            }
        } else if name_match.is_none() {
            name_match = Some(rule);
        }
    }
    name_match
}

pub fn apply_pass(cfg: &Config, dry_run: bool, mut cache: Option<&mut PidCache>) -> ApplyReport {
    let deny: HashSet<String> = cfg
        .settings
        .short_lived_denylist
        .iter()
        .map(|s| normalize_proc_name(s))
        .collect();

    let need_meta = cfg.rules.iter().any(|r| r.enabled && r.executable_path.is_some())
        || cache.is_some();
    let procs = list_processes(need_meta);
    let scanned_processes = procs.len();

    if let Some(ref mut c) = cache {
        let live: HashMap<u32, u64> = procs
            .iter()
            .map(|p| (p.pid, p.creation_time_100ns))
            .collect();
        c.prune(&live);
    }

    let mut matched_processes = 0usize;
    let mut applied_count = 0usize;
    let mut skipped_count = 0usize;
    let mut error_count = 0usize;
    let mut outcomes = Vec::new();

    for p in &procs {
        if p.pid <= 4 {
            continue;
        }
        let Some(rule) = find_matching_rule(p, cfg, &deny) else {
            continue;
        };
        if let Some(ref c) = cache
            && c.already_applied(p.pid, p.creation_time_100ns)
        {
            continue;
        }
        matched_processes += 1;
        let outcome = apply_rule_to_process(p, rule, dry_run);
        if !outcome.applied.is_empty() {
            applied_count += 1;
            if let Some(ref mut c) = cache
                && !dry_run
            {
                c.mark_applied(p.pid, p.creation_time_100ns);
            }
        }
        if outcome.skipped_reason.is_some() {
            skipped_count += 1;
        }
        if !outcome.errors.is_empty() {
            error_count += 1;
        }
        outcomes.push(outcome);
    }

    ApplyReport {
        scanned_processes,
        matched_processes,
        applied_count,
        skipped_count,
        error_count,
        dry_run,
        outcomes,
    }
}

pub fn append_log_bounded(max_bytes: u64, line: &str) {
    let path = log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() >= max_bytes
    {
        let prev = path.with_extension("log.1");
        let _ = fs::remove_file(&prev);
        let _ = fs::rename(&path, &prev);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {line}", Utc::now().to_rfc3339());
    }
}
