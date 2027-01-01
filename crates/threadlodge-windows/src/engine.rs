use crate::config::{Config, Rule, log_path, normalize_proc_name, wildcard_match};
use crate::win::{
    ApplyOutcome, ProcessEntry, apply_rule_to_process_ctx, cached_topology, list_processes,
    query_exe_path, snapshot_threads_by_pid,
};
use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::collections::hash_map::DefaultHasher;
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::Write;

/// Deterministic fingerprint of rule fields affecting process application so editing
/// any field invalidates cached PID entries immediately.
pub fn rule_fingerprint(rule: &Rule) -> u64 {
    let mut h = DefaultHasher::new();
    rule.id.hash(&mut h);
    rule.normalized_process_name().hash(&mut h);
    rule.executable_path
        .as_deref()
        .map(|s| s.to_ascii_lowercase())
        .hash(&mut h);
    rule.enabled.hash(&mut h);
    rule.updated_at.timestamp_nanos_opt().hash(&mut h);
    if let Ok(json) = serde_json::to_string(rule) {
        json.hash(&mut h);
    }
    h.finish()
}

#[derive(Debug, Default)]
pub struct PidCache {
    /// Maps PID -> (creation_time_100ns, rule_fingerprint) so recycled PIDs AND modified rules
    /// are re-applied cleanly.
    applied: HashMap<u32, (u64, u64)>,
}

impl PidCache {
    pub fn prune(&mut self, live: &HashMap<u32, u64>) {
        self.applied
            .retain(|pid, (created, _)| live.get(pid) == Some(created));
    }

    pub fn already_applied(&self, pid: u32, created: u64, fingerprint: u64) -> bool {
        created != 0 && self.applied.get(&pid) == Some(&(created, fingerprint))
    }

    pub fn mark_applied(&mut self, pid: u32, created: u64, fingerprint: u64) {
        if created != 0 {
            self.applied.insert(pid, (created, fingerprint));
        }
    }

    #[allow(dead_code)]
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

fn rule_name_matches(rule: &Rule, proc_entry: &ProcessEntry) -> bool {
    let pattern = rule.normalized_process_name();
    if pattern.contains('*') || pattern.contains('?') {
        wildcard_match(&pattern, &proc_entry.normalized_name)
    } else {
        pattern == proc_entry.normalized_name
    }
}

fn rule_matches_proc(rule: &Rule, proc_entry: &ProcessEntry, exe_lower: Option<&str>) -> bool {
    if !rule_name_matches(rule, proc_entry) {
        return false;
    }
    if let Some(rule_path) = rule.executable_path.as_deref() {
        let Some(actual) = exe_lower else { return false };
        let rp = rule_path.to_ascii_lowercase();
        if rp.contains('*') || rp.contains('?') {
            wildcard_match(&rp, actual)
        } else {
            actual == rp
        }
    } else {
        true
    }
}

fn find_matching_rule<'a>(
    proc_entry: &ProcessEntry,
    cfg: &'a Config,
    deny: &HashSet<String>,
    parent_map: &HashMap<u32, &'a ProcessEntry>,
    has_inherit: bool,
) -> Option<&'a Rule> {
    if cfg.settings.skip_denylist && deny.contains(&proc_entry.normalized_name) {
        return None;
    }
    let exe_lower = proc_entry
        .exe_path
        .as_deref()
        .map(|s| s.to_ascii_lowercase());

    // Direct match first (prefer exact executable_path match).
    let mut name_match: Option<&'a Rule> = None;
    for rule in &cfg.rules {
        if !rule.enabled || !rule.applies_to_current_os() {
            continue;
        }
        if rule_matches_proc(rule, proc_entry, exe_lower.as_deref()) {
            if rule.executable_path.is_some() {
                return Some(rule);
            }
            if name_match.is_none() {
                name_match = Some(rule);
            }
        }
    }
    if name_match.is_some() || !has_inherit {
        return name_match;
    }

    // Parent-child rule inheritance (up to 4 ancestor hops) for rules with `inherit_children: true`.
    // Validates creation times at every hop and guards against PID reuse & cycles.
    let mut child_ct = proc_entry.creation_time_100ns;
    let mut cur_ppid = proc_entry.parent_pid;
    let mut visited = HashSet::new();
    visited.insert(proc_entry.pid);
    if child_ct == 0 {
        return None;
    }
    for _ in 0..4 {
        if cur_ppid <= 4 || !visited.insert(cur_ppid) {
            break;
        }
        let Some(parent) = parent_map.get(&cur_ppid) else {
            break;
        };
        // Reject unknown identity or recycled parent PID created after its supposed child.
        if parent.creation_time_100ns == 0 || parent.creation_time_100ns > child_ct {
            break;
        }
        let p_exe = parent.exe_path.as_deref().map(|s| s.to_ascii_lowercase());
        for rule in &cfg.rules {
            if rule.enabled
                && rule.inherit_children.unwrap_or(false)
                && rule_matches_proc(rule, parent, p_exe.as_deref())
            {
                return Some(rule);
            }
        }
        child_ct = parent.creation_time_100ns;
        cur_ppid = parent.parent_pid;
    }
    None
}

pub fn apply_pass(cfg: &Config, dry_run: bool, cache: Option<&mut PidCache>) -> ApplyReport {
    // Never call OpenProcess on all ~1,200 processes upfront — fetch exe_path lazily
    // only for processes whose name actually matches an enabled rule needing exe_path.
    let mut procs = list_processes(false);
    let path_rules: Vec<&Rule> = cfg
        .rules
        .iter()
        .filter(|r| r.enabled && (r.executable_path.is_some() || r.gpu_preference.is_some()))
        .collect();
    if !path_rules.is_empty() {
        for p in &mut procs {
            if p.pid > 4 && path_rules.iter().any(|r| rule_name_matches(r, p)) {
                p.exe_path = query_exe_path(p.pid);
            }
        }
    }
    apply_pass_with_procs(cfg, &procs, dry_run, cache)
}

pub fn apply_pass_with_procs(
    cfg: &Config,
    procs: &[ProcessEntry],
    dry_run: bool,
    mut cache: Option<&mut PidCache>,
) -> ApplyReport {
    let deny: HashSet<String> = cfg
        .settings
        .short_lived_denylist
        .iter()
        .map(|s| normalize_proc_name(s))
        .collect();

    let scanned_processes = procs.len();
    let has_inherit = cfg
        .rules
        .iter()
        .any(|r| r.enabled && r.inherit_children.unwrap_or(false));
    let parent_map: HashMap<u32, &ProcessEntry> = if has_inherit {
        procs.iter().map(|p| (p.pid, p)).collect()
    } else {
        HashMap::new()
    };

    if let Some(ref mut c) = cache {
        let live: HashMap<u32, u64> = procs
            .iter()
            .map(|p| (p.pid, p.creation_time_100ns))
            .collect();
        c.prune(&live);
    }

    // Collect matches first so we can take AT MOST ONE system-wide thread snapshot per pass.
    let mut pending: Vec<(&ProcessEntry, &Rule, u64)> = Vec::new();
    let mut need_threads = false;
    for p in procs {
        if p.pid <= 4 {
            continue;
        }
        let Some(rule) = find_matching_rule(p, cfg, &deny, &parent_map, has_inherit) else {
            continue;
        };
        let fp = rule_fingerprint(rule);
        if let Some(ref c) = cache
            && c.already_applied(p.pid, p.creation_time_100ns, fp)
        {
            continue;
        }
        if !dry_run
            && (rule.cpu_preset.is_some()
                || rule.cpu_sets.is_some()
                || rule.ideal_processor.is_some())
        {
            need_threads = true;
        }
        pending.push((p, rule, fp));
    }

    let topo = cached_topology();
    let thread_map = if need_threads {
        snapshot_threads_by_pid()
    } else {
        None
    };

    let mut matched_processes = 0usize;
    let mut applied_count = 0usize;
    let mut skipped_count = 0usize;
    let mut error_count = 0usize;
    let mut outcomes = Vec::with_capacity(pending.len());

    for (p, rule, fp) in pending {
        matched_processes += 1;
        // Lazily resolve exe_path if an inherited rule needs GPU preference (differently named child).
        let owned_proc;
        let target_proc = if !dry_run && rule.gpu_preference.is_some() && p.exe_path.is_none() {
            let mut cloned = p.clone();
            cloned.exe_path = query_exe_path(p.pid);
            owned_proc = cloned;
            &owned_proc
        } else {
            p
        };
        let outcome =
            apply_rule_to_process_ctx(target_proc, rule, dry_run, &topo, thread_map.as_ref());
        if !outcome.applied.is_empty() {
            applied_count += 1;
            // Cache ONLY after complete success (no partial-failure suppression of retries).
            if let Some(ref mut c) = cache
                && !dry_run
                && outcome.errors.is_empty()
            {
                c.mark_applied(p.pid, p.creation_time_100ns, fp);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PresetKind, PriorityClass, Rule, RuleOs, parse_cpu_sets};

    fn sample_proc(pid: u32, ppid: u32, name: &str, ct: u64) -> ProcessEntry {
        ProcessEntry {
            pid,
            parent_pid: ppid,
            name: name.into(),
            normalized_name: normalize_proc_name(name),
            window_title: None,
            exe_path: None,
            threads: 1,
            handles: 10,
            working_set_mb: 10.0,
            private_mb: 10.0,
            creation_time_100ns: ct,
            kernel_user_time_100ns: 0,
            page_faults: 0,
            io_bytes: 0,
            cpu_pct: 0.0,
            page_faults_per_s: 0.0,
            io_mb_s: 0.0,
            gpu_pct: 0.0,
            gpu_vram_mb: 0.0,
            gpu_shared_mb: 0.0,
        }
    }

    #[test]
    fn pid_cache_invalidates_when_rule_changes() {
        let mut cache = PidCache::default();
        let mut r = Rule {
            id: "test".into(),
            name: "test".into(),
            process_name: "foo".into(),
            os: RuleOs::Any,
            executable_path: None,
            enabled: true,
            priority: Some(PriorityClass::BelowNormal),
            affinity_mask: None,
            cpu_sets: None,
            cpu_preset: None,
            cpu_cap_pct: None,
            ideal_processor: None,
            io_priority: None,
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
        let fp1 = rule_fingerprint(&r);
        cache.mark_applied(1234, 5000, fp1);
        assert!(cache.already_applied(1234, 5000, fp1));
        assert!(!cache.already_applied(1234, 5001, fp1)); // PID reused

        r.priority = Some(PriorityClass::Idle);
        let fp2 = rule_fingerprint(&r);
        assert_ne!(fp1, fp2);
        assert!(!cache.already_applied(1234, 5000, fp2)); // Rule changed
    }

    #[test]
    fn inheritance_rejects_recycled_parent_newer_than_child() {
        let parent = sample_proc(100, 4, "badparent.exe", 9999);
        let child = sample_proc(200, 100, "innocent.exe", 1000);
        let mut cfg = Config::default();
        cfg.rules.push(Rule {
            id: "bad".into(),
            name: "bad".into(),
            process_name: "badparent".into(),
            os: RuleOs::Any,
            executable_path: None,
            enabled: true,
            priority: None,
            affinity_mask: None,
            cpu_sets: None,
            cpu_preset: None,
            cpu_cap_pct: None,
            ideal_processor: None,
            io_priority: None,
            memory_priority: None,
            page_priority: None,
            gpu_priority: None,
            gpu_preference: None,
            keep_precise_timers: None,
            efficiency_mode: None,
            power_plan_guid: None,
            instance_balancer: None,
            inherit_children: Some(true),
            keep_awake: None,
            pinned: None,
            watchdog: None,
            watchdog_args: None,
            disallowed: Some(true),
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
        });
        let deny = HashSet::new();
        let mut pmap = HashMap::new();
        pmap.insert(parent.pid, &parent);
        pmap.insert(child.pid, &child);
        assert!(find_matching_rule(&child, &cfg, &deny, &pmap, true).is_none());

        // Valid older parent DOES inherit.
        let older_parent = sample_proc(100, 4, "badparent.exe", 500);
        let mut pmap2 = HashMap::new();
        pmap2.insert(older_parent.pid, &older_parent);
        pmap2.insert(child.pid, &child);
        assert!(find_matching_rule(&child, &cfg, &deny, &pmap2, true).is_some());
    }

    #[test]
    fn preset_alias_and_cpu_set_bounds() {
        assert_eq!(
            PresetKind::parse_loose("responsive-desktop").unwrap(),
            PresetKind::LinuxSmooth
        );
        assert!(parse_cpu_sets("0-999999").is_err());
        assert_eq!(parse_cpu_sets("0,2-4,2").unwrap(), vec![0, 2, 3, 4]);
    }
}
