//! Linux rule matching & enforcement engine (reuses `threadlodge_core::config`).

use crate::ops::{
    set_process_affinity_cpus, set_process_affinity_mask, set_process_io_priority,
    set_process_priority, terminate_verified,
};
use crate::procfs::{ProcessEntry, list_processes};
use crate::topology::CpuTopology;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use threadlodge_core::config::{Config, Rule, normalize_proc_name, wildcard_match};

#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub pid: u32,
    pub name: String,
    pub rule_name: String,
    pub applied: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyReport {
    pub scanned_processes: usize,
    pub matched_processes: usize,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub error_count: usize,
    pub outcomes: Vec<ApplyOutcome>,
}

#[derive(Debug, Default)]
pub struct PidCache {
    applied: HashMap<u32, (u64, u64)>,
}

impl PidCache {
    pub fn prune(&mut self, live: &HashMap<u32, u64>) {
        self.applied
            .retain(|pid, (st, _)| live.get(pid) == Some(st));
    }
    pub fn already_applied(&self, pid: u32, start_ticks: u64, fp: u64) -> bool {
        self.applied.get(&pid) == Some(&(start_ticks, fp))
    }
    pub fn mark_applied(&mut self, pid: u32, start_ticks: u64, fp: u64) {
        self.applied.insert(pid, (start_ticks, fp));
    }
}

pub fn rule_fingerprint(rule: &Rule) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    serde_json::to_string(rule).unwrap_or_default().hash(&mut h);
    h.finish()
}

fn rule_matches(rule: &Rule, proc_entry: &ProcessEntry) -> bool {
    let pat = rule.normalized_process_name();
    if pat.contains('*') || pat.contains('?') {
        wildcard_match(&pat, &proc_entry.normalized_name)
    } else {
        proc_entry.normalized_name == pat
    }
}

pub fn apply_pass(cfg: &Config, dry_run: bool, cache: Option<&mut PidCache>) -> ApplyReport {
    let procs = list_processes(true);
    apply_pass_with_procs(cfg, &procs, dry_run, cache)
}

pub fn apply_pass_with_procs(
    cfg: &Config,
    procs: &[ProcessEntry],
    dry_run: bool,
    mut cache: Option<&mut PidCache>,
) -> ApplyReport {
    let topo = CpuTopology::detect();
    let deny: HashSet<String> = cfg
        .settings
        .short_lived_denylist
        .iter()
        .map(|s| normalize_proc_name(s))
        .collect();
    if let Some(ref mut c) = cache {
        let live: HashMap<u32, u64> = procs.iter().map(|p| (p.pid, p.start_ticks)).collect();
        c.prune(&live);
    }

    let mut report = ApplyReport {
        scanned_processes: procs.len(),
        matched_processes: 0,
        applied_count: 0,
        skipped_count: 0,
        error_count: 0,
        outcomes: Vec::new(),
    };
    let self_pid = std::process::id();

    for p in procs {
        if p.pid <= 1 || p.pid == self_pid {
            continue;
        }
        if cfg.settings.skip_denylist && deny.contains(&p.normalized_name) {
            continue;
        }
        let Some(rule) = cfg
            .rules
            .iter()
            .find(|r| r.enabled && r.applies_to_current_os() && rule_matches(r, p))
        else {
            continue;
        };
        report.matched_processes += 1;
        let fp = rule_fingerprint(rule);
        if let Some(ref c) = cache
            && c.already_applied(p.pid, p.start_ticks, fp)
        {
            report.skipped_count += 1;
            continue;
        }

        let mut applied = Vec::new();
        let mut errors = Vec::new();

        if rule.disallowed.unwrap_or(false) {
            if dry_run {
                applied.push("would terminate (disallowed)".into());
            } else {
                match terminate_verified(p.pid, p.start_ticks, false) {
                    Ok(()) => applied.push("terminated".into()),
                    Err(e) => errors.push(e.to_string()),
                }
            }
        } else {
            if let Some(prio) = rule.priority {
                if dry_run {
                    applied.push(format!("priority={prio:?}"));
                } else {
                    match set_process_priority(p.pid, prio) {
                        Ok(()) => applied.push(format!("priority={prio:?}")),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
            if let Some(io) = rule.io_priority {
                if dry_run {
                    applied.push(format!("io={io:?}"));
                } else {
                    match set_process_io_priority(p.pid, io) {
                        Ok(()) => applied.push(format!("io={io:?}")),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
            let mut applied_cpus: Option<Vec<u32>> = None;
            if let Some(ref cpus) = rule.cpu_sets {
                if !cpus.is_empty() {
                    applied_cpus = Some(cpus.clone());
                    if dry_run {
                        applied.push(format!("cpus={cpus:?}"));
                    } else {
                        match set_process_affinity_cpus(p.pid, cpus) {
                            Ok(()) => applied.push(format!("cpus={cpus:?}")),
                            Err(e) => errors.push(e.to_string()),
                        }
                    }
                }
            } else if let Some(preset) = rule.cpu_preset {
                let cpus = topo.resolve_preset(preset);
                applied_cpus = Some(cpus.clone());
                if dry_run {
                    applied.push(format!("preset={preset:?}"));
                } else {
                    match set_process_affinity_cpus(p.pid, &cpus) {
                        Ok(()) => applied.push(format!("preset={preset:?}")),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            } else if let Some(mask) = rule.affinity_mask {
                applied_cpus = Some(crate::ops::mask_to_cpus(mask));
                if dry_run {
                    applied.push(format!("affinity=0x{mask:x}"));
                } else {
                    match set_process_affinity_mask(p.pid, mask) {
                        Ok(()) => applied.push(format!("affinity=0x{mask:x}")),
                        Err(e) => errors.push(e.to_string()),
                    }
                }
            }
            if cfg.settings.cgroups_v2_enabled && !dry_run {
                if let Ok(cg_applied) = crate::cgroups::apply_rule_cgroup(
                    p.pid,
                    &rule.process_name,
                    rule.priority,
                    rule.io_priority,
                    rule.cpu_cap_pct.map(|v| v as f64),
                    applied_cpus.as_deref(),
                    topo.logical_cpus,
                ) {
                    applied.extend(cg_applied);
                }
            } else if cfg.settings.cgroups_v2_enabled && dry_run
                && let Some(cap) = rule.cpu_cap_pct
                && crate::cgroups::format_cpu_max(cap as f64, topo.logical_cpus).is_some()
            {
                applied.push(format!("cg:cpu.max={cap}%"));
            }
        }

        if errors.is_empty() {
            if !dry_run && let Some(ref mut c) = cache {
                c.mark_applied(p.pid, p.start_ticks, fp);
            }
            report.applied_count += 1;
        } else {
            report.error_count += 1;
        }
        report.outcomes.push(ApplyOutcome {
            pid: p.pid,
            name: p.name.clone(),
            rule_name: rule.name.clone(),
            applied,
            errors,
        });
    }
    report
}
