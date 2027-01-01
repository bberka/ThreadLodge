//! Linux runtime engine: CPU delta tracking + ProBalance nice restraint & restore.

use crate::engine::{PidCache, apply_pass_with_procs};
use crate::ops::{nice_to_priority, set_process_priority};
use crate::procfs::{CpuTracker, ProcessEntry, list_processes, total_cpu_pct};
use std::collections::{HashMap, HashSet};
use threadlodge_core::config::{Config, PriorityClass, normalize_proc_name};

#[derive(Debug, Clone)]
pub struct RestrainedEntry {
    pub pid: u32,
    pub start_ticks: u64,
    pub original_priority: PriorityClass,
}

#[derive(Default)]
pub struct RuntimeEngine {
    pub cpu: CpuTracker,
    pub cache: PidCache,
    restrained: HashMap<u32, RestrainedEntry>,
    high_counts: HashMap<u32, (u64, u32)>,
}

impl RuntimeEngine {
    pub fn snapshot_with_cpu(&mut self) -> Vec<ProcessEntry> {
        let mut procs = list_processes(false);
        self.cpu.update(&mut procs);
        procs
    }

    pub fn restrained_count(&self) -> usize {
        self.restrained.len()
    }

    pub fn tick(&mut self, cfg: &Config) -> (Vec<ProcessEntry>, usize, usize) {
        let mut procs = list_processes(false);
        self.cpu.update(&mut procs);
        let rep = apply_pass_with_procs(cfg, &procs, false, Some(&mut self.cache));
        if cfg.probalance.enabled {
            self.step_probalance(cfg, &procs);
        } else if !self.restrained.is_empty() {
            self.restore_all();
        }
        (procs, rep.applied_count, rep.error_count)
    }

    fn step_probalance(&mut self, cfg: &Config, procs: &[ProcessEntry]) {
        let pb = &cfg.probalance;
        let exclusions: HashSet<String> = pb
            .exclusions
            .iter()
            .map(|s| normalize_proc_name(s))
            .collect();
        let proc_map: HashMap<u32, &ProcessEntry> = procs.iter().map(|p| (p.pid, p)).collect();

        // Restore processes that calmed down or exited.
        let mut to_restore = Vec::new();
        for (&pid, r) in &self.restrained {
            let Some(p) = proc_map.get(&pid) else {
                to_restore.push((pid, None));
                continue;
            };
            if p.start_ticks != r.start_ticks || p.cpu_pct < pb.restore_below_pct {
                to_restore.push((pid, Some(r.original_priority)));
            }
        }
        for (pid, prio_opt) in to_restore {
            if let Some(orig) = prio_opt {
                let _ = set_process_priority(pid, orig);
            }
            self.restrained.remove(&pid);
        }

        let total_cpu = total_cpu_pct(procs);
        if total_cpu < pb.min_total_cpu_pct {
            self.high_counts.clear();
            return;
        }

        let self_pid = std::process::id();
        for p in procs {
            if p.pid <= 1 || p.pid == self_pid || self.restrained.contains_key(&p.pid) {
                continue;
            }
            if exclusions.contains(&p.normalized_name) {
                continue;
            }
            if p.cpu_pct >= pb.cpu_threshold_pct {
                let entry = self.high_counts.entry(p.pid).or_insert((p.start_ticks, 0));
                if entry.0 != p.start_ticks {
                    *entry = (p.start_ticks, 1);
                } else {
                    entry.1 += 1;
                }
                if entry.1 >= pb.consecutive_samples.max(1) {
                    let orig = nice_to_priority(p.nice);
                    if orig != pb.restraint_priority
                        && set_process_priority(p.pid, pb.restraint_priority).is_ok()
                    {
                        self.restrained.insert(
                            p.pid,
                            RestrainedEntry {
                                pid: p.pid,
                                start_ticks: p.start_ticks,
                                original_priority: orig,
                            },
                        );
                    }
                    self.high_counts.remove(&p.pid);
                }
            } else {
                self.high_counts.remove(&p.pid);
            }
        }
    }

    pub fn restore_all(&mut self) {
        let entries: Vec<RestrainedEntry> = self.restrained.drain().map(|(_, e)| e).collect();
        for e in entries {
            let _ = set_process_priority(e.pid, e.original_priority);
        }
    }
}

impl Drop for RuntimeEngine {
    fn drop(&mut self) {
        self.restore_all();
    }
}
