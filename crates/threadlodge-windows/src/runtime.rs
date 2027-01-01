use crate::config::{
    Config, CpuPreset, GameBoostMode, IoPriority, PriorityClass, app_data_dir, normalize_proc_name,
};
use crate::engine::{PidCache, apply_pass_with_procs};
use crate::gpu::{GpuMonitor, GpuProcStats};
use crate::power::{get_active_plan_guid, set_active_plan};
use crate::telemetry::TelemetryLogger;
use crate::topology::CpuTopology;
use crate::win::{
    CorePerfRaw, MemoryCleanAction, ProcessEntry, SessionState, detect_session_state,
    foreground_pid, get_process_io_priority, get_process_page_priority, get_process_priority,
    get_process_priority_boost_disabled, idle_duration_secs, is_elevated, list_processes,
    memory_status, prune_job_handles, query_per_core_perf, run_memory_clean, set_keep_awake,
    set_process_affinity, set_process_cpu_set_ids, set_process_eco_mode, set_process_io_priority,
    set_process_page_priority, set_process_priority, set_process_priority_boost_disabled,
    standby_memory_info, system_stats, trim_working_set, verify_pid_identity,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const MAX_PB_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProBalanceEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: String, // "restrain" | "restore" | "trim" | "game_mode" | "idle_saver" | "watchdog" | "power_plan" | "balance"
    pub pid: u32,
    pub process_name: String,
    pub cpu_pct: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestrainedInfo {
    pub pid: u32,
    pub process_name: String,
    pub original_priority: PriorityClass,
    pub applied_priority: PriorityClass,
    pub peak_cpu_pct: f64,
    pub restrained_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SchedulerMode {
    Active,
    Gaming,
    AfkFullCompute,
}

impl SchedulerMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE · SMOOTH",
            Self::Gaming => "GAMING · LOW LATENCY",
            Self::AfkFullCompute => "AFK · FULL COMPUTE",
        }
    }
}

pub fn compute_scheduler_mode(
    afk_full_compute: bool,
    afk_threshold_secs: u64,
    idle_secs: u64,
    session_locked: bool,
    game_mode_active: bool,
) -> SchedulerMode {
    if session_locked {
        SchedulerMode::AfkFullCompute
    } else if game_mode_active {
        SchedulerMode::Gaming
    } else if afk_full_compute && idle_secs >= afk_threshold_secs.max(15) {
        SchedulerMode::AfkFullCompute
    } else {
        SchedulerMode::Active
    }
}

#[derive(Debug)]
struct RestrainedEntry {
    creation_time_100ns: u64,
    process_name: String,
    original_priority: PriorityClass,
    applied_priority: PriorityClass,
    lowered_io: bool,
    original_io: Option<IoPriority>,
    lowered_page: bool,
    original_page: Option<u32>,
    disabled_boost: bool,
    original_boost_disabled: Option<bool>,
    enabled_eco: bool,
    peak_cpu_pct: f64,
    restrained_at: Instant,
    last_high_at: Instant,
}

#[derive(Debug)]
struct BoostedFg {
    pid: u32,
    creation_time_100ns: u64,
    original_priority: PriorityClass,
}

#[derive(Debug, Default)]
pub struct CpuTracker {
    prev: HashMap<u32, (u64, u64, u64, u64)>, // pid -> (creation_time, ku_time, page_faults, io_bytes)
    last_sample: Option<Instant>,
    logical_cpus: u32,
}

/// Sums active CPU usage across non-idle processes (excludes PID 0 System Idle Process).
pub fn total_cpu_pct(procs: &[ProcessEntry]) -> f64 {
    procs
        .iter()
        .filter(|p| p.pid != 0)
        .map(|p| p.cpu_pct)
        .sum::<f64>()
        .clamp(0.0, 100.0)
}

impl CpuTracker {
    pub fn update(&mut self, procs: &mut [ProcessEntry]) {
        let now = Instant::now();
        if self.logical_cpus == 0 {
            self.logical_cpus = system_stats().logical_cpus.max(1);
        }
        let elapsed_secs = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        let denom = elapsed_secs * 10_000_000.0 * self.logical_cpus as f64;

        let mut next = HashMap::with_capacity(procs.len());
        for p in procs.iter_mut() {
            // PID 0 is Windows System Idle Process; exclude it from CPU usage tracking.
            if p.pid == 0 {
                p.cpu_pct = 0.0;
                p.page_faults_per_s = 0.0;
                p.io_mb_s = 0.0;
                continue;
            }
            if p.creation_time_100ns != 0 {
                if elapsed_secs > 0.0
                    && let Some(&(prev_ct, prev_ku, prev_pf, prev_io)) = self.prev.get(&p.pid)
                    && prev_ct == p.creation_time_100ns
                {
                    if p.kernel_user_time_100ns >= prev_ku && denom > 0.0 {
                        let delta = (p.kernel_user_time_100ns - prev_ku) as f64;
                        let pct = ((delta / denom) * 100.0).clamp(0.0, 100.0);
                        p.cpu_pct = (pct * 10.0).round() / 10.0;
                    }
                    if p.page_faults >= prev_pf {
                        let rate = (p.page_faults - prev_pf) as f64 / elapsed_secs;
                        p.page_faults_per_s = rate.round();
                    }
                    if p.io_bytes >= prev_io {
                        let mb_s = (p.io_bytes - prev_io) as f64 / (1024.0 * 1024.0) / elapsed_secs;
                        p.io_mb_s = (mb_s * 100.0).round() / 100.0;
                    }
                }
                next.insert(
                    p.pid,
                    (p.creation_time_100ns, p.kernel_user_time_100ns, p.page_faults, p.io_bytes),
                );
            }
        }
        self.prev = next;
        self.last_sample = Some(now);
    }
}

#[derive(Debug, Default)]
pub struct PerCoreTracker {
    prev: Vec<CorePerfRaw>,
    last_sample: Option<Instant>,
    pub core_pcts: Vec<f32>,
    pub core_dpc_pcts: Vec<f32>,
    pub core_isr_pcts: Vec<f32>,
    pub core_int_rates: Vec<f64>,
    pub dpc_pct: f32,
    pub isr_pct: f32,
    pub interrupts_per_s: f64,
}

impl PerCoreTracker {
    pub fn update(&mut self) {
        let now = Instant::now();
        let cur = query_per_core_perf();
        if cur.is_empty() {
            return;
        }
        let elapsed = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        if elapsed > 0.0 && self.prev.len() == cur.len() {
            let mut pcts = Vec::with_capacity(cur.len());
            let mut dpcs = Vec::with_capacity(cur.len());
            let mut isrs = Vec::with_capacity(cur.len());
            let mut ints = Vec::with_capacity(cur.len());
            let mut sum_dpc = 0i64;
            let mut sum_isr = 0i64;
            let mut sum_total = 0i64;
            let mut sum_int = 0u64;
            for (p, c) in self.prev.iter().zip(cur.iter()) {
                let d_idle = c.idle_time.saturating_sub(p.idle_time).max(0);
                let d_kern = c.kernel_time.saturating_sub(p.kernel_time).max(0);
                let d_user = c.user_time.saturating_sub(p.user_time).max(0);
                let d_dpc = c.dpc_time.saturating_sub(p.dpc_time).max(0);
                let d_isr = c.interrupt_time.saturating_sub(p.interrupt_time).max(0);
                let d_int = c.interrupt_count.wrapping_sub(p.interrupt_count) as u64;
                // KernelTime includes IdleTime on Windows.
                let total = d_kern.saturating_add(d_user);
                let busy = total.saturating_sub(d_idle).max(0);
                let pct = if total > 0 {
                    ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                let c_dpc = if total > 0 {
                    ((d_dpc as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                let c_isr = if total > 0 {
                    ((d_isr as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                pcts.push(pct);
                dpcs.push(c_dpc);
                isrs.push(c_isr);
                ints.push((d_int as f64 / elapsed).round());
                sum_dpc = sum_dpc.saturating_add(d_dpc);
                sum_isr = sum_isr.saturating_add(d_isr);
                sum_total = sum_total.saturating_add(total);
                sum_int = sum_int.saturating_add(d_int);
            }
            self.core_pcts = pcts;
            self.core_dpc_pcts = dpcs;
            self.core_isr_pcts = isrs;
            self.core_int_rates = ints;
            if sum_total > 0 {
                self.dpc_pct = ((sum_dpc as f64 / sum_total as f64) * 100.0).clamp(0.0, 100.0) as f32;
                self.isr_pct = ((sum_isr as f64 / sum_total as f64) * 100.0).clamp(0.0, 100.0) as f32;
            }
            self.interrupts_per_s = (sum_int as f64 / elapsed).round();
        } else if self.core_pcts.len() != cur.len() {
            self.core_pcts = vec![0.0; cur.len()];
            self.core_dpc_pcts = vec![0.0; cur.len()];
            self.core_isr_pcts = vec![0.0; cur.len()];
            self.core_int_rates = vec![0.0; cur.len()];
        }
        self.prev = cur;
        self.last_sample = Some(now);
    }
}

#[derive(Debug, Default)]
pub struct ProBalanceState {
    high_counts: HashMap<u32, (u64, u32)>, // pid -> (creation_time, consecutive_high_samples)
    restrained: HashMap<u32, RestrainedEntry>,
    boosted_fg: Option<BoostedFg>,
    pub mode: Option<SchedulerMode>,
    pub events: VecDeque<ProBalanceEvent>,
    pub events_gen: u64,
    history_enabled: bool,
    max_events: usize,
}

impl ProBalanceState {
    pub fn configure_history(&mut self, enabled: bool, max_items: usize) {
        self.history_enabled = enabled;
        self.max_events = max_items.clamp(10, MAX_PB_EVENTS);
        if !enabled {
            self.events.clear();
        } else {
            while self.events.len() > self.max_events {
                self.events.pop_back();
            }
        }
    }

    pub fn push_event(&mut self, ev: ProBalanceEvent) {
        let cap = if self.max_events == 0 { MAX_PB_EVENTS } else { self.max_events };
        if self.max_events != 0 && !self.history_enabled {
            return;
        }
        self.events.push_front(ev);
        while self.events.len() > cap {
            self.events.pop_back();
        }
        self.events_gen = self.events_gen.wrapping_add(1);
    }

    pub fn restrained_list(&self) -> Vec<RestrainedInfo> {
        let now = Instant::now();
        let mut out: Vec<RestrainedInfo> = self
            .restrained
            .iter()
            .map(|(&pid, r)| RestrainedInfo {
                pid,
                process_name: r.process_name.clone(),
                original_priority: r.original_priority,
                applied_priority: r.applied_priority,
                peak_cpu_pct: r.peak_cpu_pct,
                restrained_secs: now.duration_since(r.restrained_at).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| b.peak_cpu_pct.total_cmp(&a.peak_cpu_pct));
        out
    }

    pub fn tick(
        &mut self,
        cfg: &Config,
        procs: &[ProcessEntry],
        fg_pid: Option<u32>,
        mode: SchedulerMode,
    ) -> usize {
        let pb = &cfg.probalance;
        if self.mode != Some(mode) {
            if let Some(prev) = self.mode {
                self.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "mode".into(),
                    pid: 0,
                    process_name: "scheduler".into(),
                    cpu_pct: 0.0,
                    detail: format!("{} -> {}", prev.label(), mode.label()),
                });
            }
            self.mode = Some(mode);
        }

        if !pb.enabled || mode == SchedulerMode::AfkFullCompute {
            if !self.restrained.is_empty() {
                let reason = if mode == SchedulerMode::AfkFullCompute {
                    "AFK full compute"
                } else {
                    "ProBalance stopped"
                };
                self.restore_all_with_reason(reason);
            }
            self.restore_boosted_fg();
            self.high_counts.clear();
            return 0;
        }

        let exclusions: HashSet<String> = pb
            .exclusions
            .iter()
            .map(|s| normalize_proc_name(s))
            .collect();
        let now = Instant::now();
        let live: HashMap<u32, &ProcessEntry> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut actions = 0usize;

        // Smoothness boost for the currently focused app (restored cleanly on Alt-Tab / AFK).
        if pb.boost_foreground {
            let cur_fg = fg_pid.and_then(|pid| live.get(&pid).copied());
            let same_fg = match (&self.boosted_fg, cur_fg) {
                (Some(b), Some(p)) => b.pid == p.pid && b.creation_time_100ns == p.creation_time_100ns,
                _ => false,
            };
            if !same_fg {
                self.restore_boosted_fg();
                if let Some(p) = cur_fg
                    && p.pid > 4
                    && p.pid != std::process::id()
                    && p.normalized_name != "explorer"
                    && !exclusions.contains(&p.normalized_name)
                {
                    let orig = get_process_priority(p.pid).unwrap_or(PriorityClass::Normal);
                    if orig == PriorityClass::Normal
                        && set_process_priority(p.pid, PriorityClass::AboveNormal).is_ok()
                    {
                        self.boosted_fg = Some(BoostedFg {
                            pid: p.pid,
                            creation_time_100ns: p.creation_time_100ns,
                            original_priority: orig,
                        });
                    }
                }
            }
        } else {
            self.restore_boosted_fg();
        }

        // Prune exited processes or recycled PIDs.
        self.high_counts.retain(|pid, (ct, _)| {
            live.get(pid)
                .map(|p| p.creation_time_100ns == *ct)
                .unwrap_or(false)
        });
        let exited: Vec<u32> = self
            .restrained
            .iter()
            .filter(|(pid, r)| {
                live.get(pid)
                    .map(|p| p.creation_time_100ns != r.creation_time_100ns)
                    .unwrap_or(true)
            })
            .map(|(&pid, _)| pid)
            .collect();
        for pid in exited {
            self.restrained.remove(&pid);
        }

        // Check restores first.
        let restore_delay = Duration::from_secs(pb.restore_delay_secs);
        let mut to_restore = Vec::new();
        for (&pid, r) in &mut self.restrained {
            let Some(p) = live.get(&pid) else { continue };
            if p.cpu_pct > r.peak_cpu_pct {
                r.peak_cpu_pct = p.cpu_pct;
            }
            let is_fg = pb.exclude_foreground && fg_pid == Some(pid);
            if p.cpu_pct >= pb.restore_below_pct {
                r.last_high_at = now;
            }
            if is_fg || now.duration_since(r.last_high_at) >= restore_delay {
                to_restore.push((pid, p.cpu_pct, if is_fg { "foreground" } else { "idle" }));
            }
        }
        for (pid, cpu_pct, reason) in to_restore {
            if let Some(r) = self.restrained.remove(&pid) {
                if verify_pid_identity(pid, r.creation_time_100ns) {
                    let _ = set_process_priority(pid, r.original_priority);
                    if r.lowered_io {
                        let _ = set_process_io_priority(
                            pid,
                            r.original_io.unwrap_or(IoPriority::Normal),
                        );
                    }
                    if r.lowered_page {
                        let _ = set_process_page_priority(pid, r.original_page.unwrap_or(5));
                    }
                    if r.disabled_boost {
                        let _ = set_process_priority_boost_disabled(
                            pid,
                            r.original_boost_disabled.unwrap_or(false),
                        );
                    }
                    if r.enabled_eco {
                        let _ = set_process_eco_mode(pid, false);
                    }
                }
                self.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "restore".into(),
                    pid,
                    process_name: r.process_name,
                    cpu_pct,
                    detail: format!("Restored {:?} ({reason})", r.original_priority),
                });
                actions += 1;
            }
        }

        // Pressure gate: avoid placebo restraint churn when the CPU is mostly idle.
        let total_cpu = total_cpu_pct(procs);
        if mode != SchedulerMode::Gaming && total_cpu < pb.min_total_cpu_pct {
            self.high_counts.clear();
            return actions;
        }

        // Tighter threshold in Gaming mode for maximum frame-time smoothness.
        let effective_threshold = if mode == SchedulerMode::Gaming {
            (pb.cpu_threshold_pct * 0.65).max(5.0)
        } else {
            pb.cpu_threshold_pct
        };
        let target_prio = if mode == SchedulerMode::Gaming {
            PriorityClass::Idle
        } else {
            pb.restraint_priority
        };

        // Detect hogs to restrain.
        let self_pid = std::process::id();
        for p in procs {
            if p.pid <= 4 || p.pid == self_pid || p.creation_time_100ns == 0 {
                continue;
            }
            if self.restrained.contains_key(&p.pid) {
                continue;
            }
            if exclusions.contains(&p.normalized_name) {
                continue;
            }
            if pb.exclude_foreground && fg_pid == Some(p.pid) {
                self.high_counts.remove(&p.pid);
                continue;
            }
            if p.cpu_pct >= effective_threshold {
                let entry = self
                    .high_counts
                    .entry(p.pid)
                    .or_insert((p.creation_time_100ns, 0));
                if entry.0 != p.creation_time_100ns {
                    *entry = (p.creation_time_100ns, 1);
                } else {
                    entry.1 += 1;
                }
                if entry.1 >= pb.consecutive_samples.max(1) {
                    let orig = get_process_priority(p.pid).unwrap_or(PriorityClass::Normal);
                    if orig != target_prio
                        && orig != PriorityClass::Idle
                        && set_process_priority(p.pid, target_prio).is_ok()
                    {
                        let orig_io = if pb.lower_io_priority {
                            get_process_io_priority(p.pid)
                        } else {
                            None
                        };
                        let lowered_io = pb.lower_io_priority
                            && set_process_io_priority(p.pid, IoPriority::Low).is_ok();
                        let orig_page = if pb.lower_page_priority {
                            get_process_page_priority(p.pid)
                        } else {
                            None
                        };
                        let lowered_page = pb.lower_page_priority
                            && set_process_page_priority(p.pid, 2).is_ok();
                        let orig_boost_disabled = if pb.disable_boost_on_restraint {
                            get_process_priority_boost_disabled(p.pid)
                        } else {
                            None
                        };
                        let disabled_boost = pb.disable_boost_on_restraint
                            && set_process_priority_boost_disabled(p.pid, true).is_ok();
                        let enabled_eco = pb.eco_on_restraint
                            && set_process_eco_mode(p.pid, true).is_ok();
                        self.restrained.insert(
                            p.pid,
                            RestrainedEntry {
                                creation_time_100ns: p.creation_time_100ns,
                                process_name: p.name.clone(),
                                original_priority: orig,
                                applied_priority: target_prio,
                                lowered_io,
                                original_io: orig_io,
                                lowered_page,
                                original_page: orig_page,
                                disabled_boost,
                                original_boost_disabled: orig_boost_disabled,
                                enabled_eco,
                                peak_cpu_pct: p.cpu_pct,
                                restrained_at: now,
                                last_high_at: now,
                            },
                        );
                        self.push_event(ProBalanceEvent {
                            timestamp: Utc::now(),
                            kind: "restrain".into(),
                            pid: p.pid,
                            process_name: p.name.clone(),
                            cpu_pct: p.cpu_pct,
                            detail: format!(
                                "{orig:?} -> {:?}{} ({:.1}% CPU)",
                                target_prio,
                                if lowered_io { " + IO Low" } else { "" },
                                p.cpu_pct
                            ),
                        });
                        actions += 1;
                    }
                    self.high_counts.remove(&p.pid);
                }
            } else {
                self.high_counts.remove(&p.pid);
            }
        }
        actions
    }

    fn restore_boosted_fg(&mut self) {
        if let Some(b) = self.boosted_fg.take()
            && verify_pid_identity(b.pid, b.creation_time_100ns)
        {
            let _ = set_process_priority(b.pid, b.original_priority);
        }
    }

    pub fn restore_all(&mut self) {
        self.restore_all_with_reason("ProBalance stopped");
        self.restore_boosted_fg();
    }

    fn restore_all_with_reason(&mut self, reason: &str) {
        let entries: Vec<(u32, RestrainedEntry)> = self.restrained.drain().collect();
        for (pid, r) in entries {
            if verify_pid_identity(pid, r.creation_time_100ns) {
                let _ = set_process_priority(pid, r.original_priority);
                if r.lowered_io {
                    let _ = set_process_io_priority(
                        pid,
                        r.original_io.unwrap_or(IoPriority::Normal),
                    );
                }
                if r.lowered_page {
                    let _ = set_process_page_priority(pid, r.original_page.unwrap_or(5));
                }
                if r.disabled_boost {
                    let _ = set_process_priority_boost_disabled(
                        pid,
                        r.original_boost_disabled.unwrap_or(false),
                    );
                }
                if r.enabled_eco {
                    let _ = set_process_eco_mode(pid, false);
                }
            }
            self.push_event(ProBalanceEvent {
                timestamp: Utc::now(),
                kind: "restore".into(),
                pid,
                process_name: r.process_name,
                cpu_pct: 0.0,
                detail: format!("Restored {:?} ({reason})", r.original_priority),
            });
        }
    }
}

pub fn events_log_path() -> PathBuf {
    app_data_dir().join("events.json")
}

pub fn load_events() -> Vec<ProBalanceEvent> {
    let p = events_log_path();
    if !p.exists() {
        return Vec::new();
    }
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_events(events: &VecDeque<ProBalanceEvent>) {
    let p = events_log_path();
    if let Ok(json) = serde_json::to_string(events) {
        let _ = crate::config::atomic_write_file(&p, json.as_bytes());
    }
}

#[derive(Debug, Default)]
pub struct SmartTrimState {
    last_run: Option<Instant>,
    prev_ws: HashMap<u32, f64>,
    pub total_trimmed_mb: f64,
    pub total_trims: u64,
}

impl SmartTrimState {
    pub fn run_now(
        &mut self,
        cfg: &Config,
        procs: &[ProcessEntry],
        fg_pid: Option<u32>,
        events: &mut ProBalanceState,
    ) -> (u32, f64) {
        let st = &cfg.smart_trim;
        let exclusions: HashSet<String> = st
            .exclusions
            .iter()
            .map(|s| normalize_proc_name(s))
            .collect();
        let games: HashSet<String> = cfg
            .game_mode
            .process_list
            .iter()
            .map(|s| normalize_proc_name(s))
            .collect();
        let pinned: HashSet<String> = cfg
            .rules
            .iter()
            .filter(|r| r.enabled && r.pinned.unwrap_or(false))
            .map(|r| r.normalized_process_name())
            .collect();

        let self_pid = std::process::id();
        let mut count = 0u32;
        let mut reclaimed = 0.0f64;

        // Trim biggest idle candidates first, capped at max_per_pass.
        let mut candidates: Vec<&ProcessEntry> = procs
            .iter()
            .filter(|p| p.pid > 4 && p.pid != self_pid)
            .filter(|p| !exclusions.contains(&p.normalized_name))
            .filter(|p| !games.contains(&p.normalized_name))
            .filter(|p| !pinned.contains(&p.normalized_name))
            .filter(|p| !(st.exclude_foreground && fg_pid == Some(p.pid)))
            .filter(|p| p.working_set_mb >= st.min_working_set_mb)
            .filter(|p| p.cpu_pct <= st.max_cpu_pct)
            // Skip actively growing working sets.
            .filter(|p| {
                self.prev_ws
                    .get(&p.pid)
                    .map(|&prev| p.working_set_mb <= prev + 16.0)
                    .unwrap_or(true)
            })
            .collect();
        candidates.sort_by(|a, b| b.working_set_mb.total_cmp(&a.working_set_mb));
        candidates.truncate(st.max_per_pass.max(1));

        for p in candidates {
            if let Ok(mb) = trim_working_set(p.pid)
                && mb >= st.min_reclaim_mb
            {
                count += 1;
                reclaimed += mb;
                events.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "trim".into(),
                    pid: p.pid,
                    process_name: p.name.clone(),
                    cpu_pct: p.cpu_pct,
                    detail: format!("Trimmed {mb:.1} MB (was {:.0} MB WS)", p.working_set_mb),
                });
            }
        }
        self.prev_ws = procs.iter().map(|p| (p.pid, p.working_set_mb)).collect();
        self.last_run = Some(Instant::now());
        self.total_trims += count as u64;
        self.total_trimmed_mb = ((self.total_trimmed_mb + reclaimed) * 10.0).round() / 10.0;
        (count, (reclaimed * 10.0).round() / 10.0)
    }

    pub fn tick(
        &mut self,
        cfg: &Config,
        procs: &[ProcessEntry],
        fg_pid: Option<u32>,
        events: &mut ProBalanceState,
    ) {
        if !cfg.smart_trim.enabled {
            return;
        }
        // Pressure gate: only auto-trim when physical RAM load reaches min_ram_load_pct.
        if memory_status().load_pct < cfg.smart_trim.min_ram_load_pct {
            self.prev_ws = procs.iter().map(|p| (p.pid, p.working_set_mb)).collect();
            return;
        }
        let interval = Duration::from_secs(cfg.smart_trim.interval_secs.max(15));
        let due = self
            .last_run
            .map(|t| t.elapsed() >= interval)
            .unwrap_or(true);
        if due {
            self.run_now(cfg, procs, fg_pid, events);
        }
    }
}

#[derive(Debug, Default)]
pub struct GameModeState {
    pub active: bool,
    pub active_game: Option<String>,
    prev_power_plan: Option<String>,
    fullscreen_streak: u32,
    isolated_game_pids: HashMap<u32, u64>,
    isolated_bg_pids: HashMap<u32, (u64, bool)>,
}

impl GameModeState {
    pub fn restore_isolation(&mut self) {
        for (pid, ct) in self.isolated_game_pids.drain() {
            if verify_pid_identity(pid, ct) {
                let _ = set_process_cpu_set_ids(pid, &[]);
            }
        }
        for (pid, (ct, did_eco)) in self.isolated_bg_pids.drain() {
            if verify_pid_identity(pid, ct) {
                let _ = set_process_cpu_set_ids(pid, &[]);
                if did_eco {
                    let _ = set_process_eco_mode(pid, false);
                }
            }
        }
    }

    pub fn tick(
        &mut self,
        cfg: &Config,
        procs: &[ProcessEntry],
        fg_pid: Option<u32>,
        session_state: SessionState,
        topology: &CpuTopology,
        events: &mut ProBalanceState,
    ) {
        let gm = &cfg.game_mode;
        // Prefer the FOREGROUND matching game first, then any listed running game.
        let detected = if gm.enabled && gm.auto_detect && !gm.process_list.is_empty() {
            let set: HashSet<String> = gm
                .process_list
                .iter()
                .map(|s| normalize_proc_name(s))
                .collect();
            fg_pid
                .and_then(|pid| procs.iter().find(|p| p.pid == pid && set.contains(&p.normalized_name)))
                .or_else(|| procs.iter().find(|p| set.contains(&p.normalized_name)))
        } else {
            None
        };

        // 2-tick fullscreen confirmation so transient popups / slides don't flap Gaming mode.
        if gm.enabled && gm.auto_detect_fullscreen && session_state == SessionState::Fullscreen {
            self.fullscreen_streak = self.fullscreen_streak.saturating_add(1);
        } else {
            self.fullscreen_streak = 0;
        }
        let fs_active = self.fullscreen_streak >= 2;
        let fs_proc = if fs_active {
            fg_pid.and_then(|pid| procs.iter().find(|p| p.pid == pid))
        } else {
            None
        };

        let target_game = detected.or(fs_proc);
        let want_active = gm.enabled && (gm.manual_active || target_game.is_some());

        if want_active && !self.active {
            self.active = true;
            self.active_game = target_game
                .map(|p| p.name.clone())
                .or_else(|| Some("manual".into()));
            if let Some(ref target_guid) = gm.power_plan_guid {
                self.prev_power_plan = get_active_plan_guid();
                let _ = set_active_plan(target_guid);
            }
            if gm.prevent_sleep {
                set_keep_awake(true, true);
            }
            if let Some(game) = target_game
                && gm.boost_game_priority
            {
                let _ = set_process_priority(game.pid, PriorityClass::AboveNormal);
            }
            events.push_event(ProBalanceEvent {
                timestamp: Utc::now(),
                kind: "game_mode".into(),
                pid: target_game.map(|p| p.pid).unwrap_or(0),
                process_name: self.active_game.clone().unwrap_or_default(),
                cpu_pct: target_game.map(|p| p.cpu_pct).unwrap_or(0.0),
                detail: if fs_active && detected.is_none() {
                    "Game Mode activated (fullscreen)".into()
                } else {
                    "Game Mode activated".into()
                },
            });
        } else if !want_active && self.active {
            self.active = false;
            let game_name = self.active_game.take().unwrap_or_default();
            self.restore_isolation();
            if let Some(prev) = self.prev_power_plan.take() {
                let _ = set_active_plan(&prev);
            }
            if !cfg.settings.keep_awake {
                set_keep_awake(false, false);
            }
            events.push_event(ProBalanceEvent {
                timestamp: Utc::now(),
                kind: "game_mode".into(),
                pid: 0,
                process_name: game_name,
                cpu_pct: 0.0,
                detail: "Game Mode deactivated (restored plan & CPU sets)".into(),
            });
        }

        // Hybrid Game Boost core isolation: game on P-cores, background hogs on E-cores.
        if self.active && gm.isolate_cores && topology.is_hybrid {
            let (p_ids, _, _) = topology.resolve_preset(CpuPreset::PCores);
            let (e_ids, _, _) = topology.resolve_preset(CpuPreset::ECores);
            if !p_ids.is_empty() && !e_ids.is_empty() {
                let self_pid = std::process::id();
                let game_pid = target_game.map(|g| g.pid);
                if let Some(game) = target_game
                    && self.isolated_game_pids.get(&game.pid) != Some(&game.creation_time_100ns)
                {
                    let _ = set_process_cpu_set_ids(game.pid, &p_ids);
                    self.isolated_game_pids.insert(game.pid, game.creation_time_100ns);
                }
                let exclusions: HashSet<String> = cfg
                    .probalance
                    .exclusions
                    .iter()
                    .map(|s| normalize_proc_name(s))
                    .collect();
                let cpu_gate = if gm.boost_mode == GameBoostMode::Isolation {
                    1.0
                } else {
                    4.0
                };
                for p in procs {
                    if p.pid <= 4 || p.pid == self_pid || Some(p.pid) == game_pid {
                        continue;
                    }
                    if exclusions.contains(&p.normalized_name) {
                        continue;
                    }
                    if p.cpu_pct < cpu_gate {
                        continue;
                    }
                    if self.isolated_bg_pids.get(&p.pid).map(|x| x.0) != Some(p.creation_time_100ns)
                        && set_process_cpu_set_ids(p.pid, &e_ids).is_ok()
                    {
                        let did_eco = gm.boost_mode == GameBoostMode::Isolation
                            && set_process_eco_mode(p.pid, true).is_ok();
                        self.isolated_bg_pids
                            .insert(p.pid, (p.creation_time_100ns, did_eco));
                    }
                }
            }
        } else if !self.isolated_game_pids.is_empty() || !self.isolated_bg_pids.is_empty() {
            self.restore_isolation();
        }
    }
}

#[derive(Debug, Default)]
pub struct IdleSaverState {
    pub active: bool,
    prev_power_plan: Option<String>,
}

impl IdleSaverState {
    pub fn tick(&mut self, cfg: &Config, game_mode_active: bool, events: &mut ProBalanceState) {
        let is = &cfg.idle_saver;
        if !is.enabled || game_mode_active {
            if self.active
                && let Some(prev) = self.prev_power_plan.take()
            {
                let _ = set_active_plan(&prev);
                self.active = false;
            }
            return;
        }
        let Some(ref saver_guid) = is.power_plan_guid else {
            return;
        };
        let idle_secs = idle_duration_secs();
        if !self.active && idle_secs >= is.idle_timeout_secs.max(30) {
            self.prev_power_plan = get_active_plan_guid();
            if set_active_plan(saver_guid).is_ok() {
                self.active = true;
                events.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "idle_saver".into(),
                    pid: 0,
                    process_name: "system".into(),
                    cpu_pct: 0.0,
                    detail: format!("Switched to idle plan after {idle_secs}s idle"),
                });
            }
        } else if self.active && idle_secs < 10 {
            if let Some(prev) = self.prev_power_plan.take() {
                let _ = set_active_plan(&prev);
            }
            self.active = false;
            events.push_event(ProBalanceEvent {
                timestamp: Utc::now(),
                kind: "idle_saver".into(),
                pid: 0,
                process_name: "system".into(),
                cpu_pct: 0.0,
                detail: "Restored power plan on user activity".into(),
            });
        }
    }
}

#[derive(Debug, Default)]
pub struct WatchdogState {
    last_restart: HashMap<String, Instant>,
}

impl WatchdogState {
    pub fn tick(&mut self, cfg: &Config, procs: &[ProcessEntry], events: &mut ProBalanceState) {
        let running: HashSet<&str> = procs.iter().map(|p| p.normalized_name.as_str()).collect();
        let cooldown = Duration::from_secs(15);

        for rule in &cfg.rules {
            if !rule.enabled || !rule.watchdog.unwrap_or(false) {
                continue;
            }
            let Some(ref exe) = rule.executable_path else {
                continue;
            };
            let norm = rule.normalized_process_name();
            if running.contains(norm.as_str()) {
                continue;
            }
            if let Some(last) = self.last_restart.get(&norm)
                && last.elapsed() < cooldown
            {
                continue;
            }
            let mut cmd = Command::new(exe);
            if let Some(ref args) = rule.watchdog_args {
                for a in args.split_whitespace() {
                    cmd.arg(a);
                }
            }
            match cmd.spawn() {
                Ok(child) => {
                    self.last_restart.insert(norm.clone(), Instant::now());
                    events.push_event(ProBalanceEvent {
                        timestamp: Utc::now(),
                        kind: "watchdog".into(),
                        pid: child.id(),
                        process_name: norm,
                        cpu_pct: 0.0,
                        detail: format!("Restarted via watchdog ({exe})"),
                    });
                }
                Err(e) => {
                    self.last_restart.insert(norm.clone(), Instant::now());
                    events.push_event(ProBalanceEvent {
                        timestamp: Utc::now(),
                        kind: "watchdog".into(),
                        pid: 0,
                        process_name: norm,
                        cpu_pct: 0.0,
                        detail: format!("Watchdog failed: {e}"),
                    });
                }
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct PowerTriggerState {
    prev_plan: Option<String>,
    active_rule_proc: Option<String>,
}

impl PowerTriggerState {
    pub fn tick(
        &mut self,
        cfg: &Config,
        procs: &[ProcessEntry],
        game_mode_active: bool,
        events: &mut ProBalanceState,
    ) {
        if game_mode_active {
            return;
        }
        let running: HashSet<&str> = procs.iter().map(|p| p.normalized_name.as_str()).collect();
        let matched = cfg.rules.iter().find(|r| {
            r.enabled
                && r.power_plan_guid.is_some()
                && running.contains(r.normalized_process_name().as_str())
        });

        match (matched, &self.active_rule_proc) {
            (Some(rule), current) if current.as_deref() != Some(&rule.normalized_process_name()) => {
                if self.prev_plan.is_none() {
                    self.prev_plan = get_active_plan_guid();
                }
                if let Some(ref guid) = rule.power_plan_guid
                    && set_active_plan(guid).is_ok()
                {
                    let norm = rule.normalized_process_name();
                    self.active_rule_proc = Some(norm.clone());
                    events.push_event(ProBalanceEvent {
                        timestamp: Utc::now(),
                        kind: "power_plan".into(),
                        pid: 0,
                        process_name: norm,
                        cpu_pct: 0.0,
                        detail: format!("Triggered power plan {guid}"),
                    });
                }
            }
            (None, Some(old_proc)) => {
                let name = old_proc.clone();
                if let Some(prev) = self.prev_plan.take() {
                    let _ = set_active_plan(&prev);
                }
                self.active_rule_proc = None;
                events.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "power_plan".into(),
                    pid: 0,
                    process_name: name,
                    cpu_pct: 0.0,
                    detail: "Restored previous power plan".into(),
                });
            }
            _ => {}
        }
    }
}

pub fn run_instance_balancer(
    cfg: &Config,
    procs: &[ProcessEntry],
    topology: &CpuTopology,
    balanced_pids: &mut HashSet<(u32, u64)>,
    events: &mut ProBalanceState,
) {
    // Group by physical core (P-cores first) so instances never share SMT sibling threads.
    let phys_cores = topology.physical_core_groups();
    if phys_cores.is_empty() {
        return;
    }
    for rule in &cfg.rules {
        if !rule.enabled || !rule.instance_balancer.unwrap_or(false) {
            continue;
        }
        let norm = rule.normalized_process_name();
        let mut instances: Vec<&ProcessEntry> = procs
            .iter()
            .filter(|p| p.normalized_name == norm && p.pid > 4 && p.creation_time_100ns != 0)
            .collect();
        if instances.len() < 2 {
            continue;
        }
        instances.sort_by_key(|p| p.creation_time_100ns);
        let core_count = phys_cores.len();
        let cores_per = (core_count / instances.len()).max(1);
        for (idx, p) in instances.into_iter().enumerate() {
            let key = (p.pid, p.creation_time_100ns);
            if balanced_pids.contains(&key) {
                continue;
            }
            let start = (idx * cores_per) % core_count;
            let mut mask = 0u64;
            for offset in 0..cores_per {
                let core = &phys_cores[(start + offset) % core_count];
                for &logical in core {
                    if logical < 64 {
                        mask |= 1u64 << logical;
                    }
                }
            }
            if mask > 0 && set_process_affinity(p.pid, mask).is_ok() {
                balanced_pids.insert(key);
                events.push_event(ProBalanceEvent {
                    timestamp: Utc::now(),
                    kind: "balance".into(),
                    pid: p.pid,
                    process_name: p.name.clone(),
                    cpu_pct: p.cpu_pct,
                    detail: format!(
                        "Instance #{} assigned {} physical core(s) (0x{mask:x})",
                        idx + 1,
                        cores_per
                    ),
                });
            }
        }
    }
}

pub struct RuntimeEngine {
    pub cpu: CpuTracker,
    pub cache: PidCache,
    pub probalance: ProBalanceState,
    pub smart_trim: SmartTrimState,
    pub game_mode: GameModeState,
    pub idle_saver: IdleSaverState,
    pub watchdog: WatchdogState,
    pub power_trigger: PowerTriggerState,
    pub telemetry: TelemetryLogger,
    pub topology: CpuTopology,
    pub core_perf: PerCoreTracker,
    gpu_cache: std::sync::Arc<std::sync::Mutex<HashMap<u32, GpuProcStats>>>,
    gpu_wake: std::sync::mpsc::SyncSender<()>,
    pub last_session_state: SessionState,
    pub etw: Option<crate::etw::EtwProcessMonitor>,
    pub leak_since: HashMap<(u32, u64), Instant>,
    pub leak_alerted: HashSet<(u32, u64)>,
    pub group_extended: HashMap<(u32, u64), Instant>,
    pub group_cap_throttled: HashMap<(u32, u64), (PriorityClass, u64)>, // (orig_prio, norm_hash/group) -> saved original priority
    pub group_cap_names: HashMap<(u32, u64), String>,
    balanced_pids: HashSet<(u32, u64)>,
    last_keep_awake: bool,
    last_standby_purge: Option<Instant>,
    events_dirty_count: usize,
}

impl Default for RuntimeEngine {
    fn default() -> Self {
        let mut pb = ProBalanceState::default();
        for ev in load_events().into_iter().rev() {
            pb.push_event(ev);
        }
        let gpu_cache = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (gpu_wake, gpu_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let cache_bg = gpu_cache.clone();
        std::thread::spawn(move || {
            let mut mon = GpuMonitor::new();
            // Do initial background sample without blocking UI startup.
            let initial = mon.sample();
            if let Ok(mut guard) = cache_bg.lock() {
                *guard = initial;
            }
            while gpu_rx.recv().is_ok() {
                let sample = mon.sample();
                if let Ok(mut guard) = cache_bg.lock() {
                    *guard = sample;
                }
            }
        });
        Self {
            cpu: CpuTracker::default(),
            cache: PidCache::default(),
            probalance: pb,
            smart_trim: SmartTrimState::default(),
            game_mode: GameModeState::default(),
            idle_saver: IdleSaverState::default(),
            watchdog: WatchdogState::default(),
            power_trigger: PowerTriggerState::default(),
            telemetry: TelemetryLogger::default(),
            topology: CpuTopology::detect(),
            core_perf: PerCoreTracker::default(),
            gpu_cache,
            gpu_wake,
            last_session_state: SessionState::Active,
            etw: None,
            leak_since: HashMap::new(),
            leak_alerted: HashSet::new(),
            group_extended: HashMap::new(),
            group_cap_throttled: HashMap::new(),
            group_cap_names: HashMap::new(),
            balanced_pids: HashSet::new(),
            last_keep_awake: false,
            last_standby_purge: None,
            events_dirty_count: 0,
        }
    }
}

impl RuntimeEngine {
    fn enrich_gpu(&mut self, procs: &mut [ProcessEntry]) {
        // Trigger a non-blocking PDH sample on the background thread (coalesced to 1 in flight).
        let _ = self.gpu_wake.try_send(());
        if let Ok(gmap) = self.gpu_cache.try_lock() {
            for p in procs.iter_mut() {
                if let Some(g) = gmap.get(&p.pid) {
                    p.gpu_pct = g.gpu_pct;
                    p.gpu_vram_mb = g.dedicated_mb;
                    p.gpu_shared_mb = g.shared_mb;
                }
            }
        }
    }

    pub fn snapshot_with_cpu(&mut self) -> Vec<ProcessEntry> {
        let mut procs = list_processes(true);
        self.cpu.update(&mut procs);
        self.core_perf.update();
        self.enrich_gpu(&mut procs);
        procs
    }

    pub fn tray_tooltip(&self) -> String {
        let mode = self
            .probalance
            .mode
            .map(|m| m.label())
            .unwrap_or("IDLE");
        let restrained = self.probalance.restrained_list().len();
        if let Some(ref game) = self.game_mode.active_game {
            format!("ThreadLodge | {mode} | GAME: {game}")
        } else {
            format!("ThreadLodge | {mode} | {restrained} restrained")
        }
    }

    pub fn tick(&mut self, cfg: &Config) -> (Vec<ProcessEntry>, usize, usize) {
        let mut procs = list_processes(true);
        self.cpu.update(&mut procs);
        self.core_perf.update();
        self.enrich_gpu(&mut procs);
        let fg = foreground_pid();
        let fg_name = fg.and_then(|pid| {
            procs
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| p.normalized_name.as_str())
        });
        let session_state = detect_session_state(fg_name);
        self.last_session_state = session_state;

        // Per-rule keep-awake check (if any running process matches an enabled keep_awake rule).
        let rule_keep_awake = cfg.rules.iter().any(|r| {
            r.enabled
                && r.keep_awake.unwrap_or(false)
                && procs.iter().any(|p| p.normalized_name == r.normalized_process_name())
        });
        let want_awake = cfg.settings.keep_awake
            || rule_keep_awake
            || (self.game_mode.active && cfg.game_mode.prevent_sleep);
        if want_awake != self.last_keep_awake {
            set_keep_awake(want_awake, want_awake);
            self.last_keep_awake = want_awake;
        }

        let report = apply_pass_with_procs(cfg, &procs, false, Some(&mut self.cache));
        let before_events = self.probalance.events_gen;

        self.probalance.configure_history(
            cfg.settings.enable_event_history,
            cfg.settings.max_event_history,
        );
        self.game_mode
            .tick(cfg, &procs, fg, session_state, &self.topology, &mut self.probalance);
        let idle_secs = idle_duration_secs();
        let mode = compute_scheduler_mode(
            cfg.probalance.afk_full_compute,
            cfg.probalance.afk_threshold_secs,
            idle_secs,
            session_state == SessionState::Locked,
            self.game_mode.active,
        );
        self.probalance.tick(cfg, &procs, fg, mode);
        self.smart_trim.tick(cfg, &procs, fg, &mut self.probalance);
        // Optional ISLC-style auto standby purge (default OFF, requires Admin).
        if cfg.smart_trim.auto_purge_standby && is_elevated() {
            let cooldown_ok = self
                .last_standby_purge
                .map(|t| t.elapsed() >= Duration::from_secs(30))
                .unwrap_or(true);
            if cooldown_ok {
                if let Some(sb) = standby_memory_info()
                    && (sb.free_mb + sb.zero_mb) < cfg.smart_trim.standby_purge_min_avail_mb as f64
                    && sb.standby_mb >= cfg.smart_trim.standby_purge_min_standby_mb as f64
                {
                    if let Ok(freed) = run_memory_clean(MemoryCleanAction::StandbyList) {
                        self.last_standby_purge = Some(Instant::now());
                        self.probalance.push_event(ProBalanceEvent {
                            timestamp: Utc::now(),
                            kind: "trim".into(),
                            pid: 0,
                            process_name: "standby_list".into(),
                            cpu_pct: 0.0,
                            detail: format!("Auto-purged standby list (+{freed:.1} MB avail)"),
                        });
                    }
                }
            }
        }
        self.power_trigger
            .tick(cfg, &procs, self.game_mode.active, &mut self.probalance);
        self.idle_saver
            .tick(cfg, self.game_mode.active, &mut self.probalance);
        self.watchdog.tick(cfg, &procs, &mut self.probalance);

        // Hybrid ETW lifecycle toggle.
        if cfg.settings.etw_monitor_enabled && self.etw.is_none() {
            self.etw = Some(crate::etw::EtwProcessMonitor::start());
        } else if !cfg.settings.etw_monitor_enabled && self.etw.is_some() {
            if let Some(mut m) = self.etw.take() {
                m.stop();
            }
        }

        // Prune exited balanced PIDs and stale Job Object handles.
        let live: HashSet<(u32, u64)> = procs
            .iter()
            .map(|p| (p.pid, p.creation_time_100ns))
            .collect();
        self.balanced_pids.retain(|k| live.contains(k));
        self.leak_since.retain(|k, _| live.contains(k));
        self.leak_alerted.retain(|k| live.contains(k));
        self.group_extended.retain(|k, _| live.contains(k));
        self.group_cap_throttled.retain(|k, _| live.contains(k));
        self.group_cap_names.retain(|k, _| live.contains(k));
        prune_job_handles(&live);
        run_instance_balancer(
            cfg,
            &procs,
            &self.topology,
            &mut self.balanced_pids,
            &mut self.probalance,
        );

        // Tier 2: Group/Instance-cap rules, memory-leak watchdog & Processor Group Extender.
        self.run_group_caps_and_leaks(cfg, &procs);
        if crate::win::active_processor_group_count() > 1 {
            let now_ext = Instant::now();
            for r in cfg.rules.iter().filter(|r| r.enabled && r.group_extender.unwrap_or(false)) {
                let norm = r.normalized_process_name();
                for p in procs.iter().filter(|p| p.normalized_name == norm) {
                    let key = (p.pid, p.creation_time_100ns);
                    let due = self
                        .group_extended
                        .get(&key)
                        .map(|t| now_ext.duration_since(*t) >= Duration::from_secs(30))
                        .unwrap_or(true);
                    if due {
                        self.group_extended.insert(key, now_ext);
                        if let Ok(n) = crate::win::apply_group_extender(p.pid, p.creation_time_100ns)
                            && n > 0
                        {
                            self.probalance.push_event(ProBalanceEvent {
                                timestamp: Utc::now(),
                                kind: "balance".into(),
                                pid: p.pid,
                                process_name: p.name.clone(),
                                cpu_pct: p.cpu_pct,
                                detail: format!("Group Extender spread {n} threads across processor groups"),
                            });
                        }
                    }
                }
            }
        }

        self.telemetry.maybe_record(
            &cfg.telemetry,
            &procs,
            fg,
            self.probalance.restrained_list().len() as u32,
            self.game_mode.active,
        );

        let added = self.probalance.events_gen.saturating_sub(before_events);
        self.events_dirty_count += added as usize;
        if self.events_dirty_count > 0 {
            save_events(&self.probalance.events);
            self.events_dirty_count = 0;
        }

        (procs, report.applied_count, report.error_count)
    }

    fn run_group_caps_and_leaks(&mut self, cfg: &Config, procs: &[ProcessEntry]) {
        let now = Instant::now();
        let mut desired_throttled: HashSet<(u32, u64)> = HashSet::new();
        for rule in cfg.rules.iter().filter(|r| r.enabled) {
            let has_cap = rule.max_instances.is_some() || rule.group_mem_limit_mb.is_some();
            let has_leak = rule.leak_alert_mb.is_some();
            if !has_cap && !has_leak {
                continue;
            }
            let norm = rule.normalized_process_name();
            let mut group: Vec<&ProcessEntry> = procs
                .iter()
                .filter(|p| p.normalized_name == norm && p.pid > 4)
                .collect();
            if group.is_empty() {
                continue;
            }

            // Leak watchdog (per-process private MB held above threshold for duration).
            if let Some(limit_mb) = rule.leak_alert_mb.filter(|&v| v > 0) {
                let dur = Duration::from_secs(rule.leak_duration_secs.unwrap_or(60).max(10));
                for p in &group {
                    let key = (p.pid, p.creation_time_100ns);
                    if p.private_mb >= limit_mb as f64 {
                        let started = *self.leak_since.entry(key).or_insert(now);
                        if now.duration_since(started) >= dur && self.leak_alerted.insert(key) {
                            self.probalance.push_event(ProBalanceEvent {
                                timestamp: Utc::now(),
                                kind: "watchdog".into(),
                                pid: p.pid,
                                process_name: p.name.clone(),
                                cpu_pct: p.cpu_pct,
                                detail: format!(
                                    "Leak alert: {:.0} MB private >= {} MB for {}s",
                                    p.private_mb,
                                    limit_mb,
                                    dur.as_secs()
                                ),
                            });
                        }
                    } else {
                        self.leak_since.remove(&key);
                        self.leak_alerted.remove(&key);
                    }
                }
            }

            // Instance-count or group-memory cap.
            if has_cap {
                let total_mem_mb: f64 = group.iter().map(|p| p.private_mb).sum();
                let mem_over = rule
                    .group_mem_limit_mb
                    .filter(|&v| v > 0)
                    .map(|lim| total_mem_mb > lim as f64)
                    .unwrap_or(false);
                let max_n = rule.max_instances.filter(|&v| v > 0).map(|v| v as usize);
                if mem_over {
                    // Under memory cap, sort lightest-first so heaviest instances get throttled.
                    group.sort_by(|a, b| a.private_mb.total_cmp(&b.private_mb));
                } else {
                    // Under instance cap, keep oldest instances normal and throttle newest extras.
                    group.sort_by_key(|p| p.creation_time_100ns);
                }
                let overflow_start = if mem_over {
                    group.len().min(1)
                } else {
                    max_n.unwrap_or(group.len()).min(group.len())
                };
                if overflow_start < group.len() {
                    let ov_prio = rule.overflow_priority.unwrap_or(PriorityClass::Idle);
                    let ov_io = rule.overflow_io_priority.unwrap_or(IoPriority::VeryLow);
                    for p in &group[overflow_start..] {
                        let key = (p.pid, p.creation_time_100ns);
                        desired_throttled.insert(key);
                        if !self.group_cap_throttled.contains_key(&key) {
                            let orig = get_process_priority(p.pid).unwrap_or(PriorityClass::Normal);
                            self.group_cap_throttled.insert(key, (orig, 0));
                            self.group_cap_names.insert(key, norm.clone());
                            let _ = set_process_priority(p.pid, ov_prio);
                            let _ = set_process_io_priority(p.pid, ov_io);
                            if mem_over && p.cpu_pct < 5.0 {
                                let _ = trim_working_set(p.pid);
                            }
                            self.probalance.push_event(ProBalanceEvent {
                                timestamp: Utc::now(),
                                kind: "balance".into(),
                                pid: p.pid,
                                process_name: p.name.clone(),
                                cpu_pct: p.cpu_pct,
                                detail: if mem_over {
                                    format!(
                                        "Group cap ({:.0} MB): overflow -> {:?} / {:?} I/O",
                                        total_mem_mb, ov_prio, ov_io
                                    )
                                } else {
                                    format!(
                                        "Instance cap ({}/{}): overflow -> {:?} / {:?} I/O",
                                        group.len(),
                                        max_n.unwrap_or(0),
                                        ov_prio,
                                        ov_io
                                    )
                                },
                            });
                        }
                    }
                } else {
                    // Below both caps: restore previously throttled instances in this group.
                    let to_restore: Vec<((u32, u64), PriorityClass)> = self
                        .group_cap_names
                        .iter()
                        .filter(|(_, n)| *n == &norm)
                        .filter_map(|(k, _)| self.group_cap_throttled.get(k).map(|&(op, _)| (*k, op)))
                        .collect();
                    for (key, orig_prio) in to_restore {
                        if verify_pid_identity(key.0, key.1) {
                            let _ = set_process_priority(key.0, orig_prio);
                            let _ = set_process_io_priority(key.0, IoPriority::Normal);
                        }
                        self.group_cap_throttled.remove(&key);
                        self.group_cap_names.remove(&key);
                    }
                }
            }
        }

        // Reconcile actual vs desired throttled membership: restore any PID whose rule was removed,
        // disabled, exited, or moved out of overflow.
        let stale: Vec<((u32, u64), PriorityClass)> = self
            .group_cap_throttled
            .iter()
            .filter(|(k, _)| !desired_throttled.contains(*k))
            .map(|(k, &(op, _))| (*k, op))
            .collect();
        for (key, orig_prio) in stale {
            if verify_pid_identity(key.0, key.1) {
                let _ = set_process_priority(key.0, orig_prio);
                let _ = set_process_io_priority(key.0, IoPriority::Normal);
            }
            self.group_cap_throttled.remove(&key);
            self.group_cap_names.remove(&key);
        }
    }

    pub fn shutdown(&mut self, cfg: &mut Config) {
        if let Some(mut m) = self.etw.take() {
            m.stop();
        }
        if cfg.settings.reset_changes_on_exit {
            self.probalance.restore_all();
            self.game_mode.restore_isolation();
            for ((pid, ct), (orig_prio, _)) in self.group_cap_throttled.drain() {
                if verify_pid_identity(pid, ct) {
                    let _ = set_process_priority(pid, orig_prio);
                    let _ = set_process_io_priority(pid, IoPriority::Normal);
                }
            }
            self.group_cap_names.clear();
            if cfg.settings.anti_stutter_owned_guid.is_some() {
                if crate::power::restore_anti_stutter_plan(
                    cfg.settings.anti_stutter_owned_guid.as_deref(),
                    cfg.settings.anti_stutter_prev_guid.as_deref(),
                    false,
                )
                .is_ok()
                {
                    cfg.settings.anti_stutter_prev_guid = None;
                    let _ = crate::config::update_config(|disk| {
                        disk.settings.anti_stutter_prev_guid = None;
                        Ok(())
                    });
                }
            }
        }
        if self.last_keep_awake {
            set_keep_awake(false, false);
            self.last_keep_awake = false;
        }
        save_events(&self.probalance.events);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_tracker_computes_delta() {
        let mut tracker = CpuTracker {
            prev: HashMap::new(),
            last_sample: Some(Instant::now() - Duration::from_secs(1)),
            logical_cpus: 4,
        };
        let mut procs = vec![ProcessEntry {
            pid: 100,
            parent_pid: 1,
            name: "test.exe".into(),
            normalized_name: "test".into(),
            window_title: None,
            exe_path: None,
            threads: 4,
            handles: 50,
            working_set_mb: 10.0,
            private_mb: 10.0,
            creation_time_100ns: 12345,
            kernel_user_time_100ns: 10_000_000,
            page_faults: 200,
            io_bytes: 1024 * 1024,
            cpu_pct: 0.0,
            page_faults_per_s: 0.0,
            io_mb_s: 0.0,
            gpu_pct: 0.0,
            gpu_vram_mb: 0.0,
            gpu_shared_mb: 0.0,
        }];
        tracker.prev.insert(100, (12345, 0, 100, 0));
        tracker.update(&mut procs);
        assert!(procs[0].cpu_pct > 20.0 && procs[0].cpu_pct <= 26.0);
        assert!(procs[0].page_faults_per_s > 80.0);
        assert!(procs[0].io_mb_s > 0.8);
    }

    #[test]
    fn pid_zero_idle_process_excluded_from_cpu() {
        let mut tracker = CpuTracker {
            prev: HashMap::new(),
            last_sample: Some(Instant::now() - Duration::from_secs(1)),
            logical_cpus: 4,
        };
        let idle = ProcessEntry {
            pid: 0,
            parent_pid: 0,
            name: "[System Process]".into(),
            normalized_name: "[system process]".into(),
            window_title: None,
            exe_path: None,
            threads: 4,
            handles: 0,
            working_set_mb: 0.0,
            private_mb: 0.0,
            creation_time_100ns: 12345,
            kernel_user_time_100ns: 30_000_000,
            page_faults: 50,
            io_bytes: 0,
            cpu_pct: 88.0,
            page_faults_per_s: 12.0,
            io_mb_s: 1.0,
            gpu_pct: 0.0,
            gpu_vram_mb: 0.0,
            gpu_shared_mb: 0.0,
        };
        let mut work = idle.clone();
        work.pid = 42;
        work.name = "work.exe".into();
        work.normalized_name = "work".into();
        work.kernel_user_time_100ns = 4_000_000;
        work.cpu_pct = 0.0;
        let mut procs = vec![idle, work];
        tracker.prev.insert(0, (12345, 0, 0, 0));
        tracker.prev.insert(42, (12345, 0, 0, 0));
        tracker.update(&mut procs);
        assert_eq!(procs[0].cpu_pct, 0.0);
        assert_eq!(procs[0].page_faults_per_s, 0.0);
        assert_eq!(procs[0].io_mb_s, 0.0);
        assert!(procs[1].cpu_pct > 8.0 && procs[1].cpu_pct <= 12.0);
        // Even if a caller supplies a synthetic non-zero cpu_pct for PID 0, total_cpu_pct excludes it.
        procs[0].cpu_pct = 90.0;
        assert!((total_cpu_pct(&procs) - procs[1].cpu_pct).abs() < 1e-6);
    }

    #[test]
    fn probalance_events_are_bounded() {
        let mut pb = ProBalanceState::default();
        for i in 0..600u32 {
            pb.push_event(ProBalanceEvent {
                timestamp: Utc::now(),
                kind: "restrain".into(),
                pid: i,
                process_name: "x".into(),
                cpu_pct: 50.0,
                detail: "test".into(),
            });
        }
        assert_eq!(pb.events.len(), MAX_PB_EVENTS);
    }

    #[test]
    fn scheduler_mode_transitions() {
        assert_eq!(
            compute_scheduler_mode(true, 120, 5, false, false),
            SchedulerMode::Active
        );
        assert_eq!(
            compute_scheduler_mode(true, 120, 150, false, false),
            SchedulerMode::AfkFullCompute
        );
        assert_eq!(
            compute_scheduler_mode(false, 120, 999, false, false),
            SchedulerMode::Active
        );
        assert_eq!(
            compute_scheduler_mode(true, 120, 5, true, false),
            SchedulerMode::AfkFullCompute
        );
        assert_eq!(
            compute_scheduler_mode(true, 120, 300, false, true),
            SchedulerMode::Gaming
        );
    }
}
