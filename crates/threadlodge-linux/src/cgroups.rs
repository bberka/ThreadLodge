//! Optional Linux `cgroups v2` integration for stronger CPU/IO weights, CPU quota caps,
//! and `cpuset` pinning when a unified hierarchy is mounted and delegated to this user
//! (e.g. via `systemd --user` delegation or root). Always degrades gracefully to no-op.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use threadlodge_core::config::{IoPriority, PriorityClass};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const GROUP_NAME: &str = "threadlodge";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CgroupStatus {
    pub unified_v2: bool,
    pub writable: bool,
    pub controllers: Vec<String>,
    pub base_path: Option<String>,
    pub detail: String,
}

/// Parses `/proc/self/cgroup` for the unified v2 entry (`0::<relpath>`).
pub fn parse_cgroup_v2_rel_path(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Maps a portable `PriorityClass` to Linux cgroup v2 `cpu.weight` (`1..=10000`, default `100`).
pub fn priority_to_cpu_weight(prio: PriorityClass) -> u32 {
    match prio {
        PriorityClass::Idle => 10,
        PriorityClass::BelowNormal => 50,
        PriorityClass::Normal => 100,
        PriorityClass::AboveNormal => 250,
        PriorityClass::High => 500,
        PriorityClass::Realtime => 1000,
    }
}

/// Maps a portable `IoPriority` to Linux cgroup v2 `io.weight` (`1..=10000`, default `100`).
pub fn io_to_io_weight(io: IoPriority) -> u32 {
    match io {
        IoPriority::VeryLow => 10,
        IoPriority::Low => 50,
        IoPriority::Normal => 100,
        IoPriority::High => 500,
    }
}

/// Formats a CPU percentage cap (`1.0..=100.0` of total cores) as a cgroup v2 `cpu.max` line.
/// Uses a `100000` us (100 ms) period.
pub fn format_cpu_max(cap_pct: f64, logical_cpus: u32) -> Option<String> {
    if !cap_pct.is_finite() || cap_pct <= 0.0 || cap_pct >= 100.0 {
        return None;
    }
    let period_us: u64 = 100_000;
    let total_budget = period_us.saturating_mul(logical_cpus.max(1) as u64);
    let quota = ((total_budget as f64) * (cap_pct / 100.0)).round() as u64;
    let clamped = quota.max(1_000);
    Some(format!("{clamped} {period_us}"))
}

/// Formats a sorted, deduplicated CPU index list as a compact cgroup `cpuset.cpus` string.
pub fn format_cpuset_cpus(cpus: &[u32]) -> Option<String> {
    if cpus.is_empty() {
        return None;
    }
    let mut sorted = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];
    for &c in &sorted[1..] {
        if c == end + 1 {
            end = c;
        } else {
            if start == end {
                ranges.push(format!("{start}"));
            } else {
                ranges.push(format!("{start}-{end}"));
            }
            start = c;
            end = c;
        }
    }
    if start == end {
        ranges.push(format!("{start}"));
    } else {
        ranges.push(format!("{start}-{end}"));
    }
    Some(ranges.join(","))
}

fn sanitize_group_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "rule".into()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn candidate_base_dir() -> Option<PathBuf> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").is_file() {
        return None;
    }
    // Prefer the current delegated slice parent if we are inside a systemd user slice or similar.
    if let Ok(raw) = fs::read_to_string("/proc/self/cgroup")
        && let Some(rel) = parse_cgroup_v2_rel_path(&raw)
    {
        let trimmed = rel.trim_start_matches('/');
        if !trimmed.is_empty() {
            let cur = root.join(trimmed);
            if let Some(parent) = cur.parent()
                && parent.starts_with(root)
            {
                let cand = parent.join(GROUP_NAME);
                if cand.is_dir() || is_dir_writable(parent) {
                    return Some(cand);
                }
            }
        }
    }
    let fallback = root.join(GROUP_NAME);
    if fallback.is_dir() || is_dir_writable(root) {
        Some(fallback)
    } else {
        None
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".tl-probe-{}", std::process::id()));
    if fs::create_dir(&probe).is_ok() {
        let _ = fs::remove_dir(&probe);
        true
    } else {
        false
    }
}

pub fn detect_status() -> CgroupStatus {
    let ctrl_path = Path::new(CGROUP_ROOT).join("cgroup.controllers");
    let Ok(ctrl_raw) = fs::read_to_string(&ctrl_path) else {
        return CgroupStatus {
            unified_v2: false,
            writable: false,
            controllers: Vec::new(),
            base_path: None,
            detail: "cgroups v2 unified hierarchy not mounted".into(),
        };
    };
    let controllers: Vec<String> = ctrl_raw
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let Some(base) = candidate_base_dir() else {
        return CgroupStatus {
            unified_v2: true,
            writable: false,
            controllers,
            base_path: None,
            detail: "cgroups v2 detected (read-only — requires root or systemd Delegate=yes)".into(),
        };
    };
    let writable = base.is_dir() || base.parent().is_some_and(is_dir_writable);
    let detail = if writable {
        format!("cgroups v2 ready ({})", base.display())
    } else {
        format!("cgroups v2 found at {} (not writable)", base.display())
    };
    CgroupStatus {
        unified_v2: true,
        writable,
        controllers,
        base_path: Some(base.display().to_string()),
        detail,
    }
}

/// Applies optional cgroup v2 controls (`cpu.weight`, `io.weight`, `cpu.max`, `cpuset.cpus`)
/// to a single PID inside `<base>/<rule_segment>/`. Only called when the user enables cgroups v2.
pub fn apply_rule_cgroup(
    pid: u32,
    rule_name: &str,
    prio: Option<PriorityClass>,
    io: Option<IoPriority>,
    cpu_cap_pct: Option<f64>,
    cpus: Option<&[u32]>,
    logical_cpus: u32,
) -> Result<Vec<String>> {
    if prio.is_none() && io.is_none() && cpu_cap_pct.is_none() && cpus.is_none() {
        return Ok(Vec::new());
    }
    let Some(base) = candidate_base_dir() else {
        bail!("cgroups v2 not writable/delegated");
    };
    fs::create_dir_all(&base)?;

    // Enable available controllers on the parent subtree_control (best effort).
    let mut want = Vec::new();
    if prio.is_some() || cpu_cap_pct.is_some() {
        want.push("+cpu");
    }
    if io.is_some() {
        want.push("+io");
    }
    if cpus.is_some() {
        want.push("+cpuset");
    }
    if !want.is_empty() {
        let _ = fs::write(base.join("cgroup.subtree_control"), want.join(" "));
    }

    let grp = base.join(sanitize_group_segment(rule_name));
    fs::create_dir_all(&grp)?;

    let mut applied = Vec::new();
    if let Some(p) = prio {
        let w = priority_to_cpu_weight(p);
        if fs::write(grp.join("cpu.weight"), format!("{w}\n")).is_ok() {
            applied.push(format!("cg:cpu.weight={w}"));
        }
    }
    if let Some(i) = io {
        let w = io_to_io_weight(i);
        if fs::write(grp.join("io.weight"), format!("default {w}\n")).is_ok() {
            applied.push(format!("cg:io.weight={w}"));
        }
    }
    if let Some(cap) = cpu_cap_pct
        && let Some(line) = format_cpu_max(cap, logical_cpus)
        && fs::write(grp.join("cpu.max"), format!("{line}\n")).is_ok()
    {
        applied.push(format!("cg:cpu.max={cap:.0}%"));
    }
    if let Some(c) = cpus
        && let Some(list) = format_cpuset_cpus(c)
        && fs::write(grp.join("cpuset.cpus"), format!("{list}\n")).is_ok()
    {
        applied.push(format!("cg:cpuset={list}"));
    }

    if !applied.is_empty() {
        fs::write(grp.join("cgroup.procs"), format!("{pid}\n"))?;
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_path() {
        let raw = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/threadlodge.service\n";
        assert_eq!(
            parse_cgroup_v2_rel_path(raw).as_deref(),
            Some("/user.slice/user-1000.slice/user@1000.service/app.slice/threadlodge.service")
        );
        assert!(parse_cgroup_v2_rel_path("1:cpu:/legacy\n").is_none());
    }

    #[test]
    fn maps_weights_quota_and_cpuset() {
        assert_eq!(priority_to_cpu_weight(PriorityClass::Idle), 10);
        assert_eq!(priority_to_cpu_weight(PriorityClass::Normal), 100);
        assert_eq!(priority_to_cpu_weight(PriorityClass::High), 500);
        assert_eq!(io_to_io_weight(IoPriority::VeryLow), 10);
        assert_eq!(io_to_io_weight(IoPriority::High), 500);
        assert_eq!(format_cpu_max(50.0, 4).as_deref(), Some("200000 100000"));
        assert!(format_cpu_max(100.0, 4).is_none());
        assert_eq!(format_cpuset_cpus(&[0, 1, 2, 4, 6, 7, 7]).as_deref(), Some("0-2,4,6-7"));
        assert_eq!(sanitize_group_segment("Brave Browser/1!"), "brave_browser_1");
    }
}
