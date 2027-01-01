//! Linux `/proc` process, memory, and CPU snapshot reader (zero external tools).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub normalized_name: String,
    pub exe_path: Option<String>,
    pub threads: u32,
    pub working_set_mb: f64,
    pub private_mb: f64,
    /// Process start time in clock ticks since boot (uniquely identifies a process against PID reuse).
    pub start_ticks: u64,
    /// Cumulative user+kernel CPU time in clock ticks.
    pub cpu_ticks: u64,
    pub page_faults: u64,
    pub io_bytes: u64,
    pub nice: i32,
    pub cpu_pct: f64,
    pub page_faults_per_s: f64,
    pub io_mb_s: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemoryStatus {
    pub load_pct: u32,
    pub total_mb: u64,
    pub avail_mb: u64,
    pub used_mb: u64,
}

/// Parses `/proc/<pid>/stat` safely even when the process `comm` contains spaces or parentheses.
pub fn parse_proc_stat(raw: &str) -> Option<(u32, String, u32, u64, u64, u64, u32, i32)> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = raw[..open].trim().parse().ok()?;
    let name = raw[open + 1..close].to_string();
    let rest: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    // Fields after ')': 0=state, 1=ppid, 7=minflt, 9=majflt, 11=utime, 12=stime, 16=nice, 17=num_threads, 19=starttime
    if rest.len() < 20 {
        return None;
    }
    let ppid: u32 = rest[1].parse().unwrap_or(0);
    let minflt: u64 = rest[7].parse().unwrap_or(0);
    let majflt: u64 = rest[9].parse().unwrap_or(0);
    let utime: u64 = rest[11].parse().unwrap_or(0);
    let stime: u64 = rest[12].parse().unwrap_or(0);
    let nice: i32 = rest[16].parse().unwrap_or(0);
    let threads: u32 = rest[17].parse().unwrap_or(1);
    let start_ticks: u64 = rest[19].parse().unwrap_or(0);
    Some((
        pid,
        name,
        ppid,
        utime.saturating_add(stime),
        minflt.saturating_add(majflt),
        start_ticks,
        threads,
        nice,
    ))
}

pub fn parse_meminfo(raw: &str) -> MemoryStatus {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            total_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("MemAvailable:") {
            avail_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    let total_mb = total_kb / 1024;
    let avail_mb = avail_kb / 1024;
    let used_mb = total_mb.saturating_sub(avail_mb);
    let load_pct = if total_kb > 0 {
        ((total_kb.saturating_sub(avail_kb) as f64 / total_kb as f64) * 100.0).round() as u32
    } else {
        0
    };
    MemoryStatus {
        load_pct: load_pct.min(100),
        total_mb,
        avail_mb,
        used_mb,
    }
}

#[cfg(target_os = "linux")]
pub fn normalize_linux_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

pub fn memory_status() -> MemoryStatus {
    fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo(&s))
        .unwrap_or_default()
}

pub fn logical_cpu_count() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .max(1)
}

#[cfg(target_os = "linux")]
fn read_status_kb(raw: &str, key: &str) -> u64 {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(target_os = "linux")]
fn read_io_bytes(pid: u32) -> u64 {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/io")) else {
        return 0;
    };
    let mut total = 0u64;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("read_bytes:") {
            total = total.saturating_add(v.trim().parse::<u64>().unwrap_or(0));
        } else if let Some(v) = line.strip_prefix("write_bytes:") {
            total = total.saturating_add(v.trim().parse::<u64>().unwrap_or(0));
        }
    }
    total
}

#[cfg(target_os = "linux")]
fn clock_ticks_per_sec() -> f64 {
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if t > 0 { t as f64 } else { 100.0 }
}

#[cfg(not(target_os = "linux"))]
fn clock_ticks_per_sec() -> f64 {
    100.0
}

pub fn list_processes(include_exe: bool) -> Vec<ProcessEntry> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = include_exe;
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir("/proc") else {
            return out;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            let Some(pid_str) = fname.to_str() else { continue };
            if pid_str.parse::<u32>().is_err() {
                continue;
            }
            let base = ent.path();
            let Ok(stat_raw) = fs::read_to_string(base.join("stat")) else {
                continue;
            };
            let Some((pid, name, ppid, cpu_ticks, page_faults, start_ticks, threads, nice)) =
                parse_proc_stat(&stat_raw)
            else {
                continue;
            };
            let status_raw = fs::read_to_string(base.join("status")).unwrap_or_default();
            let rss_kb = read_status_kb(&status_raw, "VmRSS:");
            let anon_kb = read_status_kb(&status_raw, "RssAnon:");
            let exe_path = if include_exe {
                fs::read_link(base.join("exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            };
            let io_bytes = read_io_bytes(pid);
            let normalized_name = normalize_linux_name(&name);
            out.push(ProcessEntry {
                pid,
                parent_pid: ppid,
                name,
                normalized_name,
                exe_path,
                threads,
                working_set_mb: (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0,
                private_mb: (anon_kb.max(rss_kb) as f64 / 1024.0 * 10.0).round() / 10.0,
                start_ticks,
                cpu_ticks,
                page_faults,
                io_bytes,
                nice,
                cpu_pct: 0.0,
                page_faults_per_s: 0.0,
                io_mb_s: 0.0,
            });
        }
        out
    }
}

pub fn total_cpu_pct(procs: &[ProcessEntry]) -> f64 {
    procs
        .iter()
        .filter(|p| p.pid != 0)
        .map(|p| p.cpu_pct)
        .sum::<f64>()
        .clamp(0.0, 100.0)
}

#[derive(Debug, Default)]
pub struct CpuTracker {
    prev: HashMap<u32, (u64, u64, u64, u64)>,
    last_sample: Option<Instant>,
    logical_cpus: u32,
}

impl CpuTracker {
    pub fn update(&mut self, procs: &mut [ProcessEntry]) {
        let now = Instant::now();
        if self.logical_cpus == 0 {
            self.logical_cpus = logical_cpu_count();
        }
        let elapsed = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        let denom = elapsed * clock_ticks_per_sec() * self.logical_cpus as f64;
        let mut next = HashMap::with_capacity(procs.len());
        for p in procs.iter_mut() {
            if p.pid == 0 {
                p.cpu_pct = 0.0;
                continue;
            }
            if elapsed > 0.0
                && let Some(&(prev_st, prev_cpu, prev_pf, prev_io)) = self.prev.get(&p.pid)
                && prev_st == p.start_ticks
            {
                if p.cpu_ticks >= prev_cpu && denom > 0.0 {
                    let pct = ((p.cpu_ticks - prev_cpu) as f64 / denom * 100.0).clamp(0.0, 100.0);
                    p.cpu_pct = (pct * 10.0).round() / 10.0;
                }
                if p.page_faults >= prev_pf {
                    p.page_faults_per_s = ((p.page_faults - prev_pf) as f64 / elapsed).round();
                }
                if p.io_bytes >= prev_io {
                    p.io_mb_s =
                        ((p.io_bytes - prev_io) as f64 / (1024.0 * 1024.0) / elapsed * 100.0)
                            .round()
                            / 100.0;
                }
            }
            next.insert(p.pid, (p.start_ticks, p.cpu_ticks, p.page_faults, p.io_bytes));
        }
        self.prev = next;
        self.last_sample = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_parens_and_spaces() {
        let line = "1234 (Web Content (1)) S 456 1234 1234 0 -1 4194304 100 0 5 0 250 150 0 0 20 5 12 0 987654 12345";
        let (pid, name, ppid, ticks, pf, st, threads, nice) = parse_proc_stat(line).unwrap();
        assert_eq!(pid, 1234);
        assert_eq!(name, "Web Content (1)");
        assert_eq!(ppid, 456);
        assert_eq!(ticks, 400);
        assert_eq!(pf, 105);
        assert_eq!(nice, 5);
        assert_eq!(threads, 12);
        assert_eq!(st, 987654);
    }

    #[test]
    fn parses_meminfo() {
        let raw = "MemTotal:       32768000 kB\nMemFree:         4000000 kB\nMemAvailable:   16384000 kB\n";
        let m = parse_meminfo(raw);
        assert_eq!(m.total_mb, 32000);
        assert_eq!(m.avail_mb, 16000);
        assert_eq!(m.load_pct, 50);
    }
}
