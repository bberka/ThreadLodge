use crate::config::{TelemetrySettings, app_data_dir};
use crate::win::{ProcessEntry, system_stats};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcSample {
    /// Short normalized name
    pub n: String,
    /// PID
    pub p: u32,
    /// CPU %
    pub c: f32,
    /// Private MB
    pub m: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSample {
    pub ts: DateTime<Utc>,
    /// Total summed CPU% across live processes (clamped 0..=100)
    pub cpu: f32,
    /// Sum of private MB across live processes
    pub mem_mb: f32,
    /// Process count
    pub procs: u32,
    /// Foreground process normalized name (if known)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg: Option<String>,
    /// ThreadLodge own private MB
    pub self_mb: f32,
    /// Number of currently restrained processes
    #[serde(default)]
    pub restrained: u32,
    /// Game mode active flag
    #[serde(default)]
    pub game: bool,
    /// Top CPU consumers
    pub top_cpu: Vec<ProcSample>,
    /// Top RAM consumers
    pub top_mem: Vec<ProcSample>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryStatus {
    pub path: String,
    pub size_bytes: u64,
    pub sample_count: usize,
    pub max_bytes: u64,
    pub retention_hours: u64,
    pub oldest_ts: Option<String>,
    pub newest_ts: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HogSummary {
    pub name: String,
    pub appearances: usize,
    pub avg_cpu: f32,
    pub peak_cpu: f32,
    pub avg_mem_mb: f32,
    pub peak_mem_mb: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageSummary {
    pub window_hours: u64,
    pub samples: usize,
    pub avg_cpu: f32,
    pub peak_cpu: f32,
    pub avg_mem_mb: f32,
    pub peak_mem_mb: f32,
    pub avg_self_mb: f32,
    pub total_restrained_samples: usize,
    pub top_cpu_hogs: Vec<HogSummary>,
    pub top_mem_hogs: Vec<HogSummary>,
    pub top_foreground: Vec<(String, usize)>,
}

pub fn usage_log_path() -> PathBuf {
    app_data_dir().join("usage.jsonl")
}

pub struct TelemetryLogger {
    last_sample: Option<Instant>,
    pub last_cpu_pct: f32,
    pub last_mem_mb: f32,
    pub samples_written: u64,
}

impl Default for TelemetryLogger {
    fn default() -> Self {
        Self {
            last_sample: None,
            last_cpu_pct: 0.0,
            last_mem_mb: 0.0,
            samples_written: 0,
        }
    }
}

impl TelemetryLogger {
    pub fn maybe_record(
        &mut self,
        cfg: &TelemetrySettings,
        procs: &[ProcessEntry],
        fg_pid: Option<u32>,
        restrained: u32,
        game: bool,
    ) {
        if !cfg.enabled {
            return;
        }
        let interval = Duration::from_secs(cfg.sample_interval_secs.max(5));
        let due = self
            .last_sample
            .map(|t| t.elapsed() >= interval)
            .unwrap_or(true);
        if !due {
            return;
        }

        let sample = build_sample(procs, fg_pid, restrained, game, cfg.top_n.clamp(1, 10));
        self.last_cpu_pct = sample.cpu;
        self.last_mem_mb = sample.mem_mb;
        self.last_sample = Some(Instant::now());

        if append_and_prune(&sample, cfg).is_ok() {
            self.samples_written += 1;
        }
    }
}

pub fn build_sample(
    procs: &[ProcessEntry],
    fg_pid: Option<u32>,
    restrained: u32,
    game: bool,
    top_n: usize,
) -> UsageSample {
    let total_cpu: f64 = procs.iter().map(|p| p.cpu_pct).sum::<f64>().clamp(0.0, 100.0);
    let total_mem_mb: f64 = procs.iter().map(|p| p.private_mb).sum();
    let fg = fg_pid.and_then(|pid| {
        procs
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.normalized_name.clone())
    });

    let mut by_cpu: Vec<&ProcessEntry> = procs.iter().filter(|p| p.pid > 4).collect();
    by_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
    let top_cpu = by_cpu
        .into_iter()
        .take(top_n)
        .filter(|p| p.cpu_pct > 0.0)
        .map(|p| ProcSample {
            n: p.normalized_name.clone(),
            p: p.pid,
            c: (p.cpu_pct * 10.0).round() as f32 / 10.0,
            m: (p.private_mb * 10.0).round() as f32 / 10.0,
        })
        .collect();

    let mut by_mem: Vec<&ProcessEntry> = procs.iter().filter(|p| p.pid > 4).collect();
    by_mem.sort_by(|a, b| b.private_mb.total_cmp(&a.private_mb));
    let top_mem = by_mem
        .into_iter()
        .take(top_n)
        .map(|p| ProcSample {
            n: p.normalized_name.clone(),
            p: p.pid,
            c: (p.cpu_pct * 10.0).round() as f32 / 10.0,
            m: (p.private_mb * 10.0).round() as f32 / 10.0,
        })
        .collect();

    let self_mb = system_stats().self_private_mb as f32;

    UsageSample {
        ts: Utc::now(),
        cpu: (total_cpu * 10.0).round() as f32 / 10.0,
        mem_mb: total_mem_mb.round() as f32,
        procs: procs.len() as u32,
        fg,
        self_mb,
        restrained,
        game,
        top_cpu,
        top_mem,
    }
}

fn append_and_prune(sample: &UsageSample, cfg: &TelemetrySettings) -> std::io::Result<()> {
    let path = usage_log_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let line = serde_json::to_string(sample).unwrap_or_default();
    if line.is_empty() {
        return Ok(());
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{line}")?;
    drop(f);

    let mut need_prune = false;
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > cfg.max_bytes.max(64 * 1024) {
            need_prune = true;
        }
    }
    if !need_prune {
        // Also run age-based retention periodically (at most once per hour).
        use std::sync::atomic::{AtomicI64, Ordering};
        static LAST_AGE_PRUNE_TS: AtomicI64 = AtomicI64::new(0);
        let now = Utc::now().timestamp();
        let last = LAST_AGE_PRUNE_TS.load(Ordering::Relaxed);
        if now - last >= 3600 {
            LAST_AGE_PRUNE_TS.store(now, Ordering::Relaxed);
            need_prune = true;
        }
    }
    if need_prune {
        prune_usage_log(cfg.max_bytes, cfg.retention_hours)?;
    }
    Ok(())
}

/// Trim expired entries (> retention_hours) and cap size to 75% of max_bytes.
pub fn prune_usage_log(max_bytes: u64, retention_hours: u64) -> std::io::Result<usize> {
    let path = usage_log_path();
    if !path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(&path)?;
    let cutoff = Utc::now() - ChronoDuration::hours(retention_hours.max(1) as i64);
    let mut kept: Vec<&str> = Vec::new();
    let mut removed = 0usize;

    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let ok = serde_json::from_str::<UsageSample>(line)
            .map(|s| s.ts >= cutoff)
            .unwrap_or(false);
        if ok {
            kept.push(line);
        } else {
            removed += 1;
        }
    }

    // Target 75% of max_bytes so we don't rewrite on every single sample.
    let target = ((max_bytes.max(64 * 1024)) as f64 * 0.75) as usize;
    let mut total_bytes: usize = kept.iter().map(|l| l.len() + 1).sum();
    let mut start_idx = 0usize;
    while total_bytes > target && start_idx < kept.len() {
        total_bytes = total_bytes.saturating_sub(kept[start_idx].len() + 1);
        start_idx += 1;
        removed += 1;
    }

    let content = kept[start_idx..].join("\n");
    let data = if content.is_empty() {
        String::new()
    } else {
        format!("{content}\n")
    };
    crate::config::atomic_write_file(&path, data.as_bytes())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(removed)
}

pub fn clear_usage_log() -> std::io::Result<()> {
    let path = usage_log_path();
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn read_samples(limit: Option<usize>, since_hours: Option<u64>) -> Vec<UsageSample> {
    let path = usage_log_path();
    if !path.exists() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let cutoff = since_hours.map(|h| Utc::now() - ChronoDuration::hours(h as i64));
    let mut out: Vec<UsageSample> = raw
        .lines()
        .filter_map(|l| serde_json::from_str::<UsageSample>(l).ok())
        .filter(|s| cutoff.map(|c| s.ts >= c).unwrap_or(true))
        .collect();
    if let Some(lim) = limit
        && out.len() > lim
    {
        let start = out.len() - lim;
        out = out.split_off(start);
    }
    out
}

pub fn telemetry_status(cfg: &TelemetrySettings) -> TelemetryStatus {
    let path = usage_log_path();
    let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let samples = read_samples(None, None);
    TelemetryStatus {
        path: path.to_string_lossy().into_owned(),
        size_bytes,
        sample_count: samples.len(),
        max_bytes: cfg.max_bytes,
        retention_hours: cfg.retention_hours,
        oldest_ts: samples.first().map(|s| s.ts.to_rfc3339()),
        newest_ts: samples.last().map(|s| s.ts.to_rfc3339()),
    }
}

pub fn summarize_usage(window_hours: u64, top_n: usize) -> UsageSummary {
    let samples = read_samples(None, Some(window_hours));
    if samples.is_empty() {
        return UsageSummary {
            window_hours,
            samples: 0,
            avg_cpu: 0.0,
            peak_cpu: 0.0,
            avg_mem_mb: 0.0,
            peak_mem_mb: 0.0,
            avg_self_mb: 0.0,
            total_restrained_samples: 0,
            top_cpu_hogs: Vec::new(),
            top_mem_hogs: Vec::new(),
            top_foreground: Vec::new(),
        };
    }

    let n = samples.len() as f32;
    let avg_cpu = (samples.iter().map(|s| s.cpu).sum::<f32>() / n * 10.0).round() / 10.0;
    let peak_cpu = samples.iter().map(|s| s.cpu).fold(0.0f32, f32::max);
    let avg_mem_mb = (samples.iter().map(|s| s.mem_mb).sum::<f32>() / n).round();
    let peak_mem_mb = samples.iter().map(|s| s.mem_mb).fold(0.0f32, f32::max);
    let avg_self_mb = (samples.iter().map(|s| s.self_mb).sum::<f32>() / n * 100.0).round() / 100.0;
    let total_restrained_samples = samples.iter().filter(|s| s.restrained > 0).count();

    let mut cpu_acc: HashMap<String, (usize, f32, f32, f32, f32)> = HashMap::new();
    let mut mem_acc: HashMap<String, (usize, f32, f32, f32, f32)> = HashMap::new();
    let mut fg_acc: HashMap<String, usize> = HashMap::new();

    for s in &samples {
        if let Some(ref fg) = s.fg {
            *fg_acc.entry(fg.clone()).or_insert(0) += 1;
        }
        for p in &s.top_cpu {
            let e = cpu_acc.entry(p.n.clone()).or_insert((0, 0.0, 0.0, 0.0, 0.0));
            e.0 += 1;
            e.1 += p.c;
            e.2 = e.2.max(p.c);
            e.3 += p.m;
            e.4 = e.4.max(p.m);
        }
        for p in &s.top_mem {
            let e = mem_acc.entry(p.n.clone()).or_insert((0, 0.0, 0.0, 0.0, 0.0));
            e.0 += 1;
            e.1 += p.c;
            e.2 = e.2.max(p.c);
            e.3 += p.m;
            e.4 = e.4.max(p.m);
        }
    }

    let mut top_cpu_hogs: Vec<HogSummary> = cpu_acc
        .into_iter()
        .map(|(name, (cnt, c_sum, c_max, m_sum, m_max))| HogSummary {
            name,
            appearances: cnt,
            avg_cpu: (c_sum / cnt as f32 * 10.0).round() / 10.0,
            peak_cpu: c_max,
            avg_mem_mb: (m_sum / cnt as f32).round(),
            peak_mem_mb: m_max.round(),
        })
        .collect();
    top_cpu_hogs.sort_by(|a, b| (b.avg_cpu * b.appearances as f32).total_cmp(&(a.avg_cpu * a.appearances as f32)));
    top_cpu_hogs.truncate(top_n);

    let mut top_mem_hogs: Vec<HogSummary> = mem_acc
        .into_iter()
        .map(|(name, (cnt, c_sum, c_max, m_sum, m_max))| HogSummary {
            name,
            appearances: cnt,
            avg_cpu: (c_sum / cnt as f32 * 10.0).round() / 10.0,
            peak_cpu: c_max,
            avg_mem_mb: (m_sum / cnt as f32).round(),
            peak_mem_mb: m_max.round(),
        })
        .collect();
    top_mem_hogs.sort_by(|a, b| b.avg_mem_mb.total_cmp(&a.avg_mem_mb));
    top_mem_hogs.truncate(top_n);

    let mut top_foreground: Vec<(String, usize)> = fg_acc.into_iter().collect();
    top_foreground.sort_by(|a, b| b.1.cmp(&a.1));
    top_foreground.truncate(top_n);

    UsageSummary {
        window_hours,
        samples: samples.len(),
        avg_cpu,
        peak_cpu,
        avg_mem_mb,
        peak_mem_mb,
        avg_self_mb,
        total_restrained_samples,
        top_cpu_hogs,
        top_mem_hogs,
        top_foreground,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_compact_sample() {
        let procs = vec![
            ProcessEntry {
                pid: 10,
                parent_pid: 1,
                name: "chrome.exe".into(),
                normalized_name: "chrome".into(),
                window_title: Some("GitHub".into()),
                exe_path: None,
                threads: 20,
                handles: 0,
                working_set_mb: 1200.0,
                private_mb: 900.0,
                creation_time_100ns: 1,
                kernel_user_time_100ns: 1,
                page_faults: 0,
                io_bytes: 0,
                cpu_pct: 12.5,
                page_faults_per_s: 0.0,
                io_mb_s: 0.0,
                gpu_pct: 0.0,
                gpu_vram_mb: 0.0,
                gpu_shared_mb: 0.0,
            },
            ProcessEntry {
                pid: 20,
                parent_pid: 1,
                name: "code.exe".into(),
                normalized_name: "code".into(),
                window_title: None,
                exe_path: None,
                threads: 10,
                handles: 0,
                working_set_mb: 500.0,
                private_mb: 400.0,
                creation_time_100ns: 2,
                kernel_user_time_100ns: 2,
                page_faults: 0,
                io_bytes: 0,
                cpu_pct: 3.0,
                page_faults_per_s: 0.0,
                io_mb_s: 0.0,
                gpu_pct: 0.0,
                gpu_vram_mb: 0.0,
                gpu_shared_mb: 0.0,
            },
        ];
        let s = build_sample(&procs, Some(10), 1, false, 5);
        assert_eq!(s.fg.as_deref(), Some("chrome"));
        assert_eq!(s.top_cpu[0].n, "chrome");
        assert_eq!(s.top_mem[0].n, "chrome");
        assert_eq!(s.restrained, 1);
    }
}
