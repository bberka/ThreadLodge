use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PriorityClass {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl PriorityClass {
    pub fn from_win32(val: u32) -> Option<Self> {
        match val {
            0x0040 => Some(Self::Idle),
            0x4000 => Some(Self::BelowNormal),
            0x0020 => Some(Self::Normal),
            0x8000 => Some(Self::AboveNormal),
            0x0080 => Some(Self::High),
            0x0100 => Some(Self::Realtime),
            _ => None,
        }
    }

    pub fn to_win32(self) -> u32 {
        match self {
            Self::Idle => 0x0040,
            Self::BelowNormal => 0x4000,
            Self::Normal => 0x0020,
            Self::AboveNormal => 0x8000,
            Self::High => 0x0080,
            Self::Realtime => 0x0100,
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "idle" => Ok(Self::Idle),
            "below_normal" | "belownormal" | "low" => Ok(Self::BelowNormal),
            "normal" => Ok(Self::Normal),
            "above_normal" | "abovenormal" => Ok(Self::AboveNormal),
            "high" => Ok(Self::High),
            "realtime" | "real_time" => Ok(Self::Realtime),
            other => bail!("Unknown priority class: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IoPriority {
    VeryLow,
    Low,
    Normal,
    High,
}

impl IoPriority {
    pub fn from_win32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::VeryLow),
            1 => Some(Self::Low),
            2 => Some(Self::Normal),
            3 => Some(Self::High),
            _ => None,
        }
    }

    pub fn to_win32(self) -> u32 {
        match self {
            Self::VeryLow => 0,
            Self::Low => 1,
            Self::Normal => 2,
            Self::High => 3,
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "very_low" | "verylow" => Ok(Self::VeryLow),
            "low" => Ok(Self::Low),
            "normal" => Ok(Self::Normal),
            "high" => Ok(Self::High),
            other => bail!("Unknown IO priority: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPriority {
    VeryLow,
    Low,
    Medium,
    BelowNormal,
    Normal,
}

impl MemoryPriority {
    pub fn from_win32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::VeryLow),
            2 => Some(Self::Low),
            3 => Some(Self::Medium),
            4 => Some(Self::BelowNormal),
            5 => Some(Self::Normal),
            _ => None,
        }
    }

    pub fn to_win32(self) -> u32 {
        match self {
            Self::VeryLow => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::BelowNormal => 4,
            Self::Normal => 5,
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "very_low" | "verylow" | "1" => Ok(Self::VeryLow),
            "low" | "2" => Ok(Self::Low),
            "medium" | "med" | "3" => Ok(Self::Medium),
            "below_normal" | "belownormal" | "4" => Ok(Self::BelowNormal),
            "normal" | "5" => Ok(Self::Normal),
            other => bail!("Unknown memory priority: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CpuPreset {
    All,
    PCores,
    ECores,
    NoSmt,
    L3Group(u8),
}

impl CpuPreset {
    pub fn label(self) -> String {
        match self {
            Self::All => "All".into(),
            Self::PCores => "P-Cores".into(),
            Self::ECores => "E-Cores".into(),
            Self::NoSmt => "No SMT".into(),
            Self::L3Group(g) => format!("L3 #{g}"),
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        let k = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match k.as_str() {
            "all" => Ok(Self::All),
            "p" | "p_cores" | "pcores" | "performance" => Ok(Self::PCores),
            "e" | "e_cores" | "ecores" | "efficiency" => Ok(Self::ECores),
            "no_smt" | "nosmt" | "physical" => Ok(Self::NoSmt),
            other => {
                if let Some(n) = other
                    .strip_prefix("l3_")
                    .or_else(|| other.strip_prefix("l3"))
                    .or_else(|| other.strip_prefix("ccd"))
                {
                    let idx: u8 = n.trim_matches('_').parse()?;
                    Ok(Self::L3Group(idx))
                } else {
                    bail!("Unknown CPU preset: {s}")
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GpuPriority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl GpuPriority {
    pub fn to_d3dkmt(self) -> u32 {
        match self {
            Self::Idle => 0,
            Self::BelowNormal => 1,
            Self::Normal => 2,
            Self::AboveNormal => 3,
            Self::High => 4,
            Self::Realtime => 5,
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "idle" | "0" => Ok(Self::Idle),
            "below_normal" | "belownormal" | "low" | "1" => Ok(Self::BelowNormal),
            "normal" | "2" => Ok(Self::Normal),
            "above_normal" | "abovenormal" | "3" => Ok(Self::AboveNormal),
            "high" | "4" => Ok(Self::High),
            "realtime" | "real_time" | "5" => Ok(Self::Realtime),
            other => bail!("Unknown GPU priority: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GpuPreference {
    Auto,
    PowerSaving,
    HighPerformance,
}

impl GpuPreference {
    pub fn to_pref_num(self) -> u32 {
        match self {
            Self::Auto => 0,
            Self::PowerSaving => 1,
            Self::HighPerformance => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Let Windows decide",
            Self::PowerSaving => "Power saving (iGPU)",
            Self::HighPerformance => "High performance (dGPU)",
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "auto" | "default" | "0" => Ok(Self::Auto),
            "power_saving" | "powersaving" | "igpu" | "eco" | "low" | "1" => Ok(Self::PowerSaving),
            "high_performance" | "highperformance" | "dgpu" | "high" | "2" => Ok(Self::HighPerformance),
            other => bail!("Unknown GPU preference: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresetKind {
    LinuxSmooth,
    CompetitiveGaming,
    BatterySilent,
    DevWorkstation,
}

impl PresetKind {
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "linux" | "linux_smooth" | "smooth" | "responsive" | "responsive_desktop" => {
                Ok(Self::LinuxSmooth)
            }
            "game" | "gaming" | "competitive_gaming" | "competitive" => Ok(Self::CompetitiveGaming),
            "battery" | "silent" | "battery_silent" | "eco" => Ok(Self::BatterySilent),
            "dev" | "workstation" | "dev_workstation" => Ok(Self::DevWorkstation),
            other => bail!("Unknown preset: {other}"),
        }
    }
}

pub fn apply_preset(cfg: &mut Config, preset: PresetKind) -> &'static str {
    match preset {
        PresetKind::LinuxSmooth => {
            cfg.probalance.enabled = true;
            cfg.probalance.cpu_threshold_pct = 12.0;
            cfg.probalance.min_total_cpu_pct = 30.0;
            cfg.probalance.consecutive_samples = 2;
            cfg.probalance.restore_below_pct = 5.0;
            cfg.probalance.restore_delay_secs = 2;
            cfg.probalance.exclude_foreground = true;
            cfg.probalance.boost_foreground = true;
            cfg.probalance.lower_io_priority = true;
            cfg.probalance.lower_page_priority = true;
            cfg.probalance.disable_boost_on_restraint = true;
            cfg.probalance.eco_on_restraint = false;
            cfg.probalance.afk_full_compute = true;
            cfg.probalance.afk_threshold_secs = 120;
            cfg.smart_trim.enabled = true;
            cfg.smart_trim.min_ram_load_pct = 80;
            cfg.game_mode.enabled = true;
            cfg.game_mode.auto_detect_fullscreen = true;
            "Responsive Desktop"
        }
        PresetKind::CompetitiveGaming => {
            cfg.probalance.enabled = true;
            cfg.probalance.cpu_threshold_pct = 8.0;
            cfg.probalance.min_total_cpu_pct = 20.0;
            cfg.probalance.consecutive_samples = 1;
            cfg.probalance.restore_below_pct = 4.0;
            cfg.probalance.restore_delay_secs = 3;
            cfg.probalance.boost_foreground = true;
            cfg.probalance.lower_io_priority = true;
            cfg.probalance.lower_page_priority = true;
            cfg.probalance.disable_boost_on_restraint = true;
            cfg.probalance.eco_on_restraint = true;
            cfg.probalance.afk_full_compute = true;
            cfg.game_mode.enabled = true;
            cfg.game_mode.auto_detect_fullscreen = true;
            cfg.game_mode.boost_game_priority = true;
            cfg.game_mode.prevent_sleep = true;
            cfg.smart_trim.enabled = false;
            "Competitive Gaming"
        }
        PresetKind::BatterySilent => {
            cfg.probalance.enabled = true;
            cfg.probalance.cpu_threshold_pct = 10.0;
            cfg.probalance.min_total_cpu_pct = 20.0;
            cfg.probalance.boost_foreground = false;
            cfg.probalance.lower_io_priority = true;
            cfg.probalance.lower_page_priority = true;
            cfg.probalance.eco_on_restraint = true;
            cfg.probalance.afk_full_compute = false;
            cfg.idle_saver.enabled = true;
            cfg.idle_saver.idle_timeout_secs = 120;
            cfg.smart_trim.enabled = true;
            cfg.smart_trim.min_ram_load_pct = 75;
            "Battery / Silent"
        }
        PresetKind::DevWorkstation => {
            cfg.probalance.enabled = true;
            cfg.probalance.cpu_threshold_pct = 20.0;
            cfg.probalance.min_total_cpu_pct = 45.0;
            cfg.probalance.boost_foreground = true;
            cfg.probalance.lower_io_priority = true;
            cfg.probalance.lower_page_priority = false;
            cfg.probalance.disable_boost_on_restraint = false;
            cfg.probalance.eco_on_restraint = false;
            cfg.probalance.afk_full_compute = true;
            cfg.probalance.afk_threshold_secs = 90;
            cfg.smart_trim.enabled = true;
            cfg.smart_trim.min_ram_load_pct = 85;
            "Dev Workstation"
        }
    }
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.to_ascii_lowercase().bytes().collect();
    let t: Vec<u8> = text.to_ascii_lowercase().bytes().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOs {
    #[default]
    Any,
    Windows,
    Linux,
}

impl RuleOs {
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "any" | "all" | "both" | "*" => Ok(Self::Any),
            "windows" | "win" | "win32" => Ok(Self::Windows),
            "linux" | "unix" => Ok(Self::Linux),
            other => bail!("Unknown rule OS '{other}' (expected any|windows|linux)."),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Any => "Any",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }

    pub const fn applies_to_current_os(self) -> bool {
        match self {
            Self::Any => true,
            Self::Windows => cfg!(target_os = "windows"),
            Self::Linux => cfg!(target_os = "linux"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub process_name: String,
    #[serde(default)]
    pub os: RuleOs,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: Option<PriorityClass>,
    #[serde(default)]
    pub affinity_mask: Option<u64>,
    #[serde(default)]
    pub cpu_sets: Option<Vec<u32>>,
    #[serde(default)]
    pub cpu_preset: Option<CpuPreset>,
    #[serde(default)]
    pub cpu_cap_pct: Option<u32>,
    #[serde(default)]
    pub ideal_processor: Option<u32>,
    #[serde(default)]
    pub io_priority: Option<IoPriority>,
    #[serde(default)]
    pub memory_priority: Option<MemoryPriority>,
    #[serde(default)]
    pub page_priority: Option<u32>,
    #[serde(default)]
    pub gpu_priority: Option<GpuPriority>,
    #[serde(default)]
    pub gpu_preference: Option<GpuPreference>,
    #[serde(default)]
    pub keep_precise_timers: Option<bool>,
    #[serde(default)]
    pub efficiency_mode: Option<bool>,
    #[serde(default)]
    pub power_plan_guid: Option<String>,
    #[serde(default)]
    pub instance_balancer: Option<bool>,
    #[serde(default)]
    pub inherit_children: Option<bool>,
    #[serde(default)]
    pub keep_awake: Option<bool>,
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default)]
    pub watchdog: Option<bool>,
    #[serde(default)]
    pub watchdog_args: Option<String>,
    #[serde(default)]
    pub disallowed: Option<bool>,
    #[serde(default)]
    pub max_instances: Option<u32>,
    #[serde(default)]
    pub overflow_priority: Option<PriorityClass>,
    #[serde(default)]
    pub overflow_io_priority: Option<IoPriority>,
    #[serde(default)]
    pub group_mem_limit_mb: Option<u64>,
    #[serde(default)]
    pub leak_alert_mb: Option<u64>,
    #[serde(default)]
    pub leak_duration_secs: Option<u64>,
    #[serde(default)]
    pub group_extender: Option<bool>,
    #[serde(default)]
    pub ifeo_persist: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_true() -> bool {
    true
}

impl Rule {
    pub fn normalized_process_name(&self) -> String {
        normalize_proc_name(&self.process_name)
    }

    pub fn applies_to_current_os(&self) -> bool {
        self.os.applies_to_current_os()
    }
}

/// Clean, GitHub-sync-friendly portable rule bundle (strips machine-local state
/// like `updated_at`, `anti_stutter_prev_guid`, `ifeo_owned_exes`, tray/window prefs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableRuleFile {
    pub schema_version: u32,
    pub rules: Vec<Rule>,
}

/// Exports rules sorted deterministically for clean GitHub diffs across Windows & Linux.
pub fn export_portable_rules(path: &Path) -> Result<usize> {
    let cfg = load_config()?;
    let mut rules = cfg.rules;
    rules.sort_by(|a, b| {
        a.normalized_process_name()
            .cmp(&b.normalized_process_name())
            .then_with(|| a.os.label().cmp(b.os.label()))
            .then_with(|| a.id.cmp(&b.id))
    });
    let count = rules.len();
    let bundle = PortableRuleFile {
        schema_version: SCHEMA_VERSION,
        rules,
    };
    let data = serde_json::to_string_pretty(&bundle)?;
    atomic_write_file(path, data.as_bytes())?;
    Ok(count)
}

/// Merges a portable rule bundle into the local config transactionally under the config lock.
pub fn import_portable_rules(path: &Path) -> Result<usize> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read portable rules at {}", path.display()))?;
    let bundle: PortableRuleFile = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse portable rules at {}", path.display()))?;
    let count = bundle.rules.len();
    update_config(|cfg| {
        for r in bundle.rules {
            upsert_rule(&mut cfg.rules, r);
        }
        Ok(())
    })?;
    Ok(count)
}

pub fn normalize_proc_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

pub fn parse_cpu_sets(s: &str) -> Result<Vec<u32>> {
    const MAX_CPU_INDEX: u32 = 4095;
    const MAX_TOTAL_CPUS: usize = 1024;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for part in s.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            let start: u32 = a.trim().parse().with_context(|| format!("Invalid CPU index: {a}"))?;
            let end: u32 = b.trim().parse().with_context(|| format!("Invalid CPU index: {b}"))?;
            if end < start {
                bail!("Invalid CPU range: {t}");
            }
            if end > MAX_CPU_INDEX || (end - start) as usize >= MAX_TOTAL_CPUS {
                bail!("CPU range too large or out of bounds: {t} (max index {MAX_CPU_INDEX})");
            }
            for i in start..=end {
                if seen.insert(i) {
                    if out.len() >= MAX_TOTAL_CPUS {
                        bail!("Too many CPU indices specified (max {MAX_TOTAL_CPUS})");
                    }
                    out.push(i);
                }
            }
        } else {
            let idx: u32 = t.parse().with_context(|| format!("Invalid CPU index: {t}"))?;
            if idx > MAX_CPU_INDEX {
                bail!("CPU index out of bounds: {idx} (max {MAX_CPU_INDEX})");
            }
            if seen.insert(idx) {
                if out.len() >= MAX_TOTAL_CPUS {
                    bail!("Too many CPU indices specified (max {MAX_TOTAL_CPUS})");
                }
                out.push(idx);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProBalanceSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_pb_threshold")]
    pub cpu_threshold_pct: f64,
    #[serde(default = "default_pb_min_total")]
    pub min_total_cpu_pct: f64,
    #[serde(default = "default_pb_samples")]
    pub consecutive_samples: u32,
    #[serde(default = "default_pb_restore_pct")]
    pub restore_below_pct: f64,
    #[serde(default = "default_pb_restore_delay")]
    pub restore_delay_secs: u64,
    #[serde(default = "default_pb_restraint_prio")]
    pub restraint_priority: PriorityClass,
    #[serde(default = "default_true")]
    pub exclude_foreground: bool,
    #[serde(default = "default_true")]
    pub boost_foreground: bool,
    #[serde(default = "default_true")]
    pub lower_io_priority: bool,
    #[serde(default = "default_true")]
    pub lower_page_priority: bool,
    #[serde(default = "default_true")]
    pub disable_boost_on_restraint: bool,
    #[serde(default)]
    pub eco_on_restraint: bool,
    #[serde(default = "default_true")]
    pub afk_full_compute: bool,
    #[serde(default = "default_pb_afk_secs")]
    pub afk_threshold_secs: u64,
    #[serde(default = "default_pb_exclusions")]
    pub exclusions: Vec<String>,
}

fn default_pb_threshold() -> f64 {
    15.0
}
fn default_pb_min_total() -> f64 {
    35.0
}
fn default_pb_samples() -> u32 {
    2
}
fn default_pb_restore_pct() -> f64 {
    6.0
}
fn default_pb_restore_delay() -> u64 {
    3
}
fn default_pb_afk_secs() -> u64 {
    120
}
fn default_pb_restraint_prio() -> PriorityClass {
    PriorityClass::BelowNormal
}
fn default_pb_exclusions() -> Vec<String> {
    vec![
        "system".into(),
        "csrss".into(),
        "wininit".into(),
        "winlogon".into(),
        "services".into(),
        "lsass".into(),
        "dwm".into(),
        "explorer".into(),
        "threadlodge".into(),
        "audiodg".into(),
        "ctfmon".into(),
        "shellexperiencehost".into(),
        "startmenuexperiencehost".into(),
        "searchhost".into(),
    ]
}

impl Default for ProBalanceSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            cpu_threshold_pct: default_pb_threshold(),
            min_total_cpu_pct: default_pb_min_total(),
            consecutive_samples: default_pb_samples(),
            restore_below_pct: default_pb_restore_pct(),
            restore_delay_secs: default_pb_restore_delay(),
            restraint_priority: default_pb_restraint_prio(),
            exclude_foreground: true,
            boost_foreground: true,
            lower_io_priority: true,
            lower_page_priority: true,
            disable_boost_on_restraint: true,
            eco_on_restraint: false,
            afk_full_compute: true,
            afk_threshold_secs: default_pb_afk_secs(),
            exclusions: default_pb_exclusions(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartTrimSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_trim_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_trim_ram_load")]
    pub min_ram_load_pct: u32,
    #[serde(default = "default_trim_min_ws")]
    pub min_working_set_mb: f64,
    #[serde(default = "default_trim_min_reclaim")]
    pub min_reclaim_mb: f64,
    #[serde(default = "default_trim_max_per_pass")]
    pub max_per_pass: usize,
    #[serde(default = "default_trim_max_cpu")]
    pub max_cpu_pct: f64,
    #[serde(default = "default_true")]
    pub exclude_foreground: bool,
    #[serde(default = "default_pb_exclusions")]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub auto_purge_standby: bool,
    #[serde(default = "default_purge_min_avail")]
    pub standby_purge_min_avail_mb: u64,
    #[serde(default = "default_purge_min_standby")]
    pub standby_purge_min_standby_mb: u64,
}

fn default_purge_min_avail() -> u64 {
    2048
}
fn default_purge_min_standby() -> u64 {
    4096
}

fn default_trim_interval() -> u64 {
    120
}
fn default_trim_ram_load() -> u32 {
    80
}
fn default_trim_min_ws() -> f64 {
    512.0
}
fn default_trim_min_reclaim() -> f64 {
    5.0
}
fn default_trim_max_per_pass() -> usize {
    8
}
fn default_trim_max_cpu() -> f64 {
    5.0
}

impl Default for SmartTrimSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_trim_interval(),
            min_ram_load_pct: default_trim_ram_load(),
            min_working_set_mb: default_trim_min_ws(),
            min_reclaim_mb: default_trim_min_reclaim(),
            max_per_pass: default_trim_max_per_pass(),
            max_cpu_pct: default_trim_max_cpu(),
            exclude_foreground: true,
            exclusions: default_pb_exclusions(),
            auto_purge_standby: false,
            standby_purge_min_avail_mb: default_purge_min_avail(),
            standby_purge_min_standby_mb: default_purge_min_standby(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartPage {
    #[default]
    Performance,
    Processes,
    Rules,
    ProBalance,
    PowerGame,
    Tweaks,
    Telemetry,
    Backups,
    Settings,
}

impl StartPage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Performance => "Performance",
            Self::Processes => "Processes",
            Self::Rules => "Rules",
            Self::ProBalance => "ProBalance & Trim",
            Self::PowerGame => "Power & Game",
            Self::Tweaks => "Tweaks",
            Self::Telemetry => "Usage Log",
            Self::Backups => "Backups",
            Self::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSpeed {
    High,
    #[default]
    Normal,
    Low,
    Paused,
}

impl UpdateSpeed {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "High (0.5s)",
            Self::Normal => "Normal (1s)",
            Self::Low => "Low (2s)",
            Self::Paused => "Paused",
        }
    }

    pub fn interval_ms(self) -> Option<u64> {
        match self {
            Self::High => Some(500),
            Self::Normal => Some(1000),
            Self::Low => Some(2000),
            Self::Paused => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GameBoostMode {
    #[default]
    Automatic,
    Isolation,
}

impl GameBoostMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Automatic => "Automatic",
            Self::Isolation => "Isolation",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameModeSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_detect: bool,
    #[serde(default = "default_true")]
    pub auto_detect_fullscreen: bool,
    #[serde(default)]
    pub manual_active: bool,
    #[serde(default)]
    pub process_list: Vec<String>,
    #[serde(default)]
    pub power_plan_guid: Option<String>,
    #[serde(default = "default_true")]
    pub prevent_sleep: bool,
    #[serde(default = "default_true")]
    pub boost_game_priority: bool,
    #[serde(default)]
    pub throttle_background: bool,
    #[serde(default)]
    pub isolate_cores: bool,
    #[serde(default)]
    pub boost_mode: GameBoostMode,
}

impl Default for GameModeSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_detect: true,
            auto_detect_fullscreen: true,
            manual_active: false,
            process_list: Vec::new(),
            power_plan_guid: None,
            prevent_sleep: true,
            boost_game_priority: true,
            throttle_background: false,
            isolate_cores: false,
            boost_mode: GameBoostMode::Automatic,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleSaverSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub power_plan_guid: Option<String>,
}

fn default_idle_timeout() -> u64 {
    300
}

impl Default for IdleSaverSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_timeout_secs: default_idle_timeout(),
            power_plan_guid: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_telemetry_interval")]
    pub sample_interval_secs: u64,
    #[serde(default = "default_telemetry_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_telemetry_retention_hours")]
    pub retention_hours: u64,
    #[serde(default = "default_telemetry_top_n")]
    pub top_n: usize,
}

fn default_telemetry_interval() -> u64 {
    30
}
fn default_telemetry_max_bytes() -> u64 {
    1024 * 1024 // 1 MB (~2500-3000 samples)
}
fn default_telemetry_retention_hours() -> u64 {
    48
}
fn default_telemetry_top_n() -> usize {
    5
}

impl Default for TelemetrySettings {
    fn default() -> Self {
        Self {
            enabled: true,
            sample_interval_secs: default_telemetry_interval(),
            max_bytes: default_telemetry_max_bytes(),
            retention_hours: default_telemetry_retention_hours(),
            top_n: default_telemetry_top_n(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NotifyLevel {
    #[default]
    All,
    Important,
    Errors,
}

impl NotifyLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Important => "Important",
            Self::Errors => "Errors only",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSettings {
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_max_log_bytes")]
    pub max_log_bytes: u64,
    #[serde(default = "default_denylist")]
    pub short_lived_denylist: Vec<String>,
    #[serde(default = "default_true")]
    pub skip_denylist: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default)]
    pub keep_awake: bool,
    #[serde(default)]
    pub default_start_page: StartPage,
    #[serde(default)]
    pub update_speed: UpdateSpeed,
    #[serde(default)]
    pub always_on_top: bool,
    #[serde(default)]
    pub hide_when_minimized: bool,
    #[serde(default = "default_true")]
    pub low_impact_in_background: bool,
    #[serde(default = "default_true")]
    pub reset_changes_on_exit: bool,
    #[serde(default)]
    pub confirm_eco_mode: bool,
    #[serde(default = "default_true")]
    pub enable_event_history: bool,
    #[serde(default = "default_max_event_history")]
    pub max_event_history: usize,
    #[serde(default)]
    pub debug_logging: bool,
    #[serde(default)]
    pub notify_enabled: bool,
    #[serde(default = "default_true")]
    pub notify_power_plan: bool,
    #[serde(default = "default_true")]
    pub notify_monitoring: bool,
    #[serde(default = "default_true")]
    pub notify_errors: bool,
    #[serde(default = "default_true")]
    pub notify_game_mode: bool,
    #[serde(default)]
    pub notify_silent_in_game: bool,
    #[serde(default)]
    pub notify_level: NotifyLevel,
    #[serde(default)]
    pub hotkeys_enabled: bool,
    #[serde(default = "default_true")]
    pub use_dark_theme: bool,
    #[serde(default)]
    pub minimize_on_use: bool,
    #[serde(default)]
    pub check_updates_on_startup: bool,
    #[serde(default)]
    pub include_prerelease_updates: bool,
    #[serde(default)]
    pub cgroups_v2_enabled: bool,
    #[serde(default = "default_true")]
    pub etw_monitor_enabled: bool,
    #[serde(default = "default_true")]
    pub thrash_alerts_enabled: bool,
    #[serde(default = "default_thrash_pages")]
    pub thrash_pages_per_sec: f64,
    #[serde(default = "default_thrash_disk")]
    pub thrash_disk_pct: f64,
    #[serde(default)]
    pub anti_stutter_owned_guid: Option<String>,
    #[serde(default)]
    pub anti_stutter_prev_guid: Option<String>,
    #[serde(default)]
    pub ifeo_owned_exes: Vec<String>,
    #[serde(default)]
    pub tray_icon: TrayIconConfig,
    #[serde(default)]
    pub hotkeys: HotkeySettings,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayIconMode {
    #[default]
    Logo,
    Number,
    Graph,
    Bar,
    DualBar,
}

impl TrayIconMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Logo => "ThreadLodge logo",
            Self::Number => "Number (0–99)",
            Self::Graph => "Rolling graph",
            Self::Bar => "Vertical bar",
            Self::DualBar => "Dual bar (CPU + RAM)",
        }
    }
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "logo" | "default" | "icon" => Ok(Self::Logo),
            "number" | "num" | "percent" | "pct" => Ok(Self::Number),
            "graph" | "sparkline" | "history" | "chart" => Ok(Self::Graph),
            "bar" | "meter" => Ok(Self::Bar),
            "dual_bar" | "dualbar" | "dual" | "both" => Ok(Self::DualBar),
            other => bail!("Unknown tray icon mode: {other}"),
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Logo => Self::Number,
            Self::Number => Self::Graph,
            Self::Graph => Self::Bar,
            Self::Bar => Self::DualBar,
            Self::DualBar => Self::Logo,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayMetric {
    #[default]
    Cpu,
    Ram,
    CpuTemp,
    Gpu,
}

impl TrayMetric {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU %",
            Self::Ram => "RAM %",
            Self::CpuTemp => "CPU Temp (°C)",
            Self::Gpu => "GPU %",
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Ram => "RAM",
            Self::CpuTemp => "TMP",
            Self::Gpu => "GPU",
        }
    }
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "cpu" => Ok(Self::Cpu),
            "ram" | "mem" | "memory" => Ok(Self::Ram),
            "cpu_temp" | "temp" | "cputemp" | "thermal" => Ok(Self::CpuTemp),
            "gpu" => Ok(Self::Gpu),
            other => bail!("Unknown tray metric: {other}"),
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Cpu => Self::Ram,
            Self::Ram => Self::CpuTemp,
            Self::CpuTemp => Self::Gpu,
            Self::Gpu => Self::Cpu,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayColorMode {
    #[default]
    AutoThreshold,
    Custom,
    MonochromeLight,
    MonochromeDark,
}

impl TrayColorMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::AutoThreshold => "Auto (green / amber / red)",
            Self::Custom => "Custom color",
            Self::MonochromeLight => "White (for dark taskbar)",
            Self::MonochromeDark => "Dark (for light taskbar)",
        }
    }
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "auto" | "auto_threshold" | "threshold" | "heat" => Ok(Self::AutoThreshold),
            "custom" | "accent" | "hex" | "solid" => Ok(Self::Custom),
            "mono_light" | "monochrome_light" | "light" | "white" => Ok(Self::MonochromeLight),
            "mono_dark" | "monochrome_dark" | "dark" | "black" => Ok(Self::MonochromeDark),
            other => bail!("Unknown tray color mode: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayBgStyle {
    #[default]
    DarkPill,
    Transparent,
    LightPill,
}

impl TrayBgStyle {
    pub fn label(self) -> &'static str {
        match self {
            Self::DarkPill => "Dark pill",
            Self::Transparent => "Transparent",
            Self::LightPill => "Light pill",
        }
    }
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "dark_pill" | "dark" | "pill" => Ok(Self::DarkPill),
            "transparent" | "clear" | "none" => Ok(Self::Transparent),
            "light_pill" | "light" => Ok(Self::LightPill),
            other => bail!("Unknown tray background style: {other}"),
        }
    }
}

fn default_tray_hex() -> String {
    "#4DA3FF".into()
}
fn default_tray_warn() -> u8 {
    60
}
fn default_tray_crit() -> u8 {
    85
}
fn default_tray_refresh_ms() -> u64 {
    1000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayIconConfig {
    #[serde(default)]
    pub mode: TrayIconMode,
    #[serde(default)]
    pub metric: TrayMetric,
    #[serde(default)]
    pub color_mode: TrayColorMode,
    #[serde(default = "default_tray_hex")]
    pub custom_color: String,
    #[serde(default)]
    pub bg_style: TrayBgStyle,
    #[serde(default = "default_tray_warn")]
    pub warn_threshold: u8,
    #[serde(default = "default_tray_crit")]
    pub crit_threshold: u8,
    #[serde(default = "default_tray_refresh_ms")]
    pub refresh_ms: u64,
}

impl Default for TrayIconConfig {
    fn default() -> Self {
        Self {
            mode: TrayIconMode::Logo,
            metric: TrayMetric::Cpu,
            color_mode: TrayColorMode::AutoThreshold,
            custom_color: default_tray_hex(),
            bg_style: TrayBgStyle::DarkPill,
            warn_threshold: default_tray_warn(),
            crit_threshold: default_tray_crit(),
            refresh_ms: default_tray_refresh_ms(),
        }
    }
}

/// Unified action identifier shared by optional global hotkeys, IPC, and CLI triggers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AppAction {
    ToggleWindow,
    ShowWindow,
    HideWindow,
    ToggleGuard,
    ToggleGameMode,
    ToggleProBalance,
    ApplyNow,
    TrimNow,
    ReloadConfig,
    CycleTrayMode,
    CycleTrayMetric,
}

impl AppAction {
    pub const ALL: &'static [AppAction] = &[
        AppAction::ToggleWindow,
        AppAction::ShowWindow,
        AppAction::HideWindow,
        AppAction::ToggleGuard,
        AppAction::ToggleGameMode,
        AppAction::ToggleProBalance,
        AppAction::ApplyNow,
        AppAction::TrimNow,
        AppAction::ReloadConfig,
        AppAction::CycleTrayMode,
        AppAction::CycleTrayMetric,
    ];

    pub fn cli_name(self) -> &'static str {
        match self {
            Self::ToggleWindow => "toggle_window",
            Self::ShowWindow => "show_window",
            Self::HideWindow => "hide_window",
            Self::ToggleGuard => "toggle_guard",
            Self::ToggleGameMode => "toggle_game_mode",
            Self::ToggleProBalance => "toggle_probalance",
            Self::ApplyNow => "apply_now",
            Self::TrimNow => "trim_now",
            Self::ReloadConfig => "reload_config",
            Self::CycleTrayMode => "cycle_tray_mode",
            Self::CycleTrayMetric => "cycle_tray_metric",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ToggleWindow => "Show / Hide window",
            Self::ShowWindow => "Show window",
            Self::HideWindow => "Hide to tray",
            Self::ToggleGuard => "Toggle Guard",
            Self::ToggleGameMode => "Toggle Game Mode",
            Self::ToggleProBalance => "Toggle ProBalance",
            Self::ApplyNow => "Apply rules now",
            Self::TrimNow => "Trim background RAM",
            Self::ReloadConfig => "Reload config from disk",
            Self::CycleTrayMode => "Cycle tray icon mode",
            Self::CycleTrayMetric => "Cycle tray metric",
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "toggle" | "toggle_window" | "show_hide" => Ok(Self::ToggleWindow),
            "show" | "show_window" | "focus" => Ok(Self::ShowWindow),
            "hide" | "hide_window" | "minimize" => Ok(Self::HideWindow),
            "toggle_guard" | "guard" => Ok(Self::ToggleGuard),
            "toggle_game" | "toggle_game_mode" | "game_mode" | "gamemode" => {
                Ok(Self::ToggleGameMode)
            }
            "toggle_probalance" | "probalance" | "pb" => Ok(Self::ToggleProBalance),
            "apply" | "apply_now" => Ok(Self::ApplyNow),
            "trim" | "trim_now" | "clean_ram" => Ok(Self::TrimNow),
            "reload" | "reload_config" => Ok(Self::ReloadConfig),
            "cycle_tray_mode" | "next_tray_mode" => Ok(Self::CycleTrayMode),
            "cycle_tray_metric" | "next_tray_metric" => Ok(Self::CycleTrayMetric),
            other => bail!("Unknown action: {other}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotkeyBinding {
    pub combo: String,
    pub action: AppAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotkeySettings {
    #[serde(default = "default_hotkey_bindings")]
    pub bindings: Vec<HotkeyBinding>,
}

fn default_hotkey_bindings() -> Vec<HotkeyBinding> {
    vec![
        HotkeyBinding {
            combo: "Ctrl+Shift+T".into(),
            action: AppAction::ToggleWindow,
            enabled: true,
        },
        HotkeyBinding {
            combo: "Ctrl+Shift+M".into(),
            action: AppAction::ToggleGuard,
            enabled: true,
        },
        HotkeyBinding {
            combo: "Ctrl+Shift+G".into(),
            action: AppAction::ToggleGameMode,
            enabled: true,
        },
    ]
}

impl Default for HotkeySettings {
    fn default() -> Self {
        Self {
            bindings: default_hotkey_bindings(),
        }
    }
}

fn default_thrash_pages() -> f64 {
    25_000.0
}

fn default_thrash_disk() -> f64 {
    90.0
}

fn default_max_event_history() -> usize {
    500
}

fn default_poll_ms() -> u64 {
    2000
}

fn default_max_log_bytes() -> u64 {
    2 * 1024 * 1024
}

fn default_denylist() -> Vec<String> {
    vec![
        "git".into(),
        "git-remote-https".into(),
        "pnpm".into(),
        "npm".into(),
        "tsc".into(),
        "vp".into(),
    ]
}

impl Default for DaemonSettings {
    fn default() -> Self {
        Self {
            poll_interval_ms: default_poll_ms(),
            max_log_bytes: default_max_log_bytes(),
            short_lived_denylist: default_denylist(),
            skip_denylist: true,
            minimize_to_tray_on_close: true,
            start_minimized: false,
            keep_awake: false,
            default_start_page: StartPage::Performance,
            update_speed: UpdateSpeed::Normal,
            always_on_top: false,
            hide_when_minimized: false,
            low_impact_in_background: true,
            reset_changes_on_exit: true,
            confirm_eco_mode: false,
            enable_event_history: true,
            max_event_history: default_max_event_history(),
            debug_logging: false,
            notify_enabled: false,
            notify_power_plan: true,
            notify_monitoring: true,
            notify_errors: true,
            notify_game_mode: true,
            notify_silent_in_game: false,
            notify_level: NotifyLevel::All,
            hotkeys_enabled: false,
            use_dark_theme: true,
            minimize_on_use: false,
            check_updates_on_startup: false,
            include_prerelease_updates: false,
            cgroups_v2_enabled: false,
            etw_monitor_enabled: true,
            thrash_alerts_enabled: true,
            thrash_pages_per_sec: default_thrash_pages(),
            thrash_disk_pct: default_thrash_disk(),
            anti_stutter_owned_guid: None,
            anti_stutter_prev_guid: None,
            ifeo_owned_exes: Vec::new(),
            tray_icon: TrayIconConfig::default(),
            hotkeys: HotkeySettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub settings: DaemonSettings,
    #[serde(default)]
    pub probalance: ProBalanceSettings,
    #[serde(default)]
    pub smart_trim: SmartTrimSettings,
    #[serde(default)]
    pub game_mode: GameModeSettings,
    #[serde(default)]
    pub idle_saver: IdleSaverSettings,
    #[serde(default)]
    pub telemetry: TelemetrySettings,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_schema() -> u32 {
    SCHEMA_VERSION
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            settings: DaemonSettings::default(),
            probalance: ProBalanceSettings::default(),
            smart_trim: SmartTrimSettings::default(),
            game_mode: GameModeSettings::default(),
            idle_saver: IdleSaverSettings::default(),
            telemetry: TelemetrySettings::default(),
            rules: Vec::new(),
            updated_at: Utc::now(),
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("THREADLODGE_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Some(proj) = ProjectDirs::from("dev", "lodge", "ThreadLodge") {
        proj.config_dir().to_path_buf()
    } else {
        PathBuf::from(".threadlodge")
    }
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn backups_dir() -> PathBuf {
    app_data_dir().join("backups")
}

pub fn log_path() -> PathBuf {
    app_data_dir().join("threadlodge.log")
}

pub fn config_lock_path() -> PathBuf {
    app_data_dir().join("config.json.lock")
}

/// Returns a lightweight revision token (length, mtime nanos) to detect external config edits.
pub fn config_revision() -> Option<(u64, u128)> {
    let meta = fs::metadata(config_path()).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

#[cfg(windows)]
pub fn with_config_lock<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    let lock_path = config_lock_path();
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("Failed to open lock file {}", lock_path.display()))?;
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: std::ptr::null_mut(),
    };
    let handle = file.as_raw_handle() as *mut c_void;
    if unsafe { LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut ov) } == 0 {
        bail!("Failed to acquire config lock: {}", std::io::Error::last_os_error());
    }
    let res = f();
    unsafe {
        let _ = UnlockFileEx(handle, 0, 1, 0, &mut ov);
    }
    res
}

#[cfg(not(windows))]
pub fn with_config_lock<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

pub fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = path.with_file_name(format!("{fname}.{pid}.{seq}.{nanos}.tmp"));
    let write_res = fs::write(&tmp, data);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("Failed to write {}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("Failed to replace {}", path.display()));
    }
    Ok(())
}

/// Atomically loads, mutates, and saves `config.json` under an exclusive cross-process lock.
pub fn update_config<R>(f: impl FnOnce(&mut Config) -> Result<R>) -> Result<(Config, R)> {
    with_config_lock(|| {
        let mut cfg = load_config_unlocked()?;
        let res = f(&mut cfg)?;
        save_config_unlocked(&mut cfg)?;
        Ok((cfg, res))
    })
}

fn load_config_unlocked() -> Result<Config> {
    let path = config_path();
    if !path.exists() {
        return Ok(Config::default());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read config at {}", path.display()))?;
    let cfg: Config = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse config at {}", path.display()))?;
    Ok(cfg)
}

fn save_config_unlocked(cfg: &mut Config) -> Result<PathBuf> {
    cfg.updated_at = Utc::now();
    let path = config_path();
    let data = serde_json::to_string_pretty(cfg)?;
    atomic_write_file(&path, data.as_bytes())?;
    Ok(path)
}

pub fn load_config() -> Result<Config> {
    load_config_unlocked()
}

/// Saves `cfg` only if the on-disk revision still matches `expected_rev`, checked
/// atomically while holding the cross-process config lock.
pub fn save_config_if_revision(
    cfg: &mut Config,
    expected_rev: Option<(u64, u128)>,
) -> Result<(PathBuf, Option<(u64, u128)>)> {
    with_config_lock(|| {
        let cur_rev = config_revision();
        if cur_rev != expected_rev {
            bail!("Config changed on disk externally — reload before saving");
        }
        let path = save_config_unlocked(cfg)?;
        Ok((path, config_revision()))
    })
}

pub fn export_backup(label: Option<&str>) -> Result<PathBuf> {
    let cfg = load_config()?;
    let dir = backups_dir();
    fs::create_dir_all(&dir)?;
    let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let suffix = label
        .map(|s| {
            let clean: String = s
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if clean.is_empty() {
                String::new()
            } else {
                format!("_{clean}")
            }
        })
        .unwrap_or_default();
    let mut out = dir.join(format!("backup_{ts}{suffix}.json"));
    let mut attempt = 1u32;
    while out.exists() {
        out = dir.join(format!("backup_{ts}_{attempt}{suffix}.json"));
        attempt += 1;
    }
    let data = serde_json::to_string_pretty(&cfg)?;
    atomic_write_file(&out, data.as_bytes())?;
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupEntry {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_utc: String,
}

pub fn list_backups() -> Result<Vec<BackupEntry>> {
    let dir = backups_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let meta = entry.metadata()?;
        let modified: DateTime<Utc> = meta.modified()?.into();
        entries.push(BackupEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
            size_bytes: meta.len(),
            modified_utc: modified.to_rfc3339(),
        });
    }
    entries.sort_by(|a, b| b.modified_utc.cmp(&a.modified_utc));
    Ok(entries)
}

pub fn delete_backup(path_or_name: &str) -> Result<()> {
    let dir = backups_dir();
    let candidate = Path::new(path_or_name);
    let target = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        dir.join(candidate)
    };
    let canon_dir = fs::canonicalize(&dir)?;
    let canon_target = fs::canonicalize(&target)?;
    if !canon_target.starts_with(&canon_dir) {
        bail!("Refusing to delete file outside backups directory");
    }
    fs::remove_file(&canon_target)?;
    Ok(())
}

pub fn restore_backup(path_or_name: &str) -> Result<Config> {
    let candidate = PathBuf::from(path_or_name);
    let path = if candidate.exists() {
        candidate
    } else {
        backups_dir().join(path_or_name)
    };
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Backup not found or unreadable: {}", path.display()))?;
    let mut cfg: Config = serde_json::from_str(&raw)
        .with_context(|| format!("Invalid backup JSON: {}", path.display()))?;
    // Require safety backup + replacement inside one exclusive config transaction.
    with_config_lock(|| {
        if config_path().exists() {
            export_backup(Some("pre_restore"))
                .context("Failed to create safety backup before restore")?;
        }
        save_config_unlocked(&mut cfg)?;
        Ok(())
    })?;
    Ok(cfg)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImportSource {
    Auto,
    ThreadPilot,
    ProcessLasso,
    ThreadLodgeJson,
    Csv,
}

impl ImportSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto-detect file",
            Self::ThreadPilot => "ThreadPilot (persistent_rules.json)",
            Self::ProcessLasso => "Process Lasso (prolasso.ini)",
            Self::ThreadLodgeJson => "ThreadLodge JSON / Backup",
            Self::Csv => "CSV Rules (.csv)",
        }
    }

    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "auto" => Ok(Self::Auto),
            "threadpilot" | "thread_pilot" | "tp" => Ok(Self::ThreadPilot),
            "processlasso" | "process_lasso" | "lasso" | "prolasso" | "ini" => Ok(Self::ProcessLasso),
            "threadlodge" | "thread_lodge" | "json" | "backup" => Ok(Self::ThreadLodgeJson),
            "csv" => Ok(Self::Csv),
            other => bail!("Unknown import source: {other}"),
        }
    }

    pub fn default_path(self) -> Option<PathBuf> {
        match self {
            Self::ThreadPilot => default_threadpilot_rules_path(),
            Self::ProcessLasso => default_process_lasso_path(),
            Self::ThreadLodgeJson => list_backups()
                .ok()
                .and_then(|v| v.into_iter().next().map(|b| PathBuf::from(b.path))),
            Self::Auto | Self::Csv => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub source: String,
    pub format_detected: String,
    pub total_in_source: usize,
    pub imported: usize,
    pub skipped_disabled: usize,
    pub backup_created: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TpRule {
    id: Option<String>,
    name: Option<String>,
    is_enabled: Option<bool>,
    process_name: String,
    executable_path: Option<String>,
    legacy_affinity_mask: Option<u64>,
    priority: Option<u32>,
    memory_priority: Option<u32>,
    io_priority: Option<u32>,
    efficiency_mode: Option<bool>,
    apply_affinity_on_start: Option<bool>,
    apply_priority_on_start: Option<bool>,
    apply_memory_priority_on_start: Option<bool>,
    apply_io_priority_on_start: Option<bool>,
    apply_efficiency_mode_on_start: Option<bool>,
    description: Option<String>,
}

pub fn default_threadpilot_rules_path() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    let p = PathBuf::from(appdata)
        .join("ThreadPilot")
        .join("persistent_rules.json");
    p.exists().then_some(p)
}

pub fn default_process_lasso_path() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("PROGRAMDATA")
            .map(|d| PathBuf::from(d).join("ProcessLasso").join("config").join("prolasso.ini")),
        std::env::var_os("APPDATA")
            .map(|d| PathBuf::from(d).join("ProcessLasso").join("config").join("prolasso.ini")),
        std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join("ProcessLasso").join("config").join("prolasso.ini")),
    ];
    candidates.into_iter().flatten().find(|p| p.exists())
}

fn blank_rule(proc_norm: String, id: String, name: String, enabled: bool) -> Rule {
    Rule {
        id,
        name,
        process_name: proc_norm,
        os: RuleOs::Any,
        executable_path: None,
        enabled,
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
    }
}

fn upsert_rule(rules: &mut Vec<Rule>, new_rule: Rule) {
    let proc_norm = new_rule.normalized_process_name();
    if let Some(slot) = rules
        .iter_mut()
        .find(|x| x.normalized_process_name() == proc_norm && x.executable_path == new_rule.executable_path)
    {
        *slot = new_rule;
    } else {
        rules.push(new_rule);
    }
}

fn decode_text_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    // Heuristic for BOM-less UTF-16LE (common in some INI exports).
    if bytes.len() >= 4 && bytes.iter().skip(1).step_by(2).take(32).filter(|&&b| b == 0).count() > 8 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_bool_loose(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

fn parse_affinity_mask_loose(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().filter(|&m| m > 0);
    }
    if let Ok(m) = t.parse::<u64>() {
        return (m > 0).then_some(m);
    }
    // Try semicolon/comma-separated CPU ranges like "0-3;5-7".
    let range_str = t.replace(';', ",");
    if let Ok(cpus) = parse_cpu_sets(&range_str) {
        let mut mask = 0u64;
        for c in cpus {
            if c < 64 {
                mask |= 1u64 << c;
            }
        }
        return (mask > 0).then_some(mask);
    }
    None
}

fn parse_threadpilot_str(raw: &str) -> Result<(Vec<Rule>, usize)> {
    let tp_rules: Vec<TpRule> =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).context("Failed to parse ThreadPilot rules JSON")?;
    let total = tp_rules.len();
    let mut out = Vec::with_capacity(total);
    for r in tp_rules {
        let proc_norm = normalize_proc_name(&r.process_name);
        if proc_norm.is_empty() {
            continue;
        }
        let enabled = r.is_enabled.unwrap_or(true);
        let id = r
            .id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("tp_{proc_norm}"));
        let name = r.name.unwrap_or_else(|| format!("{proc_norm} rule"));
        let mut rule = blank_rule(proc_norm, id, name, enabled);
        rule.executable_path = r.executable_path;
        rule.priority = if r.apply_priority_on_start.unwrap_or(true) {
            r.priority.and_then(PriorityClass::from_win32)
        } else {
            None
        };
        rule.affinity_mask = if r.apply_affinity_on_start.unwrap_or(false) {
            r.legacy_affinity_mask.filter(|&m| m > 0)
        } else {
            None
        };
        rule.io_priority = if r.apply_io_priority_on_start.unwrap_or(false) {
            r.io_priority.and_then(IoPriority::from_win32)
        } else {
            None
        };
        rule.memory_priority = if r.apply_memory_priority_on_start.unwrap_or(false) {
            r.memory_priority.and_then(MemoryPriority::from_win32)
        } else {
            None
        };
        rule.efficiency_mode = if r.apply_efficiency_mode_on_start.unwrap_or(false) {
            r.efficiency_mode
        } else {
            None
        };
        rule.description = r.description;
        out.push(rule);
    }
    Ok((out, total))
}

fn parse_threadlodge_json_str(raw: &str) -> Result<(Vec<Rule>, usize)> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('[') {
        let rules: Vec<Rule> = serde_json::from_str(trimmed).context("Failed to parse rules JSON array")?;
        let total = rules.len();
        return Ok((rules, total));
    }
    let cfg: Config = serde_json::from_str(trimmed).context("Failed to parse ThreadLodge config/backup JSON")?;
    let total = cfg.rules.len();
    Ok((cfg.rules, total))
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' if cur.is_empty() => in_quotes = true,
            ',' if !in_quotes => {
                fields.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

fn parse_csv_rules_str(raw: &str) -> Result<(Vec<Rule>, usize, Vec<String>)> {
    let mut warnings = Vec::new();
    let mut lines = raw
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let Some(first) = lines.next() else {
        return Ok((Vec::new(), 0, warnings));
    };
    let first_cols = split_csv_line(first);
    let norm_cols: Vec<String> = first_cols
        .iter()
        .map(|s| s.trim().to_ascii_lowercase().replace(['-', ' '], "_"))
        .collect();
    let has_header = norm_cols.iter().any(|c| {
        matches!(
            c.as_str(),
            "process_name" | "process" | "exe" | "image" | "priority" | "io_priority" | "memory_priority"
        )
    });

    let mut data_rows: Vec<Vec<String>> = Vec::new();
    let headers: Vec<String> = if has_header {
        norm_cols
    } else {
        data_rows.push(first_cols);
        vec![
            "process_name".into(),
            "priority".into(),
            "io_priority".into(),
            "memory_priority".into(),
            "efficiency_mode".into(),
        ]
    };
    for line in lines {
        data_rows.push(split_csv_line(line));
    }

    let mut out = Vec::new();
    let total = data_rows.len();
    for (idx, row) in data_rows.into_iter().enumerate() {
        let mut proc_raw = String::new();
        let mut rule_name = String::new();
        let mut exe_path = None;
        let mut enabled = true;
        let mut priority = None;
        let mut io_priority = None;
        let mut memory_priority = None;
        let mut page_priority = None;
        let mut affinity_mask = None;
        let mut cpu_sets = None;
        let mut cpu_preset = None;
        let mut cpu_cap_pct = None;
        let mut gpu_priority = None;
        let mut gpu_preference = None;
        let mut keep_precise_timers = None;
        let mut efficiency_mode = None;
        let mut disallowed = None;
        let mut keep_awake = None;
        let mut description = None;

        for (ci, col) in headers.iter().enumerate() {
            let val = row.get(ci).map(|s| s.trim()).unwrap_or("");
            if val.is_empty() {
                continue;
            }
            match col.as_str() {
                "process_name" | "process" | "exe" | "image" => proc_raw = val.to_string(),
                "rule_name" => rule_name = val.to_string(),
                "name" => {
                    if proc_raw.is_empty() && !headers.iter().any(|h| matches!(h.as_str(), "process_name" | "process" | "exe" | "image")) {
                        proc_raw = val.to_string();
                    } else {
                        rule_name = val.to_string();
                    }
                }
                "executable_path" | "path" | "exe_path" => exe_path = Some(val.to_string()),
                "enabled" => {
                    if let Some(b) = parse_bool_loose(val) {
                        enabled = b;
                    }
                }
                "priority" | "priority_class" => match PriorityClass::parse_loose(val) {
                    Ok(p) => priority = Some(p),
                    Err(e) => warnings.push(format!("Row {}: {e}", idx + 1)),
                },
                "io_priority" | "io" => match IoPriority::parse_loose(val) {
                    Ok(p) => io_priority = Some(p),
                    Err(e) => warnings.push(format!("Row {}: {e}", idx + 1)),
                },
                "memory_priority" | "mem_priority" | "mem" => match MemoryPriority::parse_loose(val) {
                    Ok(p) => memory_priority = Some(p),
                    Err(e) => warnings.push(format!("Row {}: {e}", idx + 1)),
                },
                "page_priority" => page_priority = val.parse::<u32>().ok(),
                "affinity" | "affinity_mask" => affinity_mask = parse_affinity_mask_loose(val),
                "cpu_sets" => match parse_cpu_sets(val) {
                    Ok(s) => cpu_sets = Some(s),
                    Err(e) => warnings.push(format!("Row {}: cpu_sets {e}", idx + 1)),
                },
                "cpu_preset" | "preset" => match CpuPreset::parse_loose(val) {
                    Ok(p) => cpu_preset = Some(p),
                    Err(e) => warnings.push(format!("Row {}: {e}", idx + 1)),
                },
                "cpu_cap_pct" | "cpu_cap" => cpu_cap_pct = val.parse::<u32>().ok().filter(|&v| (1..=100).contains(&v)),
                "gpu_priority" => gpu_priority = GpuPriority::parse_loose(val).ok(),
                "gpu_preference" | "gpu_pref" => gpu_preference = GpuPreference::parse_loose(val).ok(),
                "keep_precise_timers" | "precise_timers" => keep_precise_timers = parse_bool_loose(val),
                "efficiency_mode" | "eco" | "eco_mode" => efficiency_mode = parse_bool_loose(val),
                "disallowed" => disallowed = parse_bool_loose(val),
                "keep_awake" => keep_awake = parse_bool_loose(val),
                "description" | "notes" => description = Some(val.to_string()),
                _ => {}
            }
        }

        let norm = normalize_proc_name(&proc_raw);
        if norm.is_empty() {
            warnings.push(format!("Row {}: missing process_name", idx + 1));
            continue;
        }
        let id = format!("csv_{norm}");
        let name = if rule_name.is_empty() {
            format!("{norm} rule")
        } else {
            rule_name
        };
        let mut rule = blank_rule(norm, id, name, enabled);
        rule.executable_path = exe_path;
        rule.priority = priority;
        rule.io_priority = io_priority;
        rule.memory_priority = memory_priority;
        rule.page_priority = page_priority;
        rule.affinity_mask = affinity_mask;
        rule.cpu_sets = cpu_sets;
        rule.cpu_preset = cpu_preset;
        rule.cpu_cap_pct = cpu_cap_pct;
        rule.gpu_priority = gpu_priority;
        rule.gpu_preference = gpu_preference;
        rule.keep_precise_timers = keep_precise_timers;
        rule.efficiency_mode = efficiency_mode;
        rule.disallowed = disallowed;
        rule.keep_awake = keep_awake;
        rule.description = description;
        out.push(rule);
    }
    Ok((out, total, warnings))
}

fn split_proc_name_and_path(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.contains('\\') || trimmed.contains('/') {
        let base = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(trimmed);
        (normalize_proc_name(base), Some(trimmed.to_string()))
    } else {
        (normalize_proc_name(trimmed), None)
    }
}

fn parse_lasso_priority(s: &str) -> Option<PriorityClass> {
    let t = s.trim().to_ascii_lowercase();
    if let Ok(code) = t.parse::<u32>() {
        return PriorityClass::from_win32(code);
    }
    PriorityClass::parse_loose(&t).ok()
}

fn parse_lasso_io(s: &str) -> Option<IoPriority> {
    let t = s.trim().to_ascii_lowercase();
    if let Ok(code) = t.parse::<u32>() {
        return IoPriority::from_win32(code);
    }
    IoPriority::parse_loose(&t).ok()
}

fn parse_lasso_mem(s: &str) -> Option<MemoryPriority> {
    let t = s.trim().to_ascii_lowercase();
    if let Ok(code) = t.parse::<u32>() {
        return MemoryPriority::from_win32(code);
    }
    MemoryPriority::parse_loose(&t).ok()
}

fn parse_process_lasso_ini_str(raw: &str) -> Result<(Vec<Rule>, usize, Vec<String>)> {
    use std::collections::BTreeMap;
    let mut warnings = Vec::new();
    let mut map: BTreeMap<String, Rule> = BTreeMap::new();

    fn get_or_insert<'a>(
        map: &'a mut BTreeMap<String, Rule>,
        raw_proc: &str,
    ) -> Option<&'a mut Rule> {
        let (norm, exe) = split_proc_name_and_path(raw_proc);
        if norm.is_empty() {
            return None;
        }
        let entry = map.entry(norm.clone()).or_insert_with(|| {
            let mut r = blank_rule(norm.clone(), format!("pl_{norm}"), format!("{norm} rule"), true);
            r.description = Some("Imported from Process Lasso".into());
            r
        });
        if entry.executable_path.is_none() && exe.is_some() {
            entry.executable_path = exe;
        }
        Some(entry)
    }

    for line in raw.trim_start_matches('\u{feff}').lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') || t.starts_with('#') || t.starts_with('[') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        let parts: Vec<&str> = val.split(',').map(str::trim).collect();
        match key.as_str() {
            "defaultpriorities" => {
                for pair in parts.chunks_exact(2) {
                    if let Some(prio) = parse_lasso_priority(pair[1]) {
                        if let Some(r) = get_or_insert(&mut map, pair[0]) {
                            r.priority = Some(prio);
                        }
                    } else if !pair[0].is_empty() {
                        warnings.push(format!("Skipped priority '{}' for {}", pair[1], pair[0]));
                    }
                }
            }
            "defaultaffinitiesex" => {
                // Process Lasso format: proc.exe,group,cpus (triples) — fallback to pairs if len % 2 == 0 and len % 3 != 0
                if parts.len() % 3 == 0 {
                    for triple in parts.chunks_exact(3) {
                        let spec = triple[2];
                        if let Some(mask) = parse_affinity_mask_loose(spec) {
                            if let Some(r) = get_or_insert(&mut map, triple[0]) {
                                r.affinity_mask = Some(mask);
                            }
                        } else if !triple[0].is_empty() && !spec.is_empty() {
                            warnings.push(format!("Skipped affinity '{}' for {}", spec, triple[0]));
                        }
                    }
                } else {
                    for pair in parts.chunks_exact(2) {
                        if let Some(mask) = parse_affinity_mask_loose(pair[1])
                            && let Some(r) = get_or_insert(&mut map, pair[0])
                        {
                            r.affinity_mask = Some(mask);
                        }
                    }
                }
            }
            "defaultaffinities" => {
                for pair in parts.chunks_exact(2) {
                    if let Some(mask) = parse_affinity_mask_loose(pair[1])
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.affinity_mask = Some(mask);
                    }
                }
            }
            "defaultcpusets" => {
                for pair in parts.chunks_exact(2) {
                    let norm_set = pair[1].replace(';', ",");
                    if let Ok(sets) = parse_cpu_sets(&norm_set)
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.cpu_sets = Some(sets);
                    }
                }
            }
            "iopriorities" | "defaultiopriorities" => {
                for pair in parts.chunks_exact(2) {
                    if let Some(io) = parse_lasso_io(pair[1])
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.io_priority = Some(io);
                    }
                }
            }
            "memorypriorities" | "defaultmemorypriorities" => {
                for pair in parts.chunks_exact(2) {
                    if let Some(mp) = parse_lasso_mem(pair[1])
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.memory_priority = Some(mp);
                    }
                }
            }
            "efficiencymodes" | "defaultefficiencymodes" => {
                for pair in parts.chunks_exact(2) {
                    if let Some(b) = parse_bool_loose(pair[1])
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.efficiency_mode = Some(b);
                    }
                }
            }
            "gpupriorities" | "defaultgpupriorities" => {
                for pair in parts.chunks_exact(2) {
                    if let Ok(gp) = GpuPriority::parse_loose(pair[1])
                        && let Some(r) = get_or_insert(&mut map, pair[0])
                    {
                        r.gpu_priority = Some(gp);
                    }
                }
            }
            "keepawakeprocesses" | "sleepdisabledprocesses" => {
                for proc_raw in parts {
                    if let Some(r) = get_or_insert(&mut map, proc_raw) {
                        r.keep_awake = Some(true);
                    }
                }
            }
            "disallowedprocesses" => {
                for proc_raw in parts {
                    if let Some(r) = get_or_insert(&mut map, proc_raw) {
                        r.disallowed = Some(true);
                    }
                }
            }
            _ => {}
        }
    }

    let rules: Vec<Rule> = map.into_values().collect();
    let total = rules.len();
    Ok((rules, total, warnings))
}

fn detect_import_source(source_path: &Path, raw: &str) -> ImportSource {
    let ext = source_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "ini" => return ImportSource::ProcessLasso,
        "csv" => return ImportSource::Csv,
        _ => {}
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')) {
        if v.is_object() && v.get("rules").is_some() {
            return ImportSource::ThreadLodgeJson;
        }
        if let Some(arr) = v.as_array() {
            if let Some(first) = arr.first() {
                if first.get("ProcessName").is_some() {
                    return ImportSource::ThreadPilot;
                }
                if first.get("process_name").is_some() {
                    return ImportSource::ThreadLodgeJson;
                }
            }
            return ImportSource::ThreadLodgeJson;
        }
    }
    if raw.contains("DefaultPriorities=") || raw.contains("[ProcessDefaults]") {
        ImportSource::ProcessLasso
    } else if raw.contains(',') && raw.lines().count() >= 1 {
        ImportSource::Csv
    } else {
        ImportSource::ThreadLodgeJson
    }
}

pub fn import_rules_from_str(
    source: ImportSource,
    source_label: &str,
    hint_path: &Path,
    raw: &str,
    include_disabled: bool,
    replace: bool,
) -> Result<ImportSummary> {
    let resolved = match source {
        ImportSource::Auto => detect_import_source(hint_path, raw),
        other => other,
    };

    let (parsed, total_in_source, warnings) = match resolved {
        ImportSource::ThreadPilot => {
            let (r, t) = parse_threadpilot_str(raw)?;
            (r, t, Vec::new())
        }
        ImportSource::ProcessLasso => parse_process_lasso_ini_str(raw)?,
        ImportSource::ThreadLodgeJson => {
            let (r, t) = parse_threadlodge_json_str(raw)?;
            (r, t, Vec::new())
        }
        ImportSource::Csv => parse_csv_rules_str(raw)?,
        ImportSource::Auto => unreachable!(),
    };

    let backup_label = match resolved {
        ImportSource::ThreadPilot => "pre_tp_import",
        ImportSource::ProcessLasso => "pre_pl_import",
        ImportSource::ThreadLodgeJson => "pre_json_import",
        ImportSource::Csv => "pre_csv_import",
        ImportSource::Auto => "pre_import",
    };
    let backup_path = export_backup(Some(backup_label))?;
    let mut imported = 0usize;
    let mut skipped_disabled = 0usize;
    with_config_lock(|| {
        let mut cfg = load_config_unlocked()?;
        if replace {
            cfg.rules.clear();
        }
        for mut r in parsed {
            if !r.enabled && !include_disabled {
                skipped_disabled += 1;
                continue;
            }
            r.process_name = normalize_proc_name(&r.process_name);
            if r.process_name.is_empty() {
                continue;
            }
            if r.id.trim().is_empty() {
                r.id = make_rule_id(&r.process_name);
            }
            r.updated_at = Utc::now();
            upsert_rule(&mut cfg.rules, r);
            imported += 1;
        }
        save_config_unlocked(&mut cfg)?;
        Ok(())
    })?;
    Ok(ImportSummary {
        source: source_label.to_string(),
        format_detected: resolved.label().to_string(),
        total_in_source,
        imported,
        skipped_disabled,
        backup_created: backup_path.to_string_lossy().into_owned(),
        warnings,
    })
}

pub fn import_rules(
    source: ImportSource,
    source_path: &Path,
    include_disabled: bool,
    replace: bool,
) -> Result<ImportSummary> {
    let bytes = fs::read(source_path)
        .with_context(|| format!("Failed to read {}", source_path.display()))?;
    let raw = decode_text_bytes(&bytes);
    let label = source_path.to_string_lossy().into_owned();
    import_rules_from_str(source, &label, source_path, &raw, include_disabled, replace)
}

pub fn import_threadpilot_rules(
    source_path: &Path,
    include_disabled: bool,
    replace: bool,
) -> Result<ImportSummary> {
    import_rules(ImportSource::ThreadPilot, source_path, include_disabled, replace)
}

pub fn make_rule_id(process_name: &str) -> String {
    let norm = normalize_proc_name(process_name);
    let ts = Utc::now().timestamp_millis();
    format!("{norm}_{ts}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_process_names() {
        assert_eq!(normalize_proc_name("Robocopy.EXE"), "robocopy");
        assert_eq!(normalize_proc_name("  git  "), "git");
    }

    #[test]
    fn maps_win32_priorities() {
        assert_eq!(
            PriorityClass::from_win32(16384),
            Some(PriorityClass::BelowNormal)
        );
        assert_eq!(
            PriorityClass::from_win32(32768),
            Some(PriorityClass::AboveNormal)
        );
        assert_eq!(PriorityClass::from_win32(128), Some(PriorityClass::High));
        assert_eq!(PriorityClass::BelowNormal.to_win32(), 16384);
    }

    #[test]
    fn parses_loose_priority_strings() {
        assert_eq!(
            PriorityClass::parse_loose("below-normal").unwrap(),
            PriorityClass::BelowNormal
        );
        assert_eq!(
            PriorityClass::parse_loose("Above Normal").unwrap(),
            PriorityClass::AboveNormal
        );
    }

    #[test]
    fn parses_loose_memory_priority() {
        assert_eq!(MemoryPriority::parse_loose("very-low").unwrap(), MemoryPriority::VeryLow);
        assert_eq!(MemoryPriority::parse_loose("4").unwrap(), MemoryPriority::BelowNormal);
        assert_eq!(MemoryPriority::parse_loose("Normal").unwrap(), MemoryPriority::Normal);
    }

    #[test]
    fn parses_cpu_set_ranges() {
        assert_eq!(parse_cpu_sets("0, 2-4, 4, 7").unwrap(), vec![0, 2, 3, 4, 7]);
        assert!(parse_cpu_sets("5-2").is_err());
    }

    #[test]
    fn loads_legacy_config_with_defaults() {
        let raw = r#"{"schema_version":1,"rules":[{"id":"r1","name":"foo","process_name":"foo","enabled":true,"priority":"below_normal"}]}"#;
        let cfg: Config = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].cpu_sets, None);
        assert_eq!(cfg.rules[0].cpu_preset, None);
        assert_eq!(cfg.rules[0].disallowed, None);
        assert!(cfg.probalance.enabled);
        assert!(cfg.probalance.afk_full_compute);
        assert!(cfg.probalance.boost_foreground);
        assert!(cfg.probalance.lower_io_priority);
        assert!(cfg.probalance.lower_page_priority);
        assert!(cfg.probalance.disable_boost_on_restraint);
        assert!(!cfg.smart_trim.enabled);
        assert_eq!(cfg.smart_trim.min_ram_load_pct, 80);
        assert!(!cfg.game_mode.enabled);
        assert!(cfg.game_mode.auto_detect_fullscreen);
        assert!(!cfg.idle_saver.enabled);
        assert!(cfg.settings.minimize_to_tray_on_close);
    }

    #[test]
    fn wildcard_matching_works() {
        assert!(wildcard_match("rust*", "rustc"));
        assert!(wildcard_match("*.tmp", "build.TMP"));
        assert!(wildcard_match("node?", "node1"));
        assert!(!wildcard_match("node?", "node12"));
        assert!(wildcard_match("chrome", "chrome"));
    }

    #[test]
    fn parses_gpu_preference_strings() {
        assert_eq!(GpuPreference::parse_loose("auto").unwrap(), GpuPreference::Auto);
        assert_eq!(GpuPreference::parse_loose("iGPU").unwrap(), GpuPreference::PowerSaving);
        assert_eq!(GpuPreference::parse_loose("high-performance").unwrap(), GpuPreference::HighPerformance);
        assert_eq!(GpuPreference::HighPerformance.to_pref_num(), 2);
    }

    #[test]
    fn parses_process_lasso_ini_rules() {
        let ini = r#"
[ProcessDefaults]
DefaultPriorities=chrome.exe,below normal,game.exe,high
DefaultAffinitiesEx=game.exe,0,0-3;4-5
IOPriorities=chrome.exe,low
MemoryPriorities=chrome.exe,below normal
EfficiencyModes=chrome.exe,1
DisallowedProcesses=telemetry.exe
"#;
        let (rules, total, _warnings) = parse_process_lasso_ini_str(ini).unwrap();
        assert_eq!(total, 3);
        let chrome = rules.iter().find(|r| r.process_name == "chrome").unwrap();
        assert_eq!(chrome.priority, Some(PriorityClass::BelowNormal));
        assert_eq!(chrome.io_priority, Some(IoPriority::Low));
        assert_eq!(chrome.memory_priority, Some(MemoryPriority::BelowNormal));
        assert_eq!(chrome.efficiency_mode, Some(true));
        let game = rules.iter().find(|r| r.process_name == "game").unwrap();
        assert_eq!(game.priority, Some(PriorityClass::High));
        assert_eq!(game.affinity_mask, Some(0b11_1111));
        let tel = rules.iter().find(|r| r.process_name == "telemetry").unwrap();
        assert_eq!(tel.disallowed, Some(true));
    }

    #[test]
    fn parses_csv_rules_with_headers() {
        let csv = "process_name,priority,io_priority,memory_priority,efficiency_mode,gpu_preference,enabled,description\n\
                   \"Code.exe\",above_normal,high,normal,false,high_performance,true,\"Editor rule\"\n\
                   discord.exe,below_normal,low,below_normal,true,igpu,false,Background\n";
        let (rules, total, warnings) = parse_csv_rules_str(csv).unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(total, 2);
        assert_eq!(rules[0].process_name, "code");
        assert_eq!(rules[0].priority, Some(PriorityClass::AboveNormal));
        assert_eq!(rules[0].gpu_preference, Some(GpuPreference::HighPerformance));
        assert_eq!(rules[0].description.as_deref(), Some("Editor rule"));
        assert!(!rules[1].enabled);
        assert_eq!(rules[1].efficiency_mode, Some(true));
        assert_eq!(rules[1].gpu_preference, Some(GpuPreference::PowerSaving));
    }

    #[test]
    fn detects_import_source_formats() {
        assert_eq!(detect_import_source(Path::new("prolasso.ini"), ""), ImportSource::ProcessLasso);
        assert_eq!(detect_import_source(Path::new("rules.csv"), ""), ImportSource::Csv);
        assert_eq!(
            detect_import_source(Path::new("x.json"), r#"[{"ProcessName":"foo.exe"}]"#),
            ImportSource::ThreadPilot
        );
        assert_eq!(
            detect_import_source(Path::new("x.json"), r#"[{"process_name":"foo"}]"#),
            ImportSource::ThreadLodgeJson
        );
        assert_eq!(
            detect_import_source(Path::new("x.json"), r#"{"schema_version":1,"rules":[]}"#),
            ImportSource::ThreadLodgeJson
        );
    }

    #[test]
    fn rule_os_scoping_and_defaults() {
        assert_eq!(RuleOs::parse_loose("win").unwrap(), RuleOs::Windows);
        assert_eq!(RuleOs::parse_loose("linux").unwrap(), RuleOs::Linux);
        assert_eq!(RuleOs::parse_loose("all").unwrap(), RuleOs::Any);
        assert!(RuleOs::parse_loose("beos").is_err());
        assert!(RuleOs::Any.applies_to_current_os());
        #[cfg(target_os = "windows")]
        {
            assert!(RuleOs::Windows.applies_to_current_os());
            assert!(!RuleOs::Linux.applies_to_current_os());
        }
        #[cfg(target_os = "linux")]
        {
            assert!(!RuleOs::Windows.applies_to_current_os());
            assert!(RuleOs::Linux.applies_to_current_os());
        }
        let r = blank_rule("brave".into(), "id1".into(), "Brave".into(), true);
        assert_eq!(r.os, RuleOs::Any);
        let j = serde_json::to_string(&r).unwrap();
        let back: Rule = serde_json::from_str(&j).unwrap();
        assert_eq!(back.os, RuleOs::Any);
    }
}
