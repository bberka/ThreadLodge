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
pub enum PresetKind {
    LinuxSmooth,
    CompetitiveGaming,
    BatterySilent,
    DevWorkstation,
}

impl PresetKind {
    pub fn parse_loose(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
            "linux" | "linux_smooth" | "smooth" => Ok(Self::LinuxSmooth),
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
            "Linux Smooth"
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub process_name: String,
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
}

pub fn normalize_proc_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

pub fn parse_cpu_sets(s: &str) -> Result<Vec<u32>> {
    let mut out = Vec::new();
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
            for i in start..=end {
                if !out.contains(&i) {
                    out.push(i);
                }
            }
        } else {
            let idx: u32 = t.parse().with_context(|| format!("Invalid CPU index: {t}"))?;
            if !out.contains(&idx) {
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

pub fn load_config() -> Result<Config> {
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

pub fn save_config(cfg: &mut Config) -> Result<PathBuf> {
    cfg.updated_at = Utc::now();
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(cfg)?;
    fs::write(&tmp, data).with_context(|| format!("Failed to write {}", tmp.display()))?;
    fs::rename(&tmp, &path).with_context(|| format!("Failed to replace {}", path.display()))?;
    Ok(path)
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
    let out = dir.join(format!("backup_{ts}{suffix}.json"));
    let data = serde_json::to_string_pretty(&cfg)?;
    fs::write(&out, data)?;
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
    let _ = export_backup(Some("pre_restore"));
    save_config(&mut cfg)?;
    Ok(cfg)
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub source: String,
    pub total_in_source: usize,
    pub imported: usize,
    pub skipped_disabled: usize,
    pub backup_created: String,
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

pub fn import_threadpilot_rules(
    source_path: &Path,
    include_disabled: bool,
    replace: bool,
) -> Result<ImportSummary> {
    let raw = fs::read_to_string(source_path)
        .with_context(|| format!("Failed to read {}", source_path.display()))?;
    let tp_rules: Vec<TpRule> = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse ThreadPilot rules at {}", source_path.display()))?;

    let backup_path = export_backup(Some("pre_tp_import"))?;
    let mut cfg = if replace {
        let existing = load_config().unwrap_or_default();
        Config {
            settings: existing.settings,
            rules: Vec::new(),
            ..Config::default()
        }
    } else {
        load_config()?
    };

    let mut imported = 0usize;
    let mut skipped_disabled = 0usize;

    for r in &tp_rules {
        let enabled = r.is_enabled.unwrap_or(true);
        if !enabled && !include_disabled {
            skipped_disabled += 1;
            continue;
        }
        let proc_norm = normalize_proc_name(&r.process_name);
        let id = r
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("tp_{proc_norm}"));
        let priority = if r.apply_priority_on_start.unwrap_or(true) {
            r.priority.and_then(PriorityClass::from_win32)
        } else {
            None
        };
        let affinity_mask = if r.apply_affinity_on_start.unwrap_or(false) {
            r.legacy_affinity_mask.filter(|&m| m > 0)
        } else {
            None
        };
        let io_priority = if r.apply_io_priority_on_start.unwrap_or(false) {
            r.io_priority.and_then(IoPriority::from_win32)
        } else {
            None
        };
        let memory_priority = if r.apply_memory_priority_on_start.unwrap_or(false) {
            r.memory_priority.and_then(MemoryPriority::from_win32)
        } else {
            None
        };
        let efficiency_mode = if r.apply_efficiency_mode_on_start.unwrap_or(false) {
            r.efficiency_mode
        } else {
            None
        };

        let new_rule = Rule {
            id: id.clone(),
            name: r.name.clone().unwrap_or_else(|| format!("{proc_norm} rule")),
            process_name: proc_norm.clone(),
            executable_path: r.executable_path.clone(),
            enabled,
            priority,
            affinity_mask,
            cpu_sets: None,
            cpu_preset: None,
            cpu_cap_pct: None,
            ideal_processor: None,
            io_priority,
            memory_priority,
            page_priority: None,
            gpu_priority: None,
            efficiency_mode,
            power_plan_guid: None,
            instance_balancer: None,
            inherit_children: None,
            keep_awake: None,
            pinned: None,
            watchdog: None,
            watchdog_args: None,
            disallowed: None,
            description: r.description.clone(),
            updated_at: Utc::now(),
        };

        if let Some(slot) = cfg
            .rules
            .iter_mut()
            .find(|x| x.normalized_process_name() == proc_norm && x.executable_path == new_rule.executable_path)
        {
            *slot = new_rule;
        } else {
            cfg.rules.push(new_rule);
        }
        imported += 1;
    }

    save_config(&mut cfg)?;
    Ok(ImportSummary {
        source: source_path.to_string_lossy().into_owned(),
        total_in_source: tp_rules.len(),
        imported,
        skipped_disabled,
        backup_created: backup_path.to_string_lossy().into_owned(),
    })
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
}
