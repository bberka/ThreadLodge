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
    pub io_priority: Option<IoPriority>,
    #[serde(default)]
    pub memory_priority: Option<MemoryPriority>,
    #[serde(default)]
    pub efficiency_mode: Option<bool>,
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
            io_priority,
            memory_priority,
            efficiency_mode,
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
}
