//! Cross-platform backend interface and capability contract.
//! Windows (`threadlodge-windows`) and Linux (`threadlodge-linux`) declare which
//! OS capabilities they support so shared UI and CLI logic never fakes missing features.

use crate::config::{IoPriority, PriorityClass};
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsKind {
    Windows,
    Linux,
    Other,
}

impl OsKind {
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Other => "other",
        }
    }
}

/// Declares which OS-level features and UI tabs a platform crate actually implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os: OsKind,
    pub process_priority: bool,
    pub io_priority: bool,
    pub cpu_affinity: bool,
    pub cpu_topology_pe: bool,
    pub eco_mode: bool,
    pub memory_priority: bool,
    pub gpu_preference: bool,
    pub smart_trim: bool,
    pub services: bool,
    pub network: bool,
    pub sensors: bool,
    pub power_profiles: bool,
    pub autostart: bool,
    pub ipc: bool,
    pub tray_icon: bool,
    pub global_hotkeys: bool,
    // Windows-only subsystems
    pub ifeo: bool,
    pub etw: bool,
    pub tweaks: bool,
    pub handles: bool,
    pub interrupts_msi: bool,
    pub startup_registry: bool,
    pub memory_purge: bool,
}

impl PlatformCapabilities {
    pub const fn windows() -> Self {
        Self {
            os: OsKind::Windows,
            process_priority: true,
            io_priority: true,
            cpu_affinity: true,
            cpu_topology_pe: true,
            eco_mode: true,
            memory_priority: true,
            gpu_preference: true,
            smart_trim: true,
            services: true,
            network: true,
            sensors: true,
            power_profiles: true,
            autostart: true,
            ipc: true,
            tray_icon: true,
            global_hotkeys: true,
            ifeo: true,
            etw: true,
            tweaks: true,
            handles: true,
            interrupts_msi: true,
            startup_registry: true,
            memory_purge: true,
        }
    }

    pub const fn linux() -> Self {
        Self {
            os: OsKind::Linux,
            process_priority: true,
            io_priority: true,
            cpu_affinity: true,
            cpu_topology_pe: true,
            eco_mode: false,
            memory_priority: false,
            gpu_preference: false,
            smart_trim: false,
            services: true,
            network: true,
            sensors: true,
            power_profiles: true,
            autostart: true,
            ipc: true,
            tray_icon: false,
            global_hotkeys: false,
            ifeo: false,
            etw: false,
            tweaks: false,
            handles: false,
            interrupts_msi: false,
            startup_registry: false,
            memory_purge: false,
        }
    }
}

/// Core process control contract implemented by platform crates.
pub trait ProcessOps {
    fn set_priority(&self, pid: u32, prio: PriorityClass) -> Result<()>;
    fn set_io_priority(&self, pid: u32, io: IoPriority) -> Result<()>;
    fn set_affinity_mask(&self, pid: u32, mask: u64) -> Result<()>;
    fn terminate(&self, pid: u32) -> Result<()>;
}

/// Core autostart contract (Task Scheduler on Windows, `systemd --user` on Linux).
pub trait AutostartOps {
    fn is_enabled(&self) -> bool;
    fn enable(&self) -> Result<()>;
    fn disable(&self) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowerProfileInfo {
    pub id: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub startup: String,
    pub critical: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableSocketInfo {
    pub proto: String,
    pub pid: u32,
    pub process_name: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortableSensorSnapshot {
    pub cpu_temp_c: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub gpu_util_pct: Option<f32>,
    pub power_w: Option<f32>,
    pub source: String,
}
