//! Linux `systemd --user` autostart unit manager (`~/.config/systemd/user/threadlodge.service`).

use anyhow::{Result, bail};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub unit_path: String,
    pub detail: String,
}

pub fn unit_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("systemd").join("user").join("threadlodge.service")
}

pub fn status() -> AutostartStatus {
    let path = unit_path();
    let enabled = path.exists()
        && Command::new("systemctl")
            .args(["--user", "is-enabled", "threadlodge.service"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    AutostartStatus {
        enabled,
        unit_path: path.display().to_string(),
        detail: if enabled {
            "Enabled via systemd --user".into()
        } else if path.exists() {
            "Unit present but disabled".into()
        } else {
            "Not configured".into()
        },
    }
}

pub fn install(exe_override: Option<&str>) -> Result<AutostartStatus> {
    let exe = match exe_override {
        Some(e) => e.to_string(),
        None => std::env::current_exe()?.display().to_string(),
    };
    let path = unit_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let unit = format!(
        "[Unit]\n\
         Description=ThreadLodge Linux process scheduler daemon\n\
         After=default.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{exe}\" daemon\n\
         Restart=on-failure\n\
         RestartSec=3\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    );
    std::fs::write(&path, unit)?;
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
    let st = Command::new("systemctl")
        .args(["--user", "enable", "--now", "threadlodge.service"])
        .status()?;
    if !st.success() {
        bail!("systemctl --user enable --now threadlodge.service failed (code {:?})", st.code());
    }
    Ok(status())
}

pub fn remove() -> Result<AutostartStatus> {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "threadlodge.service"])
        .status();
    let path = unit_path();
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
    Ok(status())
}
