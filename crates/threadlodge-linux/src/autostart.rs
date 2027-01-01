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

#[derive(Debug, Clone, Serialize)]
pub struct PathStatus {
    pub registered: bool,
    pub link_path: String,
    pub bin_dir_in_path: bool,
    pub detail: String,
}

pub fn user_bin_dir() -> PathBuf {
    std::env::var_os("XDG_BIN_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("bin")))
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
}

pub fn unix_path_contains(path_env: &str, dir: &str) -> bool {
    let target = dir.trim_end_matches('/');
    if target.is_empty() {
        return false;
    }
    path_env
        .split(':')
        .map(|s| s.trim().trim_end_matches('/'))
        .any(|e| !e.is_empty() && e == target)
}

pub fn path_status() -> PathStatus {
    let bin_dir = user_bin_dir();
    let link = bin_dir.join("threadlodge");
    let registered = link.exists() || link.symlink_metadata().is_ok();
    let path_env = std::env::var("PATH").unwrap_or_default();
    let bin_dir_in_path = unix_path_contains(&path_env, &bin_dir.to_string_lossy());
    let detail = if registered && bin_dir_in_path {
        format!("Registered at {} (on PATH)", link.display())
    } else if registered {
        format!(
            "Linked at {} — add {} to PATH in your shell profile",
            link.display(),
            bin_dir.display()
        )
    } else {
        format!("Not linked in {}", bin_dir.display())
    };
    PathStatus {
        registered,
        link_path: link.display().to_string(),
        bin_dir_in_path,
        detail,
    }
}

pub fn register_path() -> Result<PathStatus> {
    let bin_dir = user_bin_dir();
    std::fs::create_dir_all(&bin_dir)?;
    let link = bin_dir.join("threadlodge");
    let exe = std::env::current_exe()?;
    if exe == link {
        return Ok(path_status());
    }
    #[cfg(unix)]
    {
        if link.symlink_metadata().is_ok() {
            std::fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink(&exe, &link)?;
        Ok(path_status())
    }
    #[cfg(not(unix))]
    {
        bail!("Unix symlink PATH registration is only supported on Unix/Linux")
    }
}

pub fn unregister_path() -> Result<PathStatus> {
    let link = user_bin_dir().join("threadlodge");
    if let Ok(meta) = link.symlink_metadata() {
        if meta.file_type().is_symlink() {
            std::fs::remove_file(&link)?;
        } else {
            bail!(
                "{} is a regular file, not a symlink — refusing to delete it automatically",
                link.display()
            );
        }
    }
    Ok(path_status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_path_matching_handles_trailing_slash() {
        let p = "/usr/local/bin:/home/user/.local/bin/:/usr/bin";
        assert!(unix_path_contains(p, "/home/user/.local/bin"));
        assert!(!unix_path_contains(p, "/opt/bin"));
    }
}
