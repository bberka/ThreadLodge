//! Linux power profile inspection & switching (`powerprofilesctl`, ACPI `platform_profile`, cpufreq governor).

use anyhow::{Result, bail};
use std::fs;
use std::process::Command;
use threadlodge_core::platform::PowerProfileInfo;

pub fn active_governor() -> Option<String> {
    fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn active_platform_profile() -> Option<String> {
    fs::read_to_string("/sys/firmware/acpi/platform_profile")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn list_profiles() -> Vec<PowerProfileInfo> {
    if let Ok(out) = Command::new("powerprofilesctl").arg("list").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut profiles = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_suffix(':') {
                let active = rest.starts_with('*');
                let id = rest.trim_start_matches('*').trim().to_string();
                if !id.is_empty() && !id.contains(' ') {
                    let name = id
                        .split('-')
                        .map(|w| {
                            let mut c = w.chars();
                            match c.next() {
                                Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                                None => String::new(),
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    profiles.push(PowerProfileInfo { id, name, active });
                }
            }
        }
        if !profiles.is_empty() {
            return profiles;
        }
    }

    let mut fallback = Vec::new();
    if let Some(p) = active_platform_profile() {
        fallback.push(PowerProfileInfo {
            id: p.clone(),
            name: format!("ACPI: {p}"),
            active: true,
        });
    }
    if let Some(g) = active_governor() {
        fallback.push(PowerProfileInfo {
            id: g.clone(),
            name: format!("Governor: {g}"),
            active: fallback.is_empty(),
        });
    }
    fallback
}

pub fn set_profile(id: &str) -> Result<()> {
    let allowed = matches!(id, "power-saver" | "balanced" | "performance" | "low-power" | "quiet");
    if !allowed {
        bail!("Unsupported power profile '{id}'");
    }
    let st = Command::new("powerprofilesctl")
        .args(["set", id])
        .status()?;
    if !st.success() {
        bail!("powerprofilesctl set {id} failed (code {:?})", st.code());
    }
    Ok(())
}
