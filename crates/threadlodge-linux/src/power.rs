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

// ---------------------------------------------------------------------------
// Optional ASUS ROG (`asusctl`) & battery charge-limit integration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AsusStatus {
    pub asusctl_available: bool,
    pub active_profile: Option<String>,
    pub charge_limit_pct: Option<u8>,
}

/// Parses `asusctl profile -p` / `asusctl profile get` output for the active profile name.
pub fn parse_asus_profile_output(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("active profile") {
            let tail = &line[idx..];
            if let Some((_, val)) = tail.split_once("is") {
                let p = val.trim().trim_matches(['.', ':', '"', '\'']);
                if !p.is_empty() {
                    return Some(p.to_string());
                }
            } else if let Some((_, val)) = tail.split_once(':') {
                let p = val.trim();
                if !p.is_empty() {
                    return Some(p.to_string());
                }
            }
        }
    }
    None
}

/// Validates a battery charge-limit percentage (`40..=100`).
pub fn validate_charge_limit(pct: u8) -> Result<u8> {
    if !(40..=100).contains(&pct) {
        bail!("Battery charge limit must be between 40 and 100 (got {pct})");
    }
    Ok(pct)
}

pub fn read_battery_charge_limit() -> Option<u8> {
    let ps = fs::read_dir("/sys/class/power_supply").ok()?;
    for ent in ps.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        if !s.starts_with("BAT") {
            continue;
        }
        let path = ent.path().join("charge_control_end_threshold");
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(val) = raw.trim().parse::<u8>()
        {
            return Some(val);
        }
    }
    None
}

pub fn detect_asus_status() -> AsusStatus {
    let out = Command::new("asusctl").args(["profile", "-p"]).output();
    let (asusctl_available, active_profile) = match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            (true, parse_asus_profile_output(&txt))
        }
        Ok(_) => (true, None),
        Err(_) => (false, None),
    };
    AsusStatus {
        asusctl_available,
        active_profile,
        charge_limit_pct: read_battery_charge_limit(),
    }
}

pub fn set_asus_profile(profile: &str) -> Result<()> {
    let canonical = match profile.trim().to_ascii_lowercase().as_str() {
        "quiet" | "silent" => "Quiet",
        "balanced" => "Balanced",
        "performance" | "turbo" => "Performance",
        other => bail!("Unsupported asusctl profile '{other}'"),
    };
    let st = Command::new("asusctl")
        .args(["profile", "-P", canonical])
        .status()?;
    if !st.success() {
        bail!("asusctl profile -P {canonical} failed (code {:?})", st.code());
    }
    Ok(())
}

pub fn set_asus_charge_limit(pct: u8) -> Result<()> {
    let v = validate_charge_limit(pct)?;
    let st = Command::new("asusctl")
        .args(["-c", &v.to_string()])
        .status()?;
    if !st.success() {
        bail!("asusctl -c {v} failed (code {:?})", st.code());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asus_profile_and_validates_charge_limit() {
        assert_eq!(
            parse_asus_profile_output("Active profile is Performance\n").as_deref(),
            Some("Performance")
        );
        assert_eq!(
            parse_asus_profile_output("Active profile: Balanced\n").as_deref(),
            Some("Balanced")
        );
        assert!(parse_asus_profile_output("no profile here").is_none());
        assert_eq!(validate_charge_limit(80).unwrap(), 80);
        assert!(validate_charge_limit(10).is_err());
        assert!(validate_charge_limit(101).is_err());
    }
}
