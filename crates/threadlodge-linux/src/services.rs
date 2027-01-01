//! Linux `systemd` service viewer/controller with critical OS unit protection.

use anyhow::{Result, bail};
use std::process::Command;
use threadlodge_core::platform::PortableServiceInfo;

pub fn is_critical_unit(unit: &str) -> bool {
    let name = unit.trim().trim_end_matches(".service").to_ascii_lowercase();
    matches!(
        name.as_str(),
        "dbus"
            | "dbus-broker"
            | "systemd-journald"
            | "systemd-logind"
            | "systemd-udevd"
            | "systemd-networkd"
            | "systemd-resolved"
            | "networkmanager"
            | "sshd"
            | "gdm"
            | "sddm"
            | "lightdm"
            | "polkit"
            | "pipewire"
            | "wireplumber"
    )
}

pub fn list_services() -> Result<Vec<PortableServiceInfo>> {
    let out = Command::new("systemctl")
        .args(["list-units", "--type=service", "--all", "--no-pager", "--no-legend"])
        .output()?;
    if !out.status.success() {
        bail!("systemctl list-units failed (code {:?})", out.status.code());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut list = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let name = cols[0].trim_start_matches('●').to_string();
        if !name.ends_with(".service") {
            continue;
        }
        let active = cols[2];
        let state = if active.eq_ignore_ascii_case("active") {
            "Running".to_string()
        } else {
            "Stopped".to_string()
        };
        let display_name = if cols.len() > 4 {
            cols[4..].join(" ")
        } else {
            name.clone()
        };
        let critical = is_critical_unit(&name);
        list.push(PortableServiceInfo {
            name,
            display_name,
            state,
            startup: cols[3].to_string(),
            critical,
        });
    }
    Ok(list)
}

pub fn set_unit_running(unit: &str, start: bool) -> Result<()> {
    if !start && is_critical_unit(unit) {
        bail!("Refusing to stop critical Linux service '{unit}'");
    }
    if !unit.ends_with(".service")
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        bail!("Invalid systemd unit name '{unit}'");
    }
    let verb = if start { "start" } else { "stop" };
    let st = Command::new("systemctl").args([verb, unit]).status()?;
    if !st.success() {
        bail!("systemctl {verb} {unit} failed (code {:?})", st.code());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_linux_units() {
        assert!(is_critical_unit("dbus.service"));
        assert!(is_critical_unit("NetworkManager.service"));
        assert!(is_critical_unit("sshd"));
        assert!(!is_critical_unit("cups.service"));
    }
}
