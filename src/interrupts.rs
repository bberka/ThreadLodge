//! PCI Interrupt Affinity Policy & GPU MSI Mode inspector/editor.
//! Reads `HKLM\SYSTEM\CurrentControlSet\Enum\PCI\...` zero-WMI.
//! Safety: only exposes MSI toggle when the driver already exposes `MSISupported`.

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PciInterruptDevice {
    pub instance_path: String,
    pub friendly_name: String,
    pub class_name: String,
    pub msi_supported: Option<bool>,
    pub device_policy: Option<u32>,
    pub assignment_mask: Option<u64>,
    pub has_msi_key: bool,
    pub has_affinity_key: bool,
}

impl PciInterruptDevice {
    pub fn policy_label(&self) -> &'static str {
        match self.device_policy {
            Some(0) | None => "Machine default",
            Some(1) => "All close processors",
            Some(2) => "One close processor",
            Some(3) => "All processors in machine",
            Some(4) => "Specified processors",
            Some(5) => "Spread messages across all",
            Some(_) => "Custom",
        }
    }
}

pub fn list_pci_interrupt_devices() -> Vec<PciInterruptDevice> {
    imp::list_pci_interrupt_devices()
}

pub fn validate_instance_path(instance_path: &str) -> Result<()> {
    let p = instance_path.trim();
    if p.is_empty() || p.contains("..") || p.contains('/') || p.contains('\0') {
        anyhow::bail!("Invalid PCI instance path '{instance_path}'.");
    }
    let parts: Vec<&str> = p.split('\\').collect();
    if parts.len() != 2 || parts.iter().any(|s| s.is_empty()) {
        anyhow::bail!("Expected PCI device path format '<device>\\<instance>'.");
    }
    Ok(())
}

pub fn set_device_msi(instance_path: &str, enable: bool) -> Result<()> {
    validate_instance_path(instance_path)?;
    imp::set_device_msi(instance_path, enable)
}

pub fn set_device_affinity(instance_path: &str, policy: u32, mask: Option<u64>) -> Result<()> {
    validate_instance_path(instance_path)?;
    if policy == 4 {
        let m = mask.unwrap_or(0);
        if m == 0 {
            anyhow::bail!("Specify a non-zero CPU mask for policy 4.");
        }
        let cpus = crate::win::system_stats().logical_cpus.min(64);
        let valid_mask = if cpus >= 64 { u64::MAX } else { (1u64 << cpus) - 1 };
        if (m & valid_mask) == 0 {
            anyhow::bail!("Mask 0x{m:x} does not overlap any active CPU (0..{cpus}).");
        }
    }
    imp::set_device_affinity(instance_path, policy, mask)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::RegCreateKeyExW;
    use anyhow::bail;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_SZ,
        RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    };

    const PCI_ROOT: &str = r"SYSTEM\CurrentControlSet\Enum\PCI";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn read_sz(hkey: HKEY, name: &str) -> Option<String> {
        let vn = wide(name);
        let mut buf = vec![0u16; 260];
        let mut ty = 0u32;
        let mut len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(hkey, vn.as_ptr(), null(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut len)
        };
        if rc == 0 && ty == REG_SZ {
            let units = (len as usize / 2).min(buf.len());
            let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    }

    fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let vn = wide(name);
        let mut val = 0u32;
        let mut ty = 0u32;
        let mut len = 4u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                vn.as_ptr(),
                null(),
                &mut ty,
                &mut val as *mut u32 as *mut u8,
                &mut len,
            )
        };
        if rc == 0 && ty == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    fn read_mask(hkey: HKEY, name: &str) -> Option<u64> {
        let vn = wide(name);
        let mut buf = [0u8; 8];
        let mut ty = 0u32;
        let mut len = 8u32;
        let rc = unsafe {
            RegQueryValueExW(hkey, vn.as_ptr(), null(), &mut ty, buf.as_mut_ptr(), &mut len)
        };
        if rc == 0 && ty == REG_BINARY && len > 0 {
            let mut val = 0u64;
            for (i, b) in buf[..(len as usize).min(8)].iter().enumerate() {
                val |= (*b as u64) << (i * 8);
            }
            Some(val)
        } else {
            None
        }
    }

    fn enum_subkeys(hkey: HKEY) -> Vec<String> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = vec![0u16; 260];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    hkey,
                    idx,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            idx += 1;
            if rc != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    pub fn list_pci_interrupt_devices() -> Vec<PciInterruptDevice> {
        let mut root: HKEY = null_mut();
        let rw = wide(PCI_ROOT);
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, rw.as_ptr(), 0, KEY_READ, &mut root) } != 0 {
            return Vec::new();
        }
        let dev_keys = enum_subkeys(root);
        unsafe { RegCloseKey(root) };

        let mut out = Vec::new();
        for dk in dev_keys {
            let dk_path = format!(r"{PCI_ROOT}\{dk}");
            let mut dhk: HKEY = null_mut();
            if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&dk_path).as_ptr(), 0, KEY_READ, &mut dhk) } != 0 {
                continue;
            }
            let inst_keys = enum_subkeys(dhk);
            unsafe { RegCloseKey(dhk) };

            for ik in inst_keys {
                let inst_rel = format!(r"{dk}\{ik}");
                let inst_full = format!(r"{PCI_ROOT}\{inst_rel}");
                let mut ihk: HKEY = null_mut();
                if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&inst_full).as_ptr(), 0, KEY_READ, &mut ihk) } != 0 {
                    continue;
                }
                let class_name = read_sz(ihk, "Class").unwrap_or_default();
                let friendly = read_sz(ihk, "FriendlyName")
                    .or_else(|| read_sz(ihk, "DeviceDesc").map(|s| s.split(';').next_back().unwrap_or(&s).to_string()))
                    .unwrap_or_else(|| dk.clone());
                unsafe { RegCloseKey(ihk) };

                // Only include relevant high-impact device classes (Display, Net, USB, SCSIAdapter, HDC, MEDIA).
                let cl = class_name.to_ascii_lowercase();
                if !matches!(
                    cl.as_str(),
                    "display" | "net" | "usb" | "scsiadapter" | "hdc" | "media"
                ) {
                    continue;
                }

                let msi_path = format!(
                    r"{inst_full}\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
                );
                let mut mhk: HKEY = null_mut();
                let (has_msi_key, msi_supported) = if unsafe {
                    RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&msi_path).as_ptr(), 0, KEY_READ, &mut mhk)
                } == 0
                {
                    let v = read_dword(mhk, "MSISupported").map(|x| x != 0);
                    unsafe { RegCloseKey(mhk) };
                    (v.is_some(), v)
                } else {
                    (false, None)
                };

                let aff_path =
                    format!(r"{inst_full}\Device Parameters\Interrupt Management\Affinity Policy");
                let mut ahk: HKEY = null_mut();
                let (has_affinity_key, device_policy, assignment_mask) = if unsafe {
                    RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&aff_path).as_ptr(), 0, KEY_READ, &mut ahk)
                } == 0
                {
                    let p = read_dword(ahk, "DevicePolicy");
                    let m = read_mask(ahk, "AssignmentSetOverride");
                    unsafe { RegCloseKey(ahk) };
                    (true, p, m)
                } else {
                    (false, None, None)
                };

                out.push(PciInterruptDevice {
                    instance_path: inst_rel,
                    friendly_name: friendly,
                    class_name,
                    msi_supported,
                    device_policy,
                    assignment_mask,
                    has_msi_key,
                    has_affinity_key,
                });
            }
        }
        out.sort_by(|a, b| {
            a.class_name
                .cmp(&b.class_name)
                .then_with(|| a.friendly_name.cmp(&b.friendly_name))
        });
        out
    }

    pub fn set_device_msi(instance_path: &str, enable: bool) -> Result<()> {
        let msi_path = format!(
            r"{PCI_ROOT}\{instance_path}\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
        );
        let pw = wide(&msi_path);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, pw.as_ptr(), 0, KEY_READ | KEY_SET_VALUE, &mut hkey)
        };
        if rc != 0 {
            bail!("Cannot open MSI key (code {rc}) — Administrator required.");
        }
        // Safety guard: never create MSISupported if the driver didn't already expose it.
        if read_dword(hkey, "MSISupported").is_none() {
            unsafe { RegCloseKey(hkey) };
            bail!("Driver does not expose MSISupported on this device.");
        }
        let val: u32 = if enable { 1 } else { 0 };
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                wide("MSISupported").as_ptr(),
                0,
                REG_DWORD,
                &val as *const u32 as *const u8,
                4,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if wrc != 0 {
            bail!("Failed to write MSISupported (code {wrc})");
        }
        Ok(())
    }

    pub fn set_device_affinity(instance_path: &str, policy: u32, mask: Option<u64>) -> Result<()> {
        let aff_path = format!(
            r"{PCI_ROOT}\{instance_path}\Device Parameters\Interrupt Management\Affinity Policy"
        );
        let pw = wide(&aff_path);
        let mut hkey: HKEY = null_mut();
        let mut disp = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                pw.as_ptr(),
                0,
                null(),
                0,
                KEY_SET_VALUE,
                null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc != 0 {
            bail!("Cannot open/create Affinity Policy key (code {rc}) — Administrator required.");
        }
        let p_rc = unsafe {
            RegSetValueExW(
                hkey,
                wide("DevicePolicy").as_ptr(),
                0,
                REG_DWORD,
                &policy as *const u32 as *const u8,
                4,
            )
        };
        let mut m_rc = 0u32;
        if policy == 4 {
            if let Some(m) = mask.filter(|&v| v != 0) {
                let bytes = (m as usize).to_le_bytes();
                m_rc = unsafe {
                    RegSetValueExW(
                        hkey,
                        wide("AssignmentSetOverride").as_ptr(),
                        0,
                        REG_BINARY,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    )
                };
            }
        } else {
            unsafe {
                let _ = RegDeleteValueW(hkey, wide("AssignmentSetOverride").as_ptr());
            }
        }
        unsafe { RegCloseKey(hkey) };
        if p_rc != 0 || m_rc != 0 {
            bail!("Failed to update Affinity Policy (policy={p_rc}, mask={m_rc})");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::bail;
    pub fn list_pci_interrupt_devices() -> Vec<PciInterruptDevice> {
        Vec::new()
    }
    pub fn set_device_msi(_: &str, _: bool) -> Result<()> {
        bail!("Only supported on Windows")
    }
    pub fn set_device_affinity(_: &str, _: u32, _: Option<u64>) -> Result<()> {
        bail!("Only supported on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::validate_instance_path;
    #[test]
    fn validates_pci_instance_paths() {
        assert!(validate_instance_path(r"VEN_10DE&DEV_2820\4&1234&0&0008").is_ok());
        assert!(validate_instance_path(r"..\VEN_10DE\foo").is_err());
        assert!(validate_instance_path("single").is_err());
    }
}
