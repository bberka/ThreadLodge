use anyhow::{Result, bail};
use serde::Serialize;

pub const RUN_KEY_NAME: &str = "ThreadLodge";

#[derive(Debug, Clone, Serialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub command: Option<String>,
    pub registry_key: String,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn status() -> AutostartStatus {
        let sub = to_wide(SUBKEY);
        let name = to_wide(RUN_KEY_NAME);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return AutostartStatus {
                enabled: false,
                command: None,
                registry_key: format!("HKCU\\{SUBKEY}\\{RUN_KEY_NAME}"),
            };
        }
        let mut buf = vec![0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = 0u32;
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut bytes,
            )
        };
        unsafe { RegCloseKey(hkey) };
        let command = if q == 0 && kind == REG_SZ {
            let len = (bytes as usize / 2).min(buf.len());
            let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        };
        AutostartStatus {
            enabled: command.is_some(),
            command,
            registry_key: format!("HKCU\\{SUBKEY}\\{RUN_KEY_NAME}"),
        }
    }

    pub fn install(command_override: Option<&str>) -> Result<AutostartStatus> {
        let cmd = match command_override {
            Some(s) => s.to_string(),
            None => {
                let exe = std::env::current_exe()?;
                format!("\"{}\" daemon --interval-ms 2000", exe.display())
            }
        };
        let sub = to_wide(SUBKEY);
        let name = to_wide(RUN_KEY_NAME);
        let val = to_wide(&cmd);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc != 0 {
            bail!("RegOpenKeyExW failed with code {rc}");
        }
        let sr = unsafe {
            RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                REG_SZ,
                val.as_ptr() as *const u8,
                (val.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if sr != 0 {
            bail!("RegSetValueExW failed with code {sr}");
        }
        Ok(status())
    }

    pub fn remove() -> Result<AutostartStatus> {
        let sub = to_wide(SUBKEY);
        let name = to_wide(RUN_KEY_NAME);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc == 0 {
            unsafe {
                let _ = RegDeleteValueW(hkey, name.as_ptr());
                RegCloseKey(hkey);
            }
        }
        Ok(status())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn status() -> AutostartStatus {
        AutostartStatus {
            enabled: false,
            command: None,
            registry_key: "unsupported".into(),
        }
    }
    pub fn install(_: Option<&str>) -> Result<AutostartStatus> {
        bail!("Autostart is only implemented on Windows")
    }
    pub fn remove() -> Result<AutostartStatus> {
        Ok(status())
    }
}

pub use imp::{install, remove, status};
