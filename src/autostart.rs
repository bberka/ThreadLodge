use anyhow::{Result, bail};
use serde::Serialize;

pub const RUN_KEY_NAME: &str = "ThreadLodge";

#[derive(Debug, Clone, Serialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub command: Option<String>,
    pub registry_key: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallStatus {
    pub installed: bool,
    pub exe_path: String,
    pub uninstall_key: String,
    pub app_paths_key: String,
    pub autostart_enabled: bool,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
        RegCreateKeyW, RegDeleteKeyW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    };

    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const UNINSTALL_KEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ThreadLodge";
    const APP_PATHS_KEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\threadlodge.exe";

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
                format!("\"{}\" gui --guard --minimized", exe.display())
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

    fn set_reg_sz(hkey: HKEY, name: &str, value: &str) {
        let n = to_wide(name);
        let v = to_wide(value);
        unsafe {
            let _ = RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_SZ,
                v.as_ptr() as *const u8,
                (v.len() * 2) as u32,
            );
        }
    }

    fn set_reg_dword(hkey: HKEY, name: &str, value: u32) {
        let n = to_wide(name);
        unsafe {
            let _ = RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_DWORD,
                &value as *const u32 as *const u8,
                4,
            );
        }
    }

    fn create_key(subkey: &str) -> Result<HKEY> {
        let sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegCreateKeyW(HKEY_CURRENT_USER, sub.as_ptr(), &mut hkey) };
        if rc != 0 {
            bail!("RegCreateKeyW failed for {subkey} (code {rc})");
        }
        Ok(hkey)
    }

    pub fn default_install_dir() -> std::path::PathBuf {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            std::path::PathBuf::from(local).join("Programs").join("ThreadLodge")
        } else {
            std::path::PathBuf::from("ThreadLodge")
        }
    }

    pub fn install_app(enable_autostart: bool) -> Result<InstallStatus> {
        let install_dir = default_install_dir();
        std::fs::create_dir_all(&install_dir)?;
        let target_exe = install_dir.join("threadlodge.exe");
        let current = std::env::current_exe()?;
        if !current
            .to_string_lossy()
            .eq_ignore_ascii_case(&target_exe.to_string_lossy())
        {
            std::fs::copy(&current, &target_exe)?;
        }

        let target_str = target_exe.to_string_lossy().into_owned();
        let dir_str = install_dir.to_string_lossy().into_owned();
        let size_kb = std::fs::metadata(&target_exe)
            .map(|m| (m.len() / 1024) as u32)
            .unwrap_or(4500);

        // Register in Add/Remove Programs (HKCU, no admin required).
        let hk = create_key(UNINSTALL_KEY)?;
        set_reg_sz(hk, "DisplayName", "ThreadLodge");
        set_reg_sz(hk, "DisplayVersion", env!("CARGO_PKG_VERSION"));
        set_reg_sz(hk, "Publisher", "bberka");
        set_reg_sz(hk, "DisplayIcon", &format!("{target_str},0"));
        set_reg_sz(hk, "InstallLocation", &dir_str);
        set_reg_sz(hk, "UninstallString", &format!("\"{target_str}\" uninstall"));
        set_reg_sz(
            hk,
            "URLInfoAbout",
            "https://github.com/bberka/ThreadLodge",
        );
        set_reg_dword(hk, "NoModify", 1);
        set_reg_dword(hk, "NoRepair", 1);
        set_reg_dword(hk, "EstimatedSize", size_kb);
        unsafe { RegCloseKey(hk) };

        // Register App Paths so `threadlodge` works from Win+R / ShellExecute.
        let ap = create_key(APP_PATHS_KEY)?;
        set_reg_sz(ap, "", &target_str);
        set_reg_sz(ap, "Path", &dir_str);
        unsafe { RegCloseKey(ap) };

        if enable_autostart {
            let cmd = format!("\"{target_str}\" gui --guard --minimized");
            let _ = install(Some(&cmd))?;
        }

        Ok(InstallStatus {
            installed: true,
            exe_path: target_str,
            uninstall_key: format!("HKCU\\{UNINSTALL_KEY}"),
            app_paths_key: format!("HKCU\\{APP_PATHS_KEY}"),
            autostart_enabled: status().enabled,
        })
    }

    pub fn uninstall_app() -> Result<InstallStatus> {
        let _ = remove();
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, to_wide(UNINSTALL_KEY).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, to_wide(APP_PATHS_KEY).as_ptr());
        }
        let target_exe = default_install_dir().join("threadlodge.exe");
        Ok(InstallStatus {
            installed: false,
            exe_path: target_exe.to_string_lossy().into_owned(),
            uninstall_key: format!("HKCU\\{UNINSTALL_KEY}"),
            app_paths_key: format!("HKCU\\{APP_PATHS_KEY}"),
            autostart_enabled: false,
        })
    }

    pub fn is_registered() -> bool {
        let sub = to_wide(UNINSTALL_KEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == 0 {
            unsafe { RegCloseKey(hkey) };
            true
        } else {
            false
        }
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
    pub fn install_app(_: bool) -> Result<InstallStatus> {
        bail!("Install registration is only implemented on Windows")
    }
    pub fn uninstall_app() -> Result<InstallStatus> {
        bail!("Uninstall is only implemented on Windows")
    }
    pub fn is_registered() -> bool {
        false
    }
}

pub use imp::{install, install_app, is_registered, remove, status, uninstall_app};
