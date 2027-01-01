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

#[derive(Debug, Clone, Serialize)]
pub struct PathStatus {
    pub registered: bool,
    pub dir: String,
    pub registry_key: String,
    pub detail: String,
}

/// Trims whitespace and redundant trailing backslashes (preserving drive roots like `C:\`).
pub fn normalize_win_path_entry(entry: &str) -> String {
    let trimmed = entry.trim().trim_matches('"');
    if trimmed.len() == 3
        && trimmed.as_bytes()[1] == b':'
        && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/')
    {
        return trimmed.to_string();
    }
    trimmed.trim_end_matches(['\\', '/']).to_string()
}

/// Checks if `dir` is already present in a semicolon-delimited Windows `PATH` string.
pub fn win_path_contains(path_value: &str, dir: &str) -> bool {
    let target = normalize_win_path_entry(dir);
    if target.is_empty() {
        return false;
    }
    path_value
        .split(';')
        .map(normalize_win_path_entry)
        .any(|e| !e.is_empty() && e.eq_ignore_ascii_case(&target))
}

/// Appends `dir` to a semicolon-delimited Windows `PATH` string if not already present.
/// Returns `(updated_path, changed)`.
pub fn win_path_add(path_value: &str, dir: &str) -> (String, bool) {
    let target = normalize_win_path_entry(dir);
    if target.is_empty() {
        return (path_value.to_string(), false);
    }
    if win_path_contains(path_value, &target) {
        return (path_value.to_string(), false);
    }
    let trimmed = path_value.trim_end_matches([';', ' ']);
    if trimmed.is_empty() {
        (target, true)
    } else {
        (format!("{trimmed};{target}"), true)
    }
}

/// Removes matching entries for `dir` from a semicolon-delimited Windows `PATH` string,
/// preserving all other entries and their exact casing / `%VAR%` references.
/// Returns `(updated_path, changed)`.
pub fn win_path_remove(path_value: &str, dir: &str) -> (String, bool) {
    let target = normalize_win_path_entry(dir);
    if target.is_empty() {
        return (path_value.to_string(), false);
    }
    let mut kept = Vec::new();
    let mut removed = false;
    for raw in path_value.split(';') {
        let norm = normalize_win_path_entry(raw);
        if norm.is_empty() {
            continue;
        }
        if norm.eq_ignore_ascii_case(&target) {
            removed = true;
        } else {
            kept.push(raw.trim());
        }
    }
    if !removed {
        return (path_value.to_string(), false);
    }
    (kept.join(";"), true)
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
            let del_rc = unsafe { RegDeleteValueW(hkey, name.as_ptr()) };
            unsafe { RegCloseKey(hkey) };
            // 2 == ERROR_FILE_NOT_FOUND (already removed)
            if del_rc != 0 && del_rc != 2 {
                bail!("RegDeleteValueW failed with code {del_rc}");
            }
        } else if rc != 2 {
            bail!("RegOpenKeyExW failed with code {rc}");
        }
        let st = status();
        if st.enabled {
            bail!("Autostart entry is still enabled after removal");
        }
        Ok(st)
    }

    fn set_reg_sz(hkey: HKEY, name: &str, value: &str) -> Result<()> {
        let n = to_wide(name);
        let v = to_wide(value);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_SZ,
                v.as_ptr() as *const u8,
                (v.len() * 2) as u32,
            )
        };
        if rc != 0 {
            bail!("RegSetValueExW({name}) failed with code {rc}");
        }
        Ok(())
    }

    fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<()> {
        let n = to_wide(name);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                REG_DWORD,
                &value as *const u32 as *const u8,
                4,
            )
        };
        if rc != 0 {
            bail!("RegSetValueExW({name}) failed with code {rc}");
        }
        Ok(())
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
        let res = (|| -> Result<()> {
            set_reg_sz(hk, "DisplayName", "ThreadLodge")?;
            set_reg_sz(hk, "DisplayVersion", env!("CARGO_PKG_VERSION"))?;
            set_reg_sz(hk, "Publisher", "bberka")?;
            set_reg_sz(hk, "DisplayIcon", &format!("{target_str},0"))?;
            set_reg_sz(hk, "InstallLocation", &dir_str)?;
            set_reg_sz(hk, "UninstallString", &format!("\"{target_str}\" uninstall"))?;
            set_reg_sz(hk, "URLInfoAbout", "https://github.com/bberka/ThreadLodge")?;
            set_reg_dword(hk, "NoModify", 1)?;
            set_reg_dword(hk, "NoRepair", 1)?;
            set_reg_dword(hk, "EstimatedSize", size_kb)?;
            Ok(())
        })();
        unsafe { RegCloseKey(hk) };
        res?;

        // Register App Paths so `threadlodge` works from Win+R / ShellExecute.
        let ap = create_key(APP_PATHS_KEY)?;
        let res = (|| -> Result<()> {
            set_reg_sz(ap, "", &target_str)?;
            set_reg_sz(ap, "Path", &dir_str)?;
            Ok(())
        })();
        unsafe { RegCloseKey(ap) };
        res?;

        if enable_autostart {
            let cmd = format!("\"{target_str}\" gui --guard --minimized");
            let st = install(Some(&cmd))?;
            if !st.enabled {
                bail!("Autostart registration did not persist.");
            }
        }

        Ok(InstallStatus {
            installed: true,
            exe_path: target_str,
            uninstall_key: format!("HKCU\\{UNINSTALL_KEY}"),
            app_paths_key: format!("HKCU\\{APP_PATHS_KEY}"),
            autostart_enabled: status().enabled,
        })
    }

    const ENV_SUBKEY: &str = "Environment";
    const REG_EXPAND_SZ: u32 = 2;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: *const u16,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }

    fn broadcast_env_change() {
        const HWND_BROADCAST: isize = 0xFFFF;
        const WM_SETTINGCHANGE: u32 = 0x001A;
        const SMTO_ABORTIFHUNG: u32 = 0x0002;
        let param = to_wide("Environment");
        let mut res: usize = 0;
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                param.as_ptr(),
                SMTO_ABORTIFHUNG,
                5000,
                &mut res,
            );
        }
    }

    fn resolve_target_dir(dir_override: Option<&str>) -> Result<String> {
        if let Some(d) = dir_override {
            let norm = normalize_win_path_entry(d);
            if norm.is_empty() {
                bail!("PATH directory cannot be empty");
            }
            return Ok(norm);
        }
        let exe = std::env::current_exe()?;
        let parent = exe
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Could not resolve executable directory"))?;
        Ok(normalize_win_path_entry(&parent.to_string_lossy()))
    }

    fn read_user_path() -> Result<(String, u32)> {
        let sub = to_wide(ENV_SUBKEY);
        let name = to_wide("Path");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return Ok((String::new(), REG_EXPAND_SZ));
        }
        let mut bytes: u32 = 0;
        let mut kind: u32 = REG_EXPAND_SZ;
        let q1 = unsafe {
            RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                std::ptr::null_mut(),
                &mut bytes,
            )
        };
        if q1 != 0 || bytes == 0 {
            unsafe { RegCloseKey(hkey) };
            return Ok((String::new(), REG_EXPAND_SZ));
        }
        let mut buf = vec![0u16; (bytes as usize + 1) / 2 + 1];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut actual_bytes,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if q2 != 0 {
            return Ok((String::new(), REG_EXPAND_SZ));
        }
        let out_kind = if kind == REG_SZ || kind == REG_EXPAND_SZ {
            kind
        } else {
            REG_EXPAND_SZ
        };
        let len = (actual_bytes as usize / 2).min(buf.len());
        let end = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
        Ok((String::from_utf16_lossy(&buf[..end]), out_kind))
    }

    fn write_user_path(value: &str, kind: u32) -> Result<()> {
        let hkey = create_key(ENV_SUBKEY)?;
        let n = to_wide("Path");
        let v = to_wide(value);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                n.as_ptr(),
                0,
                kind,
                v.as_ptr() as *const u8,
                (v.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if rc != 0 {
            bail!("RegSetValueExW(Path) failed with code {rc}");
        }
        broadcast_env_change();
        Ok(())
    }

    pub fn path_status(dir_override: Option<&str>) -> PathStatus {
        let dir = match resolve_target_dir(dir_override) {
            Ok(d) => d,
            Err(e) => {
                return PathStatus {
                    registered: false,
                    dir: String::new(),
                    registry_key: format!("HKCU\\{ENV_SUBKEY}\\Path"),
                    detail: format!("Failed to resolve directory: {e}"),
                };
            }
        };
        let (val, _) = read_user_path().unwrap_or_else(|_| (String::new(), REG_EXPAND_SZ));
        let registered = win_path_contains(&val, &dir);
        PathStatus {
            registered,
            dir: dir.clone(),
            registry_key: format!("HKCU\\{ENV_SUBKEY}\\Path"),
            detail: if registered {
                format!("Registered in user PATH ({dir})")
            } else {
                format!("Not in user PATH ({dir})")
            },
        }
    }

    pub fn register_path(dir_override: Option<&str>) -> Result<PathStatus> {
        let dir = resolve_target_dir(dir_override)?;
        let (val, kind) = read_user_path()?;
        let (updated, changed) = win_path_add(&val, &dir);
        if changed {
            write_user_path(&updated, kind)?;
        }
        let st = path_status(Some(&dir));
        if !st.registered {
            bail!("User PATH entry did not persist for {dir}");
        }
        Ok(PathStatus {
            detail: if changed {
                format!("Added to user PATH ({dir}). Open a new terminal to use `threadlodge`.")
            } else {
                format!("Already in user PATH ({dir})")
            },
            ..st
        })
    }

    pub fn unregister_path(dir_override: Option<&str>) -> Result<PathStatus> {
        let dir = resolve_target_dir(dir_override)?;
        let (val, kind) = read_user_path()?;
        let (updated, changed) = win_path_remove(&val, &dir);
        if changed {
            write_user_path(&updated, kind)?;
        }
        let st = path_status(Some(&dir));
        if st.registered {
            bail!("User PATH entry is still present after removal for {dir}");
        }
        Ok(PathStatus {
            detail: if changed {
                format!("Removed from user PATH ({dir})")
            } else {
                format!("Was not in user PATH ({dir})")
            },
            ..st
        })
    }

    pub fn uninstall_app() -> Result<InstallStatus> {
        let _ = remove();
        let default_dir = default_install_dir();
        let _ = unregister_path(Some(&default_dir.to_string_lossy()));
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, to_wide(UNINSTALL_KEY).as_ptr());
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, to_wide(APP_PATHS_KEY).as_ptr());
        }
        let target_exe = default_dir.join("threadlodge.exe");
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

    const ADMIN_TASK_NAME: &str = "ThreadLodge";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn run_schtasks(args: &[&str]) -> std::io::Result<std::process::Output> {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("schtasks")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    }

    /// One-time elevated relaunch command (does NOT create a permanent scheduled task).
    pub fn elevate_once_ps_command(exe_override: Option<&str>) -> String {
        let exe = exe_override
            .map(String::from)
            .or_else(|| std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned()))
            .unwrap_or_else(|| {
                default_install_dir()
                    .join("threadlodge.exe")
                    .to_string_lossy()
                    .into_owned()
            });
        format!("Start-Process -FilePath '{exe}' -ArgumentList 'gui','--guard' -Verb RunAs")
    }

    pub fn admin_autostart_ps_command(exe_override: Option<&str>) -> String {
        let exe = exe_override
            .map(String::from)
            .or_else(|| std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned()))
            .unwrap_or_else(|| {
                default_install_dir()
                    .join("threadlodge.exe")
                    .to_string_lossy()
                    .into_owned()
            });
        format!(
            "schtasks /Create /TN \"{ADMIN_TASK_NAME}\" /TR \"`\"{exe}`\" gui --guard --minimized\" /SC ONLOGON /RL HIGHEST /F"
        )
    }

    pub fn admin_status() -> AutostartStatus {
        let out = run_schtasks(&["/Query", "/TN", ADMIN_TASK_NAME, "/FO", "LIST", "/V"]);
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                let cmd = text
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("Task To Run:").map(|v| v.trim().to_string()));
                AutostartStatus {
                    enabled: true,
                    command: cmd,
                    registry_key: format!("TaskScheduler\\{ADMIN_TASK_NAME} (/RL HIGHEST)"),
                }
            }
            _ => AutostartStatus {
                enabled: false,
                command: None,
                registry_key: format!("TaskScheduler\\{ADMIN_TASK_NAME} (/RL HIGHEST)"),
            },
        }
    }

    pub fn install_admin(exe_override: Option<&str>) -> Result<AutostartStatus> {
        let exe = match exe_override {
            Some(s) => s.to_string(),
            None => std::env::current_exe()?.to_string_lossy().into_owned(),
        };
        let tr = format!("\"{exe}\" gui --guard --minimized");
        let out = run_schtasks(&[
            "/Create",
            "/TN",
            ADMIN_TASK_NAME,
            "/TR",
            &tr,
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/F",
        ])?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if err.is_empty() {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            } else {
                err
            };
            bail!("Task Scheduler registration failed (requires Administrator): {msg}");
        }
        // Remove the standard HKCU Run entry so ThreadLodge doesn't start twice at logon.
        let _ = remove();
        let st = admin_status();
        if !st.enabled {
            bail!("Task Scheduler registration reported success, but query did not find task '{ADMIN_TASK_NAME}'.");
        }
        Ok(st)
    }

    pub fn remove_admin() -> Result<AutostartStatus> {
        let out = run_schtasks(&["/Delete", "/TN", ADMIN_TASK_NAME, "/F"])?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !err.to_ascii_lowercase().contains("cannot find") {
                bail!("Task Scheduler delete failed: {err}");
            }
        }
        let st = admin_status();
        if st.enabled {
            bail!("Task Scheduler task '{ADMIN_TASK_NAME}' is still present after delete.");
        }
        Ok(st)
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
    pub fn elevate_once_ps_command(_: Option<&str>) -> String {
        String::new()
    }
    pub fn admin_autostart_ps_command(_: Option<&str>) -> String {
        String::new()
    }
    pub fn admin_status() -> AutostartStatus {
        AutostartStatus {
            enabled: false,
            command: None,
            registry_key: "unsupported".into(),
        }
    }
    pub fn install_admin(_: Option<&str>) -> Result<AutostartStatus> {
        bail!("Admin autostart is only implemented on Windows")
    }
    pub fn remove_admin() -> Result<AutostartStatus> {
        Ok(admin_status())
    }
    pub fn path_status(_: Option<&str>) -> PathStatus {
        PathStatus {
            registered: false,
            dir: String::new(),
            registry_key: "unsupported".into(),
            detail: "PATH registration is only implemented on Windows".into(),
        }
    }
    pub fn register_path(_: Option<&str>) -> Result<PathStatus> {
        bail!("PATH registration is only implemented on Windows")
    }
    pub fn unregister_path(_: Option<&str>) -> Result<PathStatus> {
        Ok(path_status(None))
    }
}

pub use imp::{
    admin_autostart_ps_command, admin_status, elevate_once_ps_command, install, install_admin,
    install_app, is_registered, path_status, register_path, remove, remove_admin, status,
    uninstall_app, unregister_path,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_path_helpers_are_case_insensitive_and_preserve_vars() {
        let base = r"%USERPROFILE%\bin;C:\Tools\;D:\Apps";
        assert!(win_path_contains(base, r"c:\tools"));
        assert!(!win_path_contains(base, r"C:\Users\berg\AppData\Local\Programs\ThreadLodge"));

        let (added, changed) = win_path_add(base, r"C:\Users\berg\AppData\Local\Programs\ThreadLodge\");
        assert!(changed);
        assert_eq!(
            added,
            r"%USERPROFILE%\bin;C:\Tools\;D:\Apps;C:\Users\berg\AppData\Local\Programs\ThreadLodge"
        );

        let (dup, dup_changed) = win_path_add(&added, r"c:\users\berg\appdata\local\programs\threadlodge");
        assert!(!dup_changed);
        assert_eq!(dup, added);

        let (removed, rm_changed) = win_path_remove(&added, r"C:\TOOLS");
        assert!(rm_changed);
        assert_eq!(
            removed,
            r"%USERPROFILE%\bin;D:\Apps;C:\Users\berg\AppData\Local\Programs\ThreadLodge"
        );

        let (empty_add, ea_changed) = win_path_add("", r"C:\Bin");
        assert!(ea_changed);
        assert_eq!(empty_add, r"C:\Bin");
        assert_eq!(normalize_win_path_entry(r"C:\"), r"C:\");
    }
}
