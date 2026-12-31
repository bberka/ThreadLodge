//! Optional Admin-only IFEO `PerfOptions` persistence.
//! Writes `CpuPriorityClass`, `IoPriority`, and `PagePriority` under
//! `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>\PerfOptions`
//! so Windows enforces them at process creation with 0% daemon CPU.

use crate::config::{IoPriority, PriorityClass, Rule};
use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct IfeoEntry {
    pub exe_name: String,
    pub cpu_priority: Option<u32>,
    pub io_priority: Option<u32>,
    pub page_priority: Option<u32>,
    pub owned_by_threadlodge: bool,
}

pub fn list_ifeo_entries(owned_exes: &[String]) -> Vec<IfeoEntry> {
    imp::list_ifeo_entries(owned_exes)
}

pub fn apply_rule_ifeo(rule: &Rule) -> Result<String> {
    imp::apply_rule_ifeo(rule)
}

pub fn remove_ifeo_entry(exe_name: &str) -> Result<()> {
    imp::remove_ifeo_entry(exe_name)
}

pub fn remove_all_owned_ifeo(owned_exes: &[String]) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for exe in owned_exes {
        match remove_ifeo_entry(exe) {
            Ok(()) => removed.push(exe.clone()),
            Err(e) => failed.push(format!("{exe}: {e}")),
        }
    }
    (removed, failed)
}

pub fn sanitize_ifeo_exe(name: &str) -> Result<String> {
    let base = name.trim().to_ascii_lowercase();
    if base.is_empty()
        || base == ".exe"
        || base.contains('\\')
        || base.contains('/')
        || base.contains("..")
        || base.contains('*')
        || base.contains('?')
        || base.contains('\0')
    {
        anyhow::bail!("Invalid IFEO executable name '{name}'.");
    }
    Ok(if base.ends_with(".exe") {
        base
    } else {
        format!("{base}.exe")
    })
}

pub fn exe_name_for_rule(rule: &Rule) -> Result<String> {
    sanitize_ifeo_exe(&rule.process_name)
}

#[allow(dead_code)]
fn priority_to_ifeo(p: PriorityClass) -> u32 {
    match p {
        PriorityClass::Idle => 1,
        PriorityClass::Normal => 2,
        PriorityClass::High => 3,
        PriorityClass::Realtime => 4,
        PriorityClass::BelowNormal => 5,
        PriorityClass::AboveNormal => 6,
    }
}

#[allow(dead_code)]
fn io_to_ifeo(io: IoPriority) -> u32 {
    match io {
        IoPriority::VeryLow => 0,
        IoPriority::Low => 1,
        IoPriority::Normal => 2,
        IoPriority::High => 3,
    }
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
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, RegCloseKey, RegDeleteKeyW,
        RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    const IFEO_ROOT: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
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

    fn write_dword(hkey: HKEY, name: &str, val: u32) -> Result<()> {
        let vn = wide(name);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                vn.as_ptr(),
                0,
                REG_DWORD,
                &val as *const u32 as *const u8,
                4,
            )
        };
        if rc != 0 {
            bail!("RegSetValueExW({name}) failed (code {rc})");
        }
        Ok(())
    }

    pub fn list_ifeo_entries(owned_exes: &[String]) -> Vec<IfeoEntry> {
        let mut root: HKEY = null_mut();
        let rw = wide(IFEO_ROOT);
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, rw.as_ptr(), 0, KEY_READ, &mut root) } != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut name_buf = vec![0u16; 260];
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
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
            let exe = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let perf_path = format!(r"{IFEO_ROOT}\{exe}\PerfOptions");
            let pw = wide(&perf_path);
            let mut phk: HKEY = null_mut();
            if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, pw.as_ptr(), 0, KEY_READ, &mut phk) }
                == 0
            {
                let cpu = read_dword(phk, "CpuPriorityClass");
                let io = read_dword(phk, "IoPriority");
                let page = read_dword(phk, "PagePriority");
                unsafe { RegCloseKey(phk) };
                if cpu.is_some() || io.is_some() || page.is_some() {
                    let owned = owned_exes.iter().any(|o| o.eq_ignore_ascii_case(&exe));
                    out.push(IfeoEntry {
                        exe_name: exe,
                        cpu_priority: cpu,
                        io_priority: io,
                        page_priority: page,
                        owned_by_threadlodge: owned,
                    });
                }
            }
        }
        unsafe { RegCloseKey(root) };
        out.sort_by(|a, b| a.exe_name.to_ascii_lowercase().cmp(&b.exe_name.to_ascii_lowercase()));
        out
    }

    pub fn apply_rule_ifeo(rule: &Rule) -> Result<String> {
        let exe = exe_name_for_rule(rule)?;
        if rule.priority.is_none() && rule.io_priority.is_none() && rule.page_priority.is_none() {
            bail!("Rule '{exe}' has no priority, I/O, or page priority to persist.");
        }
        let subkey = format!(r"{IFEO_ROOT}\{exe}\PerfOptions");
        let skw = wide(&subkey);
        let mut hkey: HKEY = null_mut();
        let mut disp = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                skw.as_ptr(),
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
            bail!("RegCreateKeyExW failed (code {rc}) — Administrator required.");
        }
        let mut res = Ok(());
        if let Some(p) = rule.priority {
            res = res.and_then(|_| write_dword(hkey, "CpuPriorityClass", priority_to_ifeo(p)));
        }
        if let Some(io) = rule.io_priority {
            res = res.and_then(|_| write_dword(hkey, "IoPriority", io_to_ifeo(io)));
        }
        if let Some(pg) = rule.page_priority {
            res = res.and_then(|_| write_dword(hkey, "PagePriority", pg.clamp(1, 5)));
        }
        unsafe { RegCloseKey(hkey) };
        res?;
        Ok(exe)
    }

    pub fn remove_ifeo_entry(exe_name: &str) -> Result<()> {
        let exe = sanitize_ifeo_exe(exe_name)?;
        let perf = format!(r"{IFEO_ROOT}\{exe}\PerfOptions");
        let pw = wide(&perf);
        let rc = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, pw.as_ptr()) };
        if rc != 0 && rc != 2 {
            bail!("RegDeleteKeyW({perf}) failed (code {rc}) — Administrator required.");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::bail;
    pub fn list_ifeo_entries(_: &[String]) -> Vec<IfeoEntry> {
        Vec::new()
    }
    pub fn apply_rule_ifeo(_: &Rule) -> Result<String> {
        bail!("Only supported on Windows")
    }
    pub fn remove_ifeo_entry(_: &str) -> Result<()> {
        bail!("Only supported on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_ifeo_exe;
    #[test]
    fn sanitizes_ifeo_exe_names() {
        assert_eq!(sanitize_ifeo_exe("dotnet").unwrap(), "dotnet.exe");
        assert_eq!(sanitize_ifeo_exe("Test.EXE").unwrap(), "test.exe");
        assert!(sanitize_ifeo_exe("..\\evil.exe").is_err());
        assert!(sanitize_ifeo_exe("foo\\bar.exe").is_err());
        assert!(sanitize_ifeo_exe("*.tests").is_err());
        assert!(sanitize_ifeo_exe(".exe").is_err());
    }
}
