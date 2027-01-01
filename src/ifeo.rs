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
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
        RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW,
    };

    const IFEO_ROOT: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    const OWNED_MARKER_VALUE: &str = "ThreadLodgeOwned";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn has_any_value(hkey: HKEY, name: &str) -> bool {
        let vn = wide(name);
        let mut ty = 0u32;
        let mut len = 0u32;
        let rc = unsafe {
            RegQueryValueExW(hkey, vn.as_ptr(), null(), &mut ty, null_mut(), &mut len)
        };
        // ERROR_SUCCESS (0) or ERROR_MORE_DATA (234) means a value with this name exists (any type).
        rc == 0 || rc == 234
    }

    fn is_allowed_ifeo_value(name: &str) -> bool {
        matches!(
            name,
            "CpuPriorityClass" | "IoPriority" | "PagePriority"
        )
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

    fn read_sz(hkey: HKEY, name: &str) -> Option<String> {
        let vn = wide(name);
        let mut buf = vec![0u16; 256];
        let mut ty = 0u32;
        let mut len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                vn.as_ptr(),
                null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut len,
            )
        };
        if rc == 0 && ty == REG_SZ {
            let n = (len as usize / 2).min(buf.len());
            let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    }

    fn write_sz(hkey: HKEY, name: &str, val: &str) -> Result<()> {
        let vn = wide(name);
        let vw = wide(val);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                vn.as_ptr(),
                0,
                REG_SZ,
                vw.as_ptr() as *const u8,
                (vw.len() * 2) as u32,
            )
        };
        if rc != 0 {
            bail!("RegSetValueExW({name}) failed (code {rc})");
        }
        Ok(())
    }

    fn count_values(hkey: HKEY) -> Option<u32> {
        const ERROR_NO_MORE_ITEMS: u32 = 259;
        let mut idx = 0u32;
        loop {
            let mut nb = [0u16; 260];
            let mut nl = nb.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    nb.as_mut_ptr(),
                    &mut nl,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                return Some(idx);
            }
            if rc != 0 {
                // Any other error (e.g. ERROR_MORE_DATA for oversized value name) fails closed.
                return None;
            }
            idx += 1;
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
                let marker = read_sz(phk, OWNED_MARKER_VALUE);
                unsafe { RegCloseKey(phk) };
                if cpu.is_some() || io.is_some() || page.is_some() {
                    let owned = marker.is_some()
                        || owned_exes.iter().any(|o| o.eq_ignore_ascii_case(&exe));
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
                KEY_READ | KEY_SET_VALUE,
                null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc != 0 {
            bail!("RegCreateKeyExW failed (code {rc}) — Administrator required.");
        }
        // Track only individual values created/managed by ThreadLodge; never overwrite/claim external values.
        let mut owned_vals: Vec<String> = read_sz(hkey, OWNED_MARKER_VALUE)
            .map(|s| {
                s.split(',')
                    .map(|v| v.trim().to_string())
                    .filter(|v| is_allowed_ifeo_value(v))
                    .collect()
            })
            .unwrap_or_default();

        let mut wrote_any = false;
        let mut res = Ok(());
        let mut write_tracked = |val_name: &str, v: u32| -> Result<()> {
            let existed = has_any_value(hkey, val_name);
            if existed && !owned_vals.iter().any(|o| o.eq_ignore_ascii_case(val_name)) {
                bail!("PerfOptions\\{val_name} already exists and is not owned by ThreadLodge; refusing to overwrite.");
            }
            write_dword(hkey, val_name, v)?;
            if !owned_vals.iter().any(|o| o.eq_ignore_ascii_case(val_name)) {
                owned_vals.push(val_name.to_string());
            }
            // Persist ownership marker immediately after each successful write so partial failures remain tracked.
            write_sz(hkey, OWNED_MARKER_VALUE, &owned_vals.join(","))?;
            wrote_any = true;
            Ok(())
        };

        if let Some(p) = rule.priority {
            res = res.and_then(|_| write_tracked("CpuPriorityClass", priority_to_ifeo(p)));
        }
        if let Some(io) = rule.io_priority {
            res = res.and_then(|_| write_tracked("IoPriority", io_to_ifeo(io)));
        }
        if let Some(pg) = rule.page_priority {
            res = res.and_then(|_| write_tracked("PagePriority", pg.clamp(1, 5)));
        }
        unsafe { RegCloseKey(hkey) };
        let _ = wrote_any;
        res?;
        Ok(exe)
    }

    pub fn remove_ifeo_entry(exe_name: &str) -> Result<()> {
        let exe = sanitize_ifeo_exe(exe_name)?;
        let perf = format!(r"{IFEO_ROOT}\{exe}\PerfOptions");
        let pw = wide(&perf);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                pw.as_ptr(),
                0,
                KEY_READ | KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc == 2 {
            return Ok(());
        }
        if rc != 0 {
            bail!("RegOpenKeyExW({perf}) failed (code {rc}) — Administrator required.");
        }
        let Some(marker) = read_sz(hkey, OWNED_MARKER_VALUE) else {
            unsafe { RegCloseKey(hkey) };
            bail!("Refusing to delete external PerfOptions key for '{exe}' (no ThreadLodge ownership marker).");
        };
        for name in marker
            .split(',')
            .map(str::trim)
            .filter(|s| is_allowed_ifeo_value(s))
        {
            let nw = wide(name);
            let dr = unsafe { RegDeleteValueW(hkey, nw.as_ptr()) };
            if dr != 0 && dr != 2 {
                unsafe { RegCloseKey(hkey) };
                bail!("RegDeleteValueW({name}) failed (code {dr})");
            }
        }
        let mw = wide(OWNED_MARKER_VALUE);
        let _ = unsafe { RegDeleteValueW(hkey, mw.as_ptr()) };
        let remaining = count_values(hkey);
        unsafe { RegCloseKey(hkey) };
        // Delete PerfOptions subkey ONLY if enumeration succeeded with zero remaining values.
        if remaining == Some(0) {
            let rc_del = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, pw.as_ptr()) };
            if rc_del != 0 && rc_del != 2 {
                bail!("RegDeleteKeyW({perf}) failed (code {rc_del}) — Administrator required.");
            }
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
