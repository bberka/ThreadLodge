use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub source: &'static str, // "HKCU" | "HKLM" | "Folder"
    pub enabled: bool,
    pub writable: bool,
    pub path: Option<String>,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::{Result, bail};
    use std::ffi::{OsStr, c_void};
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use crate::win::RegCreateKeyExW;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
        REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW,
        RegSetValueExW,
    };

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const STGM_READ: u32 = 0;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const CLSID_SHELL_LINK: Guid = Guid {
        data1: 0x00021401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_LINK_W: Guid = Guid {
        data1: 0x000214F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IPERSIST_FILE: Guid = Guid {
        data1: 0x0000010B,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED_HKCU_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const APPROVED_HKLM_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const APPROVED_FOLDER_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn resolve_lnk(lnk_path: &str) -> Option<String> {
        unsafe {
            let hr_init = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED);
            let need_uninit = hr_init == 0 || hr_init == 1; // S_OK or S_FALSE
            let result = (|| {
                let mut shell_link: *mut c_void = null_mut();
                let hr = CoCreateInstance(
                    &CLSID_SHELL_LINK,
                    null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_ISHELL_LINK_W,
                    &mut shell_link,
                );
                if hr < 0 || shell_link.is_null() {
                    return None;
                }
                let sl_vtbl = *(shell_link as *const *const *const c_void);
                let query_interface: extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(*sl_vtbl.add(0));
                let release_sl: extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*sl_vtbl.add(2));
                let get_path: extern "system" fn(
                    *mut c_void,
                    *mut u16,
                    i32,
                    *mut c_void,
                    u32,
                ) -> i32 = std::mem::transmute(*sl_vtbl.add(3));
                let get_args: extern "system" fn(*mut c_void, *mut u16, i32) -> i32 =
                    std::mem::transmute(*sl_vtbl.add(10));

                let mut persist: *mut c_void = null_mut();
                let out = if query_interface(shell_link, &IID_IPERSIST_FILE, &mut persist) >= 0
                    && !persist.is_null()
                {
                    let pf_vtbl = *(persist as *const *const *const c_void);
                    let release_pf: extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*pf_vtbl.add(2));
                    let load: extern "system" fn(*mut c_void, *const u16, u32) -> i32 =
                        std::mem::transmute(*pf_vtbl.add(5));
                    let wpath = wide(lnk_path);
                    let resolved = if load(persist, wpath.as_ptr(), STGM_READ) >= 0 {
                        let mut target = vec![0u16; 1024];
                        let hr_p = get_path(
                            shell_link,
                            target.as_mut_ptr(),
                            target.len() as i32,
                            null_mut(),
                            0,
                        );
                        if hr_p >= 0 {
                            let end = target.iter().position(|&c| c == 0).unwrap_or(0);
                            let t = String::from_utf16_lossy(&target[..end]);
                            if t.is_empty() {
                                None
                            } else {
                                let mut args = vec![0u16; 1024];
                                let hr_a = get_args(shell_link, args.as_mut_ptr(), args.len() as i32);
                                if hr_a >= 0 {
                                    let aend = args.iter().position(|&c| c == 0).unwrap_or(0);
                                    let a = String::from_utf16_lossy(&args[..aend]);
                                    if a.is_empty() {
                                        Some(t)
                                    } else {
                                        Some(format!("\"{t}\" {a}"))
                                    }
                                } else {
                                    Some(t)
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    release_pf(persist);
                    resolved
                } else {
                    None
                };
                release_sl(shell_link);
                out
            })();
            if need_uninit {
                CoUninitialize();
            }
            result
        }
    }

    fn read_approved_map(root: HKEY, subkey: &str) -> std::collections::HashMap<String, bool> {
        let mut map = std::collections::HashMap::new();
        let mut hkey: HKEY = null_mut();
        let sk = wide(subkey);
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS {
            return map;
        }
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 260];
        let mut data = vec![0u8; 64];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut ty = 0u32;
            let mut data_len = data.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_buf.len() < 16384 && name_len as usize >= name_buf.len() {
                    name_buf.resize(name_buf.len() * 2, 0);
                    continue;
                }
                if data.len() < 65536 && data_len as usize > data.len() {
                    data.resize(data_len as usize + 16, 0);
                    continue;
                }
                if name_buf.len() < 16384 {
                    name_buf.resize(name_buf.len() * 2, 0);
                    data.resize((data.len() * 2).max(64), 0);
                    continue;
                }
                idx += 1;
                continue;
            }
            if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                break;
            }
            if ty == REG_BINARY && data_len >= 1 {
                let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
                // Windows StartupApproved: even first byte (0x02 / 0x06) = enabled, odd (0x03 / 0x07) = disabled.
                let enabled = (data[0] & 1) == 0;
                map.insert(name.to_ascii_lowercase(), enabled);
            }
            idx += 1;
        }
        unsafe { RegCloseKey(hkey) };
        map
    }

    fn can_write_key(root: HKEY, subkey: &str) -> bool {
        let mut hkey: HKEY = null_mut();
        let sk = wide(subkey);
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) } == ERROR_SUCCESS {
            unsafe { RegCloseKey(hkey) };
            true
        } else {
            false
        }
    }

    fn enum_run_key(root: HKEY, source: &'static str, approved_sub: &str, out: &mut Vec<StartupEntry>) {
        let approved = read_approved_map(root, approved_sub);
        let writable = source == "HKCU" || can_write_key(root, RUN_KEY);
        let mut hkey: HKEY = null_mut();
        let sk = wide(RUN_KEY);
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != ERROR_SUCCESS {
            return;
        }
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 260];
        let mut data = vec![0u8; 2048];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut ty = 0u32;
            let mut data_len = data.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_MORE_DATA {
                if name_buf.len() < 16384 && data_len as usize <= data.len() {
                    name_buf.resize(name_buf.len() * 2, 0);
                    continue;
                }
                if data.len() < 65536 && data_len as usize > data.len() {
                    data.resize(data_len as usize + 64, 0);
                    continue;
                }
                if name_buf.len() < 16384 {
                    name_buf.resize(name_buf.len() * 2, 0);
                    data.resize((data.len() * 2).min(65536), 0);
                    continue;
                }
                idx += 1;
                continue;
            }
            if rc == ERROR_NO_MORE_ITEMS || rc != ERROR_SUCCESS {
                break;
            }
            if ty == REG_SZ || ty == REG_EXPAND_SZ {
                let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
                let words: Vec<u16> = data[..(data_len as usize).min(data.len())]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
                let command = String::from_utf16_lossy(&words[..end]);
                let enabled = approved
                    .get(&name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(true);
                out.push(StartupEntry {
                    name,
                    command,
                    source,
                    enabled,
                    writable,
                    path: None,
                });
            }
            idx += 1;
        }
        unsafe { RegCloseKey(hkey) };
    }

    fn startup_folder_path() -> Option<PathBuf> {
        let appdata = std::env::var_os("APPDATA")?;
        Some(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        )
    }

    pub fn list_startup_entries() -> Vec<StartupEntry> {
        let mut out = Vec::new();
        enum_run_key(HKEY_CURRENT_USER, "HKCU", APPROVED_HKCU_KEY, &mut out);
        enum_run_key(HKEY_LOCAL_MACHINE, "HKLM", APPROVED_HKLM_KEY, &mut out);
        let folder_approved = read_approved_map(HKEY_CURRENT_USER, APPROVED_FOLDER_KEY);
        if let Some(dir) = startup_folder_path()
            && let Ok(rd) = fs::read_dir(&dir)
        {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let path_str = p.to_string_lossy().into_owned();
                let suffix_disabled = fname.ends_with(".disabled");
                let base_name = fname.strip_suffix(".disabled").unwrap_or(&fname).to_string();
                let win_enabled = folder_approved
                    .get(&base_name.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(true);
                let enabled = !suffix_disabled && win_enabled;
                let command = if base_name.to_ascii_lowercase().ends_with(".lnk") && !suffix_disabled {
                    resolve_lnk(&path_str).unwrap_or_else(|| path_str.clone())
                } else {
                    path_str.clone()
                };
                out.push(StartupEntry {
                    name: base_name,
                    command,
                    source: "Folder",
                    enabled,
                    writable: true,
                    path: Some(path_str),
                });
            }
        }
        out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
        out
    }

    fn set_approved_value(root: HKEY, subkey: &str, name: &str, enable: bool) -> Result<()> {
        let mut hkey: HKEY = null_mut();
        let sk = wide(subkey);
        let mut disp = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                sk.as_ptr(),
                0,
                null(),
                0,
                KEY_SET_VALUE,
                null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("Registry access denied ({rc}) — run as Administrator if required");
        }
        let vn = wide(name);
        let mut blob = [0u8; 12];
        blob[0] = if enable { 0x02 } else { 0x03 };
        let wrc = unsafe {
            RegSetValueExW(hkey, vn.as_ptr(), 0, REG_BINARY, blob.as_ptr(), blob.len() as u32)
        };
        unsafe { RegCloseKey(hkey) };
        if wrc != ERROR_SUCCESS {
            bail!("Failed to update startup state ({wrc})");
        }
        Ok(())
    }

    pub fn set_startup_enabled(entry: &StartupEntry, enable: bool) -> Result<()> {
        if entry.source == "Folder" {
            let Some(ref path_str) = entry.path else {
                bail!("Missing startup file path");
            };
            let src = PathBuf::from(path_str);
            if path_str.ends_with(".disabled") && enable {
                let dst = PathBuf::from(path_str.strip_suffix(".disabled").unwrap_or(path_str));
                if dst.exists() {
                    bail!("Cannot re-enable: '{}' already exists", dst.display());
                }
                let src_w = wide(path_str);
                let dst_w = wide(&dst.to_string_lossy());
                if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } == 0 {
                    bail!("Failed to rename startup item (collision or access denied)");
                }
                let _ = set_approved_value(HKEY_CURRENT_USER, APPROVED_FOLDER_KEY, &entry.name, true);
                return Ok(());
            }
            if !path_str.ends_with(".disabled") {
                // Prefer Windows' own StartupApproved\StartupFolder state so .lnk stays compatible with Task Manager.
                if set_approved_value(HKEY_CURRENT_USER, APPROVED_FOLDER_KEY, &entry.name, enable).is_ok() {
                    return Ok(());
                }
                if !enable {
                    let dst = PathBuf::from(format!("{path_str}.disabled"));
                    if dst.exists() {
                        bail!("Cannot disable: '{}' already exists", dst.display());
                    }
                    let src_w = wide(path_str);
                    let dst_w = wide(&dst.to_string_lossy());
                    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } == 0 {
                        bail!("Failed to rename startup item (collision or access denied)");
                    }
                }
            }
            let _ = src;
            return Ok(());
        }

        let (root, subkey) = match entry.source {
            "HKCU" => (HKEY_CURRENT_USER, APPROVED_HKCU_KEY),
            "HKLM" => (HKEY_LOCAL_MACHINE, APPROVED_HKLM_KEY),
            other => bail!("Unknown startup source: {other}"),
        };
        set_approved_value(root, subkey, &entry.name, enable)
    }

    pub fn delete_startup_entry(entry: &StartupEntry) -> Result<()> {
        if entry.source == "Folder" {
            let Some(ref path_str) = entry.path else {
                bail!("Missing startup file path");
            };
            fs::remove_file(path_str)?;
            return Ok(());
        }
        let root = match entry.source {
            "HKCU" => HKEY_CURRENT_USER,
            "HKLM" => HKEY_LOCAL_MACHINE,
            other => bail!("Unknown startup source: {other}"),
        };
        let mut hkey: HKEY = null_mut();
        let sk = wide(RUN_KEY);
        let rc = unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            bail!("Registry access denied ({rc})");
        }
        let vn = wide(&entry.name);
        let drc = unsafe { RegDeleteValueW(hkey, vn.as_ptr()) };
        unsafe { RegCloseKey(hkey) };
        if drc != ERROR_SUCCESS {
            bail!("Failed to delete startup value ({drc})");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::{Result, bail};
    pub fn list_startup_entries() -> Vec<StartupEntry> {
        Vec::new()
    }
    pub fn set_startup_enabled(_entry: &StartupEntry, _enable: bool) -> Result<()> {
        bail!("not_windows")
    }
    pub fn delete_startup_entry(_entry: &StartupEntry) -> Result<()> {
        bail!("not_windows")
    }
}

pub use imp::{delete_startup_entry, list_startup_entries, set_startup_enabled};
