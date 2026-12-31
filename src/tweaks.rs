#[derive(Debug, Clone)]
pub struct TweakItem {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub enabled: Option<bool>,
    pub writable: bool,
    pub needs_admin: bool,
    pub needs_restart: bool,
    pub note: Option<String>,
    pub settings_uri: Option<&'static str>,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::{Result, bail};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD,
        REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            h_key: HKEY,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const std::ffi::c_void,
            phk_result: *mut HKEY,
            lpdw_disposition: *mut u32,
        ) -> i32;
    }

    const SPI_GETMOUSE: u32 = 0x0003;
    const SPI_SETMOUSE: u32 = 0x0004;
    const SPIF_UPDATEINIFILE: u32 = 0x0001;
    const SPIF_SENDCHANGE: u32 = 0x0002;
    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut std::ffi::c_void,
            f_win_ini: u32,
        ) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn open_uri(uri: &str) -> Result<()> {
        let op = wide("open");
        let file = wide(uri);
        let rc = unsafe {
            ShellExecuteW(0, op.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL)
        };
        if rc <= 32 {
            bail!("Failed to open {uri} (ShellExecuteW={rc})");
        }
        Ok(())
    }

    fn read_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
        let mut hkey: HKEY = null_mut();
        let sk = wide(subkey);
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
            return None;
        }
        let vn = wide(name);
        let mut val: u32 = 0;
        let mut ty: u32 = 0;
        let mut len: u32 = std::mem::size_of::<u32>() as u32;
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
        unsafe { RegCloseKey(hkey) };
        if rc == 0 && ty == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    fn write_dword(root: HKEY, subkey: &str, name: &str, val: u32) -> Result<()> {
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
        if rc != 0 {
            bail!("Registry access denied ({rc}) — run as Administrator if required");
        }
        let vn = wide(name);
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                vn.as_ptr(),
                0,
                REG_DWORD,
                &val as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if wrc != 0 {
            bail!("Failed to write registry value ({wrc})");
        }
        Ok(())
    }

    fn read_sz(root: HKEY, subkey: &str, name: &str) -> Option<String> {
        let mut hkey: HKEY = null_mut();
        let sk = wide(subkey);
        if unsafe { RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
            return None;
        }
        let vn = wide(name);
        let mut buf = vec![0u16; 512];
        let mut ty: u32 = 0;
        let mut len: u32 = (buf.len() * 2) as u32;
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
        unsafe { RegCloseKey(hkey) };
        if rc == 0 && ty == REG_SZ {
            let units = (len as usize / 2).min(buf.len());
            let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    }

    fn write_sz(root: HKEY, subkey: &str, name: &str, val: &str) -> Result<()> {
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
        if rc != 0 {
            bail!("Registry access denied ({rc})");
        }
        let vn = wide(name);
        let data = wide(val);
        let wrc = unsafe {
            RegSetValueExW(
                hkey,
                vn.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                (data.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if wrc != 0 {
            bail!("Failed to write registry string ({wrc})");
        }
        Ok(())
    }

    fn can_write_hklm() -> bool {
        let mut hkey: HKEY = null_mut();
        let sk = wide(r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers");
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc == 0 {
            unsafe { RegCloseKey(hkey) };
            true
        } else {
            false
        }
    }

    fn read_windowed_opt() -> bool {
        read_sz(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\DirectX\UserGpuPreferences",
            "DirectXUserGlobalSettings",
        )
        .map(|s| s.contains("SwapEffectUpgradeEnable=1"))
        .unwrap_or(false)
    }

    fn write_windowed_opt(on: bool) -> Result<()> {
        let cur = read_sz(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\DirectX\UserGpuPreferences",
            "DirectXUserGlobalSettings",
        )
        .unwrap_or_default();
        let mut parts: Vec<&str> = cur
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("SwapEffectUpgradeEnable="))
            .collect();
        let tok = if on {
            "SwapEffectUpgradeEnable=1"
        } else {
            "SwapEffectUpgradeEnable=0"
        };
        parts.push(tok);
        let mut next = parts.join(";");
        next.push(';');
        write_sz(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\DirectX\UserGpuPreferences",
            "DirectXUserGlobalSettings",
            &next,
        )
    }

    fn read_mouse_accel() -> Option<bool> {
        let mut params = [0i32; 3];
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETMOUSE,
                0,
                params.as_mut_ptr() as *mut std::ffi::c_void,
                0,
            )
        };
        if ok != 0 {
            Some(params[2] != 0)
        } else {
            read_sz(HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed")
                .map(|s| s.trim() != "0")
        }
    }

    fn write_mouse_accel(on: bool) -> Result<()> {
        let mut params = if on { [6i32, 10, 1] } else { [0i32, 0, 0] };
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_SETMOUSE,
                0,
                params.as_mut_ptr() as *mut std::ffi::c_void,
                SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
            )
        };
        if ok == 0 {
            bail!("SystemParametersInfoW(SPI_SETMOUSE) failed");
        }
        Ok(())
    }

    pub fn list_tweaks() -> Vec<TweakItem> {
        let admin = can_write_hklm();
        let game_mode = read_dword(HKEY_CURRENT_USER, r"Software\Microsoft\GameBar", "AutoGameModeEnabled")
            .map(|v| v != 0)
            .or(Some(true));
        let windowed_opt = Some(read_windowed_opt());
        let bg_rec = read_dword(
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
            "AppCaptureEnabled",
        )
        .map(|v| v != 0);
        let mouse_accel = read_mouse_accel();
        let menu_delay = read_sz(HKEY_CURRENT_USER, r"Control Panel\Desktop", "MenuShowDelay")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(|ms| ms > 0);
        let hags = read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        )
        .map(|v| v == 2);
        let power_throttling = read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
            "PowerThrottlingOff",
        )
        .map(|v| v == 0)
        .or(Some(true));
        let prefetch = read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
            "EnablePrefetcher",
        )
        .map(|v| v > 0);
        let sysmain = read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SysMain",
            "Start",
        )
        .map(|v| v != 4);
        let hvci = read_dword(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
        .map(|v| v != 0);

        vec![
            TweakItem {
                id: "game_mode",
                name: "Windows Game Mode",
                description: "Windows Game Mode scheduling optimizations for foreground games.",
                enabled: game_mode,
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: None,
                settings_uri: Some("ms-settings:gaming-gamemode"),
            },
            TweakItem {
                id: "windowed_opt",
                name: "Optimizations for windowed games",
                description: "Flip Model for DirectX 10/11 games in windowed and borderless mode.",
                enabled: windowed_opt,
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("Applies to games launched afterwards.".into()),
                settings_uri: Some("ms-settings:display-advancedgraphics"),
            },
            TweakItem {
                id: "mouse_accel",
                name: "Enhance pointer precision",
                description: "Controls Windows mouse acceleration immediately via SystemParametersInfoW.",
                enabled: mouse_accel,
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: None,
                settings_uri: None,
            },
            TweakItem {
                id: "menu_delay",
                name: "Menu Show Delay",
                description: "Delay before showing classic context menus (Off = 0 ms, On = 400 ms).",
                enabled: menu_delay,
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("May require sign-out for Explorer menus.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "bg_recording",
                name: "Background recording (Game DVR)",
                description: "Xbox Game Bar background clip capture for this user.",
                enabled: bg_rec,
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: None,
                settings_uri: Some("ms-settings:gaming-gamedvr"),
            },
            TweakItem {
                id: "hags",
                name: "Hardware-accelerated GPU scheduling",
                description: "Lets the GPU manage its own VRAM scheduling. Restart required.",
                enabled: hags,
                writable: admin,
                needs_admin: true,
                needs_restart: true,
                note: (!admin).then(|| "Run as Administrator to change.".into()),
                settings_uri: Some("ms-settings:display-advancedgraphics"),
            },
            TweakItem {
                id: "power_throttling",
                name: "Power Throttling",
                description: "Global Windows Power Throttling for energy efficiency.",
                enabled: power_throttling,
                writable: admin,
                needs_admin: true,
                needs_restart: true,
                note: (!admin).then(|| "Run as Administrator to change.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "prefetch",
                name: "Prefetch",
                description: "Windows Prefetch cache for faster application launches.",
                enabled: prefetch,
                writable: admin,
                needs_admin: true,
                needs_restart: true,
                note: (!admin).then(|| "Read-only without Administrator.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "sysmain",
                name: "SysMain Service",
                description: "Windows Superfetch/SysMain memory management service (read-only).",
                enabled: sysmain,
                writable: false,
                needs_admin: true,
                needs_restart: true,
                note: Some("Read-only status — leaving SysMain managed by Windows is recommended.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "hvci",
                name: "Memory Integrity (HVCI)",
                description: "Core isolation security feature. Managed inside Windows Security.",
                enabled: hvci,
                writable: false,
                needs_admin: true,
                needs_restart: true,
                note: Some(if hvci.is_none() {
                    "State is protected or not exposed — view in Windows Security.".into()
                } else {
                    "View or change in Windows Security.".into()
                }),
                settings_uri: Some("windowsdefender://coreisolation"),
            },
        ]
    }

    pub fn set_tweak(id: &str, on: bool) -> Result<()> {
        match id {
            "game_mode" => write_dword(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\GameBar",
                "AutoGameModeEnabled",
                u32::from(on),
            ),
            "windowed_opt" => write_windowed_opt(on),
            "mouse_accel" => write_mouse_accel(on),
            "menu_delay" => write_sz(
                HKEY_CURRENT_USER,
                r"Control Panel\Desktop",
                "MenuShowDelay",
                if on { "400" } else { "0" },
            ),
            "bg_recording" => write_dword(
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
                "AppCaptureEnabled",
                u32::from(on),
            ),
            "hags" => write_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
                "HwSchMode",
                if on { 2 } else { 1 },
            ),
            "power_throttling" => write_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
                "PowerThrottlingOff",
                u32::from(!on),
            ),
            "prefetch" => write_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
                "EnablePrefetcher",
                if on { 3 } else { 0 },
            ),
            other => bail!("Tweak '{other}' is read-only or unknown"),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::{Result, bail};
    pub fn list_tweaks() -> Vec<TweakItem> {
        Vec::new()
    }
    pub fn set_tweak(_id: &str, _on: bool) -> Result<()> {
        bail!("not_windows")
    }
    pub fn open_uri(_uri: &str) -> Result<()> {
        bail!("not_windows")
    }
}

pub use imp::{list_tweaks, open_uri, set_tweak};
