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
    use crate::win::RegCreateKeyExW;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD,
        REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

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
            TweakItem {
                id: "core_parking",
                name: "Prevent Core Parking",
                description: "Keeps all logical cores unparked on the active power plan (AC).",
                enabled: read_power_ac_dword(SUB_PROCESSOR, CPMINCORES).map(|v| v >= 100),
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("Sets Processor Core Parking Min Cores to 100% (AC).".into()),
                settings_uri: Some("ms-settings:powersleep"),
            },
            TweakItem {
                id: "cstates",
                name: "CPU C-States",
                description: "Controls CPU idle C-States on the active power plan (AC).",
                enabled: read_power_ac_dword(SUB_PROCESSOR, IDLEDISABLE).map(|v| v == 0),
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("Off disables deep idle states (higher power/thermals, lower wake latency).".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "usb_suspend",
                name: "USB Selective Suspend",
                description: "Lets Windows suspend idle USB devices on the active power plan (AC).",
                enabled: read_power_ac_dword(SUB_USB, USB_SELECTIVE_SUSPEND).map(|v| v != 0),
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("Turning Off helps fix mouse/headset wake stutters.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "pcie_aspm",
                name: "PCIe Link State Power Management",
                description: "PCI Express ASPM power saving on the active power plan (AC).",
                enabled: read_power_ac_dword(SUB_PCIEXPRESS, PCIE_ASPM).map(|v| v != 0),
                writable: true,
                needs_admin: false,
                needs_restart: false,
                note: Some("Off reduces GPU/NVMe wake micro-stutters when plugged in.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "high_sched_games",
                name: "High Scheduling Category (MMCSS Games)",
                description: "Sets Multimedia Class Scheduler priority for Games to High.",
                enabled: read_sz(
                    HKEY_LOCAL_MACHINE,
                    MMCSS_GAMES_KEY,
                    "Scheduling Category",
                )
                .map(|s| s.eq_ignore_ascii_case("high")),
                writable: admin,
                needs_admin: true,
                needs_restart: false,
                note: (!admin).then(|| "Run as Administrator to change.".into()),
                settings_uri: None,
            },
            TweakItem {
                id: "nic_eee_off",
                name: "Disable Ethernet Power Saving (EEE)",
                description: "Turns off Energy Efficient Ethernet / Green Ethernet on physical NICs.",
                enabled: read_nic_power_saving_disabled(),
                writable: admin,
                needs_admin: true,
                needs_restart: false,
                note: (!admin)
                    .then(|| "Run as Administrator to change.".into())
                    .or_else(|| Some("Applies to physical Ethernet adapters exposing EEE keys (adapter restart/reboot required).".into())),
                settings_uri: None,
            },
            TweakItem {
                id: "nic_intmod_off",
                name: "Disable Interrupt Moderation (NIC)",
                description: "Lowers Ethernet packet latency at slightly higher CPU interrupt cost.",
                enabled: read_nic_intmod_disabled(),
                writable: admin,
                needs_admin: true,
                needs_restart: false,
                note: (!admin)
                    .then(|| "Run as Administrator to change.".into())
                    .or_else(|| Some("Applies to physical Ethernet adapters exposing *InterruptModeration (adapter restart/reboot required).".into())),
                settings_uri: None,
            },
            TweakItem {
                id: "gpu_msi_mode",
                name: "GPU MSI Mode",
                description: "Message Signaled Interrupts on display adapters exposing MSISupported.",
                enabled: read_gpu_msi_status(),
                writable: admin && read_gpu_msi_status().is_some(),
                needs_admin: true,
                needs_restart: true,
                note: if !admin {
                    Some("Run as Administrator to change. See Hardware tab for per-device control.".into())
                } else if read_gpu_msi_status().is_none() {
                    Some("No display adapter exposes MSISupported.".into())
                } else {
                    Some("Restart required after changing.".into())
                },
                settings_uri: None,
            },
        ]
    }

    const SUB_PROCESSOR: &str = "54533251-82be-4824-96c1-47b60b740d00";
    const CPMINCORES: &str = "0cc5b647-c1df-4637-891a-dec35c318583";
    const IDLEDISABLE: &str = "5d76a2ca-e8c0-402f-a133-2158492d58ad";
    const SUB_USB: &str = "2a737441-1930-4402-8d77-b2bebba308a3";
    const USB_SELECTIVE_SUSPEND: &str = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226";
    const SUB_PCIEXPRESS: &str = "501a4d13-42af-4429-9fd1-a8218c268e20";
    const PCIE_ASPM: &str = "ee12f906-d277-404b-b6da-e5fa1a576df5";
    const MMCSS_GAMES_KEY: &str =
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games";
    const NIC_CLASS_KEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

    /// Locale-independent native `powrprof.dll` read (reuses `crate::power` declarations).
    fn read_power_ac_dword(sub: &str, setting: &str) -> Option<u32> {
        crate::power::read_active_ac_index(sub, setting)
    }

    fn write_power_ac_dword(sub: &str, setting: &str, val: u32) -> Result<()> {
        crate::power::write_active_ac_index(sub, setting, val)
    }

    fn for_each_nic_key(mut f: impl FnMut(HKEY)) {
        use windows_sys::Win32::System::Registry::RegEnumKeyExW;
        let mut root: HKEY = null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(NIC_CLASS_KEY).as_ptr(), 0, KEY_READ, &mut root) } != 0 {
            return;
        }
        let mut idx = 0u32;
        loop {
            let mut buf = vec![0u16; 64];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(root, idx, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
            };
            idx += 1;
            if rc != 0 {
                break;
            }
            let sub = String::from_utf16_lossy(&buf[..len as usize]);
            if sub.len() == 4 && sub.chars().all(|c| c.is_ascii_digit()) {
                let path = format!(r"{NIC_CLASS_KEY}\{sub}");
                let mut h: HKEY = null_mut();
                if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&path).as_ptr(), 0, KEY_READ, &mut h) } == 0 {
                    let is_physical = read_dword_h(h, "Characteristics")
                        .map(|c| (c & 0x4) != 0) // NCF_PHYSICAL
                        .unwrap_or(false);
                    if is_physical {
                        f(h);
                    }
                    unsafe { RegCloseKey(h) };
                }
            }
        }
        unsafe { RegCloseKey(root) };
    }

    fn read_dword_h(hkey: HKEY, name: &str) -> Option<u32> {
        let vn = wide(name);
        let mut val = 0u32;
        let mut ty = 0u32;
        let mut len = 4u32;
        let rc = unsafe {
            RegQueryValueExW(hkey, vn.as_ptr(), null(), &mut ty, &mut val as *mut u32 as *mut u8, &mut len)
        };
        if rc == 0 && ty == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    fn read_sz_h(hkey: HKEY, name: &str) -> Option<String> {
        let vn = wide(name);
        let mut buf = vec![0u16; 128];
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

    fn read_nic_power_saving_disabled() -> Option<bool> {
        let mut found = false;
        let mut all_off = true;
        for_each_nic_key(|h| {
            for key in ["*EEE", "EEELinkAdvertisement", "EnableGreenEthernet"] {
                if let Some(v) = read_sz_h(h, key) {
                    found = true;
                    if v.trim() != "0" {
                        all_off = false;
                    }
                }
            }
        });
        found.then_some(all_off)
    }

    fn read_nic_intmod_disabled() -> Option<bool> {
        let mut found = false;
        let mut all_off = true;
        for_each_nic_key(|h| {
            if let Some(v) = read_sz_h(h, "*InterruptModeration") {
                found = true;
                if v.trim() != "0" {
                    all_off = false;
                }
            }
        });
        found.then_some(all_off)
    }

    fn write_nic_keys(keys: &[&str], value: &str) -> Result<()> {
        use windows_sys::Win32::System::Registry::RegEnumKeyExW;
        let mut root: HKEY = null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(NIC_CLASS_KEY).as_ptr(), 0, KEY_READ, &mut root) } != 0 {
            bail!("Cannot open network class registry key — Administrator required.");
        }
        let mut idx = 0u32;
        let mut changed = 0usize;
        loop {
            let mut buf = vec![0u16; 64];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(root, idx, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
            };
            idx += 1;
            if rc != 0 {
                break;
            }
            let sub = String::from_utf16_lossy(&buf[..len as usize]);
            if sub.len() == 4 && sub.chars().all(|c| c.is_ascii_digit()) {
                let path = format!(r"{NIC_CLASS_KEY}\{sub}");
                let mut h: HKEY = null_mut();
                if unsafe {
                    RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&path).as_ptr(), 0, KEY_READ | KEY_SET_VALUE, &mut h)
                } == 0
                {
                    let is_physical = read_dword_h(h, "Characteristics")
                        .map(|c| (c & 0x4) != 0)
                        .unwrap_or(false);
                    if is_physical {
                        for k in keys {
                            if read_sz_h(h, k).is_some() {
                                let dw = wide(value);
                                if unsafe {
                                    RegSetValueExW(h, wide(k).as_ptr(), 0, REG_SZ, dw.as_ptr() as *const u8, (dw.len() * 2) as u32)
                                } == 0
                                {
                                    changed += 1;
                                }
                            }
                        }
                    }
                    unsafe { RegCloseKey(h) };
                }
            }
        }
        unsafe { RegCloseKey(root) };
        if changed == 0 {
            bail!("No physical Ethernet adapter exposed the target power-saving keys.");
        }
        Ok(())
    }

    fn read_gpu_msi_status() -> Option<bool> {
        let devs = crate::interrupts::list_pci_interrupt_devices();
        let gpus: Vec<_> = devs
            .into_iter()
            .filter(|d| d.class_name.eq_ignore_ascii_case("display") && d.has_msi_key)
            .collect();
        if gpus.is_empty() {
            None
        } else {
            Some(gpus.iter().all(|g| g.msi_supported == Some(true)))
        }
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
            "core_parking" => write_power_ac_dword(SUB_PROCESSOR, CPMINCORES, if on { 100 } else { 5 }),
            "cstates" => write_power_ac_dword(SUB_PROCESSOR, IDLEDISABLE, if on { 0 } else { 1 }),
            "usb_suspend" => write_power_ac_dword(SUB_USB, USB_SELECTIVE_SUSPEND, u32::from(on)),
            "pcie_aspm" => write_power_ac_dword(SUB_PCIEXPRESS, PCIE_ASPM, if on { 1 } else { 0 }),
            "high_sched_games" => {
                write_sz(
                    HKEY_LOCAL_MACHINE,
                    MMCSS_GAMES_KEY,
                    "Scheduling Category",
                    if on { "High" } else { "Medium" },
                )?;
                write_dword(HKEY_LOCAL_MACHINE, MMCSS_GAMES_KEY, "GPU Priority", if on { 8 } else { 2 })?;
                write_dword(HKEY_LOCAL_MACHINE, MMCSS_GAMES_KEY, "Priority", if on { 6 } else { 2 })?;
                Ok(())
            }
            "nic_eee_off" => write_nic_keys(
                &["*EEE", "EEELinkAdvertisement", "EnableGreenEthernet"],
                if on { "0" } else { "1" },
            ),
            "nic_intmod_off" => write_nic_keys(&["*InterruptModeration"], if on { "0" } else { "1" }),
            "gpu_msi_mode" => {
                let devs = crate::interrupts::list_pci_interrupt_devices();
                let mut changed = 0usize;
                for d in devs {
                    if d.class_name.eq_ignore_ascii_case("display") && d.has_msi_key {
                        crate::interrupts::set_device_msi(&d.instance_path, on)?;
                        changed += 1;
                    }
                }
                if changed == 0 {
                    bail!("No display adapter exposed MSISupported.");
                }
                Ok(())
            }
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
