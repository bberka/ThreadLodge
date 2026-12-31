use anyhow::{Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PowerPlan {
    pub guid: String,
    pub name: String,
    pub active: bool,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    impl Guid {
        fn to_string_hyphenated(self) -> String {
            format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                self.data1,
                self.data2,
                self.data3,
                self.data4[0],
                self.data4[1],
                self.data4[2],
                self.data4[3],
                self.data4[4],
                self.data4[5],
                self.data4[6],
                self.data4[7],
            )
        }

        fn parse(s: &str) -> Result<Self> {
            let clean = s.trim().trim_matches(|c| c == '{' || c == '}');
            let parts: Vec<&str> = clean.split('-').collect();
            if parts.len() != 5 {
                bail!("Invalid power plan GUID: {s}");
            }
            let data1 = u32::from_str_radix(parts[0], 16)?;
            let data2 = u16::from_str_radix(parts[1], 16)?;
            let data3 = u16::from_str_radix(parts[2], 16)?;
            if parts[3].len() != 4 || parts[4].len() != 12 {
                bail!("Invalid power plan GUID: {s}");
            }
            let mut data4 = [0u8; 8];
            data4[0] = u8::from_str_radix(&parts[3][0..2], 16)?;
            data4[1] = u8::from_str_radix(&parts[3][2..4], 16)?;
            for i in 0..6 {
                data4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16)?;
            }
            Ok(Self {
                data1,
                data2,
                data3,
                data4,
            })
        }
    }

    const ACCESS_SCHEME: u32 = 16;
    const ERROR_SUCCESS: u32 = 0;

    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn PowerGetActiveScheme(user_root_power_key: *mut c_void, active_policy_guid: *mut *mut Guid) -> u32;
        fn PowerSetActiveScheme(user_root_power_key: *mut c_void, scheme_guid: *const Guid) -> u32;
        fn PowerEnumerate(
            root_power_key: *mut c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            access_flags: u32,
            index: u32,
            buffer: *mut u8,
            buffer_size: *mut u32,
        ) -> u32;
        fn PowerReadFriendlyName(
            root_power_key: *mut c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            buffer: *mut u8,
            buffer_size: *mut u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    pub fn get_active_plan_guid() -> Option<String> {
        let mut ptr: *mut Guid = null_mut();
        let rc = unsafe { PowerGetActiveScheme(null_mut(), &mut ptr) };
        if rc != ERROR_SUCCESS || ptr.is_null() {
            return None;
        }
        let guid = unsafe { *ptr };
        unsafe { LocalFree(ptr as *mut c_void) };
        Some(guid.to_string_hyphenated())
    }

    fn read_friendly_name(guid: &Guid) -> String {
        let mut size: u32 = 0;
        let _ = unsafe { PowerReadFriendlyName(null_mut(), guid, null(), null(), null_mut(), &mut size) };
        if size == 0 || size > 4096 {
            return guid.to_string_hyphenated();
        }
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            PowerReadFriendlyName(
                null_mut(),
                guid,
                null(),
                null(),
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS {
            return guid.to_string_hyphenated();
        }
        let u16_len = (size as usize / 2).min(buf.len() / 2);
        let words: Vec<u16> = (0..u16_len)
            .map(|i| u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]))
            .collect();
        let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
        String::from_utf16_lossy(&words[..end])
    }

    pub fn list_power_plans() -> Vec<PowerPlan> {
        let active = get_active_plan_guid();
        let mut out = Vec::new();
        for index in 0..64u32 {
            let mut guid = Guid::default();
            let mut size = std::mem::size_of::<Guid>() as u32;
            let rc = unsafe {
                PowerEnumerate(
                    null_mut(),
                    null(),
                    null(),
                    ACCESS_SCHEME,
                    index,
                    &mut guid as *mut Guid as *mut u8,
                    &mut size,
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            let guid_str = guid.to_string_hyphenated();
            let name = read_friendly_name(&guid);
            let is_active = active
                .as_deref()
                .map(|a| a.eq_ignore_ascii_case(&guid_str))
                .unwrap_or(false);
            out.push(PowerPlan {
                guid: guid_str,
                name,
                active: is_active,
            });
        }
        out
    }

    pub fn set_active_plan(guid_or_name: &str) -> Result<PowerPlan> {
        let target_guid = if let Ok(g) = Guid::parse(guid_or_name) {
            g
        } else {
            let needle = guid_or_name.trim().to_ascii_lowercase();
            let plans = list_power_plans();
            let matched = plans
                .into_iter()
                .find(|p| {
                    p.guid.eq_ignore_ascii_case(&needle)
                        || p.name.to_ascii_lowercase().contains(&needle)
                })
                .ok_or_else(|| anyhow::anyhow!("Power plan not found: {guid_or_name}"))?;
            Guid::parse(&matched.guid)?
        };
        let rc = unsafe { PowerSetActiveScheme(null_mut(), &target_guid) };
        if rc != ERROR_SUCCESS {
            bail!("PowerSetActiveScheme failed with code {rc}");
        }
        let guid_str = target_guid.to_string_hyphenated();
        Ok(PowerPlan {
            name: read_friendly_name(&target_guid),
            guid: guid_str,
            active: true,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn guid_roundtrip() {
            let s = "381b4222-f694-41f0-9685-ff5bb260df2e";
            let g = Guid::parse(s).unwrap();
            assert_eq!(g.to_string_hyphenated(), s);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn get_active_plan_guid() -> Option<String> {
        None
    }
    pub fn list_power_plans() -> Vec<PowerPlan> {
        Vec::new()
    }
    pub fn set_active_plan(_guid_or_name: &str) -> Result<PowerPlan> {
        bail!("Power plan switching is only supported on Windows")
    }
}

pub use imp::{get_active_plan_guid, list_power_plans, set_active_plan};
