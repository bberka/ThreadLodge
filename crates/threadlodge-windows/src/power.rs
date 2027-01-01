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
        fn PowerDuplicateScheme(
            root_power_key: *mut c_void,
            source_scheme_guid: *const Guid,
            destination_scheme_guid: *mut *mut Guid,
        ) -> u32;
        fn PowerWriteFriendlyName(
            root_power_key: *mut c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            buffer: *const u8,
            buffer_size: u32,
        ) -> u32;
        fn PowerReadACValueIndex(
            root_power_key: *mut c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            ac_value_index: *mut u32,
        ) -> u32;
        fn PowerWriteACValueIndex(
            root_power_key: *mut c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            ac_value_index: u32,
        ) -> u32;
        fn PowerDeleteScheme(root_power_key: *mut c_void, scheme_guid: *const Guid) -> u32;
    }

    const ANTI_STUTTER_NAME: &str = "ThreadLodge Anti-Stutter";
    const SUB_PROCESSOR: &str = "54533251-82be-4824-96c1-47b60b740d00";
    const SETTING_EPP: &str = "36687f9e-e3a5-4dbf-b1dc-15eb381c6863";
    const SETTING_BOOST_MODE: &str = "be337238-0d82-4146-a960-4f3749d470c7";
    const SETTING_CORE_PARKING_MIN: &str = "0cc5b647-c1df-4637-891a-dec35c318583";

    fn read_ac(scheme: &Guid, sub: &Guid, setting: &Guid) -> Option<u32> {
        let mut val = 0u32;
        let rc = unsafe { PowerReadACValueIndex(null_mut(), scheme, sub, setting, &mut val) };
        (rc == ERROR_SUCCESS).then_some(val)
    }

    pub fn read_active_ac_index(sub_str: &str, setting_str: &str) -> Option<u32> {
        let sub = Guid::parse(sub_str).ok()?;
        let setting = Guid::parse(setting_str).ok()?;
        let mut active: *mut Guid = null_mut();
        if unsafe { PowerGetActiveScheme(null_mut(), &mut active) } != ERROR_SUCCESS
            || active.is_null()
        {
            return None;
        }
        let val = read_ac(unsafe { &*active }, &sub, &setting);
        unsafe { LocalFree(active as *mut c_void) };
        val
    }

    pub fn write_active_ac_index(sub_str: &str, setting_str: &str, value: u32) -> Result<()> {
        let sub = Guid::parse(sub_str)?;
        let setting = Guid::parse(setting_str)?;
        let mut active: *mut Guid = null_mut();
        if unsafe { PowerGetActiveScheme(null_mut(), &mut active) } != ERROR_SUCCESS
            || active.is_null()
        {
            bail!("PowerGetActiveScheme failed");
        }
        let scheme = unsafe { *active };
        let wrc = unsafe { PowerWriteACValueIndex(null_mut(), &scheme, &sub, &setting, value) };
        let src = if wrc == ERROR_SUCCESS {
            unsafe { PowerSetActiveScheme(null_mut(), &scheme) }
        } else {
            wrc
        };
        unsafe { LocalFree(active as *mut c_void) };
        if wrc != ERROR_SUCCESS {
            bail!("PowerWriteACValueIndex failed (code {wrc})");
        }
        if src != ERROR_SUCCESS {
            bail!("PowerSetActiveScheme failed (code {src})");
        }
        Ok(())
    }

    /// Duplicates the active power plan into a ThreadLodge-owned "ThreadLodge Anti-Stutter" scheme
    /// (never hijacking a user-created plan by friendly name), writes low-latency AC processor
    /// settings (EPP=0, Boost=2, ParkingMin=100%), verifies every write, rolls back on failure,
    /// and activates it. Returns `(previous_plan_guid, owned_plan)`.
    pub fn activate_anti_stutter_plan(owned_guid: Option<&str>) -> Result<(Option<String>, PowerPlan)> {
        let prev = get_active_plan_guid();
        let plans = list_power_plans();
        let existing_owned = owned_guid
            .and_then(|g| plans.iter().find(|p| p.guid.eq_ignore_ascii_case(g)));
        let (target, created_new) = if let Some(ex) = existing_owned {
            (Guid::parse(&ex.guid)?, false)
        } else {
            let src_guid = prev
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("Cannot read active power plan"))?;
            let src = Guid::parse(src_guid)?;
            let mut dest_ptr: *mut Guid = null_mut();
            let rc = unsafe { PowerDuplicateScheme(null_mut(), &src, &mut dest_ptr) };
            if rc != ERROR_SUCCESS || dest_ptr.is_null() {
                bail!("PowerDuplicateScheme failed ({rc}) — run as Administrator if required");
            }
            let dest = unsafe { *dest_ptr };
            unsafe { LocalFree(dest_ptr as *mut c_void) };
            let name_u16: Vec<u16> = ANTI_STUTTER_NAME.encode_utf16().chain(Some(0)).collect();
            let nrc = unsafe {
                PowerWriteFriendlyName(
                    null_mut(),
                    &dest,
                    null(),
                    null(),
                    name_u16.as_ptr() as *const u8,
                    (name_u16.len() * 2) as u32,
                )
            };
            if nrc != ERROR_SUCCESS {
                let _ = unsafe { PowerDeleteScheme(null_mut(), &dest) };
                bail!("PowerWriteFriendlyName failed ({nrc})");
            }
            (dest, true)
        };

        let sub = Guid::parse(SUB_PROCESSOR)?;
        let epp = Guid::parse(SETTING_EPP)?;
        let boost = Guid::parse(SETTING_BOOST_MODE)?;
        let park = Guid::parse(SETTING_CORE_PARKING_MIN)?;

        let old_epp = if created_new { None } else { read_ac(&target, &sub, &epp) };
        let old_boost = if created_new { None } else { read_ac(&target, &sub, &boost) };
        let old_park = if created_new { None } else { read_ac(&target, &sub, &park) };

        let rollback = |applied_count: usize| {
            if created_new {
                let _ = unsafe { PowerDeleteScheme(null_mut(), &target) };
            } else {
                if applied_count >= 1
                    && let Some(v) = old_epp
                {
                    let _ = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &epp, v) };
                }
                if applied_count >= 2
                    && let Some(v) = old_boost
                {
                    let _ = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &boost, v) };
                }
                if applied_count >= 3
                    && let Some(v) = old_park
                {
                    let _ = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &park, v) };
                }
            }
        };

        let r1 = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &epp, 0) };
        if r1 != ERROR_SUCCESS {
            rollback(0);
            bail!("Failed to write EPP setting ({r1}) — run as Administrator");
        }
        let r2 = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &boost, 2) };
        if r2 != ERROR_SUCCESS {
            rollback(1);
            bail!("Failed to write Boost Mode setting ({r2}) — run as Administrator");
        }
        let r3 = unsafe { PowerWriteACValueIndex(null_mut(), &target, &sub, &park, 100) };
        if r3 != ERROR_SUCCESS {
            rollback(2);
            bail!("Failed to write Core Parking Min setting ({r3}) — run as Administrator");
        }

        let rc = unsafe { PowerSetActiveScheme(null_mut(), &target) };
        if rc != ERROR_SUCCESS {
            rollback(3);
            bail!("PowerSetActiveScheme failed ({rc})");
        }
        let guid_str = target.to_string_hyphenated();
        Ok((
            prev,
            PowerPlan {
                guid: guid_str,
                name: ANTI_STUTTER_NAME.into(),
                active: true,
            },
        ))
    }

    pub fn delete_power_plan(guid_str: &str) -> Result<()> {
        let g = Guid::parse(guid_str)?;
        let rc = unsafe { PowerDeleteScheme(null_mut(), &g) };
        if rc != ERROR_SUCCESS {
            bail!("PowerDeleteScheme failed ({rc})");
        }
        Ok(())
    }

    /// Restores `prev_guid` if `owned_guid` is still the active power plan, and optionally deletes
    /// the ThreadLodge-owned scheme after switching away.
    pub fn restore_anti_stutter_plan(
        owned_guid: Option<&str>,
        prev_guid: Option<&str>,
        delete_owned: bool,
    ) -> Result<Option<String>> {
        let mut restored_name = None;
        let active = get_active_plan_guid();
        let owned_is_active = matches!(
            (active.as_deref(), owned_guid),
            (Some(a), Some(o)) if a.eq_ignore_ascii_case(o)
        );
        if owned_is_active
            && let Some(prev) = prev_guid
            && !prev.is_empty()
        {
            let p = set_active_plan(prev)?;
            restored_name = Some(p.name);
        }
        if delete_owned
            && let Some(owned) = owned_guid
            && !owned.is_empty()
        {
            let now_active = get_active_plan_guid();
            if !now_active.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(owned)) {
                let _ = delete_power_plan(owned);
            }
        }
        Ok(restored_name)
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
    pub fn activate_anti_stutter_plan(_owned_guid: Option<&str>) -> Result<(Option<String>, PowerPlan)> {
        bail!("Only supported on Windows")
    }
    pub fn restore_anti_stutter_plan(
        _owned_guid: Option<&str>,
        _prev_guid: Option<&str>,
        _delete_owned: bool,
    ) -> Result<Option<String>> {
        Ok(None)
    }
    pub fn delete_power_plan(_guid_str: &str) -> Result<()> {
        bail!("Only supported on Windows")
    }
    pub fn read_active_ac_index(_sub_str: &str, _setting_str: &str) -> Option<u32> {
        None
    }
    pub fn write_active_ac_index(_sub_str: &str, _setting_str: &str, _value: u32) -> Result<()> {
        bail!("Only supported on Windows")
    }
}

pub use imp::{
    activate_anti_stutter_plan, get_active_plan_guid, list_power_plans, read_active_ac_index,
    restore_anti_stutter_plan, set_active_plan, write_active_ac_index,
};
