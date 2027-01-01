//! Zero-WMI Windows Services Manager via `advapi32.dll`.
//! Protects critical OS services from accidental stop/disable.

use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    Boot,
    System,
    Auto,
    Manual,
    Disabled,
    Unknown,
}

impl ServiceStartType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Boot => "Boot",
            Self::System => "System",
            Self::Auto => "Automatic",
            Self::Manual => "Manual",
            Self::Disabled => "Disabled",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: &'static str,
    pub state_code: u32,
    pub pid: u32,
    pub start_type: ServiceStartType,
    pub critical: bool,
}

pub fn is_critical_service(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rpcss"
            | "dcomlaunch"
            | "rpceptmapper"
            | "lsm"
            | "samss"
            | "profsvc"
            | "eventlog"
            | "plugplay"
            | "power"
            | "winmgmt"
            | "dhcp"
            | "dnscache"
            | "nsi"
            | "bfe"
            | "mpssvc"
            | "cryptsvc"
            | "trustedinstaller"
            | "coremessagingregistrar"
            | "brokerinfrastructure"
            | "systemeventsbroker"
            | "gpsvc"
            | "netlogon"
            | "user_manager"
            | "usermanager"
            | "windefend"
            | "wdnissvc"
            | "sense"
            | "schedule"
            | "securityhealthservice"
    )
}

pub fn list_services() -> Result<Vec<ServiceEntry>> {
    imp::list_services()
}

pub fn start_service(name: &str) -> Result<()> {
    imp::start_service(name)
}

pub fn stop_service(name: &str) -> Result<()> {
    imp::stop_service(name)
}

pub fn set_service_start_type(name: &str, start_type: ServiceStartType) -> Result<()> {
    imp::set_service_start_type(name, start_type)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::bail;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_WIN32: u32 = 0x0000_0030;
    const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    const SC_ENUM_PROCESS_INFO: u32 = 0;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_CONTROL_STOP: u32 = 1;
    const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    struct ServiceStatusProcess {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
        process_id: u32,
        service_flags: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusProcessW {
        service_name: *mut u16,
        display_name: *mut u16,
        status: ServiceStatusProcess,
    }

    #[repr(C)]
    struct QueryServiceConfigW {
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path_name: *mut u16,
        load_order_group: *mut u16,
        tag_id: u32,
        dependencies: *mut u16,
        service_start_name: *mut u16,
        display_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> isize;
        fn OpenServiceW(
            sc_manager: isize,
            service_name: *const u16,
            desired_access: u32,
        ) -> isize;
        fn CloseServiceHandle(sc_object: isize) -> i32;
        fn EnumServicesStatusExW(
            sc_manager: isize,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
        fn QueryServiceConfigW(
            service: isize,
            config: *mut QueryServiceConfigW,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn StartServiceW(service: isize, num_args: u32, args: *const *const u16) -> i32;
        fn ControlService(
            service: isize,
            control: u32,
            service_status: *mut ServiceStatusProcess,
        ) -> i32;
        fn ChangeServiceConfigW(
            service: isize,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    unsafe fn cstr_w(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 1024 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    fn state_label(code: u32) -> &'static str {
        match code {
            1 => "Stopped",
            2 => "Starting",
            3 => "Stopping",
            4 => "Running",
            5 => "Continuing",
            6 => "Pausing",
            7 => "Paused",
            _ => "Unknown",
        }
    }

    fn from_win32_start(v: u32) -> ServiceStartType {
        match v {
            0 => ServiceStartType::Boot,
            1 => ServiceStartType::System,
            2 => ServiceStartType::Auto,
            3 => ServiceStartType::Manual,
            4 => ServiceStartType::Disabled,
            _ => ServiceStartType::Unknown,
        }
    }

    fn to_win32_start(t: ServiceStartType) -> Result<u32> {
        match t {
            ServiceStartType::Auto => Ok(2),
            ServiceStartType::Manual => Ok(3),
            ServiceStartType::Disabled => Ok(4),
            _ => bail!("Only Automatic, Manual, or Disabled start types are editable."),
        }
    }

    fn query_start_type(scm: isize, name_w: &[u16]) -> ServiceStartType {
        let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG) };
        if svc == 0 {
            return ServiceStartType::Unknown;
        }
        let mut needed: u32 = 0;
        let _ = unsafe { QueryServiceConfigW(svc, null_mut(), 0, &mut needed) };
        let mut out = ServiceStartType::Unknown;
        if needed > 0 && needed <= 65536 {
            let mut buf = vec![0u64; ((needed as usize) + 7) / 8];
            let ok = unsafe {
                QueryServiceConfigW(
                    svc,
                    buf.as_mut_ptr() as *mut QueryServiceConfigW,
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                let cfg = unsafe { &*(buf.as_ptr() as *const QueryServiceConfigW) };
                out = from_win32_start(cfg.start_type);
            }
        }
        unsafe { CloseServiceHandle(svc) };
        out
    }

    pub fn list_services() -> Result<Vec<ServiceEntry>> {
        let scm = unsafe {
            OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)
        };
        if scm == 0 {
            let err = std::io::Error::last_os_error();
            bail!("OpenSCManagerW failed: {err}");
        }
        let mut out = Vec::new();
        let mut resume: u32 = 0;
        let mut buf = vec![0u64; (128 * 1024usize).div_ceil(8)];
        let row_sz = std::mem::size_of::<EnumServiceStatusProcessW>();

        for _ in 0..32 {
            let mut needed: u32 = 0;
            let mut returned: u32 = 0;
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 8) as u32,
                    &mut needed,
                    &mut returned,
                    &mut resume,
                    null(),
                )
            };
            let last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if ok == 0 && last_err != ERROR_MORE_DATA && last_err != ERROR_INSUFFICIENT_BUFFER {
                unsafe { CloseServiceHandle(scm) };
                bail!("EnumServicesStatusExW failed (code {last_err})");
            }
            if returned == 0 && needed > 0 {
                let target = (needed as usize).saturating_add(4096).min(16 * 1024 * 1024);
                buf = vec![0u64; target.div_ceil(8)];
                continue;
            }
            let max_rows = (buf.len() * 8) / row_sz;
            let count = (returned as usize).min(max_rows);
            let ptr = buf.as_ptr() as *const EnumServiceStatusProcessW;
            for i in 0..count {
                let row = unsafe { &*ptr.add(i) };
                let name = unsafe { cstr_w(row.service_name) };
                if name.is_empty() {
                    continue;
                }
                let display_name = unsafe { cstr_w(row.display_name) };
                let name_w = wide(&name);
                let start_type = query_start_type(scm, &name_w);
                let critical = is_critical_service(&name);
                out.push(ServiceEntry {
                    name,
                    display_name,
                    state: state_label(row.status.current_state),
                    state_code: row.status.current_state,
                    pid: row.status.process_id,
                    start_type,
                    critical,
                });
            }
            if ok != 0 || resume == 0 {
                break;
            }
        }
        unsafe { CloseServiceHandle(scm) };
        out.sort_by(|a, b| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()));
        Ok(out)
    }

    pub fn start_service(name: &str) -> Result<()> {
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            bail!("OpenSCManagerW failed — Administrator privileges may be required.");
        }
        let nw = wide(name);
        let svc = unsafe { OpenServiceW(scm, nw.as_ptr(), SERVICE_START) };
        if svc == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseServiceHandle(scm) };
            bail!("OpenServiceW({name}) failed: {err}");
        }
        let ok = unsafe { StartServiceW(svc, 0, null()) };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            bail!("StartServiceW({name}) failed: {err}");
        }
        Ok(())
    }

    pub fn stop_service(name: &str) -> Result<()> {
        if is_critical_service(name) {
            bail!("Refusing to stop critical Windows service '{name}'.");
        }
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            bail!("OpenSCManagerW failed — Administrator privileges may be required.");
        }
        let nw = wide(name);
        let svc = unsafe { OpenServiceW(scm, nw.as_ptr(), SERVICE_STOP) };
        if svc == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseServiceHandle(scm) };
            bail!("OpenServiceW({name}) failed: {err}");
        }
        let mut status: ServiceStatusProcess = unsafe { std::mem::zeroed() };
        let ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            bail!("ControlService(STOP, {name}) failed: {err}");
        }
        Ok(())
    }

    pub fn set_service_start_type(name: &str, start_type: ServiceStartType) -> Result<()> {
        if is_critical_service(name) && matches!(start_type, ServiceStartType::Disabled | ServiceStartType::Manual) {
            bail!("Refusing to downgrade critical Windows service '{name}' to {}.", start_type.label());
        }
        let win_st = to_win32_start(start_type)?;
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            bail!("OpenSCManagerW failed — Administrator privileges may be required.");
        }
        let nw = wide(name);
        let svc = unsafe { OpenServiceW(scm, nw.as_ptr(), SERVICE_CHANGE_CONFIG) };
        if svc == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { CloseServiceHandle(scm) };
            bail!("OpenServiceW({name}) failed: {err}");
        }
        let ok = unsafe {
            ChangeServiceConfigW(
                svc,
                SERVICE_NO_CHANGE,
                win_st,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            bail!("ChangeServiceConfigW({name}) failed: {err}");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::bail;
    pub fn list_services() -> Result<Vec<ServiceEntry>> {
        bail!("Only supported on Windows")
    }
    pub fn start_service(_: &str) -> Result<()> {
        bail!("Only supported on Windows")
    }
    pub fn stop_service(_: &str) -> Result<()> {
        bail!("Only supported on Windows")
    }
    pub fn set_service_start_type(_: &str, _: ServiceStartType) -> Result<()> {
        bail!("Only supported on Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::is_critical_service;
    #[test]
    fn protects_critical_windows_services() {
        assert!(is_critical_service("RpcSs"));
        assert!(is_critical_service("Schedule"));
        assert!(is_critical_service("WdNisSvc"));
        assert!(!is_critical_service("Spooler"));
    }
}
