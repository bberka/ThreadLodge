//! Windows implementation of `threadlodge-core` platform contracts.

use crate::autostart;
use crate::win;
use anyhow::Result;
use threadlodge_core::config::{IoPriority, PriorityClass};
use threadlodge_core::platform::{AutostartOps, PlatformCapabilities, ProcessOps};

#[allow(dead_code)]
pub const CAPABILITIES: PlatformCapabilities = PlatformCapabilities::windows();

#[allow(dead_code)]
pub struct WindowsProcessOps;

impl ProcessOps for WindowsProcessOps {
    fn set_priority(&self, pid: u32, prio: PriorityClass) -> Result<()> {
        win::set_process_priority(pid, prio)
    }

    fn set_io_priority(&self, pid: u32, io: IoPriority) -> Result<()> {
        win::set_process_io_priority(pid, io)
    }

    fn set_affinity_mask(&self, pid: u32, mask: u64) -> Result<()> {
        win::set_process_affinity(pid, mask)
    }

    fn terminate(&self, pid: u32) -> Result<()> {
        let ct = win::list_processes(false)
            .into_iter()
            .find(|p| p.pid == pid)
            .map(|p| p.creation_time_100ns)
            .unwrap_or(0);
        win::terminate_process_verified(pid, ct)
    }
}

#[allow(dead_code)]
pub struct WindowsAutostartOps;

impl AutostartOps for WindowsAutostartOps {
    fn is_enabled(&self) -> bool {
        autostart::is_registered()
    }

    fn enable(&self) -> Result<()> {
        autostart::install(None).map(|_| ())
    }

    fn disable(&self) -> Result<()> {
        autostart::remove().map(|_| ())
    }
}
