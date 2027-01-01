//! Linux process enforcement: `setpriority` (nice), `ioprio_set` (ionice),
//! `sched_setaffinity`, `oom_score_adj`, and PID-start-time-verified termination.

use anyhow::{Result, bail};
use threadlodge_core::config::{IoPriority, PriorityClass};

pub fn priority_to_nice(p: PriorityClass) -> i32 {
    match p {
        PriorityClass::Idle => 19,
        PriorityClass::BelowNormal => 5,
        PriorityClass::Normal => 0,
        PriorityClass::AboveNormal => -5,
        PriorityClass::High => -10,
        PriorityClass::Realtime => -15,
    }
}

pub fn nice_to_priority(nice: i32) -> PriorityClass {
    match nice {
        n if n >= 15 => PriorityClass::Idle,
        n if n >= 3 => PriorityClass::BelowNormal,
        n if n >= -2 => PriorityClass::Normal,
        n if n >= -7 => PriorityClass::AboveNormal,
        n if n >= -12 => PriorityClass::High,
        _ => PriorityClass::Realtime,
    }
}

#[cfg(target_os = "linux")]
pub fn set_process_priority(pid: u32, prio: PriorityClass) -> Result<()> {
    let nice = priority_to_nice(prio);
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!("setpriority(pid={pid}, nice={nice}) failed: {err}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_process_priority(_pid: u32, _prio: PriorityClass) -> Result<()> {
    bail!("Only supported on Linux")
}

#[cfg(target_os = "linux")]
pub fn set_process_io_priority(pid: u32, io: IoPriority) -> Result<()> {
    // IOPRIO_WHO_PROCESS = 1; classes: 1=RT, 2=BE, 3=IDLE
    let (class, data): (i32, i32) = match io {
        IoPriority::VeryLow => (3, 0),
        IoPriority::Low => (2, 7),
        IoPriority::Normal => (2, 4),
        IoPriority::High => (2, 1),
    };
    let ioprio = (class << 13) | data;
    let rc = unsafe { libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_int, pid as libc::c_int, ioprio) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!("ioprio_set(pid={pid}, class={class}, data={data}) failed: {err}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_process_io_priority(_pid: u32, _io: IoPriority) -> Result<()> {
    bail!("Only supported on Linux")
}

#[cfg(target_os = "linux")]
pub fn set_process_affinity_cpus(pid: u32, cpus: &[u32]) -> Result<()> {
    if cpus.is_empty() {
        bail!("CPU affinity list cannot be empty");
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for &c in cpus {
            if (c as usize) < libc::CPU_SETSIZE as usize {
                libc::CPU_SET(c as usize, &mut set);
            }
        }
        let rc = libc::sched_setaffinity(
            pid as libc::pid_t,
            std::mem::size_of::<libc::cpu_set_t>(),
            &set,
        );
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            bail!("sched_setaffinity(pid={pid}) failed: {err}");
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_process_affinity_cpus(_pid: u32, _cpus: &[u32]) -> Result<()> {
    bail!("Only supported on Linux")
}

pub fn mask_to_cpus(mask: u64) -> Vec<u32> {
    (0..64u32).filter(|&i| (mask & (1u64 << i)) != 0).collect()
}

pub fn set_process_affinity_mask(pid: u32, mask: u64) -> Result<()> {
    let cpus = mask_to_cpus(mask);
    set_process_affinity_cpus(pid, &cpus)
}

#[cfg(target_os = "linux")]
pub fn terminate_verified(pid: u32, expected_start_ticks: u64, force: bool) -> Result<()> {
    if pid <= 1 || pid == std::process::id() {
        bail!("Refusing to terminate protected PID {pid}");
    }
    if expected_start_ticks != 0 {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let cur = crate::procfs::parse_proc_stat(&raw)
            .map(|t| t.5)
            .unwrap_or(0);
        if cur != expected_start_ticks {
            bail!("PID {pid} was reused (start_ticks mismatch)");
        }
    }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!("kill(pid={pid}, sig={sig}) failed: {err}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn terminate_verified(_pid: u32, _expected_start_ticks: u64, _force: bool) -> Result<()> {
    bail!("Only supported on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_priorities_and_nice_values() {
        assert_eq!(priority_to_nice(PriorityClass::Idle), 19);
        assert_eq!(priority_to_nice(PriorityClass::Normal), 0);
        assert_eq!(priority_to_nice(PriorityClass::High), -10);
        assert_eq!(nice_to_priority(19), PriorityClass::Idle);
        assert_eq!(nice_to_priority(0), PriorityClass::Normal);
        assert_eq!(mask_to_cpus(0b1011), vec![0, 1, 3]);
    }
}
