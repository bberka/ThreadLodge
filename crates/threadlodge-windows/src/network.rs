//! Zero-WMI per-process TCP/UDP connection viewer via `iphlpapi.dll`.
//! Supports IPv4 and IPv6 and closing TCP connections via `SetTcpEntry`.

use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct NetConnection {
    pub proto: &'static str, // "TCP" | "TCP6" | "UDP" | "UDP6"
    pub pid: u32,
    pub process_name: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub state_raw: u32,
    pub local_addr_raw: u32,
    pub remote_addr_raw: u32,
    pub local_port_raw: u32,
    pub remote_port_raw: u32,
    pub is_tcp_v4_closeable: bool,
}

pub fn list_connections(pid_names: &HashMap<u32, String>) -> Vec<NetConnection> {
    imp::list_connections(pid_names)
}

pub fn close_tcp_connection(conn: &NetConnection) -> Result<()> {
    imp::close_tcp_connection(conn)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::bail;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        local_addr: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    struct MibTcpRow {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn SetTcpEntry(p_tcp_row: *mut MibTcpRow) -> u32;
    }

    fn tcp_state_label(s: u32) -> &'static str {
        match s {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    fn port_from_net(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    fn pname(map: &HashMap<u32, String>, pid: u32) -> String {
        if pid == 0 {
            return "Idle".into();
        }
        if pid == 4 {
            return "System".into();
        }
        map.get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("PID {pid}"))
    }

    fn fetch_table(is_tcp: bool, af: u32, class: u32) -> Option<Vec<u64>> {
        let mut size: u32 = 0;
        let rc = unsafe {
            if is_tcp {
                GetExtendedTcpTable(null_mut(), &mut size, 0, af, class, 0)
            } else {
                GetExtendedUdpTable(null_mut(), &mut size, 0, af, class, 0)
            }
        };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
        for _ in 0..3 {
            let cap = (size as usize).saturating_add(1024);
            let mut buf = vec![0u64; (cap + 7) / 8];
            let mut buf_bytes = (buf.len() * 8) as u32;
            let rc2 = unsafe {
                if is_tcp {
                    GetExtendedTcpTable(buf.as_mut_ptr() as *mut u8, &mut buf_bytes, 0, af, class, 0)
                } else {
                    GetExtendedUdpTable(buf.as_mut_ptr() as *mut u8, &mut buf_bytes, 0, af, class, 0)
                }
            };
            if rc2 == 0 {
                return Some(buf);
            }
            if rc2 == ERROR_INSUFFICIENT_BUFFER {
                size = buf_bytes;
                continue;
            }
            return None;
        }
        None
    }

    pub fn list_connections(pid_names: &HashMap<u32, String>) -> Vec<NetConnection> {
        let mut out = Vec::new();

        if let Some(buf) = fetch_table(true, AF_INET, TCP_TABLE_OWNER_PID_ALL) {
            let bytes = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8)
            };
            if bytes.len() >= 4 {
                let count = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                let row_sz = std::mem::size_of::<MibTcpRowOwnerPid>();
                let max_rows = (bytes.len() - 4) / row_sz;
                let rows_ptr = unsafe { bytes.as_ptr().add(4) as *const MibTcpRowOwnerPid };
                for i in 0..count.min(max_rows) {
                    let r = unsafe { rows_ptr.add(i).read_unaligned() };
                    let lp = port_from_net(r.local_port);
                    let rp = port_from_net(r.remote_port);
                    let closeable = r.state != 2 && r.state != 11 && r.state != 1;
                    out.push(NetConnection {
                        proto: "TCP",
                        pid: r.owning_pid,
                        process_name: pname(pid_names, r.owning_pid),
                        local_addr: Ipv4Addr::from(r.local_addr.to_ne_bytes()).to_string(),
                        local_port: lp,
                        remote_addr: Ipv4Addr::from(r.remote_addr.to_ne_bytes()).to_string(),
                        remote_port: rp,
                        state: tcp_state_label(r.state),
                        state_raw: r.state,
                        local_addr_raw: r.local_addr,
                        remote_addr_raw: r.remote_addr,
                        local_port_raw: r.local_port,
                        remote_port_raw: r.remote_port,
                        is_tcp_v4_closeable: closeable,
                    });
                }
            }
        }

        if let Some(buf) = fetch_table(true, AF_INET6, TCP_TABLE_OWNER_PID_ALL) {
            let bytes = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8)
            };
            if bytes.len() >= 4 {
                let count = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                let row_sz = std::mem::size_of::<MibTcp6RowOwnerPid>();
                let max_rows = (bytes.len() - 4) / row_sz;
                let rows_ptr = unsafe { bytes.as_ptr().add(4) as *const MibTcp6RowOwnerPid };
                for i in 0..count.min(max_rows) {
                    let r = unsafe { rows_ptr.add(i).read_unaligned() };
                    out.push(NetConnection {
                        proto: "TCP6",
                        pid: r.owning_pid,
                        process_name: pname(pid_names, r.owning_pid),
                        local_addr: Ipv6Addr::from(r.local_addr).to_string(),
                        local_port: port_from_net(r.local_port),
                        remote_addr: Ipv6Addr::from(r.remote_addr).to_string(),
                        remote_port: port_from_net(r.remote_port),
                        state: tcp_state_label(r.state),
                        state_raw: r.state,
                        local_addr_raw: 0,
                        remote_addr_raw: 0,
                        local_port_raw: r.local_port,
                        remote_port_raw: r.remote_port,
                        is_tcp_v4_closeable: false,
                    });
                }
            }
        }

        if let Some(buf) = fetch_table(false, AF_INET, UDP_TABLE_OWNER_PID) {
            let bytes = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8)
            };
            if bytes.len() >= 4 {
                let count = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                let row_sz = std::mem::size_of::<MibUdpRowOwnerPid>();
                let max_rows = (bytes.len() - 4) / row_sz;
                let rows_ptr = unsafe { bytes.as_ptr().add(4) as *const MibUdpRowOwnerPid };
                for i in 0..count.min(max_rows) {
                    let r = unsafe { rows_ptr.add(i).read_unaligned() };
                    out.push(NetConnection {
                        proto: "UDP",
                        pid: r.owning_pid,
                        process_name: pname(pid_names, r.owning_pid),
                        local_addr: Ipv4Addr::from(r.local_addr.to_ne_bytes()).to_string(),
                        local_port: port_from_net(r.local_port),
                        remote_addr: "*".into(),
                        remote_port: 0,
                        state: "UDP",
                        state_raw: 0,
                        local_addr_raw: r.local_addr,
                        remote_addr_raw: 0,
                        local_port_raw: r.local_port,
                        remote_port_raw: 0,
                        is_tcp_v4_closeable: false,
                    });
                }
            }
        }

        if let Some(buf) = fetch_table(false, AF_INET6, UDP_TABLE_OWNER_PID) {
            let bytes = unsafe {
                std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8)
            };
            if bytes.len() >= 4 {
                let count = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                let row_sz = std::mem::size_of::<MibUdp6RowOwnerPid>();
                let max_rows = (bytes.len() - 4) / row_sz;
                let rows_ptr = unsafe { bytes.as_ptr().add(4) as *const MibUdp6RowOwnerPid };
                for i in 0..count.min(max_rows) {
                    let r = unsafe { rows_ptr.add(i).read_unaligned() };
                    out.push(NetConnection {
                        proto: "UDP6",
                        pid: r.owning_pid,
                        process_name: pname(pid_names, r.owning_pid),
                        local_addr: Ipv6Addr::from(r.local_addr).to_string(),
                        local_port: port_from_net(r.local_port),
                        remote_addr: "*".into(),
                        remote_port: 0,
                        state: "UDP",
                        state_raw: 0,
                        local_addr_raw: 0,
                        remote_addr_raw: 0,
                        local_port_raw: r.local_port,
                        remote_port_raw: 0,
                        is_tcp_v4_closeable: false,
                    });
                }
            }
        }

        out
    }

    pub fn close_tcp_connection(conn: &NetConnection) -> Result<()> {
        if !conn.is_tcp_v4_closeable {
            bail!("Only active IPv4 TCP connections can be closed via SetTcpEntry.");
        }
        // Revalidate current owner PID and exact endpoint tuple before closing.
        let current = list_connections(&HashMap::new());
        let still_owned = current.iter().any(|c| {
            c.is_tcp_v4_closeable
                && c.pid == conn.pid
                && c.local_addr_raw == conn.local_addr_raw
                && c.local_port_raw == conn.local_port_raw
                && c.remote_addr_raw == conn.remote_addr_raw
                && c.remote_port_raw == conn.remote_port_raw
        });
        if !still_owned {
            bail!("Connection owner or endpoint changed since refresh. Refresh Network tab and retry.");
        }
        let mut row = MibTcpRow {
            state: MIB_TCP_STATE_DELETE_TCB,
            local_addr: conn.local_addr_raw,
            local_port: conn.local_port_raw,
            remote_addr: conn.remote_addr_raw,
            remote_port: conn.remote_port_raw,
        };
        let rc = unsafe { SetTcpEntry(&mut row) };
        if rc != 0 {
            bail!("SetTcpEntry failed (code {rc}) — run as Administrator if required");
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use anyhow::bail;
    pub fn list_connections(_: &HashMap<u32, String>) -> Vec<NetConnection> {
        Vec::new()
    }
    pub fn close_tcp_connection(_: &NetConnection) -> Result<()> {
        bail!("Only supported on Windows")
    }
}
