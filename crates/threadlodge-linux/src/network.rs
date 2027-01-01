//! Linux TCP/UDP connection viewer via `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd`.

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use threadlodge_core::platform::PortableSocketInfo;

fn tcp_state_label(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

pub fn parse_hex_endpoint(ep: &str, is_v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = ep.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if !is_v6 {
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_le_bytes());
        ip.to_string()
    } else if addr_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for chunk in 0..4 {
            let word = u32::from_str_radix(&addr_hex[chunk * 8..(chunk + 1) * 8], 16).ok()?;
            bytes[chunk * 4..(chunk + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        Ipv6Addr::from(bytes).to_string()
    } else {
        return None;
    };
    Some((addr, port))
}

fn build_inode_pid_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return map;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(pid_str) = fname.to_str() else { continue };
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        let Ok(fds) = fs::read_dir(ent.path().join("fd")) else { continue };
        let comm = fs::read_to_string(ent.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && let Some(s) = target.to_str()
                && let Some(rest) = s.strip_prefix("socket:[")
                && let Some(ino_str) = rest.strip_suffix(']')
                && let Ok(ino) = ino_str.parse::<u64>()
            {
                map.insert(ino, (pid, comm.clone()));
            }
        }
    }
    map
}

fn parse_proc_net_file(
    path: &str,
    proto: &str,
    is_tcp: bool,
    is_v6: bool,
    inodes: &HashMap<u64, (u32, String)>,
    out: &mut Vec<PortableSocketInfo>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_hex_endpoint(cols[2], is_v6) else {
            continue;
        };
        let state = if is_tcp {
            tcp_state_label(cols[3]).to_string()
        } else {
            "UDP".to_string()
        };
        let ino = cols[9].parse::<u64>().unwrap_or(0);
        let (pid, process_name) = inodes
            .get(&ino)
            .cloned()
            .unwrap_or((0, "kernel/unknown".into()));
        out.push(PortableSocketInfo {
            proto: proto.into(),
            pid,
            process_name,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
        });
    }
}

pub fn list_connections() -> Vec<PortableSocketInfo> {
    let inodes = build_inode_pid_map();
    let mut out = Vec::new();
    parse_proc_net_file("/proc/net/tcp", "TCP", true, false, &inodes, &mut out);
    parse_proc_net_file("/proc/net/tcp6", "TCP6", true, true, &inodes, &mut out);
    parse_proc_net_file("/proc/net/udp", "UDP", false, false, &inodes, &mut out);
    parse_proc_net_file("/proc/net/udp6", "UDP6", false, true, &inodes, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_hex_ipv4() {
        let (ip, port) = parse_hex_endpoint("0100007F:1F90", false).unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(port, 8080);
    }
}
