use crate::models::LiveTcpConnection;
use crate::response::quarantine::inspect_process_path;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED,
    MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
    MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;

fn tcp_state_label(state: u32) -> &'static str {
    if state == MIB_TCP_STATE_ESTAB.0 as u32 {
        "ESTABLISHED"
    } else if state == MIB_TCP_STATE_LISTEN.0 as u32 {
        "LISTEN"
    } else if state == MIB_TCP_STATE_SYN_SENT.0 as u32 {
        "SYN_SENT"
    } else if state == MIB_TCP_STATE_SYN_RCVD.0 as u32 {
        "SYN_RCVD"
    } else if state == MIB_TCP_STATE_TIME_WAIT.0 as u32 {
        "TIME_WAIT"
    } else if state == MIB_TCP_STATE_CLOSE_WAIT.0 as u32 {
        "CLOSE_WAIT"
    } else if state == MIB_TCP_STATE_FIN_WAIT1.0 as u32 || state == MIB_TCP_STATE_FIN_WAIT2.0 as u32 {
        "FIN_WAIT"
    } else if state == MIB_TCP_STATE_CLOSING.0 as u32 || state == MIB_TCP_STATE_LAST_ACK.0 as u32 {
        "CLOSING"
    } else if state == MIB_TCP_STATE_CLOSED.0 as u32 || state == MIB_TCP_STATE_DELETE_TCB.0 as u32 {
        "CLOSED"
    } else {
        "OTHER"
    }
}

pub fn list_active_tcp_connections() -> Result<Vec<LiveTcpConnection>, String> {
    unsafe {
        let mut size: u32 = 0;
        let mut buf: Vec<u8> = Vec::new();
        let mut ok = false;
        for _ in 0..3 {
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return Ok(Vec::new());
            }
            buf.resize(size as usize + 1024, 0);
            let mut actual_size = buf.len() as u32;
            let status = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut actual_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if status == NO_ERROR.0 {
                ok = true;
                break;
            }
            size = actual_size;
        }
        if !ok {
            return Err("GetExtendedTcpTable error: недостаточно буфера после повторов".to_string());
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);

        let mut proc_cache: HashMap<u32, (String, String)> = HashMap::new();
        let mut out = Vec::new();

        for row in rows {
            let pid = row.dwOwningPid;
            if pid <= 4 {
                continue;
            }
            let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
            let local_port = u16::from_be(row.dwLocalPort as u16);

            // Show active outbound / established / syn_sent connections first
            if remote_ip.is_unspecified() && remote_port == 0 {
                continue;
            }

            let (exe_path, proc_name) = proc_cache
                .entry(pid)
                .or_insert_with(|| {
                    inspect_process_path(pid).unwrap_or_else(|_| (String::new(), format!("PID {pid}")))
                })
                .clone();

            out.push(LiveTcpConnection {
                pid,
                process_name: proc_name,
                exe_path,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr: remote_ip.to_string(),
                remote_port,
                state: tcp_state_label(row.dwState).to_string(),
            });
        }

        out.sort_by(|a, b| a.process_name.cmp(&b.process_name));
        Ok(out)
    }
}
