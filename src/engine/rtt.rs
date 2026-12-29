//! RTT уже открытых TCP-соединений дочернего sing-box. Не создаём
//! дополнительных подключений и не разрешаем имя сервера через DNS Windows.
use super::Endpoint;
use std::{mem::size_of, net::Ipv4Addr, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::AF_INET,
};

fn rows() -> Option<Vec<MIB_TCPROW_OWNER_PID>> {
    let mut bytes = 0;
    let query = |table, len| unsafe {
        GetExtendedTcpTable(
            table,
            len,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if query(null_mut(), &mut bytes) != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    // Таблица может вырасти между вызовами. Чтение ограничено размером
    // полученного буфера, строки состоят из шести DWORD.
    for _ in 0..2 {
        if !(4..=8 * 1024 * 1024).contains(&bytes) {
            return None;
        }
        let mut words = vec![0u32; bytes.div_ceil(4) as usize];
        match query(words.as_mut_ptr().cast(), &mut bytes) {
            ERROR_INSUFFICIENT_BUFFER => continue,
            NO_ERROR => {
                let count = words[0] as usize;
                let stride = size_of::<MIB_TCPROW_OWNER_PID>() / size_of::<u32>();
                if count > (words.len() - 1) / stride {
                    return None;
                }
                // Строки MIB_TCPROW_OWNER_PID имеют выравнивание u32.
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        words[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(),
                        count,
                    )
                };
                return Some(rows.to_vec());
            }
            _ => return None,
        }
    }
    None
}

fn path_ms(entry: &MIB_TCPROW_OWNER_PID) -> Option<u32> {
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: entry.dwState,
        },
        dwLocalAddr: entry.dwLocalAddr,
        dwLocalPort: entry.dwLocalPort,
        dwRemoteAddr: entry.dwRemoteAddr,
        dwRemotePort: entry.dwRemotePort,
    };
    let mut enabled = TCP_ESTATS_PATH_RW_v0::default();
    let mut path = TCP_ESTATS_PATH_ROD_v0::default();
    let rw_size = size_of::<TCP_ESTATS_PATH_RW_v0>() as u32;
    let status = unsafe {
        GetPerTcpConnectionEStats(
            &row,
            TcpConnectionEstatsPath,
            (&raw mut enabled).cast(),
            0,
            rw_size,
            null_mut(),
            0,
            0,
            (&raw mut path).cast(),
            0,
            size_of::<TCP_ESTATS_PATH_ROD_v0>() as u32,
        )
    };
    if status != NO_ERROR {
        return None;
    }
    if !enabled.EnableCollection {
        // Только счётчики этого сокета до его закрытия. При нехватке прав
        // оставляем в окне один HTTPS, не запрашиваем повышение прав.
        enabled.EnableCollection = true;
        unsafe {
            SetPerTcpConnectionEStats(
                &row,
                TcpConnectionEstatsPath,
                (&raw const enabled).cast(),
                0,
                rw_size,
                0,
            );
        }
        return None;
    }
    (path.CountRtt > 0 && (1..=60_000).contains(&path.SmoothedRtt)).then_some(path.SmoothedRtt)
}

fn belongs_to(row: &MIB_TCPROW_OWNER_PID, pid: u32, ip: Ipv4Addr, port: u16) -> bool {
    row.dwOwningPid == pid
        && row.dwState == MIB_TCP_STATE_ESTAB as u32
        && row.dwRemoteAddr.to_ne_bytes() == ip.octets()
        && u16::from_be(row.dwRemotePort as u16) == port
}

pub(super) fn tcp_rtt(pid: u32, endpoint: &Endpoint) -> Option<u32> {
    let ip = endpoint.server.parse().ok()?;
    let mut samples: Vec<_> = rows()?
        .iter()
        .filter(|row| belongs_to(row, pid, ip, endpoint.port))
        .take(16)
        .filter_map(path_ms)
        .collect();
    samples.sort_unstable();
    samples.get(samples.len() / 2).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_only_matching_tcp_peer_of_child() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let _stream = std::net::TcpStream::connect(peer).unwrap();
        let _accepted = listener.accept().unwrap();
        let table = rows().unwrap();
        let pid = std::process::id();
        let row = table
            .iter()
            .find(|row| belongs_to(row, pid, Ipv4Addr::LOCALHOST, peer.port()))
            .unwrap();
        assert!(!belongs_to(row, 0, Ipv4Addr::LOCALHOST, peer.port()));
        assert!(!belongs_to(row, pid, Ipv4Addr::UNSPECIFIED, peer.port()));
        assert!(!belongs_to(row, pid, Ipv4Addr::LOCALHOST, 0));
        let _ = path_ms(row);
    }
}
