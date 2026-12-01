use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::EngineError;
use crate::traits::{RawTcpSocket, TcpSocketInspector};

/// Enumerates active TCP sockets on Windows via `iphlpapi.dll` (`GetExtendedTcpTable`).
#[derive(Debug, Default)]
pub struct WindowsTcpInspector;

impl WindowsTcpInspector
{
    pub fn new() -> Self
    {
        Self
    }
}

impl TcpSocketInspector for WindowsTcpInspector
{
    #[cfg(target_os = "windows")]
    fn list_pid_sockets(&self, pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>
    {
        let v4 = query_ipv4_tcp_table(pid);
        let v6 = query_ipv6_tcp_table(pid);
        match (v4, v6)
        {
            (Ok(mut a), Ok(b)) =>
            {
                a.extend(b);
                Ok(a)
            }
            (Ok(a), Err(_)) | (Err(_), Ok(a)) => Ok(a),
            (Err(e), Err(_)) => Err(e),
        }
    }

    #[cfg(not(target_os = "windows"))]
    fn list_pid_sockets(&self, _pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>
    {
        Ok(Vec::new())
    }
}

/// Converts a Win32 network-byte-order `u32` port field into host-order `u16`.
#[inline]
pub fn port_from_win32_dword(raw_port: u32) -> u16
{
    u16::from_be((raw_port & 0xFFFF) as u16)
}

/// Returns `true` when an endpoint represents an external routable peer (not loopback/unspecified).
pub fn is_routable_remote_endpoint(addr: IpAddr, port: u16) -> bool
{
    if port == 0
    {
        return false;
    }
    match addr
    {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
    }
}

/// Maps Win32 `MIB_TCP_STATE` numeric codes to human-readable TCP state labels.
pub fn tcp_state_label(state: u32) -> &'static str
{
    match state
    {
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

/// Converts a Win32 IPv4 `u32` (stored in network byte order) into `Ipv4Addr`.
#[inline]
pub fn ipv4_from_win32_dword(raw_addr: u32) -> Ipv4Addr
{
    Ipv4Addr::from(raw_addr.to_ne_bytes())
}

#[cfg(target_os = "windows")]
struct AlignedTableBuffer
{
    words: Vec<u64>,
    byte_len: usize,
}

#[cfg(target_os = "windows")]
impl AlignedTableBuffer
{
    fn as_bytes(&self) -> &[u8]
    {
        let ptr = self.words.as_ptr() as *const u8;
        unsafe { std::slice::from_raw_parts(ptr, self.byte_len) }
    }
}

#[cfg(target_os = "windows")]
fn fetch_extended_tcp_table(address_family: u32) -> Result<AlignedTableBuffer, EngineError>
{
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
    };

    let mut size: u32 = 16 * 1024;
    for _ in 0..4
    {
        let word_count = (size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut words = vec![0u64; word_count];
        let status = unsafe
        {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast(),
                &mut size,
                0,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if status == NO_ERROR
        {
            let max_bytes = words.len() * std::mem::size_of::<u64>();
            return Ok(AlignedTableBuffer
            {
                words,
                byte_len: (size as usize).min(max_bytes),
            });
        }
        if status != ERROR_INSUFFICIENT_BUFFER
        {
            return Err(EngineError::Win32Api
            {
                api: "GetExtendedTcpTable",
                code: status,
            });
        }
    }

    Err(EngineError::Win32Api
    {
        api: "GetExtendedTcpTable",
        code: ERROR_INSUFFICIENT_BUFFER,
    })
}

#[cfg(target_os = "windows")]
fn parse_tcp_table_rows<Row, F>(
    buffer: &[u8],
    count: usize,
    rows_offset: usize,
    first_row_ptr: *const Row,
    pid: u32,
    map_row: F,
) -> Vec<RawTcpSocket>
where
    F: Fn(&Row) -> (u32, IpAddr, u16, IpAddr, u16, u32),
{
    let required_bytes =
        rows_offset.saturating_add(count.saturating_mul(std::mem::size_of::<Row>()));
    if buffer.len() < required_bytes
    {
        return Vec::new();
    }

    let rows = unsafe { std::slice::from_raw_parts(first_row_ptr, count) };
    let mut out = Vec::new();
    for row in rows
    {
        let (owner_pid, local_addr, local_port, remote_addr, remote_port, state_code) =
            map_row(row);
        if owner_pid != pid || !is_routable_remote_endpoint(remote_addr, remote_port)
        {
            continue;
        }
        out.push(RawTcpSocket
        {
            pid,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state: tcp_state_label(state_code).to_string(),
        });
    }
    out
}

#[cfg(target_os = "windows")]
fn query_ipv4_tcp_table(pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>
{
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPTABLE_OWNER_PID;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let aligned = fetch_extended_tcp_table(AF_INET as u32)?;
    let buffer = aligned.as_bytes();
    if buffer.len() < std::mem::size_of::<u32>()
    {
        return Ok(Vec::new());
    }

    let table_ptr = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let first_row_ptr = unsafe { (*table_ptr).table.as_ptr() };

    Ok(parse_tcp_table_rows(
        buffer,
        count,
        rows_offset,
        first_row_ptr,
        pid,
        |row|
        {
            (
                row.dwOwningPid,
                IpAddr::V4(ipv4_from_win32_dword(row.dwLocalAddr)),
                port_from_win32_dword(row.dwLocalPort),
                IpAddr::V4(ipv4_from_win32_dword(row.dwRemoteAddr)),
                port_from_win32_dword(row.dwRemotePort),
                row.dwState,
            )
        },
    ))
}

#[cfg(target_os = "windows")]
fn query_ipv6_tcp_table(pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>
{
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6TABLE_OWNER_PID;
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let aligned = fetch_extended_tcp_table(AF_INET6 as u32)?;
    let buffer = aligned.as_bytes();
    if buffer.len() < std::mem::size_of::<u32>()
    {
        return Ok(Vec::new());
    }

    let table_ptr = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let first_row_ptr = unsafe { (*table_ptr).table.as_ptr() };

    Ok(parse_tcp_table_rows(
        buffer,
        count,
        rows_offset,
        first_row_ptr,
        pid,
        |row|
        {
            (
                row.dwOwningPid,
                IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                port_from_win32_dword(row.dwLocalPort),
                IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                port_from_win32_dword(row.dwRemotePort),
                row.dwState,
            )
        },
    ))
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn decodes_win32_network_order_port_and_ipv4()
    {
        // Port 443 in big-endian bytes [0x01, 0xBB] stored in little-endian u32 -> 0xBB01
        let raw_443 = u32::from(u16::from_ne_bytes([0x01, 0xBB]));
        assert_eq!(port_from_win32_dword(raw_443), 443);

        // IP 47.91.10.5 in network order bytes
        let raw_ip = u32::from_ne_bytes([47, 91, 10, 5]);
        assert_eq!(ipv4_from_win32_dword(raw_ip), Ipv4Addr::new(47, 91, 10, 5));
    }

    #[test]
    fn filters_loopback_unspecified_and_zero_port()
    {
        assert!(!is_routable_remote_endpoint(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            443
        ));
        assert!(!is_routable_remote_endpoint(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            443
        ));
        assert!(!is_routable_remote_endpoint(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            0
        ));
        assert!(!is_routable_remote_endpoint(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            443
        ));
        assert!(is_routable_remote_endpoint(
            IpAddr::V4(Ipv4Addr::new(47, 91, 10, 5)),
            443
        ));
    }

    #[test]
    fn maps_tcp_state_codes()
    {
        assert_eq!(tcp_state_label(5), "ESTABLISHED");
        assert_eq!(tcp_state_label(2), "LISTEN");
        assert_eq!(tcp_state_label(11), "TIME_WAIT");
        assert_eq!(tcp_state_label(999), "UNKNOWN");
    }

    #[test]
    fn windows_tcp_inspector_queries_live_os_table_safely()
    {
        let inspector = WindowsTcpInspector::new();
        match inspector.list_pid_sockets(std::process::id())
        {
            Ok(sockets) => assert!(sockets.iter().all(|s| s.pid == std::process::id())),
            // Restricted sandboxes (e.g. AppContainer/low-integrity tokens) may return ERROR_ACCESS_DENIED (5).
            Err(EngineError::Win32Api { code: 5, .. }) => {}
            Err(other) => panic!("unexpected GetExtendedTcpTable failure: {other}"),
        }
    }
}
