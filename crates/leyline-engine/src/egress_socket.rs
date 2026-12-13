use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use crate::error::EngineError;

/// Opens a UDP socket explicitly pinned to a physical NIC (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`)
/// so encrypted relay packets bypass the Wintun virtual adapter and never enter a routing loop.
pub fn open_physical_bound_udp_socket(
    physical_if_index: u32,
    ipv6: bool,
) -> Result<UdpSocket, EngineError>
{
    let bind_addr = if ipv6
    {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
    else
    {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };

    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| EngineError::Platform(format!("Failed to bind physical UDP socket: {e}")))?;
    pin_udp_socket_to_interface(&socket, physical_if_index, ipv6)?;
    Ok(socket)
}

/// Applies WinSock `IP_UNICAST_IF` (big-endian `u32`) or `IPV6_UNICAST_IF` (host-endian `u32`).
#[cfg(windows)]
pub fn pin_udp_socket_to_interface(
    socket: &UdpSocket,
    if_index: u32,
    ipv6: bool,
) -> Result<(), EngineError>
{
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        SOCKET,
    };

    if if_index == 0
    {
        return Err(EngineError::Platform(
            "Cannot pin socket to interface index 0".to_string(),
        ));
    }

    let raw_socket = socket.as_raw_socket() as SOCKET;
    // Windows quirk documented by MSDN & WireGuard-Windows:
    // IP_UNICAST_IF expects the 4-byte interface index in network byte order (big-endian),
    // whereas IPV6_UNICAST_IF expects host byte order.
    let (level, optname, optval_u32) = if ipv6
    {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
    }
    else
    {
        (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
    };

    let rc = unsafe
    {
        setsockopt(
            raw_socket,
            level,
            optname,
            (&raw const optval_u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        )
    };

    if rc != 0
    {
        let code = unsafe { WSAGetLastError() as u32 };
        return Err(EngineError::Win32Api
        {
            api: if ipv6
            {
                "setsockopt(IPV6_UNICAST_IF)"
            }
            else
            {
                "setsockopt(IP_UNICAST_IF)"
            },
            code,
        });
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn pin_udp_socket_to_interface(
    _socket: &UdpSocket,
    if_index: u32,
    _ipv6: bool,
) -> Result<(), EngineError>
{
    if if_index == 0
    {
        return Err(EngineError::Platform(
            "Cannot pin socket to interface index 0".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn rejects_zero_interface_index_and_pins_loopback_interface_cleanly()
    {
        assert!(open_physical_bound_udp_socket(0, false).is_err());

        #[cfg(windows)]
        {
            // Interface index 1 is the standard Windows Software Loopback Interface.
            let v4_res = open_physical_bound_udp_socket(1, false);
            assert!(
                v4_res.is_ok(),
                "IP_UNICAST_IF on loopback if_index=1 failed: {v4_res:?}"
            );

            let v6_res = open_physical_bound_udp_socket(1, true);
            assert!(
                v6_res.is_ok(),
                "IPV6_UNICAST_IF on loopback if_index=1 failed: {v6_res:?}"
            );
        }
    }
}
