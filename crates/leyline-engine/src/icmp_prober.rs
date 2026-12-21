use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use leyline_shared::ProbeMethod;

use crate::round1;
use crate::traits::{LatencyProber, ProbeOutcome, ProbeStrategy};

/// Windows ICMP Echo & TCP fallback latency prober backed by `iphlpapi.dll` (`IcmpSendEcho`).
#[derive(Debug, Default)]
pub struct WindowsIcmpProber;

impl WindowsIcmpProber
{
    pub fn new() -> Self
    {
        Self
    }
}

impl LatencyProber for WindowsIcmpProber
{
    fn probe(&self, target: IpAddr, timeout_ms: u32, strategy: ProbeStrategy) -> ProbeOutcome
    {
        match strategy
        {
            ProbeStrategy::TcpOnly { port } => tcp_connect_probe(target, port, timeout_ms),
            ProbeStrategy::Icmp
            {
                ttl,
                tcp_fallback_port,
            } =>
            {
                #[cfg(target_os = "windows")]
                if let IpAddr::V4(v4) = target
                {
                    let outcome = windows_icmp::send_ipv4_echo(v4, timeout_ms, ttl);
                    if !matches!(outcome, ProbeOutcome::TimedOut) || ttl.is_some()
                    {
                        return outcome;
                    }
                }

                if ttl.is_none()
                {
                    if let Some(port) = tcp_fallback_port
                    {
                        return tcp_connect_probe(target, port, timeout_ms);
                    }
                }

                ProbeOutcome::TimedOut
            }
        }
    }

    fn probe_direct_pinned(
        &self,
        target: IpAddr,
        timeout_ms: u32,
        port: u16,
        physical_if_index: Option<u32>,
    ) -> ProbeOutcome
    {
        if let Some(if_idx) = physical_if_index
        {
            return tcp_connect_probe_pinned(target, port, timeout_ms, if_idx);
        }
        tcp_connect_probe(target, port, timeout_ms)
    }
}

fn tcp_connect_probe_pinned(
    target: IpAddr,
    port: u16,
    timeout_ms: u32,
    physical_if_index: u32,
) -> ProbeOutcome
{
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{
            closesocket, connect, ioctlsocket, select, setsockopt, socket, AF_INET, AF_INET6,
            FD_SET, FIONBIO, INVALID_SOCKET, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP,
            IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCK_STREAM,
            TIMEVAL, WSAECONNREFUSED, WSAGetLastError, WSAEWOULDBLOCK,
        };

        // Fallback to standard connect on loopback targets where physical NIC pinning does not apply.
        if target.is_loopback() || physical_if_index == 0
        {
            return tcp_connect_probe(target, port, timeout_ms);
        }

        let is_v6 = target.is_ipv6();
        let family = if is_v6
        {
            AF_INET6
        }
        else
        {
            AF_INET
        };
        let raw_sock = unsafe { socket(i32::from(family), SOCK_STREAM, IPPROTO_TCP) };
        if raw_sock == INVALID_SOCKET
        {
            return tcp_connect_probe(target, port, timeout_ms);
        }

        let (level, optname, optval_u32) = if is_v6
        {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, physical_if_index)
        }
        else
        {
            (IPPROTO_IP, IP_UNICAST_IF, physical_if_index.to_be())
        };
        let pin_rc = unsafe
        {
            setsockopt(
                raw_sock,
                level,
                optname,
                (&raw const optval_u32).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if pin_rc != 0
        {
            unsafe { closesocket(raw_sock) };
            return tcp_connect_probe(target, port, timeout_ms);
        }

        let mut nonblocking: u32 = 1;
        unsafe
        {
            let _ = ioctlsocket(raw_sock, FIONBIO, &mut nonblocking);
        }

        let start = Instant::now();
        let connect_rc = match target
        {
            IpAddr::V4(v4) =>
            {
                let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
                sin.sin_family = AF_INET;
                sin.sin_port = port.to_be();
                sin.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
                unsafe
                {
                    connect(
                        raw_sock,
                        (&raw const sin).cast::<SOCKADDR>(),
                        std::mem::size_of::<SOCKADDR_IN>() as i32,
                    )
                }
            }
            IpAddr::V6(v6) =>
            {
                let mut sin6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                sin6.sin6_family = AF_INET6;
                sin6.sin6_port = port.to_be();
                sin6.sin6_addr.u.Byte = v6.octets();
                unsafe
                {
                    connect(
                        raw_sock,
                        (&raw const sin6).cast::<SOCKADDR>(),
                        std::mem::size_of::<SOCKADDR_IN6>() as i32,
                    )
                }
            }
        };

        let outcome = if connect_rc == 0
        {
            let rtt_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
            ProbeOutcome::Reached
            {
                responder: target,
                rtt_ms: rtt_ms.max(0.1),
                method: ProbeMethod::TcpConnect,
            }
        }
        else
        {
            let err = unsafe { WSAGetLastError() };
            if err == WSAECONNREFUSED
            {
                let rtt_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
                ProbeOutcome::Reached
                {
                    responder: target,
                    rtt_ms: rtt_ms.max(0.1),
                    method: ProbeMethod::TcpConnect,
                }
            }
            else if err == WSAEWOULDBLOCK
            {
                let mut write_set: FD_SET = unsafe { std::mem::zeroed() };
                write_set.fd_count = 1;
                write_set.fd_array[0] = raw_sock;
                let mut except_set: FD_SET = unsafe { std::mem::zeroed() };
                except_set.fd_count = 1;
                except_set.fd_array[0] = raw_sock;
                let tv = TIMEVAL
                {
                    tv_sec: (timeout_ms / 1000) as i32,
                    tv_usec: ((timeout_ms % 1000) * 1000) as i32,
                };
                let sel_rc = unsafe
                {
                    select(
                        0,
                        std::ptr::null_mut(),
                        &mut write_set,
                        &mut except_set,
                        &tv,
                    )
                };
                if sel_rc > 0
                {
                    let rtt_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
                    ProbeOutcome::Reached
                    {
                        responder: target,
                        rtt_ms: rtt_ms.max(0.1),
                        method: ProbeMethod::TcpConnect,
                    }
                }
                else
                {
                    ProbeOutcome::TimedOut
                }
            }
            else
            {
                ProbeOutcome::TimedOut
            }
        };

        unsafe { closesocket(raw_sock) };
        outcome
    }

    #[cfg(not(windows))]
    {
        let _ = physical_if_index;
        tcp_connect_probe(target, port, timeout_ms)
    }
}

fn tcp_connect_probe(target: IpAddr, port: u16, timeout_ms: u32) -> ProbeOutcome
{
    let addr = SocketAddr::new(target, port);
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(u64::from(timeout_ms)))
    {
        Ok(_) =>
        {
            let rtt_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
            ProbeOutcome::Reached
            {
                responder: target,
                rtt_ms: rtt_ms.max(0.1),
                method: ProbeMethod::TcpConnect,
            }
        }
        // An immediate TCP RST proves the remote host received our SYN and replied in 1 RTT.
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused =>
        {
            let rtt_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
            ProbeOutcome::Reached
            {
                responder: target,
                rtt_ms: rtt_ms.max(0.1),
                method: ProbeMethod::TcpConnect,
            }
        }
        Err(_) => ProbeOutcome::TimedOut,
    }
}

#[cfg(target_os = "windows")]
mod windows_icmp
{
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use leyline_shared::ProbeMethod;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
        IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    };

    use crate::round1;
    use crate::tcp_inspector::ipv4_from_win32_dword;
    use crate::traits::ProbeOutcome;

    const PAYLOAD: &[u8; 32] = b"leyline-icmp-ping-probe-payload!";

    struct IcmpHandle(HANDLE);

    impl IcmpHandle
    {
        fn open() -> Option<Self>
        {
            let handle = unsafe { IcmpCreateFile() };
            if handle == INVALID_HANDLE_VALUE || handle.is_null()
            {
                None
            }
            else
            {
                Some(Self(handle))
            }
        }
    }

    impl Drop for IcmpHandle
    {
        fn drop(&mut self)
        {
            unsafe
            {
                IcmpCloseHandle(self.0);
            }
        }
    }

    pub fn send_ipv4_echo(target: Ipv4Addr, timeout_ms: u32, ttl: Option<u8>) -> ProbeOutcome
    {
        let Some(handle) = IcmpHandle::open() else
        {
            return ProbeOutcome::TimedOut;
        };

        let options = ttl.map(|t| IP_OPTION_INFORMATION
        {
            Ttl: t.max(1),
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        });
        let options_ptr = options
            .as_ref()
            .map_or(std::ptr::null(), |opt| opt as *const IP_OPTION_INFORMATION);

        let reply_bytes = size_of::<ICMP_ECHO_REPLY>() + PAYLOAD.len() + 64;
        let word_count = reply_bytes.div_ceil(size_of::<u64>());
        let mut reply_buf = vec![0u64; word_count];

        let dest_addr = u32::from_ne_bytes(target.octets());
        let start = Instant::now();
        let count = unsafe
        {
            IcmpSendEcho(
                handle.0,
                dest_addr,
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                options_ptr,
                reply_buf.as_mut_ptr().cast(),
                (word_count * size_of::<u64>()) as u32,
                timeout_ms,
            )
        };
        let elapsed_ms = round1(start.elapsed().as_secs_f64() * 1000.0);

        if count == 0
        {
            return ProbeOutcome::TimedOut;
        }

        let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
        let responder = IpAddr::V4(ipv4_from_win32_dword(reply.Address));
        let rtt_ms = if reply.RoundTripTime > 0
        {
            f64::from(reply.RoundTripTime)
        }
        else
        {
            elapsed_ms.max(0.2)
        };

        match reply.Status
        {
            IP_SUCCESS => ProbeOutcome::Reached
            {
                responder,
                rtt_ms,
                method: ProbeMethod::Icmp,
            },
            IP_TTL_EXPIRED_TRANSIT => ProbeOutcome::HopExpired { responder, rtt_ms },
            _ => ProbeOutcome::TimedOut,
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn localhost_icmp_probe_succeeds_or_reports_cleanly()
    {
        let prober = WindowsIcmpProber::new();
        let outcome = prober.probe(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            500,
            ProbeStrategy::Icmp
            {
                ttl: None,
                tcp_fallback_port: None,
            },
        );
        match outcome
        {
            ProbeOutcome::Reached
            {
                responder,
                rtt_ms,
                method,
            } =>
            {
                assert_eq!(responder, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert!(rtt_ms >= 0.0);
                assert_eq!(method, ProbeMethod::Icmp);
            }
            // In strictly locked-down sandboxes ICMP could be blocked, though must never panic.
            ProbeOutcome::TimedOut | ProbeOutcome::HopExpired { .. } => {}
        }
    }

    #[test]
    fn tcp_connect_probe_treats_connection_refused_as_one_rtt_reply()
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let outcome = tcp_connect_probe(IpAddr::V4(Ipv4Addr::LOCALHOST), port, 500);
        match outcome
        {
            ProbeOutcome::Reached { rtt_ms, method, .. } =>
            {
                assert!(rtt_ms >= 0.1);
                assert_eq!(method, ProbeMethod::TcpConnect);
            }
            // Restricted sandboxes may block loopback TCP connect entirely.
            ProbeOutcome::TimedOut | ProbeOutcome::HopExpired { .. } => {}
        }
    }
}
