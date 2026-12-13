use std::io;
use std::net::{SocketAddr, UdpSocket};

pub const MAX_UDP_WIRE_LEN: usize = 2048;
pub const BATCH_DATAGRAM_CAP: usize = 32;

#[derive(Debug, Clone)]
pub struct WireDatagram
{
    pub addr: SocketAddr,
    pub data: Vec<u8>,
}

/// Applies socket buffer sizing, DSCP 46 (EF) TOS byte, and optional Linux UDP GRO/GSO hints.
pub fn configure_relay_socket(socket: &UdpSocket, enable_gso: bool) -> io::Result<bool>
{
    socket.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    {
        return Ok(configure_linux_socket_opts(socket, enable_gso));
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = enable_gso;
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
fn configure_linux_socket_opts(socket: &UdpSocket, enable_gso: bool) -> bool
{
    use std::os::fd::AsRawFd;

    const SOL_UDP_LEVEL: libc::c_int = 17;
    const UDP_SEGMENT_OPT: libc::c_int = 103;
    const UDP_GRO_OPT: libc::c_int = 104;
    const DSCP_EF_TOS: libc::c_int = 46 << 2;
    const TARGET_BUF_BYTES: libc::c_int = 4 * 1024 * 1024;

    let fd = socket.as_raw_fd();
    unsafe
    {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const TARGET_BUF_BYTES).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const TARGET_BUF_BYTES).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const DSCP_EF_TOS).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    if !enable_gso
    {
        return false;
    }

    let enable_one: libc::c_int = 1;
    let gro_rc = unsafe
    {
        libc::setsockopt(
            fd,
            SOL_UDP_LEVEL,
            UDP_GRO_OPT,
            (&raw const enable_one).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    // Probe whether kernel accepts UDP_SEGMENT (GSO) on this socket; reset to 0 so normal
    // single-frame packets do not get unintended segmentation.
    let probe_seg: libc::c_int = 1200;
    let gso_probe_rc = unsafe
    {
        libc::setsockopt(
            fd,
            SOL_UDP_LEVEL,
            UDP_SEGMENT_OPT,
            (&raw const probe_seg).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if gso_probe_rc == 0
    {
        let zero_seg: libc::c_int = 0;
        unsafe
        {
            let _ = libc::setsockopt(
                fd,
                SOL_UDP_LEVEL,
                UDP_SEGMENT_OPT,
                (&raw const zero_seg).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    gro_rc == 0 || gso_probe_rc == 0
}

/// Receives up to `BATCH_DATAGRAM_CAP` UDP datagrams in one syscall on Linux (`recvmmsg`)
/// or via non-blocking `recv_from` drain on Windows and other platforms.
pub fn recv_batch(socket: &UdpSocket, out: &mut Vec<WireDatagram>) -> io::Result<usize>
{
    out.clear();

    #[cfg(target_os = "linux")]
    {
        return recv_batch_linux(socket, out);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut scratch = [0u8; MAX_UDP_WIRE_LEN];
        while out.len() < BATCH_DATAGRAM_CAP
        {
            match socket.recv_from(&mut scratch)
            {
                Ok((len, addr)) =>
                {
                    out.push(WireDatagram
                    {
                        addr,
                        data: scratch[..len].to_vec(),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                // Windows UDP sockets return WSAECONNRESET when a previous send_to hit a closed local port.
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(out.len())
    }
}

/// Transmits a batch of UDP datagrams in one syscall on Linux (`sendmmsg`)
/// or sequential non-blocking `send_to` calls on other platforms.
pub fn send_batch(socket: &UdpSocket, batch: &[WireDatagram]) -> usize
{
    if batch.is_empty()
    {
        return 0;
    }

    #[cfg(target_os = "linux")]
    {
        return send_batch_linux(socket, batch);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut sent = 0usize;
        for dgram in batch
        {
            if socket.send_to(&dgram.data, dgram.addr).is_ok()
            {
                sent += 1;
            }
        }
        sent
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_to_std(storage: &libc::sockaddr_storage) -> Option<SocketAddr>
{
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    match i32::from(storage.ss_family)
    {
        libc::AF_INET =>
        {
            let sin: &libc::sockaddr_in =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 =>
        {
            let sin6: &libc::sockaddr_in6 =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t)
{
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr
    {
        SocketAddr::V4(v4) =>
        {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) =>
        {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

#[cfg(target_os = "linux")]
fn recv_batch_linux(socket: &UdpSocket, out: &mut Vec<WireDatagram>) -> io::Result<usize>
{
    use std::os::fd::AsRawFd;

    let mut buffers = [[0u8; MAX_UDP_WIRE_LEN]; BATCH_DATAGRAM_CAP];
    let mut addrs: [libc::sockaddr_storage; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };
    let mut iovecs: [libc::iovec; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };

    for idx in 0..BATCH_DATAGRAM_CAP
    {
        iovecs[idx].iov_base = buffers[idx].as_mut_ptr().cast::<libc::c_void>();
        iovecs[idx].iov_len = MAX_UDP_WIRE_LEN;
        msgs[idx].msg_hdr.msg_name = (&raw mut addrs[idx]).cast::<libc::c_void>();
        msgs[idx].msg_hdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msgs[idx].msg_hdr.msg_iov = &raw mut iovecs[idx];
        msgs[idx].msg_hdr.msg_iovlen = 1;
    }

    let rc = unsafe
    {
        libc::recvmmsg(
            socket.as_raw_fd(),
            msgs.as_mut_ptr(),
            BATCH_DATAGRAM_CAP as libc::c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        )
    };

    if rc < 0
    {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EINTR)
        {
            return Ok(0);
        }
        return Err(err);
    }

    let count = rc as usize;
    for idx in 0..count
    {
        let len = (msgs[idx].msg_len as usize).min(MAX_UDP_WIRE_LEN);
        if let Some(peer) = sockaddr_to_std(&addrs[idx])
        {
            out.push(WireDatagram
            {
                addr: peer,
                data: buffers[idx][..len].to_vec(),
            });
        }
    }
    Ok(out.len())
}

#[cfg(target_os = "linux")]
fn send_batch_linux(socket: &UdpSocket, batch: &[WireDatagram]) -> usize
{
    use std::os::fd::AsRawFd;

    let mut total_sent = 0usize;
    for chunk in batch.chunks(BATCH_DATAGRAM_CAP)
    {
        let mut addrs: [libc::sockaddr_storage; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };
        let mut iovecs: [libc::iovec; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH_DATAGRAM_CAP] = unsafe { std::mem::zeroed() };

        for (idx, item) in chunk.iter().enumerate()
        {
            let (storage, socklen) = std_to_sockaddr(item.addr);
            addrs[idx] = storage;
            iovecs[idx].iov_base = item.data.as_ptr() as *mut libc::c_void;
            iovecs[idx].iov_len = item.data.len();
            msgs[idx].msg_hdr.msg_name = (&raw mut addrs[idx]).cast::<libc::c_void>();
            msgs[idx].msg_hdr.msg_namelen = socklen;
            msgs[idx].msg_hdr.msg_iov = &raw mut iovecs[idx];
            msgs[idx].msg_hdr.msg_iovlen = 1;
        }

        let rc = unsafe
        {
            libc::sendmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                chunk.len() as libc::c_uint,
                libc::MSG_DONTWAIT,
            )
        };
        if rc > 0
        {
            total_sent += rc as usize;
        }
    }
    total_sent
}
