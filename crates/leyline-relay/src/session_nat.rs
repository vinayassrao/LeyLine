use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use leyline_protocol::{
    CausalFecDecoder, CausalFecEncoder, DirectionalSessionKeys, ReplayWindow,
    SELF_TEST_VERIFY_IPV4,
};

pub const MAX_SESSIONS: usize = 512;
pub const MAX_FLOWS_PER_SESSION: usize = 64;

/// SSRF and open-relay guard ensuring a client cannot bounce UDP packets into the VPS's
/// loopback, cloud metadata (`169.254.169.254`), private LAN, CGNAT, or multicast ranges.
pub fn is_allowed_upstream_target(ip: Ipv4Addr, allow_loopback_for_test: bool) -> bool
{
    let oct = ip.octets();
    if ip.is_loopback()
    {
        return allow_loopback_for_test;
    }
    if ip.is_unspecified()
        || oct[0] == 0
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return false;
    }
    // RFC 6598 Shared CGNAT space (100.64.0.0/10)
    if oct[0] == 100 && (oct[1] & 0xC0) == 64
    {
        return false;
    }
    // RFC 2544 Benchmarking space (198.18.0.0/15) — ICMP to 198.18.0.254 is answered locally.
    if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
    {
        return false;
    }
    // Reserved Class E (240.0.0.0/4)
    if oct[0] >= 240
    {
        return false;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey
{
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

pub struct UpstreamUdpFlow
{
    pub key: FlowKey,
    pub dscp_ecn: u8,
    pub socket: UdpSocket,
    pub last_active: Instant,
}

pub struct SessionEntry
{
    pub session_id: u32,
    pub client_addr: SocketAddr,
    pub client_nonce: [u8; 16],
    pub server_nonce: [u8; 16],
    pub keys: DirectionalSessionKeys,
    pub replay: ReplayWindow,
    pub fec_decoder: CausalFecDecoder,
    pub fec_encoder: CausalFecEncoder,
    pub uses_sequenced_frames: bool,
    pub downstream_fec_enabled: bool,
    pub tx_seq: u64,
    pub downstream_pkt_id: u64,
    pub last_seen: Instant,
    pub flows: HashMap<FlowKey, UpstreamUdpFlow>,
}

/// Measures second-leg RTT from the relay server to a public game target IP:port.
/// Treats an immediate TCP RST (`ConnectionRefused`) as a valid 1-RTT response.
pub fn measure_second_leg_target_rtt(
    target_ip: Ipv4Addr,
    target_port: u16,
    allow_loopback_for_test: bool,
    simulated_target_rtt_ms: u16,
) -> Option<u32>
{
    if target_ip == SELF_TEST_VERIFY_IPV4
    {
        let base_us = if simulated_target_rtt_ms > 0
        {
            u32::from(simulated_target_rtt_ms) * 1000
        }
        else
        {
            450
        };
        return Some(base_us);
    }

    if !is_allowed_upstream_target(target_ip, allow_loopback_for_test)
    {
        return None;
    }

    let port = if target_port == 0
    {
        443
    }
    else
    {
        target_port
    };
    let addr = SocketAddr::V4(SocketAddrV4::new(target_ip, port));
    let start = Instant::now();
    let reachable = match TcpStream::connect_timeout(&addr, Duration::from_millis(550))
    {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => true,
        Err(_) => false,
    };

    if !reachable
    {
        return None;
    }

    let extra_us = u32::from(simulated_target_rtt_ms) * 1000;
    let measured_us = (start.elapsed().as_micros() as u32).max(100);
    Some(measured_us.saturating_add(extra_us))
}

pub fn next_tx_seq(tx_seq: &mut u64) -> Option<u64>
{
    if *tx_seq == u64::MAX
    {
        return None;
    }
    let seq = *tx_seq;
    *tx_seq += 1;
    Some(seq)
}

pub fn open_upstream_nat_socket() -> io::Result<UdpSocket>
{
    let sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?;
    sock.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        const DSCP_EF_TOS: libc::c_int = 46 << 2;
        unsafe
        {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_TOS,
                (&raw const DSCP_EF_TOS).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    Ok(sock)
}

pub fn insert_bounded_session(sessions: &mut HashMap<u32, SessionEntry>, entry: SessionEntry)
{
    if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(&entry.session_id)
    {
        if let Some(oldest_id) = sessions
            .iter()
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(&id, _)| id)
        {
            sessions.remove(&oldest_id);
        }
    }
    sessions.insert(entry.session_id, entry);
}

pub fn ensure_bounded_flow(
    flows: &mut HashMap<FlowKey, UpstreamUdpFlow>,
    flow_key: FlowKey,
    dscp_ecn: u8,
    now: Instant,
) -> bool
{
    if flows.contains_key(&flow_key)
    {
        return true;
    }
    if flows.len() >= MAX_FLOWS_PER_SESSION
    {
        if let Some(oldest_key) = flows
            .iter()
            .min_by_key(|(_, f)| f.last_active)
            .map(|(&k, _)| k)
        {
            flows.remove(&oldest_key);
        }
    }
    let Ok(upstream_sock) = open_upstream_nat_socket() else
    {
        return false;
    };
    flows.insert(
        flow_key,
        UpstreamUdpFlow
        {
            key: flow_key,
            dscp_ecn,
            socket: upstream_sock,
            last_active: now,
        },
    );
    true
}

pub fn prune_expired_sessions_and_flows(
    sessions: &mut HashMap<u32, SessionEntry>,
    session_timeout: Duration,
    flow_timeout: Duration,
    now: Instant,
)
{
    sessions.retain(|_, session|
    {
        if now.duration_since(session.last_seen) > session_timeout
        {
            return false;
        }
        session
            .flows
            .retain(|_, flow| now.duration_since(flow.last_active) <= flow_timeout);
        true
    });
}
