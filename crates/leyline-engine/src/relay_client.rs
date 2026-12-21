use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use leyline_protocol::{
    decode_server_hello, decode_transport_frame, derive_master_key, derive_session_keys,
    encode_client_hello, encode_transport_frame, fill_random, CausalFecDecoder, CausalFecEncoder,
    DirectionalSessionKeys, MasterKey, ReplayWindow, TransportFrame, DEFAULT_DEV_PSK,
};
use leyline_relay::{spawn_relay_server, RelayConfig, RunningRelayHandle};
use leyline_shared::{
    ActiveRedundancyState, RedundancyMode, RelayConnectionState, RelayTunnelStatus, StealthProfile,
};

use crate::egress_socket::open_physical_bound_udp_socket;
use crate::error::EngineError;
use crate::route_manager::inspect_physical_egress;
use crate::traits::{
    RedundancyTelemetry, RelayConnectRequest, RelayTunnelController, SplitTunnelController,
    TunnelPacketForwarder,
};
use crate::wintun_ffi::LEYLINE_ADAPTER_NAME;
use crate::{current_unix_ms, round1};

const HANDSHAKE_ATTEMPTS: usize = 3;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(600);
const RX_POLL_TIMEOUT: Duration = Duration::from_millis(120);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const KEEPALIVE_TICK: Duration = Duration::from_millis(200);
const MAX_SAFE_TX_SEQ: u64 = u64::MAX - 1024;

fn encode_redundancy_mode(mode: RedundancyMode) -> u8
{
    match mode
    {
        RedundancyMode::Adaptive => 0,
        RedundancyMode::Off => 1,
        RedundancyMode::CausalFec => 2,
        RedundancyMode::DualPath => 3,
    }
}

fn decode_redundancy_mode(code: u8) -> RedundancyMode
{
    match code
    {
        1 => RedundancyMode::Off,
        2 => RedundancyMode::CausalFec,
        3 => RedundancyMode::DualPath,
        _ => RedundancyMode::Adaptive,
    }
}

struct SharedInboundState
{
    replay: ReplayWindow,
    fec_decoder: CausalFecDecoder,
}

struct ActiveClientContext
{
    session_id: u32,
    endpoint: SocketAddr,
    using_local_test_relay: bool,
    stealth_profile: StealthProfile,
    master_key: MasterKey,
    keys: DirectionalSessionKeys,
    socket: UdpSocket,
    secondary_socket: Option<UdpSocket>,
    epoch: Instant,
    tx_seq: AtomicU64,
    outbound_pkt_id: AtomicU64,
    fec_encoder: Mutex<CausalFecEncoder>,
    inbound_state: Mutex<SharedInboundState>,
    redundancy_mode: Arc<AtomicU8>,
    link_stressed: Arc<AtomicBool>,
    frames_tx: AtomicU64,
    frames_rx: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    replay_drops: AtomicU64,
    fec_frames_tx: AtomicU64,
    fec_recoveries: AtomicU64,
    dual_path_duplicates_tx: AtomicU64,
    dedup_drops: AtomicU64,
    rtt_us: AtomicU64,
    pong_count: AtomicU64,
    stop_flag: AtomicBool,
}

impl ActiveClientContext
{
    fn elapsed_micros(&self) -> u64
    {
        (self.epoch.elapsed().as_micros() as u64).max(1)
    }

    fn alloc_tx_seq(&self) -> Result<u64, EngineError>
    {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        if seq >= MAX_SAFE_TX_SEQ
        {
            return Err(EngineError::Platform(
                "Relay session sequence space exhausted; reconnect required".to_string(),
            ));
        }
        Ok(seq)
    }

    fn alloc_pkt_id(&self) -> Result<u64, EngineError>
    {
        let id = self.outbound_pkt_id.fetch_add(1, Ordering::Relaxed);
        if id >= MAX_SAFE_TX_SEQ
        {
            return Err(EngineError::Platform(
                "Relay packet ID space exhausted; reconnect required".to_string(),
            ));
        }
        Ok(id)
    }

    fn effective_redundancy(&self) -> ActiveRedundancyState
    {
        let mode = decode_redundancy_mode(self.redundancy_mode.load(Ordering::Relaxed));
        let has_secondary = self.secondary_socket.is_some();
        match mode
        {
            RedundancyMode::Off => ActiveRedundancyState::CleanSinglePath,
            RedundancyMode::CausalFec => ActiveRedundancyState::CausalFecActive,
            RedundancyMode::DualPath =>
            {
                if has_secondary
                {
                    ActiveRedundancyState::DualPathActive
                }
                else
                {
                    ActiveRedundancyState::CausalFecActive
                }
            }
            RedundancyMode::Adaptive =>
            {
                if !self.link_stressed.load(Ordering::Relaxed)
                {
                    ActiveRedundancyState::CleanSinglePath
                }
                else if has_secondary
                {
                    ActiveRedundancyState::DualPathActive
                }
                else
                {
                    ActiveRedundancyState::CausalFecActive
                }
            }
        }
    }

    fn send_frame_on_socket(
        &self,
        sock: &UdpSocket,
        frame: &TransportFrame,
    ) -> Result<(), EngineError>
    {
        let seq = self.alloc_tx_seq()?;
        let wire = encode_transport_frame(
            &self.master_key,
            &self.keys.tx_key,
            &self.keys.quic_dcid,
            self.stealth_profile,
            self.session_id,
            seq,
            frame,
        )
        .map_err(|e| EngineError::Platform(e.to_string()))?;

        sock.send(&wire)
            .map_err(|e| EngineError::Platform(format!("Relay UDP send failed: {e}")))?;

        self.frames_tx.fetch_add(1, Ordering::Relaxed);
        self.bytes_tx
            .fetch_add(wire.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn send_frame(&self, frame: &TransportFrame) -> Result<(), EngineError>
    {
        self.send_frame_on_socket(&self.socket, frame)
    }

    fn send_outbound_game_packet(&self, packet: &[u8]) -> Result<(), EngineError>
    {
        let state = self.effective_redundancy();
        let pkt_id = self.alloc_pkt_id()?;
        let request_downstream_fec = state == ActiveRedundancyState::CausalFecActive;

        let seq_frame = TransportFrame::SequencedIpv4
        {
            pkt_id,
            request_downstream_fec,
            packet: packet.to_vec(),
        };
        self.send_frame_on_socket(&self.socket, &seq_frame)?;

        match state
        {
            ActiveRedundancyState::CleanSinglePath => {}
            ActiveRedundancyState::DualPathActive =>
            {
                if let Some(ref second) = self.secondary_socket
                {
                    if self.send_frame_on_socket(second, &seq_frame).is_ok()
                    {
                        self.dual_path_duplicates_tx
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            ActiveRedundancyState::CausalFecActive =>
            {
                let maybe_parity = self
                    .fec_encoder
                    .lock()
                    .ok()
                    .and_then(|mut enc| enc.record_sent_and_maybe_encode(pkt_id, packet));
                if let Some(parity) = maybe_parity
                {
                    if self
                        .send_frame_on_socket(&self.socket, &TransportFrame::FecParity(parity))
                        .is_ok()
                    {
                        self.fec_frames_tx.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        Ok(())
    }

    fn current_rtt_ms(&self) -> Option<f64>
    {
        let us = self.rtt_us.load(Ordering::Relaxed);
        if us == 0
        {
            None
        }
        else
        {
            Some(round1(us as f64 / 1000.0))
        }
    }
}

/// Lock-free hot-path forwarder invoked by `WindowsSplitTunnelController` in `EncryptedRelay` mode.
struct RelayOutboundBridge
{
    active: RwLock<Option<Arc<ActiveClientContext>>>,
}

impl RelayOutboundBridge
{
    fn new() -> Self
    {
        Self
        {
            active: RwLock::new(None),
        }
    }

    fn set_context(&self, next: Option<Arc<ActiveClientContext>>)
    {
        if let Ok(mut guard) = self.active.write()
        {
            *guard = next;
        }
    }
}

impl TunnelPacketForwarder for RelayOutboundBridge
{
    fn handle_outbound_ip_packet(&self, packet: &[u8]) -> Option<Vec<u8>>
    {
        if let Ok(guard) = self.active.read()
        {
            if let Some(ref ctx) = *guard
            {
                let _ = ctx.send_outbound_game_packet(packet);
            }
        }
        None
    }
}

struct RunningRelayClientSession
{
    ctx: Arc<ActiveClientContext>,
    rx_worker: Option<JoinHandle<()>>,
    secondary_rx_worker: Option<JoinHandle<()>>,
    keepalive_worker: Option<JoinHandle<()>>,
    embedded_relay: Option<RunningRelayHandle>,
}

impl RunningRelayClientSession
{
    fn shutdown(&mut self)
    {
        self.ctx.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.keepalive_worker.take()
        {
            let _ = handle.join();
        }
        if let Some(handle) = self.rx_worker.take()
        {
            let _ = handle.join();
        }
        if let Some(handle) = self.secondary_rx_worker.take()
        {
            let _ = handle.join();
        }
        if let Some(mut srv) = self.embedded_relay.take()
        {
            srv.shutdown();
        }
    }
}

impl Drop for RunningRelayClientSession
{
    fn drop(&mut self)
    {
        self.shutdown();
    }
}

#[derive(Clone)]
struct LastRelayError
{
    endpoint: Option<String>,
    using_local_test_relay: bool,
    stealth_profile: StealthProfile,
    detail: String,
}

/// Day 6/7 ChaCha20-Poly1305 encrypted UDP relay client with adaptive Tetrys Causal FEC
/// and Dual-Path ECMP socket replication.
pub struct EncryptedRelayClient
{
    split_tunnel: Arc<dyn SplitTunnelController>,
    outbound_bridge: Arc<RelayOutboundBridge>,
    redundancy_mode: Arc<AtomicU8>,
    link_stressed: Arc<AtomicBool>,
    session: Mutex<Option<RunningRelayClientSession>>,
    last_error: Mutex<Option<LastRelayError>>,
}

impl EncryptedRelayClient
{
    pub fn new(split_tunnel: Arc<dyn SplitTunnelController>) -> Self
    {
        Self
        {
            split_tunnel,
            outbound_bridge: Arc::new(RelayOutboundBridge::new()),
            redundancy_mode: Arc::new(AtomicU8::new(encode_redundancy_mode(
                RedundancyMode::Adaptive,
            ))),
            link_stressed: Arc::new(AtomicBool::new(false)),
            session: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    fn record_error(
        &self,
        endpoint: Option<String>,
        using_local: bool,
        profile: StealthProfile,
        detail: String,
    )
    {
        if let Ok(mut guard) = self.last_error.lock()
        {
            *guard = Some(LastRelayError
            {
                endpoint,
                using_local_test_relay: using_local,
                stealth_profile: profile,
                detail,
            });
        }
    }

    fn clear_error(&self)
    {
        if let Ok(mut guard) = self.last_error.lock()
        {
            *guard = None;
        }
    }
}

pub(crate) fn open_client_relay_socket(relay_addr: SocketAddr) -> Result<UdpSocket, EngineError>
{
    let socket = if relay_addr.ip().is_loopback()
    {
        let bind_addr = if relay_addr.is_ipv6()
        {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        }
        else
        {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };
        UdpSocket::bind(bind_addr)
            .map_err(|e| EngineError::Platform(format!("Failed to bind loopback UDP socket: {e}")))?
    }
    else
    {
        let phys = inspect_physical_egress(LEYLINE_ADAPTER_NAME);
        let phys_idx = phys.interface_index.ok_or_else(||
        {
            EngineError::Platform(
                "No active physical network adapter detected to pin outer relay UDP socket"
                    .to_string(),
            )
        })?;
        open_physical_bound_udp_socket(phys_idx, relay_addr.is_ipv6())?
    };

    socket.connect(relay_addr).map_err(|e|
    {
        EngineError::Platform(format!(
            "Failed to connect outer UDP socket to relay {relay_addr}: {e}"
        ))
    })?;
    Ok(socket)
}

pub(crate) fn generate_nonzero_session_id() -> Result<u32, EngineError>
{
    let mut bytes = [0u8; 4];
    fill_random(&mut bytes).map_err(|e| EngineError::Platform(e.to_string()))?;
    let raw = u32::from_be_bytes(bytes);
    if raw == 0
    {
        Ok(1)
    }
    else
    {
        Ok(raw)
    }
}

pub(crate) fn perform_handshake(
    socket: &UdpSocket,
    master_key: &MasterKey,
    profile: StealthProfile,
) -> Result<(u32, DirectionalSessionKeys), EngineError>
{
    let session_id = generate_nonzero_session_id()?;
    let mut client_nonce = [0u8; 16];
    fill_random(&mut client_nonce).map_err(|e| EngineError::Platform(e.to_string()))?;

    let hello = encode_client_hello(master_key, profile, session_id, &client_nonce)
        .map_err(|e| EngineError::Platform(e.to_string()))?;

    socket
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| EngineError::Platform(format!("Failed to set handshake timeout: {e}")))?;

    let mut rx_buf = [0u8; 2048];
    for _ in 0..HANDSHAKE_ATTEMPTS
    {
        socket
            .send(&hello)
            .map_err(|e| EngineError::Platform(format!("Failed to send ClientHello: {e}")))?;

        match socket.recv(&mut rx_buf)
        {
            Ok(len) =>
            {
                if let Ok((rx_sid, server_nonce)) =
                    decode_server_hello(&rx_buf[..len], master_key, profile)
                {
                    if rx_sid == session_id
                    {
                        let keys = derive_session_keys(
                            master_key,
                            session_id,
                            &client_nonce,
                            &server_nonce,
                            true,
                        );
                        return Ok((session_id, keys));
                    }
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::ConnectionReset =>
            {
                return Err(EngineError::Platform(
                    "Relay UDP port unreachable (ICMP Port Unreachable / ConnectionReset)"
                        .to_string(),
                ));
            }
            Err(err) =>
            {
                return Err(EngineError::Platform(format!(
                    "Relay handshake receive failed: {err}"
                )));
            }
        }
    }

    Err(EngineError::Platform(
        "Relay handshake timed out — check relay IP:port, firewall UDP rule, Stealth profile match, and PSK"
            .to_string(),
    ))
}

fn spawn_socket_rx_worker(
    rx_sock: UdpSocket,
    ctx: Arc<ActiveClientContext>,
    split_tunnel: Arc<dyn SplitTunnelController>,
) -> JoinHandle<()>
{
    thread::spawn(move ||
    {
        let mut buf = [0u8; 2048];
        let _ = rx_sock.set_read_timeout(Some(RX_POLL_TIMEOUT));

        while !ctx.stop_flag.load(Ordering::Relaxed)
        {
            match rx_sock.recv(&mut buf)
            {
                Ok(len) =>
                {
                    let Ok((rx_sid, seq, frame)) = decode_transport_frame(
                        &buf[..len],
                        &ctx.master_key,
                        &ctx.keys.rx_key,
                        ctx.stealth_profile,
                    )
                    else
                    {
                        continue;
                    };
                    if rx_sid != ctx.session_id
                    {
                        continue;
                    }

                    let mut recovered_packets: Vec<Vec<u8>> = Vec::new();
                    let mut primary_packet: Option<Vec<u8>> = None;

                    {
                        let Ok(mut state) = ctx.inbound_state.lock() else
                        {
                            continue;
                        };
                        if !state.replay.check_and_accept(seq)
                        {
                            ctx.replay_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        ctx.frames_rx.fetch_add(1, Ordering::Relaxed);
                        ctx.bytes_rx.fetch_add(len as u64, Ordering::Relaxed);

                        match frame
                        {
                            TransportFrame::ProbePong(sent_us) =>
                            {
                                let now_us = ctx.elapsed_micros();
                                let rtt_us = now_us.saturating_sub(sent_us).max(1);
                                ctx.rtt_us.store(rtt_us, Ordering::Relaxed);
                                ctx.pong_count.fetch_add(1, Ordering::Release);
                            }
                            TransportFrame::ProbePing(sent_us) =>
                            {
                                drop(state);
                                let _ = ctx.send_frame(&TransportFrame::ProbePong(sent_us));
                                continue;
                            }
                            TransportFrame::DataIpv4(ip_pkt) =>
                            {
                                primary_packet = Some(ip_pkt);
                            }
                            TransportFrame::SequencedIpv4
                            {
                                pkt_id, packet, ..
                            } =>
                            {
                                let outcome =
                                    state.fec_decoder.on_sequenced_packet(pkt_id, &packet);
                                if outcome.accepted_primary
                                {
                                    primary_packet = Some(packet);
                                }
                                else
                                {
                                    ctx.dedup_drops.fetch_add(1, Ordering::Relaxed);
                                }
                                for (_id, rec) in outcome.fec_recovered
                                {
                                    ctx.fec_recoveries.fetch_add(1, Ordering::Relaxed);
                                    recovered_packets.push(rec);
                                }
                            }
                            TransportFrame::FecParity(parity) =>
                            {
                                for (_id, rec) in state.fec_decoder.on_parity(parity)
                                {
                                    ctx.fec_recoveries.fetch_add(1, Ordering::Relaxed);
                                    recovered_packets.push(rec);
                                }
                            }
                            TransportFrame::Keepalive
                            | TransportFrame::TargetProbeRequest { .. }
                            | TransportFrame::TargetProbeResponse { .. } => {}
                        }
                    }

                    if let Some(pkt) = primary_packet
                    {
                        let _ = split_tunnel.inject_inbound_ip_packet(&pkt);
                    }
                    for rec in recovered_packets
                    {
                        let _ = split_tunnel.inject_inbound_ip_packet(&rec);
                    }
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    })
}

fn spawn_keepalive_worker(ctx: Arc<ActiveClientContext>) -> JoinHandle<()>
{
    thread::spawn(move ||
    {
        let mut last_sent = Instant::now();
        while !ctx.stop_flag.load(Ordering::Relaxed)
        {
            if last_sent.elapsed() >= KEEPALIVE_INTERVAL
            {
                let _ = ctx.send_frame(&TransportFrame::ProbePing(ctx.elapsed_micros()));
                last_sent = Instant::now();
            }
            thread::sleep(KEEPALIVE_TICK);
        }
    })
}

impl RelayTunnelController for EncryptedRelayClient
{
    fn status(&self) -> RelayTunnelStatus
    {
        let now = current_unix_ms();

        if let Ok(guard) = self.session.lock()
        {
            if let Some(ref running) = *guard
            {
                let ctx = &running.ctx;
                let mode_tag = if ctx.using_local_test_relay
                {
                    "Local Self-Test Relay"
                }
                else
                {
                    "Remote Linux VPS"
                };
                let red_label = ctx.effective_redundancy().label();
                return RelayTunnelStatus
                {
                    state: RelayConnectionState::Connected,
                    endpoint: Some(ctx.endpoint.to_string()),
                    using_local_test_relay: ctx.using_local_test_relay,
                    stealth_profile: ctx.stealth_profile,
                    session_id: Some(ctx.session_id),
                    relay_rtt_ms: ctx.current_rtt_ms(),
                    frames_tx: ctx.frames_tx.load(Ordering::Relaxed),
                    frames_rx: ctx.frames_rx.load(Ordering::Relaxed),
                    bytes_tx: ctx.bytes_tx.load(Ordering::Relaxed),
                    bytes_rx: ctx.bytes_rx.load(Ordering::Relaxed),
                    replay_drops: ctx.replay_drops.load(Ordering::Relaxed),
                    detail: format!(
                        "{mode_tag} connected ({}) · session {:#010x} · {red_label}",
                        ctx.stealth_profile.label(),
                        ctx.session_id
                    ),
                    updated_at_unix_ms: now,
                };
            }
        }

        if let Ok(guard) = self.last_error.lock()
        {
            if let Some(ref err) = *guard
            {
                return RelayTunnelStatus
                {
                    state: RelayConnectionState::Error,
                    endpoint: err.endpoint.clone(),
                    using_local_test_relay: err.using_local_test_relay,
                    stealth_profile: err.stealth_profile,
                    session_id: None,
                    relay_rtt_ms: None,
                    frames_tx: 0,
                    frames_rx: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                    replay_drops: 0,
                    detail: err.detail.clone(),
                    updated_at_unix_ms: now,
                };
            }
        }

        RelayTunnelStatus
        {
            state: RelayConnectionState::Disconnected,
            endpoint: None,
            using_local_test_relay: true,
            stealth_profile: StealthProfile::Standard,
            session_id: None,
            relay_rtt_ms: None,
            frames_tx: 0,
            frames_rx: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            replay_drops: 0,
            detail: "Standby — connect to a Linux VPS leyline-relay node or run the built-in Local Self-Test Relay."
                .to_string(),
            updated_at_unix_ms: now,
        }
    }

    fn connect(&self, request: RelayConnectRequest) -> Result<RelayTunnelStatus, EngineError>
    {
        let mut slot = self
            .session
            .lock()
            .map_err(|_| EngineError::LockPoisoned("EncryptedRelayClient::session"))?;

        self.outbound_bridge.set_context(None);
        if let Some(mut prev) = slot.take()
        {
            prev.shutdown();
        }

        let effective_psk = if request.psk.trim().is_empty()
        {
            DEFAULT_DEV_PSK.to_string()
        }
        else
        {
            request.psk.trim().to_string()
        };

        let master_key = match derive_master_key(&effective_psk)
        {
            Ok(k) => k,
            Err(e) =>
            {
                let msg = e.to_string();
                self.record_error(
                    request.endpoint.map(|a| a.to_string()),
                    request.use_local_test_relay,
                    request.stealth_profile,
                    msg.clone(),
                );
                return Err(EngineError::Platform(msg));
            }
        };

        let (relay_addr, mut embedded_relay) = if request.use_local_test_relay
        {
            let srv = spawn_relay_server(RelayConfig
            {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                psk: effective_psk,
                stealth_profile: request.stealth_profile,
                allow_loopback_targets_for_test: true,
                ..RelayConfig::default()
            })
            .map_err(EngineError::Platform)?;
            (srv.local_addr(), Some(srv))
        }
        else
        {
            let addr = request.endpoint.ok_or_else(||
            {
                let msg =
                    "Enter a remote Linux VPS endpoint (e.g. 203.0.113.10:51820) or enable Local Self-Test Relay"
                        .to_string();
                self.record_error(None, false, request.stealth_profile, msg.clone());
                EngineError::Platform(msg)
            })?;
            if addr.ip().is_unspecified() || addr.port() == 0
            {
                let msg = format!("Invalid remote relay endpoint '{addr}'");
                self.record_error(
                    Some(addr.to_string()),
                    false,
                    request.stealth_profile,
                    msg.clone(),
                );
                return Err(EngineError::Platform(msg));
            }
            (addr, None)
        };

        let socket = match open_client_relay_socket(relay_addr)
        {
            Ok(s) => s,
            Err(err) =>
            {
                if let Some(mut srv) = embedded_relay.take()
                {
                    srv.shutdown();
                }
                self.record_error(
                    Some(relay_addr.to_string()),
                    request.use_local_test_relay,
                    request.stealth_profile,
                    err.to_string(),
                );
                return Err(err);
            }
        };

        let (session_id, keys) =
            match perform_handshake(&socket, &master_key, request.stealth_profile)
            {
                Ok(pair) => pair,
                Err(err) =>
                {
                    if let Some(mut srv) = embedded_relay.take()
                    {
                        srv.shutdown();
                    }
                    self.record_error(
                        Some(relay_addr.to_string()),
                        request.use_local_test_relay,
                        request.stealth_profile,
                        err.to_string(),
                    );
                    return Err(err);
                }
            };

        let _ = socket.set_read_timeout(Some(RX_POLL_TIMEOUT));
        let rx_primary_clone = socket.try_clone().map_err(|e|
        {
            EngineError::Platform(format!("Failed to clone primary relay UDP socket: {e}"))
        })?;

        // Open a second distinct-5-tuple UDP socket for Dual-Path ECMP link diversity.
        let secondary_socket = open_client_relay_socket(relay_addr).ok();
        let secondary_rx_clone = secondary_socket
            .as_ref()
            .and_then(|s| s.try_clone().ok());

        let ctx = Arc::new(ActiveClientContext
        {
            session_id,
            endpoint: relay_addr,
            using_local_test_relay: request.use_local_test_relay,
            stealth_profile: request.stealth_profile,
            master_key,
            keys,
            socket,
            secondary_socket,
            epoch: Instant::now(),
            tx_seq: AtomicU64::new(1),
            outbound_pkt_id: AtomicU64::new(1),
            fec_encoder: Mutex::new(CausalFecEncoder::default()),
            inbound_state: Mutex::new(SharedInboundState
            {
                replay: ReplayWindow::new(),
                fec_decoder: CausalFecDecoder::new(),
            }),
            redundancy_mode: Arc::clone(&self.redundancy_mode),
            link_stressed: Arc::clone(&self.link_stressed),
            frames_tx: AtomicU64::new(0),
            frames_rx: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            replay_drops: AtomicU64::new(0),
            fec_frames_tx: AtomicU64::new(0),
            fec_recoveries: AtomicU64::new(0),
            dual_path_duplicates_tx: AtomicU64::new(0),
            dedup_drops: AtomicU64::new(0),
            rtt_us: AtomicU64::new(0),
            pong_count: AtomicU64::new(0),
            stop_flag: AtomicBool::new(false),
        });

        let rx_worker = spawn_socket_rx_worker(
            rx_primary_clone,
            Arc::clone(&ctx),
            Arc::clone(&self.split_tunnel),
        );
        let secondary_rx_worker = secondary_rx_clone.map(|sec_sock|
        {
            spawn_socket_rx_worker(
                sec_sock,
                Arc::clone(&ctx),
                Arc::clone(&self.split_tunnel),
            )
        });
        let keepalive_worker = spawn_keepalive_worker(Arc::clone(&ctx));
        self.outbound_bridge.set_context(Some(Arc::clone(&ctx)));
        self.clear_error();

        let _ = ctx.send_frame(&TransportFrame::ProbePing(ctx.elapsed_micros()));
        let wait_start = Instant::now();
        while ctx.pong_count.load(Ordering::Acquire) == 0
            && wait_start.elapsed() < Duration::from_millis(300)
        {
            thread::sleep(Duration::from_millis(5));
        }

        *slot = Some(RunningRelayClientSession
        {
            ctx,
            rx_worker: Some(rx_worker),
            secondary_rx_worker,
            keepalive_worker: Some(keepalive_worker),
            embedded_relay,
        });
        drop(slot);

        Ok(self.status())
    }

    fn disconnect(&self) -> Result<RelayTunnelStatus, EngineError>
    {
        let mut slot = self
            .session
            .lock()
            .map_err(|_| EngineError::LockPoisoned("EncryptedRelayClient::session"))?;

        self.outbound_bridge.set_context(None);
        if let Some(mut running) = slot.take()
        {
            running.shutdown();
        }
        drop(slot);
        self.clear_error();

        Ok(self.status())
    }

    fn probe_rtt(&self) -> Result<f64, EngineError>
    {
        let ctx =
        {
            let guard = self
                .session
                .lock()
                .map_err(|_| EngineError::LockPoisoned("EncryptedRelayClient::session"))?;
            guard
                .as_ref()
                .map(|r| Arc::clone(&r.ctx))
                .ok_or_else(|| EngineError::Platform("Relay tunnel is not connected".to_string()))?
        };

        let before = ctx.pong_count.load(Ordering::Acquire);
        ctx.send_frame(&TransportFrame::ProbePing(ctx.elapsed_micros()))?;

        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline
        {
            if ctx.pong_count.load(Ordering::Acquire) > before
            {
                if let Some(rtt) = ctx.current_rtt_ms()
                {
                    return Ok(rtt);
                }
            }
            thread::sleep(Duration::from_millis(5));
        }

        Err(EngineError::Platform(
            "Encrypted relay ping timed out after 800 ms".to_string(),
        ))
    }

    fn forwarder(&self) -> Arc<dyn TunnelPacketForwarder>
    {
        Arc::clone(&self.outbound_bridge) as Arc<dyn TunnelPacketForwarder>
    }

    fn set_redundancy_mode(&self, mode: RedundancyMode)
    {
        self.redundancy_mode
            .store(encode_redundancy_mode(mode), Ordering::Relaxed);
    }

    fn set_link_stressed(&self, stressed: bool)
    {
        self.link_stressed.store(stressed, Ordering::Relaxed);
    }

    fn redundancy_telemetry(&self) -> RedundancyTelemetry
    {
        let mode = decode_redundancy_mode(self.redundancy_mode.load(Ordering::Relaxed));
        if let Ok(guard) = self.session.lock()
        {
            if let Some(ref running) = *guard
            {
                let ctx = &running.ctx;
                return RedundancyTelemetry
                {
                    mode,
                    active_state: ctx.effective_redundancy(),
                    fec_frames_tx: ctx.fec_frames_tx.load(Ordering::Relaxed),
                    fec_recoveries: ctx.fec_recoveries.load(Ordering::Relaxed),
                    dual_path_duplicates_tx: ctx.dual_path_duplicates_tx.load(Ordering::Relaxed),
                    dedup_drops: ctx.dedup_drops.load(Ordering::Relaxed),
                };
            }
        }

        let active_state = match mode
        {
            RedundancyMode::Off => ActiveRedundancyState::CleanSinglePath,
            RedundancyMode::CausalFec => ActiveRedundancyState::CausalFecActive,
            RedundancyMode::DualPath => ActiveRedundancyState::DualPathActive,
            RedundancyMode::Adaptive =>
            {
                if self.link_stressed.load(Ordering::Relaxed)
                {
                    ActiveRedundancyState::DualPathActive
                }
                else
                {
                    ActiveRedundancyState::CleanSinglePath
                }
            }
        };

        RedundancyTelemetry
        {
            mode,
            active_state,
            fec_frames_tx: 0,
            fec_recoveries: 0,
            dual_path_duplicates_tx: 0,
            dedup_drops: 0,
        }
    }
}

#[cfg(test)]
mod tests
{
    use leyline_protocol::internet_checksum;
    use leyline_shared::{ActiveSplitRoute, EgressGuardStatus, SplitTunnelMode, SplitTunnelStatus};

    use super::*;

    struct CapturingMockSplitTunnel
    {
        injected: Mutex<Vec<Vec<u8>>>,
    }

    impl CapturingMockSplitTunnel
    {
        fn new() -> Self
        {
            Self
            {
                injected: Mutex::new(Vec::new()),
            }
        }
    }

    impl SplitTunnelController for CapturingMockSplitTunnel
    {
        fn status(&self, _candidate_game_ip: Option<IpAddr>) -> SplitTunnelStatus
        {
            SplitTunnelStatus
            {
                driver_available: true,
                is_elevated: false,
                active: false,
                mode: SplitTunnelMode::VerifyLoopback,
                adapter_name: "MockTun".to_string(),
                tunnel_ip: None,
                mtu: 1340,
                interface_metric: 5,
                active_routes: Vec::<ActiveSplitRoute>::new(),
                candidate_game_ip: None,
                egress_guard: EgressGuardStatus
                {
                    physical_if_index: Some(1),
                    physical_adapter_name: Some("MockNIC".to_string()),
                    clat_detected: false,
                    unicast_if_bound: true,
                    detail: "mock".to_string(),
                },
                packets_rx: 0,
                packets_tx: 0,
                bytes_rx: 0,
                bytes_tx: 0,
                detail: "mock".to_string(),
                updated_at_unix_ms: 0,
            }
        }

        fn start_tunnel(
            &self,
            _target_ip: IpAddr,
            _mode: SplitTunnelMode,
        ) -> Result<SplitTunnelStatus, EngineError>
        {
            Ok(self.status(None))
        }

        fn stop_tunnel(&self) -> Result<SplitTunnelStatus, EngineError>
        {
            Ok(self.status(None))
        }

        fn inject_inbound_ip_packet(&self, packet: &[u8]) -> Result<bool, EngineError>
        {
            self.injected.lock().unwrap().push(packet.to_vec());
            Ok(true)
        }
    }

    fn make_icmp_ping_to_self_test_ip() -> Vec<u8>
    {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 66, 66, 2]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 254]);
        let ip_csum = internet_checksum(&pkt[..20]).to_be_bytes();
        pkt[10] = ip_csum[0];
        pkt[11] = ip_csum[1];
        pkt[20] = 8;
        let icmp_csum = internet_checksum(&pkt[20..]).to_be_bytes();
        pkt[22] = icmp_csum[0];
        pkt[23] = icmp_csum[1];
        pkt
    }

    #[test]
    fn encrypted_relay_client_connects_probes_and_injects_decrypted_packets()
    {
        for profile in [StealthProfile::Standard, StealthProfile::QuicMasque443]
        {
            let mock_tun = Arc::new(CapturingMockSplitTunnel::new());
            let client =
                EncryptedRelayClient::new(Arc::clone(&mock_tun) as Arc<dyn SplitTunnelController>);

            let snap = client
                .connect(RelayConnectRequest
                {
                    endpoint: None,
                    psk: "test-client-relay-key-2026".to_string(),
                    stealth_profile: profile,
                    use_local_test_relay: true,
                })
                .unwrap();

            assert_eq!(snap.state, RelayConnectionState::Connected);
            assert!(snap.relay_rtt_ms.is_some());

            let probed_rtt = client.probe_rtt().unwrap();
            assert!((0.0..250.0).contains(&probed_rtt));

            // Test Causal FEC mode emitting parity every 3 packets
            client.set_redundancy_mode(RedundancyMode::CausalFec);
            let forwarder = client.forwarder();
            let icmp_req = make_icmp_ping_to_self_test_ip();
            for _ in 0..3
            {
                assert!(forwarder.handle_outbound_ip_packet(&icmp_req).is_none());
            }

            // Test Dual-Path ECMP mode replicating packets without duplicate Wintun delivery
            client.set_redundancy_mode(RedundancyMode::DualPath);
            assert!(forwarder.handle_outbound_ip_packet(&icmp_req).is_none());

            let deadline = Instant::now() + Duration::from_millis(800);
            while mock_tun.injected.lock().unwrap().len() < 4 && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(5));
            }

            let captured = mock_tun.injected.lock().unwrap();
            assert_eq!(captured.len(), 4);
            assert_eq!(captured[0][20], 0);
            assert_eq!(&captured[0][12..16], &[198, 18, 0, 254]);
            drop(captured);

            let red = client.redundancy_telemetry();
            assert_eq!(red.fec_frames_tx, 1);
            assert_eq!(red.dual_path_duplicates_tx, 1);
            assert_eq!(client.status().replay_drops, 0);

            let disc = client.disconnect().unwrap();
            assert_eq!(disc.state, RelayConnectionState::Disconnected);
        }
    }

    #[test]
    fn encrypted_relay_client_reports_error_on_mismatched_psk()
    {
        let mut srv = spawn_relay_server(RelayConfig
        {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            psk: "correct-server-psk-2026".to_string(),
            stealth_profile: StealthProfile::Standard,
            ..RelayConfig::default()
        })
        .unwrap();

        let mock_tun = Arc::new(CapturingMockSplitTunnel::new());
        let client = EncryptedRelayClient::new(mock_tun);

        let res = client.connect(RelayConnectRequest
        {
            endpoint: Some(srv.local_addr()),
            psk: "wrong-client-psk-2026".to_string(),
            stealth_profile: StealthProfile::Standard,
            use_local_test_relay: false,
        });
        assert!(res.is_err());
        assert_eq!(client.status().state, RelayConnectionState::Error);

        srv.shutdown();
    }
}
