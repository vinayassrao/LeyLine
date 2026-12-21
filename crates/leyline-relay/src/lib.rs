pub mod linux_fastpath;
pub mod session_nat;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub use leyline_protocol::SELF_TEST_VERIFY_IPV4 as SELF_TEST_PING_IPV4;
use leyline_protocol::{
    build_ipv4_icmp_echo_reply, build_ipv4_udp_packet, decode_client_hello, decode_transport_frame,
    derive_master_key, derive_session_keys, encode_server_hello, encode_transport_frame,
    fill_random, parse_ipv4_udp_packet, peek_outer_header, CausalFecDecoder, CausalFecEncoder,
    MasterKey, OuterPacketHeader, ReplayWindow, TransportFrame, DEFAULT_DEV_PSK,
    DEFAULT_RELAY_PORT,
};
use leyline_shared::StealthProfile;

use crate::linux_fastpath::{
    configure_relay_socket, recv_batch, send_batch, WireDatagram, MAX_UDP_WIRE_LEN,
};
pub use crate::session_nat::is_allowed_upstream_target;
use crate::session_nat::{
    ensure_bounded_flow, insert_bounded_session, measure_second_leg_target_rtt, next_tx_seq,
    prune_expired_sessions_and_flows, FlowKey, SessionEntry,
};

const IDLE_POLL_SLEEP: Duration = Duration::from_millis(1);
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_QUEUE_CAP: usize = 16;

#[derive(Clone)]
pub struct RelayConfig
{
    pub bind_addr: SocketAddr,
    pub psk: String,
    pub stealth_profile: StealthProfile,
    pub session_timeout: Duration,
    pub flow_timeout: Duration,
    pub enable_gso: bool,
    pub allow_loopback_targets_for_test: bool,
    pub simulated_client_delay_ms: u16,
    pub simulated_target_rtt_ms: u16,
}

impl fmt::Debug for RelayConfig
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("RelayConfig")
            .field("bind_addr", &self.bind_addr)
            .field("psk", &"<redacted>")
            .field("stealth_profile", &self.stealth_profile)
            .field("session_timeout", &self.session_timeout)
            .field("flow_timeout", &self.flow_timeout)
            .field("enable_gso", &self.enable_gso)
            .field(
                "allow_loopback_targets_for_test",
                &self.allow_loopback_targets_for_test,
            )
            .field("simulated_client_delay_ms", &self.simulated_client_delay_ms)
            .field("simulated_target_rtt_ms", &self.simulated_target_rtt_ms)
            .finish()
    }
}

impl Default for RelayConfig
{
    fn default() -> Self
    {
        Self
        {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_RELAY_PORT),
            psk: DEFAULT_DEV_PSK.to_string(),
            stealth_profile: StealthProfile::Standard,
            session_timeout: Duration::from_secs(120),
            flow_timeout: Duration::from_secs(60),
            enable_gso: true,
            allow_loopback_targets_for_test: false,
            simulated_client_delay_ms: 0,
            simulated_target_rtt_ms: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct RelayTelemetry
{
    pub handshakes_ok: AtomicU64,
    pub auth_failures: AtomicU64,
    pub replay_drops: AtomicU64,
    pub ssrf_drops: AtomicU64,
    pub fec_recoveries: AtomicU64,
    pub dedup_drops: AtomicU64,
    pub frames_in: AtomicU64,
    pub frames_out: AtomicU64,
    pub active_sessions: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayTelemetrySnapshot
{
    pub handshakes_ok: u64,
    pub auth_failures: u64,
    pub replay_drops: u64,
    pub ssrf_drops: u64,
    pub fec_recoveries: u64,
    pub dedup_drops: u64,
    pub frames_in: u64,
    pub frames_out: u64,
    pub active_sessions: u64,
}

impl RelayTelemetry
{
    pub fn snapshot(&self) -> RelayTelemetrySnapshot
    {
        RelayTelemetrySnapshot
        {
            handshakes_ok: self.handshakes_ok.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            replay_drops: self.replay_drops.load(Ordering::Relaxed),
            ssrf_drops: self.ssrf_drops.load(Ordering::Relaxed),
            fec_recoveries: self.fec_recoveries.load(Ordering::Relaxed),
            dedup_drops: self.dedup_drops.load(Ordering::Relaxed),
            frames_in: self.frames_in.load(Ordering::Relaxed),
            frames_out: self.frames_out.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
        }
    }
}

struct TargetProbeJob
{
    session_id: u32,
    probe_id: u32,
    target_ip: Ipv4Addr,
    target_port: u16,
}

struct TargetProbeDone
{
    session_id: u32,
    probe_id: u32,
    rtt_us: Option<u32>,
}

/// Handle to a running background `leyline-relay` server (used both by the standalone Linux VPS
/// binary and by Leyline's local self-test / multi-node mesh modes on Windows).
pub struct RunningRelayHandle
{
    local_addr: SocketAddr,
    gso_enabled: bool,
    telemetry: Arc<RelayTelemetry>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl RunningRelayHandle
{
    pub fn local_addr(&self) -> SocketAddr
    {
        self.local_addr
    }

    pub fn gso_enabled(&self) -> bool
    {
        self.gso_enabled
    }

    pub fn telemetry(&self) -> RelayTelemetrySnapshot
    {
        self.telemetry.snapshot()
    }

    pub fn shutdown(&mut self)
    {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningRelayHandle
{
    fn drop(&mut self)
    {
        self.shutdown();
    }
}

struct BoundRelaySocket
{
    socket: UdpSocket,
    local_addr: SocketAddr,
    master_key: MasterKey,
    gso_enabled: bool,
}

fn bind_configured_relay(config: &RelayConfig) -> Result<BoundRelaySocket, String>
{
    let master_key = derive_master_key(&config.psk).map_err(|e| e.to_string())?;
    let socket = UdpSocket::bind(config.bind_addr)
        .map_err(|e| format!("Failed to bind relay UDP socket on {}: {e}", config.bind_addr))?;
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("Failed to inspect relay local address: {e}"))?;
    let gso_enabled = configure_relay_socket(&socket, config.enable_gso)
        .map_err(|e| format!("Failed to configure relay socket options: {e}"))?;
    Ok(BoundRelaySocket
    {
        socket,
        local_addr,
        master_key,
        gso_enabled,
    })
}

fn spawn_target_probe_worker(
    allow_loopback_for_test: bool,
    simulated_target_rtt_ms: u16,
) -> (SyncSender<TargetProbeJob>, Receiver<TargetProbeDone>, JoinHandle<()>)
{
    let (job_tx, job_rx) = mpsc::sync_channel::<TargetProbeJob>(PROBE_QUEUE_CAP);
    let (done_tx, done_rx) = mpsc::sync_channel::<TargetProbeDone>(PROBE_QUEUE_CAP * 2);

    let handle = thread::spawn(move ||
    {
        while let Ok(job) = job_rx.recv()
        {
            let rtt_us = measure_second_leg_target_rtt(
                job.target_ip,
                job.target_port,
                allow_loopback_for_test,
                simulated_target_rtt_ms,
            );
            let _ = done_tx.try_send(TargetProbeDone
            {
                session_id: job.session_id,
                probe_id: job.probe_id,
                rtt_us,
            });
        }
    });

    (job_tx, done_rx, handle)
}

/// Spawns an authenticated ChaCha20-Poly1305 UDP relay server on `config.bind_addr`.
pub fn spawn_relay_server(config: RelayConfig) -> Result<RunningRelayHandle, String>
{
    let bound = bind_configured_relay(&config)?;
    let telemetry = Arc::new(RelayTelemetry::default());
    let stop_flag = Arc::new(AtomicBool::new(false));
    let worker_telemetry = Arc::clone(&telemetry);
    let worker_stop = Arc::clone(&stop_flag);

    let worker = thread::spawn(move ||
    {
        run_event_loop(
            bound.socket,
            bound.master_key,
            config,
            worker_telemetry,
            worker_stop,
        );
    });

    Ok(RunningRelayHandle
    {
        local_addr: bound.local_addr,
        gso_enabled: bound.gso_enabled,
        telemetry,
        stop_flag,
        worker: Some(worker),
    })
}

/// Runs the relay server in the foreground until Ctrl-C or `stop_flag` triggers.
pub fn run_relay_blocking(
    config: RelayConfig,
    stop_flag: Arc<AtomicBool>,
) -> Result<(), String>
{
    let bound = bind_configured_relay(&config)?;
    println!(
        "[leyline-relay] listening on {} (profile={}, linux_gso={})",
        bound.local_addr,
        config.stealth_profile.label(),
        bound.gso_enabled
    );

    let telemetry = Arc::new(RelayTelemetry::default());
    run_event_loop(bound.socket, bound.master_key, config, telemetry, stop_flag);
    Ok(())
}

fn queue_session_frame(
    frame: &TransportFrame,
    master_key: &MasterKey,
    profile: StealthProfile,
    session: &mut SessionEntry,
    tx_batch: &mut Vec<WireDatagram>,
)
{
    if let Some(seq) = next_tx_seq(&mut session.tx_seq)
    {
        if let Ok(wire) = encode_transport_frame(
            master_key,
            &session.keys.tx_key,
            &session.keys.quic_dcid,
            profile,
            session.session_id,
            seq,
            frame,
        )
        {
            tx_batch.push(WireDatagram
            {
                addr: session.client_addr,
                data: wire,
            });
        }
    }
}

fn queue_downstream_ipv4_for_client(
    ip_pkt: Vec<u8>,
    master_key: &MasterKey,
    profile: StealthProfile,
    session: &mut SessionEntry,
    tx_batch: &mut Vec<WireDatagram>,
)
{
    if !session.uses_sequenced_frames
    {
        queue_session_frame(
            &TransportFrame::DataIpv4(ip_pkt),
            master_key,
            profile,
            session,
            tx_batch,
        );
        return;
    }

    let Some(pkt_id) = next_tx_seq(&mut session.downstream_pkt_id) else
    {
        return;
    };

    let maybe_parity = if session.downstream_fec_enabled
    {
        session
            .fec_encoder
            .record_sent_and_maybe_encode(pkt_id, &ip_pkt)
    }
    else
    {
        None
    };

    queue_session_frame(
        &TransportFrame::SequencedIpv4
        {
            pkt_id,
            request_downstream_fec: false,
            packet: ip_pkt,
        },
        master_key,
        profile,
        session,
        tx_batch,
    );

    if let Some(parity) = maybe_parity
    {
        queue_session_frame(
            &TransportFrame::FecParity(parity),
            master_key,
            profile,
            session,
            tx_batch,
        );
    }
}

fn run_event_loop(
    socket: UdpSocket,
    master_key: MasterKey,
    config: RelayConfig,
    telemetry: Arc<RelayTelemetry>,
    stop_flag: Arc<AtomicBool>,
)
{
    let (probe_tx, probe_rx, probe_worker) = spawn_target_probe_worker(
        config.allow_loopback_targets_for_test,
        config.simulated_target_rtt_ms,
    );
    let mut sessions: HashMap<u32, SessionEntry> = HashMap::new();
    let mut rx_batch: Vec<WireDatagram> = Vec::with_capacity(32);
    let mut tx_batch: Vec<WireDatagram> = Vec::with_capacity(32);
    let mut upstream_buf = [0u8; MAX_UDP_WIRE_LEN];
    let mut last_housekeeping = Instant::now();

    while !stop_flag.load(Ordering::Relaxed)
    {
        let mut did_work = false;
        tx_batch.clear();

        if let Ok(count) = recv_batch(&socket, &mut rx_batch)
        {
            if count > 0
            {
                did_work = true;
                if config.simulated_client_delay_ms > 0
                {
                    thread::sleep(Duration::from_millis(u64::from(
                        config.simulated_client_delay_ms,
                    )));
                }
                let now = Instant::now();
                for dgram in &rx_batch
                {
                    handle_inbound_wire_datagram(
                        dgram,
                        &master_key,
                        &config,
                        &telemetry,
                        &probe_tx,
                        &mut sessions,
                        &mut tx_batch,
                        now,
                    );
                }
            }
        }

        while let Ok(done) = probe_rx.try_recv()
        {
            did_work = true;
            if let Some(session) = sessions.get_mut(&done.session_id)
            {
                let frame = TransportFrame::TargetProbeResponse
                {
                    probe_id: done.probe_id,
                    reachable: done.rtt_us.is_some(),
                    rtt_us: done.rtt_us.unwrap_or(0),
                };
                queue_session_frame(
                    &frame,
                    &master_key,
                    config.stealth_profile,
                    session,
                    &mut tx_batch,
                );
            }
        }

        let now = Instant::now();
        for session in sessions.values_mut()
        {
            let mut downstream_ip_packets: Vec<Vec<u8>> = Vec::new();
            for flow in session.flows.values_mut()
            {
                let expected_remote = SocketAddr::V4(SocketAddrV4::new(
                    flow.key.remote_ip,
                    flow.key.remote_port,
                ));

                loop
                {
                    match flow.socket.recv_from(&mut upstream_buf)
                    {
                        Ok((len, from_addr)) =>
                        {
                            did_work = true;
                            if from_addr != expected_remote
                            {
                                continue;
                            }
                            flow.last_active = now;
                            if let Ok(ip_pkt) = build_ipv4_udp_packet(
                                flow.key.remote_ip,
                                flow.key.client_ip,
                                flow.key.remote_port,
                                flow.key.client_port,
                                flow.dscp_ecn,
                                &upstream_buf[..len],
                            )
                            {
                                downstream_ip_packets.push(ip_pkt);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => break,
                        Err(_) => break,
                    }
                }
            }

            for ip_pkt in downstream_ip_packets
            {
                queue_downstream_ipv4_for_client(
                    ip_pkt,
                    &master_key,
                    config.stealth_profile,
                    session,
                    &mut tx_batch,
                );
            }
        }

        if !tx_batch.is_empty()
        {
            let sent = send_batch(&socket, &tx_batch);
            telemetry
                .frames_out
                .fetch_add(sent as u64, Ordering::Relaxed);
        }

        if now.duration_since(last_housekeeping) >= HOUSEKEEPING_INTERVAL
        {
            prune_expired_sessions_and_flows(
                &mut sessions,
                config.session_timeout,
                config.flow_timeout,
                now,
            );
            telemetry
                .active_sessions
                .store(sessions.len() as u64, Ordering::Relaxed);
            last_housekeeping = now;
        }

        if !did_work
        {
            thread::sleep(IDLE_POLL_SLEEP);
        }
    }

    drop(probe_tx);
    let _ = probe_worker.join();
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_wire_datagram(
    dgram: &WireDatagram,
    master_key: &MasterKey,
    config: &RelayConfig,
    telemetry: &RelayTelemetry,
    probe_tx: &SyncSender<TargetProbeJob>,
    sessions: &mut HashMap<u32, SessionEntry>,
    tx_batch: &mut Vec<WireDatagram>,
    now: Instant,
)
{
    let Ok(header) = peek_outer_header(&dgram.data, config.stealth_profile, master_key) else
    {
        telemetry.auth_failures.fetch_add(1, Ordering::Relaxed);
        return;
    };

    match header
    {
        OuterPacketHeader::ClientHello =>
        {
            let Ok((session_id, client_nonce)) =
                decode_client_hello(&dgram.data, master_key, config.stealth_profile)
            else
            {
                telemetry.auth_failures.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if session_id == 0
            {
                telemetry.auth_failures.fetch_add(1, Ordering::Relaxed);
                return;
            }

            if let Some(existing) = sessions.get_mut(&session_id)
            {
                if existing.client_nonce == client_nonce
                {
                    existing.client_addr = dgram.addr;
                    existing.last_seen = now;
                    if let Ok(reply) = encode_server_hello(
                        master_key,
                        config.stealth_profile,
                        session_id,
                        &existing.server_nonce,
                    )
                    {
                        tx_batch.push(WireDatagram
                        {
                            addr: dgram.addr,
                            data: reply,
                        });
                    }
                    return;
                }
            }

            let mut server_nonce = [0u8; 16];
            if fill_random(&mut server_nonce).is_err()
            {
                return;
            }
            let Ok(reply) = encode_server_hello(
                master_key,
                config.stealth_profile,
                session_id,
                &server_nonce,
            )
            else
            {
                return;
            };

            let keys =
                derive_session_keys(master_key, session_id, &client_nonce, &server_nonce, false);
            insert_bounded_session(
                sessions,
                SessionEntry
                {
                    session_id,
                    client_addr: dgram.addr,
                    client_nonce,
                    server_nonce,
                    keys,
                    replay: ReplayWindow::new(),
                    fec_decoder: CausalFecDecoder::new(),
                    fec_encoder: CausalFecEncoder::default(),
                    uses_sequenced_frames: false,
                    downstream_fec_enabled: false,
                    tx_seq: 1,
                    downstream_pkt_id: 1,
                    last_seen: now,
                    flows: HashMap::new(),
                },
            );
            telemetry.handshakes_ok.fetch_add(1, Ordering::Relaxed);
            telemetry
                .active_sessions
                .store(sessions.len() as u64, Ordering::Relaxed);
            tx_batch.push(WireDatagram
            {
                addr: dgram.addr,
                data: reply,
            });
        }
        OuterPacketHeader::Transport { session_id, .. } =>
        {
            let Some(session) = sessions.get_mut(&session_id) else
            {
                telemetry.auth_failures.fetch_add(1, Ordering::Relaxed);
                return;
            };

            let Ok((_, seq, frame)) = decode_transport_frame(
                &dgram.data,
                master_key,
                &session.keys.rx_key,
                config.stealth_profile,
            )
            else
            {
                telemetry.auth_failures.fetch_add(1, Ordering::Relaxed);
                return;
            };

            if !session.replay.check_and_accept(seq)
            {
                telemetry.replay_drops.fetch_add(1, Ordering::Relaxed);
                return;
            }

            telemetry.frames_in.fetch_add(1, Ordering::Relaxed);
            session.last_seen = now;

            match frame
            {
                TransportFrame::Keepalive
                | TransportFrame::ProbePong(_)
                | TransportFrame::TargetProbeResponse { .. } =>
                {
                    session.client_addr = dgram.addr;
                }
                TransportFrame::ProbePing(sent_ts_us) =>
                {
                    session.client_addr = dgram.addr;
                    queue_session_frame(
                        &TransportFrame::ProbePong(sent_ts_us),
                        master_key,
                        config.stealth_profile,
                        session,
                        tx_batch,
                    );
                }
                TransportFrame::DataIpv4(ip_pkt) =>
                {
                    session.client_addr = dgram.addr;
                    handle_decrypted_ipv4_packet(
                        &ip_pkt,
                        master_key,
                        config,
                        telemetry,
                        session,
                        tx_batch,
                        now,
                    );
                }
                TransportFrame::SequencedIpv4
                {
                    pkt_id,
                    request_downstream_fec,
                    packet,
                } =>
                {
                    session.uses_sequenced_frames = true;
                    session.downstream_fec_enabled = request_downstream_fec;
                    let outcome = session.fec_decoder.on_sequenced_packet(pkt_id, &packet);
                    if !outcome.accepted_primary
                    {
                        telemetry.dedup_drops.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    // Route downstream replies over whichever Dual-Path socket won the arrival race.
                    session.client_addr = dgram.addr;
                    handle_decrypted_ipv4_packet(
                        &packet,
                        master_key,
                        config,
                        telemetry,
                        session,
                        tx_batch,
                        now,
                    );
                    for (_rec_id, rec_pkt) in outcome.fec_recovered
                    {
                        telemetry.fec_recoveries.fetch_add(1, Ordering::Relaxed);
                        handle_decrypted_ipv4_packet(
                            &rec_pkt,
                            master_key,
                            config,
                            telemetry,
                            session,
                            tx_batch,
                            now,
                        );
                    }
                }
                TransportFrame::FecParity(parity) =>
                {
                    session.uses_sequenced_frames = true;
                    let recovered = session.fec_decoder.on_parity(parity);
                    for (_rec_id, rec_pkt) in recovered
                    {
                        telemetry.fec_recoveries.fetch_add(1, Ordering::Relaxed);
                        handle_decrypted_ipv4_packet(
                            &rec_pkt,
                            master_key,
                            config,
                            telemetry,
                            session,
                            tx_batch,
                            now,
                        );
                    }
                }
                TransportFrame::TargetProbeRequest
                {
                    probe_id,
                    target_ip,
                    target_port,
                } =>
                {
                    session.client_addr = dgram.addr;
                    if target_ip != SELF_TEST_PING_IPV4
                        && !is_allowed_upstream_target(
                            target_ip,
                            config.allow_loopback_targets_for_test,
                        )
                    {
                        telemetry.ssrf_drops.fetch_add(1, Ordering::Relaxed);
                        queue_session_frame(
                            &TransportFrame::TargetProbeResponse
                            {
                                probe_id,
                                reachable: false,
                                rtt_us: 0,
                            },
                            master_key,
                            config.stealth_profile,
                            session,
                            tx_batch,
                        );
                        return;
                    }
                    let _ = probe_tx.try_send(TargetProbeJob
                    {
                        session_id: session.session_id,
                        probe_id,
                        target_ip,
                        target_port,
                    });
                }
            }
        }
        OuterPacketHeader::ServerHello => {}
    }
}

fn handle_decrypted_ipv4_packet(
    ip_pkt: &[u8],
    master_key: &MasterKey,
    config: &RelayConfig,
    telemetry: &RelayTelemetry,
    session: &mut SessionEntry,
    tx_batch: &mut Vec<WireDatagram>,
    now: Instant,
)
{
    if ip_pkt.len() >= 20
    {
        let dst = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
        if dst == SELF_TEST_PING_IPV4
        {
            if let Some(icmp_reply) = build_ipv4_icmp_echo_reply(ip_pkt)
            {
                queue_downstream_ipv4_for_client(
                    icmp_reply,
                    master_key,
                    config.stealth_profile,
                    session,
                    tx_batch,
                );
            }
            return;
        }
    }

    let Some(parsed) = parse_ipv4_udp_packet(ip_pkt) else
    {
        return;
    };

    if !is_allowed_upstream_target(parsed.dst_ip, config.allow_loopback_targets_for_test)
    {
        telemetry.ssrf_drops.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let flow_key = FlowKey
    {
        client_ip: parsed.src_ip,
        client_port: parsed.src_port,
        remote_ip: parsed.dst_ip,
        remote_port: parsed.dst_port,
    };

    if !ensure_bounded_flow(&mut session.flows, flow_key, parsed.dscp_ecn, now)
    {
        return;
    }

    if let Some(flow) = session.flows.get_mut(&flow_key)
    {
        flow.dscp_ecn = parsed.dscp_ecn;
        flow.last_active = now;
        let target = SocketAddr::V4(SocketAddrV4::new(parsed.dst_ip, parsed.dst_port));
        let _ = flow.socket.send_to(&parsed.payload, target);
    }
}

#[cfg(test)]
mod tests
{
    use leyline_protocol::{decode_server_hello, encode_client_hello, internet_checksum};

    use super::*;

    fn build_ipv4_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, seq: u16) -> Vec<u8>
    {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]).to_be_bytes();
        pkt[10] = ip_csum[0];
        pkt[11] = ip_csum[1];

        pkt[20] = 8;
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&seq.to_be_bytes());
        let icmp_csum = internet_checksum(&pkt[20..]).to_be_bytes();
        pkt[22] = icmp_csum[0];
        pkt[23] = icmp_csum[1];
        pkt
    }

    #[test]
    fn ssrf_guard_blocks_private_loopback_metadata_and_allows_public_game_ips()
    {
        assert!(!is_allowed_upstream_target(Ipv4Addr::LOCALHOST, false));
        assert!(is_allowed_upstream_target(Ipv4Addr::LOCALHOST, true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(169, 254, 169, 254), true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(10, 0, 0, 1), true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(192, 168, 1, 1), true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(172, 20, 0, 5), true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(100, 64, 1, 1), true));
        assert!(!is_allowed_upstream_target(Ipv4Addr::new(224, 0, 0, 1), true));
        assert!(!is_allowed_upstream_target(SELF_TEST_PING_IPV4, true));

        assert!(is_allowed_upstream_target(Ipv4Addr::new(47, 253, 64, 230), false));
        assert!(is_allowed_upstream_target(Ipv4Addr::new(8, 8, 8, 8), false));
    }

    #[test]
    fn live_encrypted_relay_forwards_udp_echoes_icmp_and_rejects_replay()
    {
        let mock_game_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let game_srv_addr = mock_game_srv.local_addr().unwrap();
        let game_worker = thread::spawn(move ||
        {
            let mut buf = [0u8; 512];
            mock_game_srv
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            if let Ok((n, peer)) = mock_game_srv.recv_from(&mut buf)
            {
                let mut reply = b"KCP-ACK:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = mock_game_srv.send_to(&reply, peer);
            }
        });

        for profile in [StealthProfile::Standard, StealthProfile::QuicMasque443]
        {
            let psk = "unit-test-relay-secret-2026";
            let mut relay = spawn_relay_server(RelayConfig
            {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                psk: psk.to_string(),
                stealth_profile: profile,
                allow_loopback_targets_for_test: profile == StealthProfile::Standard,
                ..RelayConfig::default()
            })
            .unwrap();

            let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            client_sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            let master = derive_master_key(psk).unwrap();
            let session_id = 0x4242_0001u32;
            let client_nonce = [0xAAu8; 16];
            let ch = encode_client_hello(&master, profile, session_id, &client_nonce).unwrap();
            client_sock.send_to(&ch, relay.local_addr()).unwrap();

            let mut rx_buf = [0u8; 2048];
            let (sh_len, _) = client_sock.recv_from(&mut rx_buf).unwrap();
            let (sh_sid, server_nonce) =
                decode_server_hello(&rx_buf[..sh_len], &master, profile).unwrap();
            assert_eq!(sh_sid, session_id);

            let client_keys =
                derive_session_keys(&master, session_id, &client_nonce, &server_nonce, true);

            let ping_wire = encode_transport_frame(
                &master,
                &client_keys.tx_key,
                &client_keys.quic_dcid,
                profile,
                session_id,
                1,
                &TransportFrame::ProbePing(987_654),
            )
            .unwrap();
            client_sock.send_to(&ping_wire, relay.local_addr()).unwrap();
            let (pong_len, _) = client_sock.recv_from(&mut rx_buf).unwrap();
            let (_, _, pong_frame) =
                decode_transport_frame(&rx_buf[..pong_len], &master, &client_keys.rx_key, profile)
                    .unwrap();
            assert_eq!(pong_frame, TransportFrame::ProbePong(987_654));

            client_sock.send_to(&ping_wire, relay.local_addr()).unwrap();

            let icmp_req =
                build_ipv4_icmp_echo_request(Ipv4Addr::new(10, 66, 66, 2), SELF_TEST_PING_IPV4, 7);
            let icmp_wire = encode_transport_frame(
                &master,
                &client_keys.tx_key,
                &client_keys.quic_dcid,
                profile,
                session_id,
                2,
                &TransportFrame::DataIpv4(icmp_req),
            )
            .unwrap();
            client_sock.send_to(&icmp_wire, relay.local_addr()).unwrap();
            let (icmp_rep_len, _) = client_sock.recv_from(&mut rx_buf).unwrap();
            let (_, _, icmp_frame) = decode_transport_frame(
                &rx_buf[..icmp_rep_len],
                &master,
                &client_keys.rx_key,
                profile,
            )
            .unwrap();
            match icmp_frame
            {
                TransportFrame::DataIpv4(ip_reply) =>
                {
                    assert_eq!(ip_reply[20], 0);
                    assert_eq!(&ip_reply[12..16], &SELF_TEST_PING_IPV4.octets());
                }
                other => panic!("Expected DataIpv4 ICMP reply, got {other:?}"),
            }

            if profile == StealthProfile::Standard
            {
                let inner_udp = build_ipv4_udp_packet(
                    Ipv4Addr::new(10, 66, 66, 2),
                    Ipv4Addr::LOCALHOST,
                    55123,
                    game_srv_addr.port(),
                    46 << 2,
                    b"genshin-skill-cast",
                )
                .unwrap();
                let udp_wire = encode_transport_frame(
                    &master,
                    &client_keys.tx_key,
                    &client_keys.quic_dcid,
                    profile,
                    session_id,
                    3,
                    &TransportFrame::DataIpv4(inner_udp),
                )
                .unwrap();
                client_sock.send_to(&udp_wire, relay.local_addr()).unwrap();
                let (udp_rep_len, _) = client_sock.recv_from(&mut rx_buf).unwrap();
                let (_, _, udp_frame) = decode_transport_frame(
                    &rx_buf[..udp_rep_len],
                    &master,
                    &client_keys.rx_key,
                    profile,
                )
                .unwrap();
                match udp_frame
                {
                    TransportFrame::DataIpv4(ip_reply) =>
                    {
                        let parsed = parse_ipv4_udp_packet(&ip_reply).unwrap();
                        assert_eq!(parsed.src_ip, Ipv4Addr::LOCALHOST);
                        assert_eq!(parsed.src_port, game_srv_addr.port());
                        assert_eq!(parsed.dst_ip, Ipv4Addr::new(10, 66, 66, 2));
                        assert_eq!(parsed.dst_port, 55123);
                        assert_eq!(parsed.payload, b"KCP-ACK:genshin-skill-cast");
                    }
                    other => panic!("Expected DataIpv4 UDP reply, got {other:?}"),
                }
            }

            let stats = relay.telemetry();
            assert_eq!(stats.handshakes_ok, 1);
            assert_eq!(stats.replay_drops, 1);
            relay.shutdown();
        }

        let _ = game_worker.join();
    }

    #[test]
    fn relay_recovers_dropped_packet_via_causal_fec_deduplicates_dual_path_and_probes_second_leg()
    {
        let mock_game_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let game_srv_addr = mock_game_srv.local_addr().unwrap();
        mock_game_srv
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let game_worker = thread::spawn(move ||
        {
            let mut received = Vec::new();
            let mut buf = [0u8; 512];
            while received.len() < 3
            {
                if let Ok((n, _)) = mock_game_srv.recv_from(&mut buf)
                {
                    received.push(buf[..n].to_vec());
                }
                else
                {
                    break;
                }
            }
            received
        });

        let psk = "day7-fec-dedup-probe-secret";
        let mut relay = spawn_relay_server(RelayConfig
        {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            psk: psk.to_string(),
            stealth_profile: StealthProfile::QuicMasque443,
            allow_loopback_targets_for_test: true,
            simulated_target_rtt_ms: 19,
            ..RelayConfig::default()
        })
        .unwrap();

        let sock_path_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock_path_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_path_a
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let master = derive_master_key(psk).unwrap();
        let sid = 0xD700_0001u32;
        let c_nonce = [0x33u8; 16];
        let ch = encode_client_hello(&master, StealthProfile::QuicMasque443, sid, &c_nonce).unwrap();
        sock_path_a.send_to(&ch, relay.local_addr()).unwrap();

        let mut rx_buf = [0u8; 2048];
        let (sh_len, _) = sock_path_a.recv_from(&mut rx_buf).unwrap();
        let (_, s_nonce) =
            decode_server_hello(&rx_buf[..sh_len], &master, StealthProfile::QuicMasque443).unwrap();
        let c_keys = derive_session_keys(&master, sid, &c_nonce, &s_nonce, true);

        let mut enc = CausalFecEncoder::new(3, 3);
        let p1 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::LOCALHOST,
            50111,
            game_srv_addr.port(),
            46 << 2,
            b"frame-1",
        )
        .unwrap();
        let p2 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::LOCALHOST,
            50111,
            game_srv_addr.port(),
            46 << 2,
            b"frame-2-dropped-on-wifi",
        )
        .unwrap();
        let p3 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::LOCALHOST,
            50111,
            game_srv_addr.port(),
            46 << 2,
            b"frame-3",
        )
        .unwrap();

        assert!(enc.record_sent_and_maybe_encode(1, &p1).is_none());
        assert!(enc.record_sent_and_maybe_encode(2, &p2).is_none());
        let parity_123 = enc.record_sent_and_maybe_encode(3, &p3).unwrap();

        // Send pkt_id=1 on Path A AND duplicate pkt_id=1 on Path B (different Wire seq, same pkt_id=1)
        let w1_a = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            1,
            &TransportFrame::SequencedIpv4
            {
                pkt_id: 1,
                request_downstream_fec: true,
                packet: p1.clone(),
            },
        )
        .unwrap();
        let w1_b = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            2,
            &TransportFrame::SequencedIpv4
            {
                pkt_id: 1,
                request_downstream_fec: true,
                packet: p1,
            },
        )
        .unwrap();
        sock_path_a.send_to(&w1_a, relay.local_addr()).unwrap();
        sock_path_b.send_to(&w1_b, relay.local_addr()).unwrap();

        // Drop pkt_id=2 intentionally and send pkt_id=3 plus FecParity([1..=3]).
        let w3 = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            3,
            &TransportFrame::SequencedIpv4
            {
                pkt_id: 3,
                request_downstream_fec: true,
                packet: p3,
            },
        )
        .unwrap();
        let wp = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            4,
            &TransportFrame::FecParity(parity_123),
        )
        .unwrap();
        sock_path_a.send_to(&w3, relay.local_addr()).unwrap();
        sock_path_a.send_to(&wp, relay.local_addr()).unwrap();

        let game_payloads = game_worker.join().unwrap();
        assert_eq!(game_payloads.len(), 3);
        assert!(game_payloads.contains(&b"frame-1".to_vec()));
        assert!(game_payloads.contains(&b"frame-2-dropped-on-wifi".to_vec()));
        assert!(game_payloads.contains(&b"frame-3".to_vec()));

        // Test encrypted second-leg TargetProbeRequest -> TargetProbeResponse
        let probe_req = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            5,
            &TransportFrame::TargetProbeRequest
            {
                probe_id: 88,
                target_ip: SELF_TEST_PING_IPV4,
                target_port: 22101,
            },
        )
        .unwrap();
        sock_path_a.send_to(&probe_req, relay.local_addr()).unwrap();
        let (pr_len, _) = sock_path_a.recv_from(&mut rx_buf).unwrap();
        let (_, _, pr_frame) = decode_transport_frame(
            &rx_buf[..pr_len],
            &master,
            &c_keys.rx_key,
            StealthProfile::QuicMasque443,
        )
        .unwrap();
        assert_eq!(
            pr_frame,
            TransportFrame::TargetProbeResponse
            {
                probe_id: 88,
                reachable: true,
                rtt_us: 19_000,
            }
        );

        let stats = relay.telemetry();
        assert_eq!(stats.dedup_drops, 1);
        assert_eq!(stats.fec_recoveries, 1);
        relay.shutdown();
    }
}
