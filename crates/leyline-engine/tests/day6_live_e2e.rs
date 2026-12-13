use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use leyline_engine::{
    DiagnosticsCoordinator, EncryptedRelayClient, EngineError, RelayConnectRequest,
    RelayTunnelController, SplitTunnelController,
};
use leyline_protocol::{
    build_ipv4_udp_packet, decode_server_hello, decode_transport_frame, derive_master_key,
    derive_session_keys, encode_client_hello, encode_transport_frame, parse_ipv4_udp_packet,
    TransportFrame,
};
use leyline_relay::{spawn_relay_server, RelayConfig};
use leyline_shared::{
    ActiveSplitRoute, EgressGuardStatus, RelayConnectionState, SplitTunnelMode, SplitTunnelStatus,
    StealthProfile,
};

struct RecordingTunSink
{
    inbound_packets: Mutex<Vec<Vec<u8>>>,
}

impl RecordingTunSink
{
    fn new() -> Self
    {
        Self
        {
            inbound_packets: Mutex::new(Vec::new()),
        }
    }
}

impl SplitTunnelController for RecordingTunSink
{
    fn status(&self, _candidate_game_ip: Option<IpAddr>) -> SplitTunnelStatus
    {
        SplitTunnelStatus
        {
            driver_available: true,
            is_elevated: false,
            active: false,
            mode: SplitTunnelMode::EncryptedRelay,
            adapter_name: "LeylineTun".to_string(),
            tunnel_ip: Some("10.66.66.2/24".to_string()),
            mtu: 1340,
            interface_metric: 5,
            active_routes: Vec::<ActiveSplitRoute>::new(),
            candidate_game_ip: None,
            egress_guard: EgressGuardStatus
            {
                physical_if_index: Some(1),
                physical_adapter_name: Some("Loopback".to_string()),
                clat_detected: false,
                unicast_if_bound: true,
                detail: "test".to_string(),
            },
            packets_rx: 0,
            packets_tx: 0,
            bytes_rx: 0,
            bytes_tx: 0,
            detail: "test".to_string(),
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
        self.inbound_packets.lock().unwrap().push(packet.to_vec());
        Ok(true)
    }
}

#[test]
fn live_e2e_coordinator_stealth_nat_roaming_ssrf_and_cli_binary()
{
    // Part A: DiagnosticsCoordinator live Local Self-Test Relay in both Standard and QuicMasque443
    let mut coord = DiagnosticsCoordinator::windows_default();
    for profile in [StealthProfile::Standard, StealthProfile::QuicMasque443]
    {
        let status = coord
            .connect_relay_tunnel(
                RelayConnectRequest
                {
                    endpoint: None,
                    psk: "live-e2e-verification-key-2026".to_string(),
                    stealth_profile: profile,
                    use_local_test_relay: true,
                },
                false,
                None,
            )
            .expect("coordinator local self-test relay should connect");
        assert_eq!(status.state, RelayConnectionState::Connected);
        let ping_msg = coord
            .ping_relay_tunnel()
            .expect("encrypted ProbePing -> ProbePong should succeed");
        println!("[e2e-coordinator] {ping_msg}");

        let snap = coord.tick();
        assert_eq!(snap.relay.state, RelayConnectionState::Connected);
        assert!(snap.relay.frames_tx >= 2);
        assert!(snap.relay.frames_rx >= 2);

        let disc = coord.disconnect_relay_tunnel().unwrap();
        assert_eq!(disc.state, RelayConnectionState::Disconnected);
    }

    // Part B: Full KCP/UDP mock gameplay flow through EncryptedRelayClient -> leyline-relay -> mock game server
    let mock_game_server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mock_game_addr = mock_game_server.local_addr().unwrap();
    mock_game_server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let game_thread = thread::spawn(move ||
    {
        let mut buf = [0u8; 512];
        for _ in 0..3
        {
            if let Ok((len, peer)) = mock_game_server.recv_from(&mut buf)
            {
                let mut resp = b"GENSHIN-KCP-WORLD-STATE:".to_vec();
                resp.extend_from_slice(&buf[..len]);
                let _ = mock_game_server.send_to(&resp, peer);
            }
        }
    });

    let psk = "kcp-gameplay-e2e-secret-2026";
    let mut relay = spawn_relay_server(RelayConfig
    {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        psk: psk.to_string(),
        stealth_profile: StealthProfile::QuicMasque443,
        allow_loopback_targets_for_test: true,
        ..RelayConfig::default()
    })
    .unwrap();

    let sink = Arc::new(RecordingTunSink::new());
    let client = EncryptedRelayClient::new(Arc::clone(&sink) as Arc<dyn SplitTunnelController>);
    let connected = client
        .connect(RelayConnectRequest
        {
            endpoint: Some(relay.local_addr()),
            psk: psk.to_string(),
            stealth_profile: StealthProfile::QuicMasque443,
            use_local_test_relay: false,
        })
        .unwrap();
    assert_eq!(connected.state, RelayConnectionState::Connected);

    let forwarder = client.forwarder();
    for tick in 0..3u8
    {
        let payload = format!("combat-frame-{tick}");
        let l3_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::LOCALHOST,
            54000,
            mock_game_addr.port(),
            46 << 2,
            payload.as_bytes(),
        )
        .unwrap();
        forwarder.handle_outbound_ip_packet(&l3_pkt);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while sink.inbound_packets.lock().unwrap().len() < 3 && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }

    let received = sink.inbound_packets.lock().unwrap().clone();
    assert_eq!(received.len(), 3);
    for (idx, raw_ip) in received.iter().enumerate()
    {
        let parsed = parse_ipv4_udp_packet(raw_ip).expect("valid synthesized IPv4+UDP packet");
        let expected = format!("GENSHIN-KCP-WORLD-STATE:combat-frame-{idx}");
        assert_eq!(parsed.payload, expected.as_bytes());
        assert_eq!(parsed.dst_ip, Ipv4Addr::new(10, 66, 66, 2));
        assert_eq!(parsed.dst_port, 54000);
    }
    println!(
        "[e2e-kcp-nat] Verified 3/3 encrypted L3->L4->L3 KCP UDP game frames via QuicMasque443"
    );

    // Part C: SSRF blocking & seamless client IP:port roaming (Wi-Fi -> Hotspot switch simulation)
    let master = derive_master_key(psk).unwrap();
    let roam_sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    roam_sock_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let sid = 0x7788_99AAu32;
    let c_nonce = [0x55u8; 16];
    let ch =
        encode_client_hello(&master, StealthProfile::QuicMasque443, sid, &c_nonce).unwrap();
    assert_eq!(ch[0] & 0xC0, 0x40); // RFC 9000 QUIC Short Header bits on wire
    roam_sock_a.send_to(&ch, relay.local_addr()).unwrap();

    let mut wire_buf = [0u8; 2048];
    let (sh_len, _) = roam_sock_a.recv_from(&mut wire_buf).unwrap();
    let (_, s_nonce) =
        decode_server_hello(&wire_buf[..sh_len], &master, StealthProfile::QuicMasque443).unwrap();
    let c_keys = derive_session_keys(&master, sid, &c_nonce, &s_nonce, true);

    // Send SSRF attempts to AWS/cloud metadata 169.254.169.254 and private router 192.168.1.1
    for (seq, forbidden_ip) in [
        (1u64, Ipv4Addr::new(169, 254, 169, 254)),
        (2u64, Ipv4Addr::new(192, 168, 1, 1)),
    ]
    {
        let bad_l3 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 66, 66, 2),
            forbidden_ip,
            50001,
            80,
            0,
            b"ssrf-probe",
        )
        .unwrap();
        let bad_wire = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            sid,
            seq,
            &TransportFrame::DataIpv4(bad_l3),
        )
        .unwrap();
        roam_sock_a.send_to(&bad_wire, relay.local_addr()).unwrap();
    }

    // Roam to a brand-new client UDP socket (different ephemeral port) without re-handshaking
    let roam_sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    roam_sock_b
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let roam_ping = encode_transport_frame(
        &master,
        &c_keys.tx_key,
        &c_keys.quic_dcid,
        StealthProfile::QuicMasque443,
        sid,
        3,
        &TransportFrame::ProbePing(42_000),
    )
    .unwrap();
    roam_sock_b.send_to(&roam_ping, relay.local_addr()).unwrap();
    let (roam_len, _) = roam_sock_b
        .recv_from(&mut wire_buf)
        .expect("relay should seamlessly roam reply to new client socket");
    let (_, _, roam_frame) = decode_transport_frame(
        &wire_buf[..roam_len],
        &master,
        &c_keys.rx_key,
        StealthProfile::QuicMasque443,
    )
    .unwrap();
    assert_eq!(roam_frame, TransportFrame::ProbePong(42_000));

    let stats = relay.telemetry();
    assert_eq!(stats.ssrf_drops, 2);
    println!(
        "[e2e-security] Verified QUIC header disguise (0x{:02x}), seamless UDP port roaming, and {} SSRF blocks",
        ch[0], stats.ssrf_drops
    );

    client.disconnect().unwrap();
    relay.shutdown();
    let _ = game_thread.join();

    // Part D: Spawn the real standalone leyline-relay binary subprocess and connect over UDP
    let bin_name = if cfg!(windows)
    {
        "leyline-relay.exe"
    }
    else
    {
        "leyline-relay"
    };
    let manifest_target = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join(bin_name);
    let relay_exe = if manifest_target.is_file()
    {
        Some(manifest_target)
    }
    else
    {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().and_then(|d| d.parent()).map(|d| d.join(bin_name)))
            .filter(|p| p.is_file())
    };

    if let Some(bin_path) = relay_exe
    {
        let probe_port_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let free_addr: SocketAddr = probe_port_sock.local_addr().unwrap();
        drop(probe_port_sock);

        let mut child = Command::new(&bin_path)
            .args([
                "--bind",
                &free_addr.to_string(),
                "--psk",
                "subprocess-cli-secret-2026",
                "--stealth",
                "quic",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("should spawn standalone leyline-relay binary");

        thread::sleep(Duration::from_millis(150));

        let sub_sink = Arc::new(RecordingTunSink::new());
        let sub_client = EncryptedRelayClient::new(sub_sink);
        let sub_status = sub_client
            .connect(RelayConnectRequest
            {
                endpoint: Some(free_addr),
                psk: "subprocess-cli-secret-2026".to_string(),
                stealth_profile: StealthProfile::QuicMasque443,
                use_local_test_relay: false,
            })
            .expect("should connect to standalone leyline-relay.exe process");
        assert_eq!(sub_status.state, RelayConnectionState::Connected);
        let sub_rtt = sub_client.probe_rtt().unwrap();
        println!(
            "[e2e-subprocess] Connected to standalone {:?} on {} (RTT {:.1} ms)",
            bin_path.file_name().unwrap(),
            free_addr,
            sub_rtt
        );
        let _ = sub_client.disconnect();
        let _ = child.kill();
        let _ = child.wait();
    }
}
