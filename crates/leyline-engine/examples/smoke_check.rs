use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::Duration;

use leyline_engine::{
    DiagnosticsCoordinator, LatencyProber, ProbeStrategy, RelayConnectRequest, TcpSocketInspector,
    WindowsIcmpProber, WindowsTcpInspector,
};
use leyline_shared::StealthProfile;

fn main()
{
    let tcp = WindowsTcpInspector::new();
    match tcp.list_pid_sockets(std::process::id())
    {
        Ok(self_sockets) => println!(
            "[smoke] WindowsTcpInspector ok: {} external sockets on self PID",
            self_sockets.len()
        ),
        Err(err) => println!("[smoke] WindowsTcpInspector returned: {err}"),
    }

    let icmp = WindowsIcmpProber::new();
    let local_probe = icmp.probe(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        500,
        ProbeStrategy::Icmp
        {
            ttl: None,
            tcp_fallback_port: None,
        },
    );
    println!("[smoke] WindowsIcmpProber localhost: {local_probe:?}");

    let mut coord = DiagnosticsCoordinator::windows_default();
    coord.set_custom_target(Some((
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        "Localhost Self-Check".to_string(),
    )));
    sleep(Duration::from_millis(250));
    let snapshot = coord.tick();
    println!(
        "[smoke] is_elevated={} detected={} udp_mode={:?} rtt={:?}ms health={:?} ({})",
        snapshot.locator.radar.is_elevated,
        snapshot.locator.radar.detected,
        snapshot.locator.udp_capture.mode,
        snapshot.latency.current_rtt_ms,
        snapshot.latency.health,
        snapshot.latency.health_reason
    );
    println!(
        "[smoke] qos_supported={} qos_enabled={} dscp={} detail=\"{}\"",
        snapshot.qos.supported,
        snapshot.qos.enabled,
        snapshot.qos.dscp_value,
        snapshot.qos.detail
    );
    println!(
        "[smoke] wintun_available={} tunnel_active={} clat={} unicast_if={} egress=\"{}\"",
        snapshot.split_tunnel.driver_available,
        snapshot.split_tunnel.active,
        snapshot.split_tunnel.egress_guard.clat_detected,
        snapshot.split_tunnel.egress_guard.unicast_if_bound,
        snapshot.split_tunnel.egress_guard.detail
    );

    let relay_status = coord
        .connect_relay_tunnel(
            RelayConnectRequest
            {
                endpoint: None,
                psk: "leyline-smoke-psk-2026".to_string(),
                stealth_profile: StealthProfile::QuicMasque443,
                use_local_test_relay: true,
            },
            false,
            None,
        )
        .expect("local encrypted relay self-test should connect cleanly");
    println!(
        "[smoke] relay_state={:?} profile={:?} endpoint={:?} rtt={:?}ms detail=\"{}\"",
        relay_status.state,
        relay_status.stealth_profile,
        relay_status.endpoint,
        relay_status.relay_rtt_ms,
        relay_status.detail
    );
    let _ = coord.disconnect_relay_tunnel();

    let seeded = coord
        .seed_simulated_relay_mesh()
        .expect("should seed simulated 3-node mesh");
    sleep(Duration::from_millis(450));
    let opt_snap = coord.tick().optimizer;
    println!(
        "[smoke] optimizer_nodes={} primary={:?} backup={:?} action=\"{}\"",
        seeded.len(),
        opt_snap.primary_node_id,
        opt_snap.backup_node_id,
        opt_snap.recommended_action
    );
    coord.shutdown_all();
}
