use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use leyline_engine::{
    DiagnosticsCoordinator, LatencyProber, MultiNodeRouteOptimizer, ProbeOutcome, ProbeStrategy,
    ServerLocator,
};
use leyline_shared::{
    ActiveRedundancyState, ActiveSplitRoute, CaptureModeStatus, DnsBenchmarkReport,
    EgressGuardStatus, ProbeMethod, QosPolicyStatus, RadarSnapshot, RedundancyMode,
    RelayConnectionState, SplitTunnelMode, SplitTunnelStatus, TracerouteReport, UdpCaptureStatus,
};

struct NoopScanner;
impl leyline_engine::ProcessScanner for NoopScanner
{
    fn scan(&mut self) -> RadarSnapshot
    {
        RadarSnapshot
        {
            detected: false,
            launcher_running: false,
            primary: None,
            processes: Vec::new(),
            scanned_at_unix_ms: 0,
            engine_version: "0.1.0".to_string(),
            is_elevated: false,
        }
    }
}

struct NoopTcp;
impl leyline_engine::TcpSocketInspector for NoopTcp
{
    fn list_pid_sockets(
        &self,
        _pid: u32,
    ) -> Result<Vec<leyline_engine::RawTcpSocket>, leyline_engine::EngineError>
    {
        Ok(Vec::new())
    }
}

struct NoopUdp;
impl leyline_engine::UdpFlowTracker for NoopUdp
{
    fn status(&self) -> UdpCaptureStatus
    {
        UdpCaptureStatus
        {
            mode: CaptureModeStatus::Unavailable,
            detail: "test".to_string(),
        }
    }

    fn active_flows_for_pid(&self, _pid: u32, _now: u64) -> Vec<leyline_engine::RawUdpFlow>
    {
        Vec::new()
    }
}

struct HighJitterDirectProber;
impl LatencyProber for HighJitterDirectProber
{
    fn probe(
        &self,
        target: IpAddr,
        _timeout_ms: u32,
        _strategy: ProbeStrategy,
    ) -> ProbeOutcome
    {
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let idx = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rtt_ms = if idx.is_multiple_of(2)
        {
            210.0
        }
        else
        {
            255.0
        };
        ProbeOutcome::Reached
        {
            responder: target,
            rtt_ms,
            method: ProbeMethod::Icmp,
        }
    }
}

struct StubTracer;
impl leyline_engine::RouteTracer for StubTracer
{
    fn trace_route(&self, target: IpAddr, _max_hops: u8) -> TracerouteReport
    {
        TracerouteReport
        {
            target_ip: target.to_string(),
            completed_at_unix_ms: 0,
            reached_destination: true,
            total_hops: 1,
            bottleneck_summary: "stub".to_string(),
            hops: Vec::new(),
        }
    }
}

struct StubQos;
impl leyline_engine::QosPolicyController for StubQos
{
    fn inspect_status(&self) -> QosPolicyStatus
    {
        QosPolicyStatus
        {
            supported: true,
            is_elevated: false,
            enabled: false,
            dscp_value: 0,
            active_policies: Vec::new(),
            detail: "stub".to_string(),
            last_checked_unix_ms: 0,
        }
    }

    fn apply_policy(&self, _dscp: u8) -> Result<QosPolicyStatus, leyline_engine::EngineError>
    {
        Ok(self.inspect_status())
    }

    fn remove_policy(&self) -> Result<QosPolicyStatus, leyline_engine::EngineError>
    {
        Ok(self.inspect_status())
    }
}

struct StubDns;
impl leyline_engine::DispatchDnsBenchmarker for StubDns
{
    fn benchmark(&self, domain: &str, region_label: &str) -> DnsBenchmarkReport
    {
        DnsBenchmarkReport
        {
            domain: domain.to_string(),
            region_label: region_label.to_string(),
            completed_at_unix_ms: 0,
            fastest_resolver: None,
            summary: "stub".to_string(),
            results: Vec::new(),
        }
    }
}

struct StubSplitTunnel;
impl leyline_engine::SplitTunnelController for StubSplitTunnel
{
    fn status(&self, _candidate: Option<IpAddr>) -> SplitTunnelStatus
    {
        SplitTunnelStatus
        {
            driver_available: true,
            is_elevated: false,
            active: false,
            mode: SplitTunnelMode::VerifyLoopback,
            adapter_name: "LeylineTun".to_string(),
            tunnel_ip: None,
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
                detail: "stub".to_string(),
            },
            packets_rx: 0,
            packets_tx: 0,
            bytes_rx: 0,
            bytes_tx: 0,
            detail: "stub".to_string(),
            updated_at_unix_ms: 0,
        }
    }

    fn start_tunnel(
        &self,
        _target: IpAddr,
        _mode: SplitTunnelMode,
    ) -> Result<SplitTunnelStatus, leyline_engine::EngineError>
    {
        Ok(self.status(None))
    }

    fn stop_tunnel(&self) -> Result<SplitTunnelStatus, leyline_engine::EngineError>
    {
        Ok(self.status(None))
    }
}

#[test]
fn day7_live_multi_node_optimizer_adaptive_redundancy_and_best_node_connect()
{
    let locator = ServerLocator::new(
        Box::new(NoopScanner),
        Box::new(NoopTcp),
        Box::new(NoopUdp),
        Box::new(leyline_engine::DefaultEndpointClassifier::offline()),
    );
    let split: Arc<dyn leyline_engine::SplitTunnelController> = Arc::new(StubSplitTunnel);
    let relay: Arc<dyn leyline_engine::RelayTunnelController> =
        Arc::new(leyline_engine::EncryptedRelayClient::new(Arc::clone(&split)));

    let mut coord = DiagnosticsCoordinator::new(
        locator,
        Arc::new(HighJitterDirectProber),
        Arc::new(StubTracer),
        Arc::new(StubQos),
        Arc::new(StubDns),
        split,
        relay,
        Arc::new(MultiNodeRouteOptimizer::new()),
    );

    coord.set_custom_target(Some((
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 254)),
        Some(22101),
        "Simulated High-Ping Direct ISP Path".to_string(),
    )));

    // First tick: 1 sample -> 0 jitter, 0% loss -> Adaptive stays in CleanSinglePath (0% overhead)
    let first = coord.tick();
    assert_eq!(
        first.optimizer.active_redundancy,
        ActiveRedundancyState::CleanSinglePath
    );

    // Seed 3-node live local ChaCha20-Poly1305 mesh & wait for Paris-flow two-leg benchmark
    let seeded = coord.seed_simulated_relay_mesh().unwrap();
    assert_eq!(seeded.len(), 3);

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut latest = coord.tick();
    while (latest.optimizer.probing || latest.optimizer.primary_node_id.is_none())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(60));
        latest = coord.tick();
    }

    assert_eq!(latest.optimizer.nodes.len(), 3);
    assert!(latest.optimizer.nodes[0].label.contains("Singapore"));
    assert_eq!(latest.optimizer.nodes[0].role, "Primary");
    assert_eq!(latest.optimizer.nodes[1].role, "Backup (Warm Standby)");
    assert!(latest.optimizer.estimated_improvement_ms.unwrap() > 140.0);

    // Second+ ticks produced 45ms jitter (> 12ms threshold), so Adaptive escalated automatically
    assert_eq!(
        latest.optimizer.active_redundancy,
        ActiveRedundancyState::DualPathActive
    );

    // Connect automatically to the winning Primary relay node
    let msg = coord.connect_best_relay_node(false, None).unwrap();
    println!("[day7-e2e] {msg}");
    println!(
        "[day7-e2e] Verdict: {}",
        latest.optimizer.recommended_action
    );
    let connected_snap = coord.tick();
    assert_eq!(connected_snap.relay.state, RelayConnectionState::Connected);

    // Switch redundancy policy explicitly to CausalFec and Off
    coord.set_redundancy_mode(RedundancyMode::CausalFec);
    assert_eq!(
        coord.tick().optimizer.active_redundancy,
        ActiveRedundancyState::CausalFecActive
    );

    coord.set_redundancy_mode(RedundancyMode::Off);
    assert_eq!(
        coord.tick().optimizer.active_redundancy,
        ActiveRedundancyState::CleanSinglePath
    );

    coord.shutdown_all();
}
