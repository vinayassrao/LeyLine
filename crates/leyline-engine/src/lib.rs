pub mod diagnostics_coordinator;
pub mod diagnostics_tracker;
pub mod dns_bench;
pub mod egress_socket;
pub mod error;
pub mod icmp_prober;
pub mod ip_packet;
pub mod process_radar;
pub mod region_classifier;
pub mod relay_client;
pub mod route_manager;
pub mod route_optimizer;
pub mod server_locator;
pub mod split_tunnel;
pub mod state_journal;
pub mod tcp_inspector;
pub mod traceroute;
pub mod traits;
pub mod udp_etw;
pub mod windows_qos;
pub mod wintun_ffi;

pub(crate) fn current_unix_ms() -> u64
{
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[inline]
pub(crate) fn round1(value: f64) -> f64
{
    (value * 10.0).round() / 10.0
}

pub use diagnostics_coordinator::DiagnosticsCoordinator;
pub use diagnostics_tracker::{compute_jitter_ms, evaluate_server_health, PingHistoryTracker};
pub use dns_bench::{
    default_dispatch_target_for_region, flush_windows_dns_cache, validate_dns_domain,
    UdpDnsBenchmarker, DEFAULT_DISPATCH_DOMAIN, DEFAULT_DISPATCH_REGION_LABEL,
};
pub use egress_socket::{open_physical_bound_udp_socket, pin_udp_socket_to_interface};
pub use error::EngineError;
pub use icmp_prober::WindowsIcmpProber;
pub use ip_packet::{
    build_ipv4_icmp_echo_reply, internet_checksum, IcmpEchoLoopbackForwarder, NullInspectForwarder,
};
pub use process_radar::{is_process_elevated, ProcessRadar};
pub use region_classifier::{
    AsyncIpApiEnricher, DefaultEndpointClassifier, GeoEnricher, OfflineNoopEnricher,
};
pub use relay_client::EncryptedRelayClient;
pub use route_manager::{
    inspect_physical_egress, remove_host_split_route, validate_split_route_target,
    DEFAULT_TUNNEL_IPV4, DEFAULT_TUNNEL_METRIC, DEFAULT_TUNNEL_MTU, LOOPBACK_VERIFY_TARGET_IPV4,
};
pub use route_optimizer::{compute_route_score, MultiNodeRouteOptimizer};
pub use server_locator::ServerLocator;
pub use split_tunnel::WindowsSplitTunnelController;
pub use state_journal::{
    clear_state_journal, default_state_journal_path, read_state_journal,
    recover_stale_network_state, run_headless_cleanup, write_state_journal_atomic,
    PersistedRecoveryState,
};
pub use tcp_inspector::WindowsTcpInspector;
pub use traceroute::{build_traceroute_report, IcmpRouteTracer};
pub use traits::{
    ClassifiedEndpoint, DirectLinkBaseline, DispatchDnsBenchmarker, EndpointClassifier,
    LatencyProber, ProbeOutcome, ProbeStrategy, ProcessScanner, QosPolicyController, RawTcpSocket,
    RawUdpFlow, RedundancyTelemetry, RelayConnectRequest, RelayTunnelController,
    RouteOptimizerController, RouteTracer, SplitTunnelController, TcpSocketInspector,
    TunnelPacketForwarder, UdpFlowTracker,
};
pub use udp_etw::{EtwUdpMonitor, UdpFlowAggregator, UdpPacketSample};
pub use windows_qos::{
    dscp_class_label, validate_dscp_value, WindowsQosManager, DEFAULT_GAMING_DSCP,
};
pub use wintun_ffi::{locate_wintun_dll_path, LEYLINE_ADAPTER_NAME};
