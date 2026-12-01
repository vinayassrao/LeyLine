pub mod diagnostics_coordinator;
pub mod diagnostics_tracker;
pub mod error;
pub mod icmp_prober;
pub mod process_radar;
pub mod region_classifier;
pub mod server_locator;
pub mod tcp_inspector;
pub mod traceroute;
pub mod traits;
pub mod udp_etw;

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
pub use error::EngineError;
pub use icmp_prober::WindowsIcmpProber;
pub use process_radar::{is_process_elevated, ProcessRadar};
pub use region_classifier::{
    AsyncIpApiEnricher, DefaultEndpointClassifier, GeoEnricher, OfflineNoopEnricher,
};
pub use server_locator::ServerLocator;
pub use tcp_inspector::WindowsTcpInspector;
pub use traceroute::{build_traceroute_report, IcmpRouteTracer};
pub use traits::{
    ClassifiedEndpoint, EndpointClassifier, LatencyProber, ProbeOutcome, ProbeStrategy,
    ProcessScanner, RawTcpSocket, RawUdpFlow, RouteTracer, TcpSocketInspector, UdpFlowTracker,
};
pub use udp_etw::{EtwUdpMonitor, UdpFlowAggregator, UdpPacketSample};
