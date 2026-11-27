pub mod error;
pub mod process_radar;
pub mod region_classifier;
pub mod server_locator;
pub mod tcp_inspector;
pub mod traits;
pub mod udp_etw;

pub(crate) fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub use error::EngineError;
pub use process_radar::{is_process_elevated, ProcessRadar};
pub use region_classifier::{
    AsyncIpApiEnricher, DefaultEndpointClassifier, GeoEnricher, OfflineNoopEnricher,
};
pub use server_locator::ServerLocator;
pub use tcp_inspector::WindowsTcpInspector;
pub use traits::{
    ClassifiedEndpoint, EndpointClassifier, ProcessScanner, RawTcpSocket, RawUdpFlow,
    TcpSocketInspector, UdpFlowTracker,
};
pub use udp_etw::{EtwUdpMonitor, UdpFlowAggregator, UdpPacketSample};
