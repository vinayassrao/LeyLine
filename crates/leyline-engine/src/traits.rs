use std::net::IpAddr;

use leyline_shared::{
    EndpointRole, GeoMetadata, RadarSnapshot, TransportProtocol, UdpCaptureStatus,
};

use crate::error::EngineError;

/// Raw TCP socket entry read from the operating system socket table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTcpSocket {
    pub pid: u32,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: String,
}

/// Aggregated UDP flow statistics observed for a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUdpFlow {
    pub pid: u32,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub last_seen_unix_ms: u64,
}

/// Output of classifying a remote endpoint's functional role and region metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedEndpoint {
    pub role: EndpointRole,
    pub geo: GeoMetadata,
}

/// Abstraction for discovering running Genshin Impact client processes (DIP/ISP).
pub trait ProcessScanner: Send {
    fn scan(&mut self) -> RadarSnapshot;
}

/// Abstraction for enumerating TCP sockets owned by a specific PID (DIP/ISP).
pub trait TcpSocketInspector: Send + Sync {
    fn list_pid_sockets(&self, pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>;
}

/// Abstraction for tracking active UDP flows per PID in real time (DIP/ISP).
pub trait UdpFlowTracker: Send + Sync {
    fn status(&self) -> UdpCaptureStatus;
    fn active_flows_for_pid(&self, pid: u32, now_unix_ms: u64) -> Vec<RawUdpFlow>;
}

/// Abstraction for classifying endpoint role and geographic/datacenter region (DIP/OCP).
pub trait EndpointClassifier: Send + Sync {
    fn classify(
        &self,
        remote_addr: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        packets_tx: u64,
        packets_rx: u64,
    ) -> ClassifiedEndpoint;
}
