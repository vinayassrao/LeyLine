use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use leyline_shared::{
    DnsBenchmarkReport, EndpointRole, GeoMetadata, ProbeMethod, QosPolicyStatus, RadarSnapshot,
    RelayTunnelStatus, SplitTunnelMode, SplitTunnelStatus, StealthProfile, TracerouteReport,
    TransportProtocol, UdpCaptureStatus,
};

use crate::error::EngineError;

/// Raw TCP socket entry read from the operating system socket table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTcpSocket
{
    pub pid: u32,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: String,
}

/// Aggregated UDP flow statistics observed for a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUdpFlow
{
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
pub struct ClassifiedEndpoint
{
    pub role: EndpointRole,
    pub geo: GeoMetadata,
}

/// Abstraction for discovering running Genshin Impact client processes (DIP/ISP).
pub trait ProcessScanner: Send
{
    fn scan(&mut self) -> RadarSnapshot;
}

/// Abstraction for enumerating TCP sockets owned by a specific PID (DIP/ISP).
pub trait TcpSocketInspector: Send + Sync
{
    fn list_pid_sockets(&self, pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>;
}

/// Abstraction for tracking active UDP flows per PID in real time (DIP/ISP).
pub trait UdpFlowTracker: Send + Sync
{
    fn status(&self) -> UdpCaptureStatus;
    fn active_flows_for_pid(&self, pid: u32, now_unix_ms: u64) -> Vec<RawUdpFlow>;
}

/// Abstraction for classifying endpoint role and geographic/datacenter region (DIP/OCP).
pub trait EndpointClassifier: Send + Sync
{
    fn classify(
        &self,
        remote_addr: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        packets_tx: u64,
        packets_rx: u64,
    ) -> ClassifiedEndpoint;
}

/// Result of a single ICMP or TCP connect latency probe.
#[derive(Debug, Clone, PartialEq)]
pub enum ProbeOutcome
{
    Reached
    {
        responder: IpAddr,
        rtt_ms: f64,
        method: ProbeMethod,
    },
    HopExpired
    {
        responder: IpAddr,
        rtt_ms: f64,
    },
    TimedOut,
}

/// Strategy for executing a single latency probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStrategy
{
    /// Send ICMP Echo (with optional TCP port fallback if ICMP times out).
    Icmp
    {
        ttl: Option<u8>,
        tcp_fallback_port: Option<u16>,
    },
    /// Probe TCP handshake directly without waiting for ICMP timeout.
    TcpOnly { port: u16 },
}

/// Abstraction for measuring round-trip latency and TTL-limited hops (DIP/ISP).
pub trait LatencyProber: Send + Sync
{
    fn probe(&self, target: IpAddr, timeout_ms: u32, strategy: ProbeStrategy) -> ProbeOutcome;
}

/// Abstraction for executing a hop-by-hop route trace (DIP/ISP).
pub trait RouteTracer: Send + Sync
{
    fn trace_route(&self, target: IpAddr, max_hops: u8) -> TracerouteReport;
}

/// Abstraction for managing OS-layer QoS / DSCP priority policies (DIP/ISP).
pub trait QosPolicyController: Send + Sync
{
    fn inspect_status(&self) -> QosPolicyStatus;
    fn apply_policy(&self, dscp_value: u8) -> Result<QosPolicyStatus, EngineError>;
    fn remove_policy(&self) -> Result<QosPolicyStatus, EngineError>;
}

/// Abstraction for benchmarking DNS resolvers against HoYoverse dispatch hosts (DIP/ISP).
pub trait DispatchDnsBenchmarker: Send + Sync
{
    fn benchmark(&self, domain: &str, region_label: &str) -> DnsBenchmarkReport;
}

/// Pluggable Layer-3 packet processor for packets captured from Wintun (OCP/DIP seam for Day 6 relay).
pub trait TunnelPacketForwarder: Send + Sync
{
    /// Processes an outbound IPv4/IPv6 packet read from Wintun and optionally returns an inbound reply packet.
    fn handle_outbound_ip_packet(&self, packet: &[u8]) -> Option<Vec<u8>>;
}

/// Abstraction for managing the Wintun Layer-3 virtual adapter and `/32` host split-tunnel routes (DIP/ISP).
pub trait SplitTunnelController: Send + Sync
{
    fn status(&self, candidate_game_ip: Option<IpAddr>) -> SplitTunnelStatus;
    fn start_tunnel(
        &self,
        target_ip: IpAddr,
        mode: SplitTunnelMode,
    ) -> Result<SplitTunnelStatus, EngineError>;
    fn stop_tunnel(&self) -> Result<SplitTunnelStatus, EngineError>;

    /// Injects a decrypted inbound Layer-3 IPv4 packet from the relay into the active Wintun ring.
    fn inject_inbound_ip_packet(&self, _packet: &[u8]) -> Result<bool, EngineError>
    {
        Ok(false)
    }
}

/// Connection parameters for establishing a Day 6 ChaCha20-Poly1305 UDP relay session.
#[derive(Clone)]
pub struct RelayConnectRequest
{
    pub endpoint: Option<SocketAddr>,
    pub psk: String,
    pub stealth_profile: StealthProfile,
    pub use_local_test_relay: bool,
}

impl fmt::Debug for RelayConnectRequest
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("RelayConnectRequest")
            .field("endpoint", &self.endpoint)
            .field("psk", &"<redacted>")
            .field("stealth_profile", &self.stealth_profile)
            .field("use_local_test_relay", &self.use_local_test_relay)
            .finish()
    }
}

/// Abstraction for managing the encrypted ChaCha20-Poly1305 UDP relay client (DIP/ISP).
pub trait RelayTunnelController: Send + Sync
{
    fn status(&self) -> RelayTunnelStatus;
    fn connect(&self, request: RelayConnectRequest) -> Result<RelayTunnelStatus, EngineError>;
    fn disconnect(&self) -> Result<RelayTunnelStatus, EngineError>;
    fn probe_rtt(&self) -> Result<f64, EngineError>;
    fn forwarder(&self) -> Arc<dyn TunnelPacketForwarder>;
}
