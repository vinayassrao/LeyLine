use serde::{Deserialize, Serialize};

/// Supported Genshin Impact client editions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GameEdition
{
    Global,
    China,
}

impl GameEdition
{
    pub fn label(self) -> &'static str
    {
        match self
        {
            Self::Global => "Global (GenshinImpact.exe)",
            Self::China => "CN (YuanShen.exe)",
        }
    }
}

/// Snapshot metadata for a detected Genshin Impact process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GameProcessInfo
{
    pub pid: u32,
    pub process_name: String,
    pub edition: GameEdition,
    pub exe_path: Option<String>,
    pub uptime_seconds: u64,
    pub memory_mb: f64,
}

/// Process radar snapshot pushed to the UI and system tray.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RadarSnapshot
{
    pub detected: bool,
    pub launcher_running: bool,
    pub primary: Option<GameProcessInfo>,
    pub processes: Vec<GameProcessInfo>,
    pub scanned_at_unix_ms: u64,
    pub engine_version: String,
    pub is_elevated: bool,
}

/// Network transport protocol for a discovered socket or flow.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol
{
    Udp,
    Tcp,
}

/// Known Genshin Impact regional server clusters.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GenshinRegion
{
    Asia,
    America,
    Europe,
    TwHkMo,
    China,
    Unknown,
}

impl GenshinRegion
{
    pub fn short_label(self) -> &'static str
    {
        match self
        {
            Self::Asia => "Asia",
            Self::America => "America",
            Self::Europe => "Europe",
            Self::TwHkMo => "TW/HK/MO",
            Self::China => "CN",
            Self::Unknown => "Unknown",
        }
    }
}

/// Functional role inferred for a remote endpoint contacted by Genshin Impact.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRole
{
    GameplayKcp,
    DispatchOrGate,
    CdnOrAssets,
    Telemetry,
    Unknown,
}

/// Availability status of real-time Windows ETW UDP flow capture.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaptureModeStatus
{
    Active,
    ElevationRequired,
    Unavailable,
}

/// Detailed status for the ETW UDP capture subsystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UdpCaptureStatus
{
    pub mode: CaptureModeStatus,
    pub detail: String,
}

/// Geographic, cloud datacenter, and ASN metadata for a remote server IP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GeoMetadata
{
    pub region: GenshinRegion,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub datacenter: Option<String>,
    pub asn: Option<String>,
    pub isp: Option<String>,
    pub source: String,
}

/// Enriched UDP flow or TCP socket owned by the active Genshin Impact process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredEndpoint
{
    pub protocol: TransportProtocol,
    pub role: EndpointRole,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub last_seen_unix_ms: u64,
    pub geo: GeoMetadata,
}

/// Complete Day 2 snapshot combining process radar with active server discovery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServerLocatorSnapshot
{
    pub radar: RadarSnapshot,
    pub active_game_server: Option<DiscoveredEndpoint>,
    pub udp_flows: Vec<DiscoveredEndpoint>,
    pub tcp_connections: Vec<DiscoveredEndpoint>,
    pub udp_capture: UdpCaptureStatus,
    pub resolved_at_unix_ms: u64,
}

/// Overall server connection health evaluated from RTT, jitter, and packet loss.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerHealthStatus
{
    Green,
    Yellow,
    Red,
    Unknown,
}

impl ServerHealthStatus
{
    pub fn label(self) -> &'static str
    {
        match self
        {
            Self::Green => "Healthy",
            Self::Yellow => "Degraded",
            Self::Red => "Critical",
            Self::Unknown => "Idle",
        }
    }
}

/// Transport mechanism used for a latency measurement probe.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMethod
{
    Icmp,
    TcpConnect,
    None,
}

/// Single RTT sample in the rolling ping history window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PingSample
{
    pub timestamp_unix_ms: u64,
    pub rtt_ms: Option<f64>,
    pub method: ProbeMethod,
}

/// Aggregated latency, jitter, packet loss, and health status for the active target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LatencyMetricsSnapshot
{
    pub target_ip: Option<String>,
    pub target_label: Option<String>,
    pub is_custom_target: bool,
    pub current_rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub min_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub samples_sent: usize,
    pub health: ServerHealthStatus,
    pub health_reason: String,
    pub recent_samples: Vec<PingSample>,
}

/// Single router hop observed during an MTR-style hop-by-hop traceroute.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TracerouteHop
{
    pub hop_number: u8,
    pub hop_ip: Option<String>,
    pub avg_rtt_ms: Option<f64>,
    pub min_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub loss_pct: f64,
    pub delta_ms: Option<f64>,
    pub is_destination: bool,
    pub is_bottleneck: bool,
}

/// Complete hop-by-hop route report for a target server IP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TracerouteReport
{
    pub target_ip: String,
    pub completed_at_unix_ms: u64,
    pub reached_destination: bool,
    pub total_hops: usize,
    pub bottleneck_summary: String,
    pub hops: Vec<TracerouteHop>,
}

/// Combined Day 5 snapshot pushed to the desktop UI and system tray.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsSnapshot
{
    pub locator: ServerLocatorSnapshot,
    pub latency: LatencyMetricsSnapshot,
    pub traceroute: Option<TracerouteReport>,
    pub traceroute_running: bool,
    pub qos: QosPolicyStatus,
    pub dns_benchmark: Option<DnsBenchmarkReport>,
    pub dns_benchmark_running: bool,
    pub split_tunnel: SplitTunnelStatus,
}

/// Operating mode for Leyline's Wintun Layer-3 split-tunnel adapter.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SplitTunnelMode
{
    /// Routes a safe test `/32` IP (`198.18.0.254`) into Wintun and echoes ICMP in userspace.
    VerifyLoopback,
    /// Routes a user-selected `/32` destination IP into Wintun (ready for Day 6 relay transport).
    CustomRoute,
}

/// Single `/32` (or `/128`) host route injected into the Windows IP forwarding table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActiveSplitRoute
{
    pub destination_ip: String,
    pub prefix_len: u8,
    pub interface_luid: u64,
    pub interface_index: u32,
    pub metric: u32,
}

/// Physical NIC binding and Windows `464XLAT (CLAT)` detection status preventing routing loops.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EgressGuardStatus
{
    pub physical_if_index: Option<u32>,
    pub physical_adapter_name: Option<String>,
    pub clat_detected: bool,
    pub unicast_if_bound: bool,
    pub detail: String,
}

/// Live state and packet telemetry for the Day 5 Wintun Layer-3 split-tunnel engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SplitTunnelStatus
{
    pub driver_available: bool,
    pub is_elevated: bool,
    pub active: bool,
    pub mode: SplitTunnelMode,
    pub adapter_name: String,
    pub tunnel_ip: Option<String>,
    pub mtu: u32,
    pub interface_metric: u32,
    pub active_routes: Vec<ActiveSplitRoute>,
    pub candidate_game_ip: Option<String>,
    pub egress_guard: EgressGuardStatus,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub detail: String,
    pub updated_at_unix_ms: u64,
}

/// Status of Leyline's Windows OS-layer QoS / DSCP packet priority policies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QosPolicyStatus
{
    pub supported: bool,
    pub is_elevated: bool,
    pub enabled: bool,
    pub dscp_value: u8,
    pub active_policies: Vec<String>,
    pub detail: String,
    pub last_checked_unix_ms: u64,
}

/// Latency and resolution result for one DNS resolver probing a HoYoverse dispatch host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsResolverResult
{
    pub resolver_name: String,
    pub resolver_ip: String,
    pub is_system_default: bool,
    pub avg_rtt_ms: Option<f64>,
    pub min_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub success_count: usize,
    pub query_count: usize,
    pub resolved_ips: Vec<String>,
    pub is_fastest: bool,
    pub status: String,
}

/// Completed benchmark comparing DNS resolvers against a HoYoverse dispatch domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DnsBenchmarkReport
{
    pub domain: String,
    pub region_label: String,
    pub completed_at_unix_ms: u64,
    pub fastest_resolver: Option<String>,
    pub summary: String,
    pub results: Vec<DnsResolverResult>,
}
