use std::collections::HashSet;

use leyline_shared::{DiscoveredEndpoint, EndpointRole, ServerLocatorSnapshot, TransportProtocol};

use crate::current_unix_ms;

use crate::process_radar::ProcessRadar;
use crate::region_classifier::DefaultEndpointClassifier;
use crate::tcp_inspector::WindowsTcpInspector;
use crate::traits::{EndpointClassifier, ProcessScanner, TcpSocketInspector, UdpFlowTracker};
use crate::udp_etw::EtwUdpMonitor;

/// Dependency-inverted orchestrator combining process detection, TCP tables, ETW UDP flows,
/// and region classification into a unified `ServerLocatorSnapshot`.
pub struct ServerLocator
{
    radar: Box<dyn ProcessScanner>,
    tcp_inspector: Box<dyn TcpSocketInspector>,
    udp_tracker: Box<dyn UdpFlowTracker>,
    classifier: Box<dyn EndpointClassifier>,
}

impl ServerLocator
{
    /// Constructs a `ServerLocator` with explicit injected dependencies (DIP).
    pub fn new(
        radar: Box<dyn ProcessScanner>,
        tcp_inspector: Box<dyn TcpSocketInspector>,
        udp_tracker: Box<dyn UdpFlowTracker>,
        classifier: Box<dyn EndpointClassifier>,
    ) -> Self
    {
        Self
        {
            radar,
            tcp_inspector,
            udp_tracker,
            classifier,
        }
    }

    /// Creates the default production `ServerLocator` wired to Windows native providers.
    pub fn windows_default() -> Self
    {
        Self::new(
            Box::new(ProcessRadar::new()),
            Box::new(WindowsTcpInspector::new()),
            Box::new(EtwUdpMonitor::start()),
            Box::new(DefaultEndpointClassifier::default()),
        )
    }

    /// Scans Genshin's process state and resolves its active UDP/TCP server endpoints.
    pub fn locate(&mut self) -> ServerLocatorSnapshot
    {
        let now_ms = current_unix_ms();
        self.locate_at(now_ms)
    }

    /// Deterministic variant taking an explicit timestamp (simplifies unit testing).
    pub fn locate_at(&mut self, now_unix_ms: u64) -> ServerLocatorSnapshot
    {
        let radar = self.radar.scan();
        let udp_capture = self.udp_tracker.status();

        let Some(ref primary_proc) = radar.primary else
        {
            return ServerLocatorSnapshot
            {
                radar,
                active_game_server: None,
                udp_flows: Vec::new(),
                tcp_connections: Vec::new(),
                udp_capture,
                resolved_at_unix_ms: now_unix_ms,
            };
        };

        let pid = primary_proc.pid;

        let udp_flows: Vec<DiscoveredEndpoint> = self
            .udp_tracker
            .active_flows_for_pid(pid, now_unix_ms)
            .into_iter()
            .map(|flow|
            {
                let classified = self.classifier.classify(
                    flow.remote_addr,
                    flow.remote_port,
                    TransportProtocol::Udp,
                    flow.packets_tx,
                    flow.packets_rx,
                );
                DiscoveredEndpoint
                {
                    protocol: TransportProtocol::Udp,
                    role: classified.role,
                    local_addr: flow.local_addr.to_string(),
                    local_port: flow.local_port,
                    remote_addr: flow.remote_addr.to_string(),
                    remote_port: flow.remote_port,
                    state: "ACTIVE".to_string(),
                    packets_tx: flow.packets_tx,
                    packets_rx: flow.packets_rx,
                    bytes_tx: flow.bytes_tx,
                    bytes_rx: flow.bytes_rx,
                    last_seen_unix_ms: flow.last_seen_unix_ms,
                    geo: classified.geo,
                }
            })
            .collect();

        let raw_tcp = self.tcp_inspector.list_pid_sockets(pid).unwrap_or_default();
        let mut seen_tcp = HashSet::new();
        let mut tcp_connections: Vec<DiscoveredEndpoint> = raw_tcp
            .into_iter()
            .filter(|sock| seen_tcp.insert((sock.remote_addr, sock.remote_port, sock.local_port)))
            .map(|sock|
            {
                let classified = self.classifier.classify(
                    sock.remote_addr,
                    sock.remote_port,
                    TransportProtocol::Tcp,
                    0,
                    0,
                );
                DiscoveredEndpoint
                {
                    protocol: TransportProtocol::Tcp,
                    role: classified.role,
                    local_addr: sock.local_addr.to_string(),
                    local_port: sock.local_port,
                    remote_addr: sock.remote_addr.to_string(),
                    remote_port: sock.remote_port,
                    state: sock.state,
                    packets_tx: 0,
                    packets_rx: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                    last_seen_unix_ms: now_unix_ms,
                    geo: classified.geo,
                }
            })
            .collect();

        tcp_connections.sort_by(|a, b|
        {
            let a_est = a.state == "ESTABLISHED";
            let b_est = b.state == "ESTABLISHED";
            b_est
                .cmp(&a_est)
                .then_with(|| a.remote_addr.cmp(&b.remote_addr))
                .then_with(|| a.remote_port.cmp(&b.remote_port))
        });

        let active_game_server = udp_flows
            .iter()
            .find(|flow| flow.role == EndpointRole::GameplayKcp)
            .cloned()
            .or_else(|| udp_flows.first().cloned());

        ServerLocatorSnapshot
        {
            radar,
            active_game_server,
            udp_flows,
            tcp_connections,
            udp_capture,
            resolved_at_unix_ms: now_unix_ms,
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::net::{IpAddr, Ipv4Addr};

    use leyline_shared::{
        CaptureModeStatus, GameEdition, GameProcessInfo, GenshinRegion, RadarSnapshot,
        UdpCaptureStatus,
    };

    use super::*;
    use crate::error::EngineError;
    use crate::region_classifier::DefaultEndpointClassifier;
    use crate::traits::{RawTcpSocket, RawUdpFlow};

    struct MockRadar(Option<GameProcessInfo>);
    impl ProcessScanner for MockRadar
    {
        fn scan(&mut self) -> RadarSnapshot
        {
            RadarSnapshot
            {
                detected: self.0.is_some(),
                launcher_running: false,
                primary: self.0.clone(),
                processes: self.0.clone().into_iter().collect(),
                scanned_at_unix_ms: 1_700_000_000_000,
                engine_version: "0.1.0".to_string(),
                is_elevated: true,
            }
        }
    }

    struct MockTcp(Vec<RawTcpSocket>);
    impl TcpSocketInspector for MockTcp
    {
        fn list_pid_sockets(&self, pid: u32) -> Result<Vec<RawTcpSocket>, EngineError>
        {
            Ok(self.0.iter().filter(|s| s.pid == pid).cloned().collect())
        }
    }

    struct MockUdp
    {
        status: UdpCaptureStatus,
        flows: Vec<RawUdpFlow>,
    }
    impl UdpFlowTracker for MockUdp
    {
        fn status(&self) -> UdpCaptureStatus
        {
            self.status.clone()
        }
        fn active_flows_for_pid(&self, pid: u32, _now_unix_ms: u64) -> Vec<RawUdpFlow>
        {
            self.flows
                .iter()
                .filter(|f| f.pid == pid)
                .cloned()
                .collect()
        }
    }

    #[test]
    fn returns_empty_endpoints_when_genshin_not_running()
    {
        let mut locator = ServerLocator::new(
            Box::new(MockRadar(None)),
            Box::new(MockTcp(vec![])),
            Box::new(MockUdp
            {
                status: UdpCaptureStatus
                {
                    mode: CaptureModeStatus::Active,
                    detail: "ok".to_string(),
                },
                flows: vec![],
            }),
            Box::new(DefaultEndpointClassifier::offline()),
        );

        let snap = locator.locate_at(1_700_000_000_000);
        assert!(!snap.radar.detected);
        assert!(snap.active_game_server.is_none());
        assert!(snap.udp_flows.is_empty());
        assert!(snap.tcp_connections.is_empty());
    }

    #[test]
    fn selects_kcp_udp_server_as_active_game_server_and_sorts_established_tcp()
    {
        let proc_info = GameProcessInfo
        {
            pid: 9001,
            process_name: "GenshinImpact.exe".to_string(),
            edition: GameEdition::Global,
            exe_path: Some("C:\\Genshin\\GenshinImpact.exe".to_string()),
            uptime_seconds: 120,
            memory_mb: 3200.0,
        };

        let mut locator = ServerLocator::new(
            Box::new(MockRadar(Some(proc_info))),
            Box::new(MockTcp(vec![
                RawTcpSocket
                {
                    pid: 9001,
                    local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    local_port: 50001,
                    remote_addr: IpAddr::V4(Ipv4Addr::new(47, 74, 10, 5)),
                    remote_port: 443,
                    state: "TIME_WAIT".to_string(),
                },
                RawTcpSocket
                {
                    pid: 9001,
                    local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    local_port: 50002,
                    remote_addr: IpAddr::V4(Ipv4Addr::new(47, 91, 20, 8)),
                    remote_port: 443,
                    state: "ESTABLISHED".to_string(),
                },
            ])),
            Box::new(MockUdp
            {
                status: UdpCaptureStatus
                {
                    mode: CaptureModeStatus::Active,
                    detail: "active".to_string(),
                },
                flows: vec![RawUdpFlow
                {
                    pid: 9001,
                    local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    local_port: 54000,
                    remote_addr: IpAddr::V4(Ipv4Addr::new(47, 91, 100, 42)),
                    remote_port: 22101,
                    packets_tx: 45,
                    packets_rx: 48,
                    bytes_tx: 4500,
                    bytes_rx: 9600,
                    last_seen_unix_ms: 1_700_000_000_000,
                }],
            }),
            Box::new(DefaultEndpointClassifier::offline()),
        );

        let snap = locator.locate_at(1_700_000_000_500);
        let active = snap.active_game_server.expect("active game server");
        assert_eq!(active.remote_addr, "47.91.100.42");
        assert_eq!(active.remote_port, 22101);
        assert_eq!(active.role, EndpointRole::GameplayKcp);
        assert_eq!(active.geo.region, GenshinRegion::Asia);
        assert_eq!(snap.tcp_connections.len(), 2);
        assert_eq!(snap.tcp_connections[0].state, "ESTABLISHED");
    }
}
