use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use leyline_shared::{
    DiagnosticsSnapshot, DiscoveredEndpoint, ProbeMethod, ServerLocatorSnapshot, TracerouteReport,
    TransportProtocol,
};

use crate::current_unix_ms;
use crate::diagnostics_tracker::{make_sample, PingHistoryTracker, ProbeTarget};
use crate::icmp_prober::WindowsIcmpProber;
use crate::server_locator::ServerLocator;
use crate::traceroute::IcmpRouteTracer;
use crate::traits::{LatencyProber, ProbeOutcome, ProbeStrategy, RouteTracer};

const PING_TIMEOUT_MS: u32 = 1500;
const DEFAULT_TRACE_MAX_HOPS: u8 = 24;
const DIRECT_TIMEOUT_FALLBACK_THRESHOLD: usize = 3;

#[derive(Debug, Default)]
struct TraceWorkerState
{
    reports: HashMap<IpAddr, TracerouteReport>,
    running_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
enum FallbackProbe
{
    /// Companion TCP socket (e.g. Gate/Game TCP port 8999) in the same region/cluster.
    CompanionTcp
    {
        game_ip: IpAddr,
        tcp_ip: IpAddr,
        tcp_port: u16,
        label: String,
    },
    /// TTL-limited ICMP probe toward `game_ip` so the last responsive router replies with TimeExceeded.
    TracerouteTtlHop
    {
        game_ip: IpAddr,
        ttl: u8,
        hop_ip: IpAddr,
    },
}

impl FallbackProbe
{
    fn matches_game_ip(&self, ip: IpAddr) -> bool
    {
        match self
        {
            Self::CompanionTcp { game_ip, .. } | Self::TracerouteTtlHop { game_ip, .. } =>
            {
                *game_ip == ip
            }
        }
    }
}

/// Dependency-inverted Day 3 coordinator combining server discovery, 1Hz latency probing,
/// Green/Yellow/Red health evaluation, and cached/on-demand hop-by-hop traceroutes.
pub struct DiagnosticsCoordinator
{
    locator: ServerLocator,
    prober: Arc<dyn LatencyProber>,
    tracer: Arc<dyn RouteTracer>,
    tracker: PingHistoryTracker,
    custom_target: Option<ProbeTarget>,
    trace_state: Arc<Mutex<TraceWorkerState>>,
    last_auto_traced_ip: Option<IpAddr>,
    edge_fallback: Option<FallbackProbe>,
    consecutive_direct_timeouts: usize,
}

impl DiagnosticsCoordinator
{
    pub fn new(
        locator: ServerLocator,
        prober: Arc<dyn LatencyProber>,
        tracer: Arc<dyn RouteTracer>,
    ) -> Self
    {
        Self
        {
            locator,
            prober,
            tracer,
            tracker: PingHistoryTracker::new(),
            custom_target: None,
            trace_state: Arc::new(Mutex::new(TraceWorkerState::default())),
            last_auto_traced_ip: None,
            edge_fallback: None,
            consecutive_direct_timeouts: 0,
        }
    }

    pub fn windows_default() -> Self
    {
        let prober: Arc<dyn LatencyProber> = Arc::new(WindowsIcmpProber::new());
        let tracer: Arc<dyn RouteTracer> = Arc::new(IcmpRouteTracer::new(Arc::clone(&prober)));
        Self::new(ServerLocator::windows_default(), prober, tracer)
    }

    /// Sets or clears a user-specified target IP (for testing without Genshin running).
    pub fn set_custom_target(&mut self, target: Option<(IpAddr, Option<u16>, String)>)
    {
        self.custom_target = target.map(|(ip, port, label)| ProbeTarget
        {
            ip,
            strategy: ProbeStrategy::Icmp
            {
                ttl: None,
                tcp_fallback_port: port,
            },
            label,
            is_custom: true,
        });
        self.tracker.sync_target(self.custom_target.clone());
    }

    /// Triggers an asynchronous traceroute against `explicit_ip` or the active monitored target.
    pub fn trigger_traceroute(&self, explicit_ip: Option<IpAddr>) -> Result<(), String>
    {
        let target_ip = explicit_ip
            .or(self.last_auto_traced_ip)
            .or_else(|| self.tracker.current_target().map(|t| t.ip))
            .ok_or_else(|| "No active Genshin server or custom target IP to trace".to_string())?;

        self.spawn_traceroute_if_idle(target_ip);
        Ok(())
    }

    /// Runs one tick of process/server discovery + latency probing and returns `DiagnosticsSnapshot`.
    pub fn tick(&mut self) -> DiagnosticsSnapshot
    {
        let locator_snapshot = self.locator.locate();
        let primary_target = self.select_probe_target(&locator_snapshot);
        let probe_target = self.resolve_effective_target(primary_target.clone());
        self.tracker.sync_target(probe_target.clone());

        if let Some(ref target_info) = probe_target
        {
            let outcome = self
                .prober
                .probe(target_info.ip, PING_TIMEOUT_MS, target_info.strategy);
            let now_ms = current_unix_ms();
            let sample = match outcome
            {
                ProbeOutcome::Reached { rtt_ms, method, .. } =>
                {
                    self.consecutive_direct_timeouts = 0;
                    make_sample(now_ms, Some(rtt_ms), method)
                }
                ProbeOutcome::HopExpired { rtt_ms, .. } =>
                {
                    self.consecutive_direct_timeouts = 0;
                    make_sample(now_ms, Some(rtt_ms), ProbeMethod::Icmp)
                }
                ProbeOutcome::TimedOut =>
                {
                    self.consecutive_direct_timeouts =
                        self.consecutive_direct_timeouts.saturating_add(1);
                    make_sample(now_ms, None, ProbeMethod::Icmp)
                }
            };
            self.tracker.record_sample(sample);

            if let Some(ref primary) = primary_target
            {
                if !primary.is_custom && self.last_auto_traced_ip != Some(primary.ip)
                {
                    self.last_auto_traced_ip = Some(primary.ip);
                    self.consecutive_direct_timeouts = 0;
                    self.edge_fallback = None;
                    self.spawn_traceroute_if_idle(primary.ip);
                }

                self.maybe_activate_fallback(primary.ip, &locator_snapshot);
            }
        }
        else
        {
            self.last_auto_traced_ip = None;
            self.edge_fallback = None;
            self.consecutive_direct_timeouts = 0;
        }

        let latency = self.tracker.snapshot();
        let (traceroute, traceroute_running) =
            self.read_trace_for_target(primary_target.as_ref().or(probe_target.as_ref()));

        DiagnosticsSnapshot
        {
            locator: locator_snapshot,
            latency,
            traceroute,
            traceroute_running,
        }
    }

    fn resolve_effective_target(&self, primary: Option<ProbeTarget>) -> Option<ProbeTarget>
    {
        let primary = primary?;
        if !primary.is_custom
        {
            if let Some(ref fallback) = self.edge_fallback
            {
                if fallback.matches_game_ip(primary.ip)
                {
                    return match fallback
                    {
                        FallbackProbe::CompanionTcp
                        {
                            tcp_ip,
                            tcp_port,
                            label,
                            ..
                        } => Some(ProbeTarget
                        {
                            ip: *tcp_ip,
                            strategy: ProbeStrategy::TcpOnly { port: *tcp_port },
                            label: label.clone(),
                            is_custom: false,
                        }),
                        FallbackProbe::TracerouteTtlHop
                        {
                            game_ip,
                            ttl,
                            hop_ip,
                        } => Some(ProbeTarget
                        {
                            ip: *game_ip,
                            strategy: ProbeStrategy::Icmp
                            {
                                ttl: Some(*ttl),
                                tcp_fallback_port: None,
                            },
                            label: format!("Edge Hop #{ttl} ({hop_ip}) for {game_ip}"),
                            is_custom: false,
                        }),
                    };
                }
            }
        }
        Some(primary)
    }

    fn maybe_activate_fallback(&mut self, primary_ip: IpAddr, locator: &ServerLocatorSnapshot)
    {
        if self.consecutive_direct_timeouts < DIRECT_TIMEOUT_FALLBACK_THRESHOLD
        {
            return;
        }
        if self
            .edge_fallback
            .as_ref()
            .is_some_and(|fb| fb.matches_game_ip(primary_ip))
        {
            return;
        }

        // Priority 1: Companion ESTABLISHED IPv4 TCP socket in the same Genshin cluster (e.g., port 8999).
        if let Some(companion) = self.find_responsive_companion_tcp(primary_ip, locator)
        {
            self.edge_fallback = Some(companion);
            self.consecutive_direct_timeouts = 0;
            return;
        }

        // Priority 2: Closest responsive traceroute hop via TTL expiry toward `primary_ip`.
        let Ok(guard) = self.trace_state.lock() else
        {
            return;
        };
        let Some(report) = guard.reports.get(&primary_ip) else
        {
            return;
        };
        let candidate = report.hops.iter().rev().find_map(|hop|
        {
            if hop.hop_number <= 1
            {
                return None;
            }
            let hop_ip: IpAddr = hop.hop_ip.as_deref()?.parse().ok()?;
            Some((hop.hop_number, hop_ip))
        });

        if let Some((ttl, hop_ip)) = candidate
        {
            self.edge_fallback = Some(FallbackProbe::TracerouteTtlHop
            {
                game_ip: primary_ip,
                ttl,
                hop_ip,
            });
            self.consecutive_direct_timeouts = 0;
        }
    }

    fn find_responsive_companion_tcp(
        &self,
        primary_ip: IpAddr,
        locator: &ServerLocatorSnapshot,
    ) -> Option<FallbackProbe>
    {
        let mut candidates: Vec<(&DiscoveredEndpoint, IpAddr)> = locator
            .tcp_connections
            .iter()
            .filter(|c| c.state == "ESTABLISHED")
            .filter_map(|c|
            {
                let ip: IpAddr = c.remote_addr.parse().ok()?;
                if ip == primary_ip || !ip.is_ipv4()
                {
                    return None;
                }
                Some((c, ip))
            })
            .collect();

        // Prefer endpoints sharing the same Genshin server region or /16 cloud prefix.
        let primary_region = locator.active_game_server.as_ref().map(|s| s.geo.region);
        candidates.sort_by_key(|(ep, ip)|
        {
            let same_slash16 = match (primary_ip, *ip)
            {
                (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[0..2] == b.octets()[0..2],
                _ => false,
            };
            let same_region = primary_region == Some(ep.geo.region);
            (!same_slash16, !same_region, ep.remote_port == 443)
        });

        for (ep, tcp_ip) in candidates
        {
            let outcome = self.prober.probe(
                tcp_ip,
                PING_TIMEOUT_MS,
                ProbeStrategy::TcpOnly
                {
                    port: ep.remote_port,
                },
            );
            if matches!(outcome, ProbeOutcome::Reached { .. })
            {
                let city = ep
                    .geo
                    .city
                    .as_deref()
                    .unwrap_or_else(|| ep.geo.region.short_label());
                return Some(FallbackProbe::CompanionTcp
                {
                    game_ip: primary_ip,
                    tcp_ip,
                    tcp_port: ep.remote_port,
                    label: format!("Companion TCP {tcp_ip}:{} · {city}", ep.remote_port),
                });
            }
        }
        None
    }

    fn select_probe_target(&self, locator: &ServerLocatorSnapshot) -> Option<ProbeTarget>
    {
        if let Some(ref custom) = self.custom_target
        {
            return Some(custom.clone());
        }

        if let Some(ref game_server) = locator.active_game_server
        {
            return endpoint_to_probe_target(game_server, "Genshin Gameplay (UDP/KCP)");
        }

        if let Some(established_tcp) = locator
            .tcp_connections
            .iter()
            .find(|c| c.state == "ESTABLISHED")
            .or_else(|| locator.tcp_connections.first())
        {
            return endpoint_to_probe_target(established_tcp, "Genshin Dispatch / Gate (TCP)");
        }

        None
    }

    fn spawn_traceroute_if_idle(&self, target_ip: IpAddr)
    {
        let Ok(mut state) = self.trace_state.lock() else
        {
            return;
        };
        if state.running_ip.is_some()
        {
            return;
        }
        state.running_ip = Some(target_ip);
        drop(state);

        let tracer = Arc::clone(&self.tracer);
        let trace_state = Arc::clone(&self.trace_state);
        std::thread::spawn(move ||
        {
            let report = tracer.trace_route(target_ip, DEFAULT_TRACE_MAX_HOPS);
            if let Ok(mut guard) = trace_state.lock()
            {
                guard.reports.insert(target_ip, report);
                guard.running_ip = None;
            }
        });
    }

    fn read_trace_for_target(
        &self,
        target: Option<&ProbeTarget>,
    ) -> (Option<TracerouteReport>, bool)
    {
        let Ok(guard) = self.trace_state.lock() else
        {
            return (None, false);
        };
        let running = guard.running_ip.is_some();
        let report = target.and_then(|t| guard.reports.get(&t.ip).cloned());
        (report, running)
    }
}

fn endpoint_to_probe_target(endpoint: &DiscoveredEndpoint, prefix: &str) -> Option<ProbeTarget>
{
    let ip: IpAddr = endpoint.remote_addr.parse().ok()?;
    let strategy = match endpoint.protocol
    {
        TransportProtocol::Tcp => ProbeStrategy::TcpOnly
        {
            port: endpoint.remote_port,
        },
        TransportProtocol::Udp => ProbeStrategy::Icmp
        {
            ttl: None,
            tcp_fallback_port: Some(443),
        },
    };
    let city = endpoint
        .geo
        .city
        .as_deref()
        .unwrap_or_else(|| endpoint.geo.region.short_label());
    Some(ProbeTarget
    {
        ip,
        strategy,
        label: format!("{prefix} · {city}"),
        is_custom: false,
    })
}

#[cfg(test)]
mod tests
{
    use std::net::Ipv4Addr;

    use leyline_shared::{
        CaptureModeStatus, GameEdition, GameProcessInfo, RadarSnapshot, ServerHealthStatus,
        UdpCaptureStatus,
    };

    use super::*;
    use crate::error::EngineError;
    use crate::region_classifier::DefaultEndpointClassifier;
    use crate::traits::{
        ProcessScanner, RawTcpSocket, RawUdpFlow, TcpSocketInspector, UdpFlowTracker,
    };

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

    struct MockUdp(Vec<RawUdpFlow>);
    impl UdpFlowTracker for MockUdp
    {
        fn status(&self) -> UdpCaptureStatus
        {
            UdpCaptureStatus
            {
                mode: CaptureModeStatus::Active,
                detail: "mock".to_string(),
            }
        }
        fn active_flows_for_pid(&self, pid: u32, _now: u64) -> Vec<RawUdpFlow>
        {
            self.0.iter().filter(|f| f.pid == pid).cloned().collect()
        }
    }

    struct FixedProber(f64);
    impl LatencyProber for FixedProber
    {
        fn probe(
            &self,
            target: IpAddr,
            _timeout_ms: u32,
            _strategy: ProbeStrategy,
        ) -> ProbeOutcome
        {
            ProbeOutcome::Reached
            {
                responder: target,
                rtt_ms: self.0,
                method: ProbeMethod::Icmp,
            }
        }
    }

    struct FixedTracer;
    impl RouteTracer for FixedTracer
    {
        fn trace_route(&self, target: IpAddr, _max_hops: u8) -> TracerouteReport
        {
            TracerouteReport
            {
                target_ip: target.to_string(),
                completed_at_unix_ms: 1_700_000_000_000,
                reached_destination: true,
                total_hops: 1,
                bottleneck_summary: "Clean route".to_string(),
                hops: vec![],
            }
        }
    }

    struct TtlHopProber
    {
        blocked_ip: IpAddr,
        hop_ip: IpAddr,
        expected_ttl: u8,
        hop_rtt_ms: f64,
    }
    impl LatencyProber for TtlHopProber
    {
        fn probe(&self, target: IpAddr, _timeout_ms: u32, strategy: ProbeStrategy) -> ProbeOutcome
        {
            if target == self.blocked_ip
            {
                if let ProbeStrategy::Icmp { ttl: Some(ttl), .. } = strategy
                {
                    if ttl == self.expected_ttl
                    {
                        return ProbeOutcome::HopExpired
                        {
                            responder: self.hop_ip,
                            rtt_ms: self.hop_rtt_ms,
                        };
                    }
                }
            }
            ProbeOutcome::TimedOut
        }
    }

    struct CompanionTcpProber
    {
        tcp_ip: IpAddr,
        tcp_port: u16,
        rtt_ms: f64,
    }
    impl LatencyProber for CompanionTcpProber
    {
        fn probe(&self, target: IpAddr, _timeout_ms: u32, strategy: ProbeStrategy) -> ProbeOutcome
        {
            if target == self.tcp_ip
                && strategy
                    == (ProbeStrategy::TcpOnly
                    {
                        port: self.tcp_port,
                    })
            {
                return ProbeOutcome::Reached
                {
                    responder: target,
                    rtt_ms: self.rtt_ms,
                    method: ProbeMethod::TcpConnect,
                };
            }
            ProbeOutcome::TimedOut
        }
    }

    struct EdgeHopTracer(IpAddr);
    impl RouteTracer for EdgeHopTracer
    {
        fn trace_route(&self, target: IpAddr, _max_hops: u8) -> TracerouteReport
        {
            TracerouteReport
            {
                target_ip: target.to_string(),
                completed_at_unix_ms: 1_700_000_000_000,
                reached_destination: false,
                total_hops: 2,
                bottleneck_summary: "Edge hop responsive".to_string(),
                hops: vec![
                    leyline_shared::TracerouteHop
                    {
                        hop_number: 1,
                        hop_ip: Some("192.168.1.1".to_string()),
                        avg_rtt_ms: Some(2.0),
                        min_rtt_ms: Some(2.0),
                        max_rtt_ms: Some(2.0),
                        loss_pct: 0.0,
                        delta_ms: None,
                        is_destination: false,
                        is_bottleneck: false,
                    },
                    leyline_shared::TracerouteHop
                    {
                        hop_number: 12,
                        hop_ip: Some(self.0.to_string()),
                        avg_rtt_ms: Some(260.5),
                        min_rtt_ms: Some(260.0),
                        max_rtt_ms: Some(261.0),
                        loss_pct: 0.0,
                        delta_ms: Some(219.0),
                        is_destination: false,
                        is_bottleneck: true,
                    },
                ],
            }
        }
    }

    fn genshin_proc() -> GameProcessInfo
    {
        GameProcessInfo
        {
            pid: 4242,
            process_name: "GenshinImpact.exe".to_string(),
            edition: GameEdition::Global,
            exe_path: None,
            uptime_seconds: 60,
            memory_mb: 2048.0,
        }
    }

    fn genshin_udp_flow(remote_ip: IpAddr) -> RawUdpFlow
    {
        RawUdpFlow
        {
            pid: 4242,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            local_port: 50000,
            remote_addr: remote_ip,
            remote_port: 22101,
            packets_tx: 50,
            packets_rx: 50,
            bytes_tx: 5000,
            bytes_rx: 6000,
            last_seen_unix_ms: u64::MAX,
        }
    }

    #[test]
    fn coordinator_tracks_detected_server_and_evaluates_green_health()
    {
        let locator = ServerLocator::new(
            Box::new(MockRadar(Some(genshin_proc()))),
            Box::new(MockTcp(vec![])),
            Box::new(MockUdp(vec![genshin_udp_flow(IpAddr::V4(Ipv4Addr::new(
                47, 91, 10, 50,
            )))])),
            Box::new(DefaultEndpointClassifier::offline()),
        );

        let mut coord = DiagnosticsCoordinator::new(
            locator,
            Arc::new(FixedProber(38.0)),
            Arc::new(FixedTracer),
        );

        let snap = coord.tick();
        assert_eq!(snap.latency.target_ip.as_deref(), Some("47.91.10.50"));
        assert_eq!(snap.latency.current_rtt_ms, Some(38.0));
        assert_eq!(snap.latency.health, ServerHealthStatus::Green);
    }

    #[test]
    fn coordinator_supports_custom_target_when_idle()
    {
        let locator = ServerLocator::new(
            Box::new(MockRadar(None)),
            Box::new(MockTcp(vec![])),
            Box::new(MockUdp(vec![])),
            Box::new(DefaultEndpointClassifier::offline()),
        );
        let mut coord = DiagnosticsCoordinator::new(
            locator,
            Arc::new(FixedProber(112.0)),
            Arc::new(FixedTracer),
        );

        coord.set_custom_target(Some((
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            Some(443),
            "Cloudflare DNS".to_string(),
        )));

        let snap = coord.tick();
        assert!(snap.latency.is_custom_target);
        assert_eq!(snap.latency.target_ip.as_deref(), Some("1.1.1.1"));
        assert_eq!(snap.latency.health, ServerHealthStatus::Yellow);
    }

    #[test]
    fn coordinator_falls_back_to_companion_tcp_in_same_cluster_when_udp_ip_drops_icmp()
    {
        let game_ip = IpAddr::V4(Ipv4Addr::new(47, 253, 64, 230));
        let tcp_ip = IpAddr::V4(Ipv4Addr::new(47, 253, 211, 216));

        let locator = ServerLocator::new(
            Box::new(MockRadar(Some(genshin_proc()))),
            Box::new(MockTcp(vec![RawTcpSocket
            {
                pid: 4242,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 51111,
                remote_addr: tcp_ip,
                remote_port: 8999,
                state: "ESTABLISHED".to_string(),
            }])),
            Box::new(MockUdp(vec![genshin_udp_flow(game_ip)])),
            Box::new(DefaultEndpointClassifier::offline()),
        );

        let mut coord = DiagnosticsCoordinator::new(
            locator,
            Arc::new(CompanionTcpProber
            {
                tcp_ip,
                tcp_port: 8999,
                rtt_ms: 322.0,
            }),
            Arc::new(FixedTracer),
        );

        for _ in 0..4
        {
            let _ = coord.tick();
        }
        let snap = coord.tick();
        assert_eq!(snap.latency.target_ip.as_deref(), Some("47.253.211.216"));
        assert_eq!(snap.latency.current_rtt_ms, Some(322.0));
        assert_eq!(snap.latency.health, ServerHealthStatus::Red);
    }

    #[test]
    fn coordinator_falls_back_to_ttl_hop_probe_when_no_companion_tcp_responds()
    {
        let game_ip = IpAddr::V4(Ipv4Addr::new(47, 253, 64, 230));
        let edge_ip = IpAddr::V4(Ipv4Addr::new(49, 45, 4, 103));

        let locator = ServerLocator::new(
            Box::new(MockRadar(Some(genshin_proc()))),
            Box::new(MockTcp(vec![])),
            Box::new(MockUdp(vec![genshin_udp_flow(game_ip)])),
            Box::new(DefaultEndpointClassifier::offline()),
        );
        let mut coord = DiagnosticsCoordinator::new(
            locator,
            Arc::new(TtlHopProber
            {
                blocked_ip: game_ip,
                hop_ip: edge_ip,
                expected_ttl: 12,
                hop_rtt_ms: 260.5,
            }),
            Arc::new(EdgeHopTracer(edge_ip)),
        );

        for _ in 0..4
        {
            let _ = coord.tick();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let snap = coord.tick();
        assert_eq!(snap.latency.target_ip.as_deref(), Some("47.253.64.230"));
        assert_eq!(snap.latency.current_rtt_ms, Some(260.5));
        assert!(snap
            .latency
            .target_label
            .as_deref()
            .is_some_and(|l| l.contains("Edge Hop #12")));
    }
}
