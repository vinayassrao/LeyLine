use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use leyline_shared::{
    AutoBoostState, AutoBoostStatus, DiagnosticsSnapshot, DiscoveredEndpoint, DnsBenchmarkReport,
    GenshinRegion, ProbeMethod, QosPolicyStatus, RedundancyMode, RelayConnectionState,
    RelayNodeSpec, RelayTunnelStatus, ServerLocatorSnapshot, SplitTunnelMode, SplitTunnelStatus,
    StealthProfile, TracerouteReport, TransportProtocol,
};

use crate::current_unix_ms;
use crate::diagnostics_tracker::{make_sample, PingHistoryTracker, ProbeTarget};
use crate::dns_bench::{
    default_dispatch_target_for_region, validate_dns_domain, UdpDnsBenchmarker,
};
use crate::error::EngineError;
use crate::icmp_prober::WindowsIcmpProber;
use crate::relay_client::EncryptedRelayClient;
use crate::route_manager::LOOPBACK_VERIFY_TARGET_IPV4;
use crate::route_optimizer::MultiNodeRouteOptimizer;
use crate::server_locator::ServerLocator;
use crate::split_tunnel::WindowsSplitTunnelController;
use crate::traceroute::IcmpRouteTracer;
use crate::traits::{
    DirectLinkBaseline, DispatchDnsBenchmarker, LatencyProber, ProbeOutcome, ProbeStrategy,
    QosPolicyController, RelayConnectRequest, RelayTunnelController, RouteOptimizerController,
    RouteTracer, SplitTunnelController,
};
use crate::windows_qos::WindowsQosManager;

const PING_TIMEOUT_MS: u32 = 1500;
const DEFAULT_TRACE_MAX_HOPS: u8 = 24;
const DIRECT_TIMEOUT_FALLBACK_THRESHOLD: usize = 3;
const AUTO_BOOST_EXIT_DEBOUNCE: Duration = Duration::from_secs(4);

#[derive(Debug, Default)]
struct TraceWorkerState
{
    reports: HashMap<IpAddr, TracerouteReport>,
    running_ip: Option<IpAddr>,
}

#[derive(Debug, Default)]
struct DnsWorkerState
{
    report: Option<DnsBenchmarkReport>,
    running: bool,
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

/// Dependency-inverted Day 7 coordinator combining server discovery, 1Hz latency probing,
/// Green/Yellow/Red health evaluation, traceroutes, Windows QoS/DSCP, dispatch DNS benchmarks,
/// Wintun Layer-3 `/32` split-tunneling, ChaCha20-Poly1305 UDP relay transport, and Multi-Node
/// Paris-flow route optimization with adaptive Tetrys FEC & Dual-Path replication.
pub struct DiagnosticsCoordinator
{
    locator: ServerLocator,
    prober: Arc<dyn LatencyProber>,
    tracer: Arc<dyn RouteTracer>,
    qos: Arc<dyn QosPolicyController>,
    dns_bench: Arc<dyn DispatchDnsBenchmarker>,
    split_tunnel: Arc<dyn SplitTunnelController>,
    relay: Arc<dyn RelayTunnelController>,
    optimizer: Arc<dyn RouteOptimizerController>,
    tracker: PingHistoryTracker,
    custom_target: Option<ProbeTarget>,
    trace_state: Arc<Mutex<TraceWorkerState>>,
    dns_state: Arc<Mutex<DnsWorkerState>>,
    qos_status: QosPolicyStatus,
    last_active_region: GenshinRegion,
    last_candidate_game_ip: Option<IpAddr>,
    last_candidate_game_port: u16,
    last_auto_traced_ip: Option<IpAddr>,
    edge_fallback: Option<FallbackProbe>,
    consecutive_direct_timeouts: usize,
    auto_boost_enabled: bool,
    auto_boost_state: AutoBoostState,
    auto_boost_active_ip: Option<IpAddr>,
    game_absent_since: Option<Instant>,
    auto_boost_route_swaps: u64,
    auto_boost_fail_opens: u64,
    auto_boost_detail: String,
}

#[allow(clippy::too_many_arguments)]
impl DiagnosticsCoordinator
{
    pub fn new(
        locator: ServerLocator,
        prober: Arc<dyn LatencyProber>,
        tracer: Arc<dyn RouteTracer>,
        qos: Arc<dyn QosPolicyController>,
        dns_bench: Arc<dyn DispatchDnsBenchmarker>,
        split_tunnel: Arc<dyn SplitTunnelController>,
        relay: Arc<dyn RelayTunnelController>,
        optimizer: Arc<dyn RouteOptimizerController>,
    ) -> Self
    {
        let initial_qos = qos.inspect_status();
        Self
        {
            locator,
            prober,
            tracer,
            qos,
            dns_bench,
            split_tunnel,
            relay,
            optimizer,
            tracker: PingHistoryTracker::new(),
            custom_target: None,
            trace_state: Arc::new(Mutex::new(TraceWorkerState::default())),
            dns_state: Arc::new(Mutex::new(DnsWorkerState::default())),
            qos_status: initial_qos,
            last_active_region: GenshinRegion::Unknown,
            last_candidate_game_ip: None,
            last_candidate_game_port: 0,
            last_auto_traced_ip: None,
            edge_fallback: None,
            consecutive_direct_timeouts: 0,
            auto_boost_enabled: false,
            auto_boost_state: AutoBoostState::Off,
            auto_boost_active_ip: None,
            game_absent_since: None,
            auto_boost_route_swaps: 0,
            auto_boost_fail_opens: 0,
            auto_boost_detail: "Auto-Boost is off — enable from Overview or the System Tray to auto-boost Genshin Impact on launch.".to_string(),
        }
    }

    pub fn windows_default() -> Self
    {
        let prober: Arc<dyn LatencyProber> = Arc::new(WindowsIcmpProber::new());
        let tracer: Arc<dyn RouteTracer> = Arc::new(IcmpRouteTracer::new(Arc::clone(&prober)));
        let qos: Arc<dyn QosPolicyController> = Arc::new(WindowsQosManager::new());
        let dns_bench: Arc<dyn DispatchDnsBenchmarker> = Arc::new(UdpDnsBenchmarker::new());
        let split_tunnel_concrete = Arc::new(WindowsSplitTunnelController::new());
        let split_tunnel: Arc<dyn SplitTunnelController> =
            Arc::clone(&split_tunnel_concrete) as Arc<dyn SplitTunnelController>;
        let relay_concrete = Arc::new(EncryptedRelayClient::new(Arc::clone(&split_tunnel)));
        split_tunnel_concrete.set_relay_forwarder(relay_concrete.forwarder());
        let relay: Arc<dyn RelayTunnelController> = relay_concrete;
        let optimizer: Arc<dyn RouteOptimizerController> =
            Arc::new(MultiNodeRouteOptimizer::new());

        Self::new(
            ServerLocator::windows_default(),
            prober,
            tracer,
            qos,
            dns_bench,
            split_tunnel,
            relay,
            optimizer,
        )
    }

    /// Starts the Wintun Layer-3 virtual adapter and injects a strict `/32` host split-tunnel route.
    pub fn enable_split_tunnel(
        &self,
        explicit_ip: Option<IpAddr>,
        mode: SplitTunnelMode,
    ) -> Result<SplitTunnelStatus, EngineError>
    {
        let target = match mode
        {
            SplitTunnelMode::VerifyLoopback =>
            {
                explicit_ip.unwrap_or(IpAddr::V4(LOOPBACK_VERIFY_TARGET_IPV4))
            }
            SplitTunnelMode::EncryptedRelay =>
            {
                let relay_snap = self.relay.status();
                if relay_snap.state != RelayConnectionState::Connected
                {
                    return Err(EngineError::Platform(
                        "Connect the Encrypted UDP Relay first before attaching a Wintun /32 route in EncryptedRelay mode"
                            .to_string(),
                    ));
                }
                let chosen = if let Some(ip) = explicit_ip
                {
                    ip
                }
                else if relay_snap.using_local_test_relay
                {
                    IpAddr::V4(LOOPBACK_VERIFY_TARGET_IPV4)
                }
                else
                {
                    self.last_candidate_game_ip.ok_or_else(||
                    {
                        EngineError::Platform(
                            "Provide an explicit /32 IPv4 target or launch Genshin Impact first"
                                .to_string(),
                        )
                    })?
                };
                if !chosen.is_ipv4()
                {
                    return Err(EngineError::Platform(
                        "EncryptedRelay split-tunneling requires an IPv4 /32 target address"
                            .to_string(),
                    ));
                }
                chosen
            }
            SplitTunnelMode::CustomRoute => explicit_ip
                .or(self.last_candidate_game_ip)
                .ok_or_else(||
                {
                    EngineError::Platform(
                        "Provide an explicit /32 target IP or launch Genshin Impact first"
                            .to_string(),
                    )
                })?,
        };
        self.split_tunnel.start_tunnel(target, mode)
    }

    /// Tears down all `/32` split-tunnel routes and closes the Wintun session & adapter.
    pub fn disable_split_tunnel(&self) -> Result<SplitTunnelStatus, EngineError>
    {
        self.split_tunnel.stop_tunnel()
    }

    /// Sends a live ICMP Echo probe against `198.18.0.254` to verify end-to-end Wintun ring-buffer
    /// (and, when in `EncryptedRelay` mode, ChaCha20-Poly1305 UDP relay) routing.
    pub fn verify_split_tunnel_loopback(&self) -> Result<String, String>
    {
        let snap = self.split_tunnel.status(self.last_candidate_game_ip);
        if !snap.active
        {
            return Err("Start the Wintun Split-Tunnel Self-Test first".to_string());
        }
        let target = IpAddr::V4(LOOPBACK_VERIFY_TARGET_IPV4);
        let target_str = target.to_string();
        let routes_self_test = snap
            .active_routes
            .iter()
            .any(|r| r.destination_ip == target_str);

        if snap.mode != SplitTunnelMode::VerifyLoopback
            && !(snap.mode == SplitTunnelMode::EncryptedRelay && routes_self_test)
        {
            return Err(
                "Loopback ping verification requires 198.18.0.254/32 routed in Self-Test Loopback or EncryptedRelay mode"
                    .to_string(),
            );
        }

        let outcome = self.prober.probe(
            target,
            1200,
            ProbeStrategy::Icmp
            {
                ttl: None,
                tcp_fallback_port: None,
            },
        );
        match outcome
        {
            ProbeOutcome::Reached { rtt_ms, .. } =>
            {
                if snap.mode == SplitTunnelMode::EncryptedRelay
                {
                    Ok(format!(
                        "Verified Encrypted E2E ({rtt_ms:.1} ms): Windows routed {target}/32 -> {} -> ChaCha20-Poly1305 UDP Relay -> {} -> Windows.",
                        snap.adapter_name, snap.adapter_name
                    ))
                }
                else
                {
                    Ok(format!(
                        "Verified ({rtt_ms:.1} ms): Windows routed {target}/32 into {} ring buffer and received ICMP reply.",
                        snap.adapter_name
                    ))
                }
            }
            other => Err(format!(
                "Probe to {target}/32 did not receive reply ({other:?}). Ensure {target}/32 route is active."
            )),
        }
    }

    /// Establishes an encrypted ChaCha20-Poly1305 UDP relay session and optionally attaches Wintun `/32` routing.
    pub fn connect_relay_tunnel(
        &self,
        request: RelayConnectRequest,
        attach_wintun_route: bool,
        explicit_route_ip: Option<IpAddr>,
    ) -> Result<RelayTunnelStatus, EngineError>
    {
        let status = match self.relay.connect(request)
        {
            Ok(s) => s,
            Err(err) =>
            {
                // Fail-safe fallback: if a previous EncryptedRelay /32 route was active, tear it down
                // so traffic returns directly to the ISP instead of entering an unattached tunnel.
                let tun_snap = self.split_tunnel.status(self.last_candidate_game_ip);
                if tun_snap.active && tun_snap.mode == SplitTunnelMode::EncryptedRelay
                {
                    let _ = self.split_tunnel.stop_tunnel();
                }
                return Err(err);
            }
        };
        if attach_wintun_route
        {
            if let Err(err) = self.enable_split_tunnel(explicit_route_ip, SplitTunnelMode::EncryptedRelay)
            {
                let _ = self.relay.disconnect();
                return Err(err);
            }
        }
        Ok(status)
    }

    /// Disconnects the encrypted UDP relay session and tears down any dependent `EncryptedRelay` `/32` route.
    pub fn disconnect_relay_tunnel(&self) -> Result<RelayTunnelStatus, EngineError>
    {
        let tun_snap = self.split_tunnel.status(self.last_candidate_game_ip);
        if tun_snap.active && tun_snap.mode == SplitTunnelMode::EncryptedRelay
        {
            let _ = self.split_tunnel.stop_tunnel();
        }
        self.relay.disconnect()
    }

    /// Sends an authenticated in-band `ProbePing` frame over the ChaCha20-Poly1305 UDP tunnel and returns RTT.
    pub fn ping_relay_tunnel(&self) -> Result<String, String>
    {
        let snap = self.relay.status();
        if snap.state != RelayConnectionState::Connected
        {
            return Err("Connect the Encrypted UDP Relay first".to_string());
        }
        let rtt_ms = self.relay.probe_rtt().map_err(|e| e.to_string())?;
        let profile_text = snap.stealth_profile.label();
        let ep = snap.endpoint.unwrap_or_else(|| "relay".to_string());
        Ok(format!(
            "Encrypted ProbePing -> ProbePong roundtrip to {ep} ({profile_text}): {rtt_ms:.1} ms"
        ))
    }

    /// Cleanly tears down all `/32` split-tunnel routes, active relay sessions, and simulated mesh nodes.
    pub fn shutdown_all(&self)
    {
        let _ = self.split_tunnel.stop_tunnel();
        let _ = self.relay.disconnect();
        self.optimizer.shutdown();
    }

    /// Enables or disables Day 8 Auto-Boost tray automation.
    pub fn set_auto_boost_enabled(&mut self, enabled: bool)
    {
        self.auto_boost_enabled = enabled;
        self.game_absent_since = None;
        if enabled
        {
            self.auto_boost_state = AutoBoostState::WaitingForGame;
            self.auto_boost_detail =
                "Auto-Boost armed — will apply DSCP 46, pick best relay, and attach /32 route on game launch."
                    .to_string();
        }
        else
        {
            if self.auto_boost_active_ip.is_some()
            {
                let _ = self.disconnect_relay_tunnel();
                self.auto_boost_active_ip = None;
            }
            self.auto_boost_state = AutoBoostState::Off;
            self.auto_boost_detail =
                "Auto-Boost is off — enable from Overview or the System Tray to auto-boost Genshin Impact on launch."
                    .to_string();
        }
    }

    pub fn auto_boost_enabled(&self) -> bool
    {
        self.auto_boost_enabled
    }

    /// One-click emergency reset clearing `/32` routes, `LeylineTun`, QoS policies, relay, and journal.
    pub fn reset_network_state(&mut self) -> String
    {
        self.auto_boost_enabled = false;
        self.auto_boost_state = AutoBoostState::Off;
        self.auto_boost_active_ip = None;
        self.game_absent_since = None;
        self.shutdown_all();
        let msg = crate::state_journal::run_headless_cleanup();
        self.qos_status = self.qos.inspect_status();
        self.auto_boost_detail = msg.clone();
        msg
    }

    fn step_auto_boost(
        &mut self,
        game_detected: bool,
        candidate_ip: Option<IpAddr>,
        relay_snap: &RelayTunnelStatus,
        split_snap: &SplitTunnelStatus,
    )
    {
        if !self.auto_boost_enabled
        {
            return;
        }

        if !game_detected
        {
            if matches!(
                self.auto_boost_state,
                AutoBoostState::Boosting | AutoBoostState::ExitDebouncing
            )
            {
                let started = *self.game_absent_since.get_or_insert_with(Instant::now);
                let elapsed = started.elapsed();
                if elapsed >= AUTO_BOOST_EXIT_DEBOUNCE
                {
                    let _ = self.disconnect_relay_tunnel();
                    self.auto_boost_active_ip = None;
                    self.game_absent_since = None;
                    self.auto_boost_state = AutoBoostState::WaitingForGame;
                    self.auto_boost_detail =
                        "Game closed — rolled back /32 route and disconnected relay cleanly."
                            .to_string();
                }
                else
                {
                    let rem = AUTO_BOOST_EXIT_DEBOUNCE
                        .saturating_sub(elapsed)
                        .as_secs()
                        .max(1);
                    self.auto_boost_state = AutoBoostState::ExitDebouncing;
                    self.auto_boost_detail = format!(
                        "Game process exited — keeping route for {rem}s debounce before rollback."
                    );
                }
            }
            else
            {
                self.game_absent_since = None;
                self.auto_boost_state = AutoBoostState::WaitingForGame;
            }
            return;
        }

        self.game_absent_since = None;

        // Fail-open guard: if an active auto-boost relay drops into Error, release the /32 route immediately.
        if self.auto_boost_state == AutoBoostState::Boosting
            && relay_snap.state == RelayConnectionState::Error
        {
            let _ = self.disconnect_relay_tunnel();
            self.auto_boost_active_ip = None;
            self.auto_boost_fail_opens = self.auto_boost_fail_opens.saturating_add(1);
            self.auto_boost_state = AutoBoostState::FailOpen;
            self.auto_boost_detail =
                "Relay stopped responding — failed open directly to ISP to prevent game disconnect."
                    .to_string();
            return;
        }

        let Some(target_ip) = candidate_ip.filter(|ip| ip.is_ipv4()) else
        {
            return;
        };

        // Atomic /32 route swap when Genshin transitions game server IPs mid-session (Co-Op/Teapot).
        if self.auto_boost_state == AutoBoostState::Boosting
            && self.auto_boost_active_ip != Some(target_ip)
            && relay_snap.state == RelayConnectionState::Connected
            && split_snap.is_elevated
        {
            if self
                .enable_split_tunnel(Some(target_ip), SplitTunnelMode::EncryptedRelay)
                .is_ok()
            {
                self.auto_boost_active_ip = Some(target_ip);
                self.auto_boost_route_swaps = self.auto_boost_route_swaps.saturating_add(1);
                self.auto_boost_detail = format!(
                    "Swapped /32 route atomically to new game server {target_ip}/32."
                );
            }
            return;
        }

        if matches!(
            self.auto_boost_state,
            AutoBoostState::WaitingForGame | AutoBoostState::ExitDebouncing
        )
        {
            if !self.qos_status.enabled && self.qos_status.is_elevated
            {
                if let Ok(next_qos) = self.qos.apply_policy(crate::windows_qos::DEFAULT_GAMING_DSCP)
                {
                    self.qos_status = next_qos;
                }
            }

            if relay_snap.state == RelayConnectionState::Connected && split_snap.is_elevated
            {
                if self
                    .enable_split_tunnel(Some(target_ip), SplitTunnelMode::EncryptedRelay)
                    .is_ok()
                {
                    self.auto_boost_active_ip = Some(target_ip);
                    self.auto_boost_state = AutoBoostState::Boosting;
                    self.auto_boost_detail = format!(
                        "Auto-Boost active on {target_ip}/32 via connected relay."
                    );
                }
            }
            else if split_snap.is_elevated
                && self
                    .connect_best_relay_node(true, Some(target_ip))
                    .is_ok()
            {
                self.auto_boost_active_ip = Some(target_ip);
                self.auto_boost_state = AutoBoostState::Boosting;
                self.auto_boost_detail = format!(
                    "Auto-Boost connected best relay and routed {target_ip}/32."
                );
            }
        }
    }

    /// Updates the anti-packet-loss redundancy mode (`Adaptive`, `Off`, `CausalFec`, `DualPath`).
    pub fn set_redundancy_mode(&self, mode: RedundancyMode)
    {
        self.relay.set_redundancy_mode(mode);
    }

    /// Registers or updates a candidate Linux VPS relay node in the Multi-Node Route Optimizer.
    pub fn upsert_relay_node(
        &self,
        label: String,
        endpoint: SocketAddr,
        psk: String,
        stealth_profile: StealthProfile,
    ) -> Result<RelayNodeSpec, EngineError>
    {
        self.optimizer
            .upsert_node(label, endpoint, psk, stealth_profile)
    }

    /// Removes a candidate relay node from the Multi-Node Route Optimizer.
    pub fn remove_relay_node(&self, node_id: &str) -> Result<(), EngineError>
    {
        self.optimizer.remove_node(node_id)
    }

    /// Seeds a live 3-node simulated local relay mesh on `127.0.0.1` and launches a Paris-flow benchmark.
    pub fn seed_simulated_relay_mesh(&self) -> Result<Vec<RelayNodeSpec>, EngineError>
    {
        let specs = self.optimizer.seed_local_simulated_mesh()?;
        let _ = self
            .optimizer
            .trigger_benchmark(self.current_direct_baseline());
        Ok(specs)
    }

    /// Launches an asynchronous Paris-flow two-leg benchmark across all registered relay nodes.
    pub fn trigger_route_optimizer_probe(&self) -> Result<(), String>
    {
        self.optimizer
            .trigger_benchmark(self.current_direct_baseline())
    }

    /// Connects `EncryptedRelayClient` to the top-ranked (`Primary`) relay node selected by the optimizer.
    pub fn connect_best_relay_node(
        &self,
        attach_wintun_route: bool,
        explicit_route_ip: Option<IpAddr>,
    ) -> Result<String, EngineError>
    {
        let (label, req) = self.optimizer.best_connect_request()?;
        let status = self.connect_relay_tunnel(req, attach_wintun_route, explicit_route_ip)?;
        let ep = status.endpoint.unwrap_or_else(|| "relay".to_string());
        Ok(format!(
            "Connected to top-ranked relay '{label}' ({ep}) via {}",
            status.stealth_profile.label()
        ))
    }

    fn current_direct_baseline(&self) -> DirectLinkBaseline
    {
        let lat = self.tracker.snapshot();
        let target_ipv4 = self
            .last_candidate_game_ip
            .or_else(|| self.tracker.current_target().map(|t| t.ip))
            .and_then(|ip| match ip
            {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            });
        DirectLinkBaseline
        {
            target_ipv4,
            target_port: self.last_candidate_game_port,
            rtt_ms: lat.avg_rtt_ms.or(lat.current_rtt_ms),
            jitter_ms: lat.jitter_ms,
            loss_pct: lat.packet_loss_pct,
        }
    }

    /// Applies OS-layer Windows QoS / DSCP priority rules for Genshin Impact executables.
    pub fn enable_qos(&mut self, dscp_value: u8) -> Result<QosPolicyStatus, EngineError>
    {
        let next = self.qos.apply_policy(dscp_value)?;
        self.qos_status = next.clone();
        Ok(next)
    }

    /// Removes Leyline's OS-layer Windows QoS / DSCP policies cleanly.
    pub fn disable_qos(&mut self) -> Result<QosPolicyStatus, EngineError>
    {
        let next = self.qos.remove_policy()?;
        self.qos_status = next.clone();
        Ok(next)
    }

    /// Refreshes cached QoS policy state from Windows `NetQosPolicy`.
    pub fn refresh_qos_status(&mut self) -> QosPolicyStatus
    {
        self.qos_status = self.qos.inspect_status();
        self.qos_status.clone()
    }

    /// Launches a background DNS benchmark against the given (or region-matched) HoYoverse dispatch host.
    pub fn trigger_dns_benchmark(
        &self,
        domain: Option<String>,
        region_label: Option<String>,
    ) -> Result<(), String>
    {
        let (default_domain, default_region) =
            default_dispatch_target_for_region(self.last_active_region);

        let target_domain = domain
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_domain.to_string());
        let clean_domain = validate_dns_domain(&target_domain).map_err(|e| e.to_string())?;
        let clean_region = region_label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_region.to_string());

        let Ok(mut state) = self.dns_state.lock() else
        {
            return Err("Failed to acquire DNS benchmark state lock".to_string());
        };
        if state.running
        {
            return Ok(());
        }
        state.running = true;
        drop(state);

        let bench = Arc::clone(&self.dns_bench);
        let dns_state = Arc::clone(&self.dns_state);
        std::thread::spawn(move ||
        {
            let report = bench.benchmark(&clean_domain, &clean_region);
            if let Ok(mut guard) = dns_state.lock()
            {
                guard.report = Some(report);
                guard.running = false;
            }
        });

        Ok(())
    }

    fn read_dns_state(&self) -> (Option<DnsBenchmarkReport>, bool)
    {
        let Ok(guard) = self.dns_state.lock() else
        {
            return (None, false);
        };
        (guard.report.clone(), guard.running)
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
        self.last_active_region = locator_snapshot
            .active_game_server
            .as_ref()
            .map(|ep| ep.geo.region)
            .unwrap_or(GenshinRegion::Unknown);
        self.last_candidate_game_ip = locator_snapshot
            .active_game_server
            .as_ref()
            .and_then(|ep| ep.remote_addr.parse::<IpAddr>().ok());
        self.last_candidate_game_port = locator_snapshot
            .active_game_server
            .as_ref()
            .map(|ep| ep.remote_port)
            .unwrap_or(0);
        let primary_target = self.select_probe_target(&locator_snapshot);
        let probe_target = self.resolve_effective_target(primary_target.clone());
        self.tracker.sync_target(probe_target.clone());

        let split_pre = self.split_tunnel.status(self.last_candidate_game_ip);
        if let Some(ref target_info) = probe_target
        {
            // When a Wintun /32 tunnel is active, probe Direct baseline pinned to the physical NIC.
            let outcome = if split_pre.active
            {
                self.prober.probe_direct_pinned(
                    target_info.ip,
                    PING_TIMEOUT_MS,
                    self.last_candidate_game_port.max(443),
                    split_pre.egress_guard.physical_if_index,
                )
            }
            else
            {
                self.prober
                    .probe(target_info.ip, PING_TIMEOUT_MS, target_info.strategy)
            };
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
        let stressed = latency.packet_loss_pct > 0.5 || latency.jitter_ms.is_some_and(|j| j > 12.0);
        self.relay.set_link_stressed(stressed);

        let target_ipv4 = self
            .last_candidate_game_ip
            .or_else(|| primary_target.as_ref().map(|t| t.ip))
            .and_then(|ip| match ip
            {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            });
        let direct_baseline = DirectLinkBaseline
        {
            target_ipv4,
            target_port: self.last_candidate_game_port,
            rtt_ms: latency.avg_rtt_ms.or(latency.current_rtt_ms),
            jitter_ms: latency.jitter_ms,
            loss_pct: latency.packet_loss_pct,
        };
        let optimizer = self
            .optimizer
            .status(direct_baseline, self.relay.redundancy_telemetry());

        let (traceroute, traceroute_running) =
            self.read_trace_for_target(primary_target.as_ref().or(probe_target.as_ref()));
        let (dns_benchmark, dns_benchmark_running) = self.read_dns_state();
        let mut split_tunnel = self.split_tunnel.status(self.last_candidate_game_ip);
        let mut relay = self.relay.status();

        self.step_auto_boost(
            locator_snapshot.radar.detected,
            self.last_candidate_game_ip,
            &relay,
            &split_tunnel,
        );
        if self.auto_boost_enabled
        {
            split_tunnel = self.split_tunnel.status(self.last_candidate_game_ip);
            relay = self.relay.status();
        }

        let direct_baseline_rtt = latency.avg_rtt_ms.or(latency.current_rtt_ms);
        let tunneled_rtt = if relay.state == RelayConnectionState::Connected
        {
            relay.relay_rtt_ms
        }
        else
        {
            None
        };
        let ping_delta_ms = match (direct_baseline_rtt, tunneled_rtt)
        {
            (Some(d), Some(t)) => Some(crate::round1(d - t)),
            _ => None,
        };
        let exit_debounce_remaining_secs = self.game_absent_since.map(|started|
        {
            AUTO_BOOST_EXIT_DEBOUNCE
                .saturating_sub(started.elapsed())
                .as_secs()
                .max(1)
        });
        let auto_boost = AutoBoostStatus
        {
            enabled: self.auto_boost_enabled,
            state: self.auto_boost_state,
            active_boost_ip: self.auto_boost_active_ip.map(|ip| ip.to_string()),
            direct_baseline_rtt_ms: direct_baseline_rtt,
            tunneled_rtt_ms: tunneled_rtt,
            ping_delta_ms,
            exit_debounce_remaining_secs,
            route_swaps: self.auto_boost_route_swaps,
            fail_open_count: self.auto_boost_fail_opens,
            detail: self.auto_boost_detail.clone(),
            updated_at_unix_ms: current_unix_ms(),
        };

        DiagnosticsSnapshot
        {
            locator: locator_snapshot,
            latency,
            traceroute,
            traceroute_running,
            qos: self.qos_status.clone(),
            dns_benchmark,
            dns_benchmark_running,
            split_tunnel,
            relay,
            optimizer,
            auto_boost,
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
        StealthProfile, UdpCaptureStatus,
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

    struct MockQosController
    {
        elevated: bool,
    }

    impl MockQosController
    {
        fn status(&self, enabled: bool, dscp: u8) -> QosPolicyStatus
        {
            QosPolicyStatus
            {
                supported: true,
                is_elevated: self.elevated,
                enabled,
                dscp_value: if enabled
                {
                    dscp
                }
                else
                {
                    0
                },
                active_policies: if enabled
                {
                    vec!["Leyline-GenshinImpact".to_string()]
                }
                else
                {
                    Vec::new()
                },
                detail: if enabled
                {
                    format!("Mock DSCP {dscp} active")
                }
                else
                {
                    "Mock QoS disabled".to_string()
                },
                last_checked_unix_ms: 1_700_000_000_000,
            }
        }
    }

    impl QosPolicyController for MockQosController
    {
        fn inspect_status(&self) -> QosPolicyStatus
        {
            self.status(false, 0)
        }

        fn apply_policy(&self, dscp_value: u8) -> Result<QosPolicyStatus, EngineError>
        {
            if !self.elevated
            {
                return Err(EngineError::Platform(
                    "Administrator privileges required".to_string(),
                ));
            }
            Ok(self.status(true, dscp_value))
        }

        fn remove_policy(&self) -> Result<QosPolicyStatus, EngineError>
        {
            Ok(self.status(false, 0))
        }
    }

    struct MockDnsBenchmarker;
    impl DispatchDnsBenchmarker for MockDnsBenchmarker
    {
        fn benchmark(&self, domain: &str, region_label: &str) -> DnsBenchmarkReport
        {
            DnsBenchmarkReport
            {
                domain: domain.to_string(),
                region_label: region_label.to_string(),
                completed_at_unix_ms: 1_700_000_000_000,
                fastest_resolver: Some("Cloudflare Primary (1.1.1.1)".to_string()),
                summary: format!("Mock fastest DNS for {domain}"),
                results: vec![],
            }
        }
    }

    #[derive(Default)]
    struct MockSplitTunnel
    {
        state: Mutex<Option<(IpAddr, SplitTunnelMode)>>,
    }

    impl SplitTunnelController for MockSplitTunnel
    {
        fn status(&self, candidate_game_ip: Option<IpAddr>) -> SplitTunnelStatus
        {
            let active_cfg = *self.state.lock().unwrap();
            SplitTunnelStatus
            {
                driver_available: true,
                is_elevated: true,
                active: active_cfg.is_some(),
                mode: active_cfg
                    .map(|(_, m)| m)
                    .unwrap_or(SplitTunnelMode::VerifyLoopback),
                adapter_name: "LeylineTun".to_string(),
                tunnel_ip: active_cfg.map(|_| "10.66.66.2/24".to_string()),
                mtu: 1340,
                interface_metric: 5,
                active_routes: active_cfg
                    .map(|(ip, _)| vec![leyline_shared::ActiveSplitRoute
                    {
                        destination_ip: ip.to_string(),
                        prefix_len: 32,
                        interface_luid: 99,
                        interface_index: 12,
                        metric: 5,
                    }])
                    .unwrap_or_default(),
                candidate_game_ip: candidate_game_ip.map(|ip| ip.to_string()),
                egress_guard: leyline_shared::EgressGuardStatus
                {
                    physical_if_index: Some(4),
                    physical_adapter_name: Some("Mock Wi-Fi".to_string()),
                    clat_detected: false,
                    unicast_if_bound: true,
                    detail: "Mock IP_UNICAST_IF bound".to_string(),
                },
                packets_rx: if active_cfg.is_some()
                {
                    3
                }
                else
                {
                    0
                },
                packets_tx: if active_cfg.is_some()
                {
                    3
                }
                else
                {
                    0
                },
                bytes_rx: 0,
                bytes_tx: 0,
                detail: "Mock split-tunnel".to_string(),
                updated_at_unix_ms: 1_700_000_000_000,
            }
        }

        fn start_tunnel(
            &self,
            target_ip: IpAddr,
            mode: SplitTunnelMode,
        ) -> Result<SplitTunnelStatus, EngineError>
        {
            crate::route_manager::validate_split_route_target(target_ip)?;
            *self.state.lock().unwrap() = Some((target_ip, mode));
            Ok(self.status(None))
        }

        fn stop_tunnel(&self) -> Result<SplitTunnelStatus, EngineError>
        {
            *self.state.lock().unwrap() = None;
            Ok(self.status(None))
        }
    }

    #[derive(Default)]
    struct MockRelayController
    {
        connected: Mutex<Option<RelayConnectRequest>>,
    }

    impl RelayTunnelController for MockRelayController
    {
        fn status(&self) -> RelayTunnelStatus
        {
            let guard = self.connected.lock().unwrap();
            match *guard
            {
                Some(ref req) => RelayTunnelStatus
                {
                    state: RelayConnectionState::Connected,
                    endpoint: Some(
                        req.endpoint
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| "127.0.0.1:51820".to_string()),
                    ),
                    using_local_test_relay: req.use_local_test_relay,
                    stealth_profile: req.stealth_profile,
                    session_id: Some(0x1234_5678),
                    relay_rtt_ms: Some(1.2),
                    frames_tx: 4,
                    frames_rx: 4,
                    bytes_tx: 256,
                    bytes_rx: 256,
                    replay_drops: 0,
                    detail: "Mock relay connected".to_string(),
                    updated_at_unix_ms: 1_700_000_000_000,
                },
                None => RelayTunnelStatus
                {
                    state: RelayConnectionState::Disconnected,
                    endpoint: None,
                    using_local_test_relay: true,
                    stealth_profile: StealthProfile::Standard,
                    session_id: None,
                    relay_rtt_ms: None,
                    frames_tx: 0,
                    frames_rx: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                    replay_drops: 0,
                    detail: "Mock relay standby".to_string(),
                    updated_at_unix_ms: 1_700_000_000_000,
                },
            }
        }

        fn connect(&self, request: RelayConnectRequest) -> Result<RelayTunnelStatus, EngineError>
        {
            *self.connected.lock().unwrap() = Some(request);
            Ok(self.status())
        }

        fn disconnect(&self) -> Result<RelayTunnelStatus, EngineError>
        {
            *self.connected.lock().unwrap() = None;
            Ok(self.status())
        }

        fn probe_rtt(&self) -> Result<f64, EngineError>
        {
            if self.connected.lock().unwrap().is_none()
            {
                return Err(EngineError::Platform("Disconnected".to_string()));
            }
            Ok(1.2)
        }

        fn forwarder(&self) -> Arc<dyn crate::traits::TunnelPacketForwarder>
        {
            Arc::new(crate::ip_packet::NullInspectForwarder)
        }
    }

    fn make_test_coord(
        locator: ServerLocator,
        prober: Arc<dyn LatencyProber>,
        tracer: Arc<dyn RouteTracer>,
    ) -> DiagnosticsCoordinator
    {
        DiagnosticsCoordinator::new(
            locator,
            prober,
            tracer,
            Arc::new(MockQosController { elevated: true }),
            Arc::new(MockDnsBenchmarker),
            Arc::new(MockSplitTunnel::default()),
            Arc::new(MockRelayController::default()),
            Arc::new(MultiNodeRouteOptimizer::new()),
        )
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

        let mut coord = make_test_coord(locator, Arc::new(FixedProber(38.0)), Arc::new(FixedTracer));

        let snap = coord.tick();
        assert_eq!(snap.latency.target_ip.as_deref(), Some("47.91.10.50"));
        assert_eq!(snap.latency.current_rtt_ms, Some(38.0));
        assert_eq!(snap.latency.health, ServerHealthStatus::Green);
        assert!(!snap.qos.enabled);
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
        let mut coord =
            make_test_coord(locator, Arc::new(FixedProber(112.0)), Arc::new(FixedTracer));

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

        let mut coord = make_test_coord(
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
        let mut coord = make_test_coord(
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

    #[test]
    fn coordinator_manages_qos_toggle_and_background_dns_benchmark()
    {
        let locator = ServerLocator::new(
            Box::new(MockRadar(None)),
            Box::new(MockTcp(vec![])),
            Box::new(MockUdp(vec![])),
            Box::new(DefaultEndpointClassifier::offline()),
        );
        let mut coord = make_test_coord(locator, Arc::new(FixedProber(25.0)), Arc::new(FixedTracer));

        let applied = coord.enable_qos(46).unwrap();
        assert!(applied.enabled);
        assert_eq!(applied.dscp_value, 46);

        coord
            .trigger_dns_benchmark(
                Some("osusadispatch.yuanshen.com".to_string()),
                Some("America Dispatch".to_string()),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));

        let snap = coord.tick();
        assert!(snap.qos.enabled);
        assert_eq!(snap.qos.dscp_value, 46);
        assert_eq!(
            snap.dns_benchmark.as_ref().map(|r| r.domain.as_str()),
            Some("osusadispatch.yuanshen.com")
        );

        let removed = coord.disable_qos().unwrap();
        assert!(!removed.enabled);

        let st = coord
            .enable_split_tunnel(None, SplitTunnelMode::VerifyLoopback)
            .unwrap();
        assert!(st.active);
        assert_eq!(st.active_routes[0].destination_ip, "198.18.0.254");
        assert!(coord.verify_split_tunnel_loopback().is_ok());

        let stopped = coord.disable_split_tunnel().unwrap();
        assert!(!stopped.active);

        // Day 6 relay + dependent EncryptedRelay split-tunnel lifecycle verification
        assert!(coord
            .enable_split_tunnel(None, SplitTunnelMode::EncryptedRelay)
            .is_err());
        let rel = coord
            .connect_relay_tunnel(
                RelayConnectRequest
                {
                    endpoint: None,
                    psk: "test-psk".to_string(),
                    stealth_profile: StealthProfile::QuicMasque443,
                    use_local_test_relay: true,
                },
                true,
                None,
            )
            .unwrap();
        assert_eq!(rel.state, RelayConnectionState::Connected);
        assert!(coord.ping_relay_tunnel().is_ok());
        assert!(coord.verify_split_tunnel_loopback().is_ok());

        let rel_disc = coord.disconnect_relay_tunnel().unwrap();
        assert_eq!(rel_disc.state, RelayConnectionState::Disconnected);
        assert!(!coord.tick().split_tunnel.active);
    }

    struct DynamicRadar
    {
        proc_info: Arc<Mutex<Option<GameProcessInfo>>>,
    }
    impl ProcessScanner for DynamicRadar
    {
        fn scan(&mut self) -> RadarSnapshot
        {
            let proc_opt = self.proc_info.lock().unwrap().clone();
            RadarSnapshot
            {
                detected: proc_opt.is_some(),
                launcher_running: false,
                primary: proc_opt.clone(),
                processes: proc_opt.into_iter().collect(),
                scanned_at_unix_ms: 1_700_000_000_000,
                engine_version: "0.1.0".to_string(),
                is_elevated: true,
            }
        }
    }

    struct DynamicUdp
    {
        ip: Arc<Mutex<Option<IpAddr>>>,
    }
    impl UdpFlowTracker for DynamicUdp
    {
        fn status(&self) -> UdpCaptureStatus
        {
            UdpCaptureStatus
            {
                mode: CaptureModeStatus::Active,
                detail: "dynamic mock".to_string(),
            }
        }
        fn active_flows_for_pid(&self, pid: u32, _now: u64) -> Vec<RawUdpFlow>
        {
            match *self.ip.lock().unwrap()
            {
                Some(ip) if pid == 4242 => vec![genshin_udp_flow(ip)],
                _ => vec![],
            }
        }
    }

    struct FaultableRelay
    {
        state: Arc<Mutex<RelayConnectionState>>,
    }
    impl RelayTunnelController for FaultableRelay
    {
        fn status(&self) -> RelayTunnelStatus
        {
            let st = *self.state.lock().unwrap();
            RelayTunnelStatus
            {
                state: st,
                endpoint: Some("127.0.0.1:51820".to_string()),
                using_local_test_relay: true,
                stealth_profile: StealthProfile::QuicMasque443,
                session_id: Some(77),
                relay_rtt_ms: if st == RelayConnectionState::Connected
                {
                    Some(12.0)
                }
                else
                {
                    None
                },
                frames_tx: 10,
                frames_rx: 10,
                bytes_tx: 1000,
                bytes_rx: 1000,
                replay_drops: 0,
                detail: "faultable mock".to_string(),
                updated_at_unix_ms: 1_700_000_000_000,
            }
        }

        fn connect(&self, _request: RelayConnectRequest) -> Result<RelayTunnelStatus, EngineError>
        {
            *self.state.lock().unwrap() = RelayConnectionState::Connected;
            Ok(self.status())
        }

        fn disconnect(&self) -> Result<RelayTunnelStatus, EngineError>
        {
            *self.state.lock().unwrap() = RelayConnectionState::Disconnected;
            Ok(self.status())
        }

        fn probe_rtt(&self) -> Result<f64, EngineError>
        {
            Ok(12.0)
        }

        fn forwarder(&self) -> Arc<dyn crate::traits::TunnelPacketForwarder>
        {
            Arc::new(crate::ip_packet::NullInspectForwarder)
        }
    }

    #[test]
    fn auto_boost_handles_launch_route_swap_fail_open_and_exit_debounce()
    {
        let proc_slot = Arc::new(Mutex::new(Some(genshin_proc())));
        let ip_slot = Arc::new(Mutex::new(Some(IpAddr::V4(Ipv4Addr::new(47, 91, 10, 50)))));
        let relay_state = Arc::new(Mutex::new(RelayConnectionState::Connected));

        let locator = ServerLocator::new(
            Box::new(DynamicRadar { proc_info: Arc::clone(&proc_slot) }),
            Box::new(MockTcp(vec![])),
            Box::new(DynamicUdp { ip: Arc::clone(&ip_slot) }),
            Box::new(DefaultEndpointClassifier::offline()),
        );
        let mut coord = DiagnosticsCoordinator::new(
            locator,
            Arc::new(FixedProber(42.0)),
            Arc::new(FixedTracer),
            Arc::new(MockQosController { elevated: true }),
            Arc::new(MockDnsBenchmarker),
            Arc::new(MockSplitTunnel::default()),
            Arc::new(FaultableRelay { state: Arc::clone(&relay_state) }),
            Arc::new(MultiNodeRouteOptimizer::new()),
        );

        coord.set_auto_boost_enabled(true);
        let snap1 = coord.tick();
        assert_eq!(snap1.auto_boost.state, AutoBoostState::Boosting);
        assert_eq!(snap1.auto_boost.active_boost_ip.as_deref(), Some("47.91.10.50"));
        assert!(snap1.qos.enabled);
        assert_eq!(snap1.auto_boost.ping_delta_ms, Some(30.0));

        *ip_slot.lock().unwrap() = Some(IpAddr::V4(Ipv4Addr::new(47, 91, 20, 60)));
        let snap2 = coord.tick();
        assert_eq!(snap2.auto_boost.state, AutoBoostState::Boosting);
        assert_eq!(snap2.auto_boost.active_boost_ip.as_deref(), Some("47.91.20.60"));
        assert_eq!(snap2.auto_boost.route_swaps, 1);

        *proc_slot.lock().unwrap() = None;
        let snap3 = coord.tick();
        assert_eq!(snap3.auto_boost.state, AutoBoostState::ExitDebouncing);
        assert!(snap3.auto_boost.exit_debounce_remaining_secs.is_some());

        *proc_slot.lock().unwrap() = Some(genshin_proc());
        let snap4 = coord.tick();
        assert_eq!(snap4.auto_boost.state, AutoBoostState::Boosting);

        *relay_state.lock().unwrap() = RelayConnectionState::Error;
        let snap5 = coord.tick();
        assert_eq!(snap5.auto_boost.state, AutoBoostState::FailOpen);
        assert_eq!(snap5.auto_boost.fail_open_count, 1);
        assert!(!snap5.split_tunnel.active);
    }
}
