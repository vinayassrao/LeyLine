use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use leyline_shared::{ActiveSplitRoute, EgressGuardStatus, SplitTunnelMode, SplitTunnelStatus};

use crate::current_unix_ms;
use crate::egress_socket::open_physical_bound_udp_socket;
use crate::error::EngineError;
use crate::ip_packet::{IcmpEchoLoopbackForwarder, NullInspectForwarder};
use crate::process_radar::is_process_elevated;
use crate::route_manager::{
    inspect_physical_egress, remove_host_split_route, validate_split_route_target,
    PhysicalEgressInspection, DEFAULT_TUNNEL_IPV4, DEFAULT_TUNNEL_METRIC, DEFAULT_TUNNEL_MTU,
    DEFAULT_TUNNEL_PREFIX_LEN,
};
use crate::traits::{SplitTunnelController, TunnelPacketForwarder};
use crate::wintun_ffi::{locate_wintun_dll_path, LEYLINE_ADAPTER_NAME};

#[cfg(windows)]
use crate::route_manager::{add_host_split_route, configure_wintun_interface};
#[cfg(windows)]
use crate::wintun_ffi::{
    WintunAdapter, WintunLibrary, WintunSession, LEYLINE_TUNNEL_TYPE, WINTUN_DEFAULT_RING_CAPACITY,
};

#[derive(Default)]
struct TunnelPacketCounters
{
    packets_rx: AtomicU64,
    packets_tx: AtomicU64,
    bytes_rx: AtomicU64,
    bytes_tx: AtomicU64,
}

struct ActiveTunnelInstance
{
    mode: SplitTunnelMode,
    routes: Vec<ActiveSplitRoute>,
    egress_guard: EgressGuardStatus,
    _guarded_egress_socket: Option<UdpSocket>,
    counters: Arc<TunnelPacketCounters>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    #[cfg(windows)]
    session: Option<Arc<WintunSession>>,
    #[cfg(windows)]
    adapter: Option<Arc<WintunAdapter>>,
}

impl ActiveTunnelInstance
{
    fn shutdown(&mut self)
    {
        self.stop_flag.store(true, Ordering::SeqCst);

        for route in self.routes.drain(..)
        {
            let _ = remove_host_split_route(&route);
        }

        let journal_path = crate::state_journal::default_state_journal_path();
        let mut journal = crate::state_journal::read_state_journal(&journal_path);
        if !journal.active_routes.is_empty()
        {
            journal.active_routes.clear();
            journal.updated_at_unix_ms = current_unix_ms();
            let _ = crate::state_journal::write_state_journal_atomic(&journal_path, &journal);
        }

        if let Some(handle) = self.worker.take()
        {
            let _ = handle.join();
        }

        #[cfg(windows)]
        {
            // Explicitly drop session before adapter so WintunEndSession runs before WintunCloseAdapter.
            let _ = self.session.take();
            let _ = self.adapter.take();
        }
    }
}

impl Drop for ActiveTunnelInstance
{
    fn drop(&mut self)
    {
        self.shutdown();
    }
}

fn format_egress_guard_status(
    egress: &PhysicalEgressInspection,
    bound_ok: bool,
    active_tunnel: bool,
) -> EgressGuardStatus
{
    let Some(if_idx) = egress.interface_index else
    {
        return EgressGuardStatus
        {
            physical_if_index: None,
            physical_adapter_name: None,
            clat_detected: egress.clat_detected,
            unicast_if_bound: false,
            detail: "No active physical egress adapter detected".to_string(),
        };
    };

    let opt_label = if egress.prefers_ipv6
    {
        "IPV6_UNICAST_IF"
    }
    else
    {
        "IP_UNICAST_IF"
    };
    let clat_note = if egress.clat_detected
    {
        if active_tunnel
        {
            " · 464XLAT overridden (metric 5)"
        }
        else
        {
            " · 464XLAT (CLAT) detected, metric=5 override armed"
        }
    }
    else
    {
        ""
    };
    let nic_label = egress
        .adapter_name
        .clone()
        .unwrap_or_else(|| format!("ifIndex #{if_idx}"));

    let detail = if active_tunnel && bound_ok
    {
        format!("Pinned outer UDP socket via {opt_label} to ifIndex #{if_idx}{clat_note}")
    }
    else if bound_ok
    {
        format!("Loop guard ready: {opt_label} verified on {nic_label}{clat_note}")
    }
    else
    {
        format!("Physical NIC found ({nic_label}), socket pin check pending{clat_note}")
    };

    EgressGuardStatus
    {
        physical_if_index: Some(if_idx),
        physical_adapter_name: egress.adapter_name.clone(),
        clat_detected: egress.clat_detected,
        unicast_if_bound: bound_ok,
        detail,
    }
}

fn build_idle_egress_guard() -> EgressGuardStatus
{
    let egress = inspect_physical_egress(LEYLINE_ADAPTER_NAME);
    let bound_ok = egress
        .interface_index
        .is_some_and(|idx| open_physical_bound_udp_socket(idx, egress.prefers_ipv6).is_ok());
    format_egress_guard_status(&egress, bound_ok, false)
}

/// Production Windows Layer-3 Wintun split-tunnel manager with RAII `/32` route cleanup.
pub struct WindowsSplitTunnelController
{
    active: Mutex<Option<ActiveTunnelInstance>>,
    idle_guard_cache: Mutex<EgressGuardStatus>,
    relay_forwarder: Mutex<Option<Arc<dyn TunnelPacketForwarder>>>,
}

impl Default for WindowsSplitTunnelController
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl WindowsSplitTunnelController
{
    pub fn new() -> Self
    {
        // Delete any persisted /32 routes before sweeping a stale LeylineTun adapter.
        let _ = crate::state_journal::recover_stale_network_state(
            &crate::state_journal::default_state_journal_path(),
        );

        Self
        {
            active: Mutex::new(None),
            idle_guard_cache: Mutex::new(build_idle_egress_guard()),
            relay_forwarder: Mutex::new(None),
        }
    }

    pub fn set_relay_forwarder(&self, forwarder: Arc<dyn TunnelPacketForwarder>)
    {
        if let Ok(mut guard) = self.relay_forwarder.lock()
        {
            *guard = Some(forwarder);
        }
    }

    pub fn refresh_idle_egress_guard(&self)
    {
        if let Ok(mut guard) = self.idle_guard_cache.lock()
        {
            *guard = build_idle_egress_guard();
        }
    }
}

impl SplitTunnelController for WindowsSplitTunnelController
{
    fn status(&self, candidate_game_ip: Option<IpAddr>) -> SplitTunnelStatus
    {
        let driver_available = locate_wintun_dll_path().is_some();
        let elevated = is_process_elevated();
        let candidate_str = candidate_game_ip.map(|ip| ip.to_string());
        let now = current_unix_ms();

        if let Ok(guard) = self.active.lock()
        {
            if let Some(ref inst) = *guard
            {
                let rx_pkts = inst.counters.packets_rx.load(Ordering::Relaxed);
                let tx_pkts = inst.counters.packets_tx.load(Ordering::Relaxed);
                let rx_bytes = inst.counters.bytes_rx.load(Ordering::Relaxed);
                let tx_bytes = inst.counters.bytes_tx.load(Ordering::Relaxed);
                let targets: Vec<String> = inst
                    .routes
                    .iter()
                    .map(|r| format!("{}/{}", r.destination_ip, r.prefix_len))
                    .collect();

                return SplitTunnelStatus
                {
                    driver_available,
                    is_elevated: elevated,
                    active: true,
                    mode: inst.mode,
                    adapter_name: LEYLINE_ADAPTER_NAME.to_string(),
                    tunnel_ip: Some(format!("{DEFAULT_TUNNEL_IPV4}/{DEFAULT_TUNNEL_PREFIX_LEN}")),
                    mtu: DEFAULT_TUNNEL_MTU,
                    interface_metric: DEFAULT_TUNNEL_METRIC,
                    active_routes: inst.routes.clone(),
                    candidate_game_ip: candidate_str,
                    egress_guard: inst.egress_guard.clone(),
                    packets_rx: rx_pkts,
                    packets_tx: tx_pkts,
                    bytes_rx: rx_bytes,
                    bytes_tx: tx_bytes,
                    detail: format!(
                        "{LEYLINE_ADAPTER_NAME} active (MTU {DEFAULT_TUNNEL_MTU}, metric {DEFAULT_TUNNEL_METRIC}) · routing [{}]",
                        targets.join(", ")
                    ),
                    updated_at_unix_ms: now,
                };
            }
        }

        let idle_egress = self
            .idle_guard_cache
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| build_idle_egress_guard());

        let detail = if !driver_available
        {
            "Signed wintun.dll missing — place official wintun.dll in src-tauri/resources."
                .to_string()
        }
        else if !elevated
        {
            "Standby — Administrator privileges required to create Wintun adapter & /32 routes."
                .to_string()
        }
        else
        {
            "Standby — Wintun driver ready. Start safe 198.18.0.254/32 self-test or custom /32 route."
                .to_string()
        };

        SplitTunnelStatus
        {
            driver_available,
            is_elevated: elevated,
            active: false,
            mode: SplitTunnelMode::VerifyLoopback,
            adapter_name: LEYLINE_ADAPTER_NAME.to_string(),
            tunnel_ip: None,
            mtu: DEFAULT_TUNNEL_MTU,
            interface_metric: DEFAULT_TUNNEL_METRIC,
            active_routes: Vec::new(),
            candidate_game_ip: candidate_str,
            egress_guard: idle_egress,
            packets_rx: 0,
            packets_tx: 0,
            bytes_rx: 0,
            bytes_tx: 0,
            detail,
            updated_at_unix_ms: now,
        }
    }

    fn start_tunnel(
        &self,
        target_ip: IpAddr,
        mode: SplitTunnelMode,
    ) -> Result<SplitTunnelStatus, EngineError>
    {
        let _prefix_len = validate_split_route_target(target_ip)?;
        if !is_process_elevated()
        {
            return Err(EngineError::Platform(
                "Administrator privileges required to start Wintun Layer-3 split-tunnel. Relaunch Leyline as Administrator."
                    .to_string(),
            ));
        }

        #[cfg(not(windows))]
        {
            let _ = mode;
            return Err(EngineError::Platform(
                "Wintun Layer-3 adapter is only supported on Windows".to_string(),
            ));
        }

        #[cfg(windows)]
        {
            let mut slot = self
                .active
                .lock()
                .map_err(|_| EngineError::LockPoisoned("WindowsSplitTunnelController::active"))?;

            if let Some(mut prev) = slot.take()
            {
                prev.shutdown();
            }

            let forwarder: Arc<dyn TunnelPacketForwarder> = match mode
            {
                SplitTunnelMode::VerifyLoopback => Arc::new(IcmpEchoLoopbackForwarder),
                SplitTunnelMode::EncryptedRelay => self
                    .relay_forwarder
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .ok_or_else(||
                    {
                        EngineError::Platform(
                            "Encrypted relay forwarder is not attached to split-tunnel controller"
                                .to_string(),
                        )
                    })?,
                SplitTunnelMode::CustomRoute => Arc::new(NullInspectForwarder),
            };

            // Pin the outer UDP socket to the physical NIC before bringing up Wintun routes.
            let phys = inspect_physical_egress(LEYLINE_ADAPTER_NAME);
            let phys_idx = phys.interface_index.ok_or_else(||
            {
                EngineError::Platform(
                    "Cannot start split-tunnel: no active physical network adapter found for IP_UNICAST_IF loop guard"
                        .to_string(),
                )
            })?;
            let guarded_socket = open_physical_bound_udp_socket(phys_idx, phys.prefers_ipv6)?;
            let egress_guard = format_egress_guard_status(&phys, true, true);

            // Start the Wintun ring session before IP configuration so NDIS media state is connected.
            let lib = WintunLibrary::load()?;
            let adapter =
                WintunAdapter::create(lib, LEYLINE_ADAPTER_NAME, LEYLINE_TUNNEL_TYPE)?;
            let session =
                WintunSession::start(Arc::clone(&adapter), WINTUN_DEFAULT_RING_CAPACITY)?;
            let if_index = configure_wintun_interface(
                adapter.luid(),
                DEFAULT_TUNNEL_IPV4,
                DEFAULT_TUNNEL_PREFIX_LEN,
                DEFAULT_TUNNEL_MTU,
                DEFAULT_TUNNEL_METRIC,
            )?;

            let planned_route = ActiveSplitRoute
            {
                destination_ip: target_ip.to_string(),
                prefix_len: if target_ip.is_ipv6()
                {
                    128
                }
                else
                {
                    32
                },
                interface_luid: adapter.luid(),
                interface_index: if_index,
                metric: DEFAULT_TUNNEL_METRIC,
            };
            // Persist the planned /32 route atomically before calling CreateIpForwardEntry2.
            let journal_path = crate::state_journal::default_state_journal_path();
            let mut journal = crate::state_journal::read_state_journal(&journal_path);
            journal.active_routes = vec![planned_route];
            journal.updated_at_unix_ms = current_unix_ms();
            let _ = crate::state_journal::write_state_journal_atomic(&journal_path, &journal);

            let route = match add_host_split_route(
                adapter.luid(),
                if_index,
                target_ip,
                DEFAULT_TUNNEL_METRIC,
            )
            {
                Ok(r) => r,
                Err(err) =>
                {
                    journal.active_routes.clear();
                    journal.updated_at_unix_ms = current_unix_ms();
                    let _ =
                        crate::state_journal::write_state_journal_atomic(&journal_path, &journal);
                    drop(session);
                    drop(adapter);
                    return Err(err);
                }
            };

            let counters = Arc::new(TunnelPacketCounters::default());
            let stop_flag = Arc::new(AtomicBool::new(false));
            let worker_session = Arc::clone(&session);
            let worker_counters = Arc::clone(&counters);
            let worker_stop = Arc::clone(&stop_flag);

            let worker = std::thread::spawn(move ||
            {
                while !worker_stop.load(Ordering::Relaxed)
                {
                    match worker_session.try_receive_packet()
                    {
                        Ok(Some(packet)) =>
                        {
                            worker_counters.packets_rx.fetch_add(1, Ordering::Relaxed);
                            worker_counters
                                .bytes_rx
                                .fetch_add(packet.len() as u64, Ordering::Relaxed);

                            if let Some(reply) = forwarder.handle_outbound_ip_packet(&packet)
                            {
                                if worker_session.send_packet(&reply).is_ok()
                                {
                                    worker_counters.packets_tx.fetch_add(1, Ordering::Relaxed);
                                    worker_counters
                                        .bytes_tx
                                        .fetch_add(reply.len() as u64, Ordering::Relaxed);
                                }
                            }
                        }
                        Ok(None) =>
                        {
                            let _ = worker_session.wait_read_ready(40);
                        }
                        Err(_) => break,
                    }
                }
            });

            *slot = Some(ActiveTunnelInstance
            {
                mode,
                routes: vec![route],
                egress_guard,
                _guarded_egress_socket: Some(guarded_socket),
                counters,
                stop_flag,
                worker: Some(worker),
                session: Some(session),
                adapter: Some(adapter),
            });
            drop(slot);

            Ok(self.status(None))
        }
    }

    fn stop_tunnel(&self) -> Result<SplitTunnelStatus, EngineError>
    {
        let mut slot = self
            .active
            .lock()
            .map_err(|_| EngineError::LockPoisoned("WindowsSplitTunnelController::active"))?;
        if let Some(mut inst) = slot.take()
        {
            inst.shutdown();
        }
        drop(slot);

        self.refresh_idle_egress_guard();
        Ok(self.status(None))
    }

    fn inject_inbound_ip_packet(&self, packet: &[u8]) -> Result<bool, EngineError>
    {
        #[cfg(not(windows))]
        {
            let _ = packet;
            Ok(false)
        }

        #[cfg(windows)]
        {
            let targets =
            {
                let guard = self.active.lock().map_err(|_|
                {
                    EngineError::LockPoisoned("WindowsSplitTunnelController::active")
                })?;
                guard
                    .as_ref()
                    .and_then(|inst| inst.session.as_ref().map(|s| (Arc::clone(s), Arc::clone(&inst.counters))))
            };

            let Some((session, counters)) = targets else
            {
                return Ok(false);
            };

            session.send_packet(packet)?;
            counters.packets_tx.fetch_add(1, Ordering::Relaxed);
            counters
                .bytes_tx
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
            Ok(true)
        }
    }
}
