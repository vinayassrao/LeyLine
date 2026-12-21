use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use leyline_protocol::{
    decode_transport_frame, derive_master_key, encode_transport_frame, TransportFrame,
    DEFAULT_DEV_PSK, SELF_TEST_VERIFY_IPV4,
};
use leyline_relay::{spawn_relay_server, RelayConfig, RunningRelayHandle};
use leyline_shared::{RelayNodeScore, RelayNodeSpec, RouteOptimizerStatus, StealthProfile};

use crate::diagnostics_tracker::compute_jitter_from_rtts;
use crate::error::EngineError;
use crate::relay_client::{open_client_relay_socket, perform_handshake};
use crate::traits::{
    DirectLinkBaseline, RedundancyTelemetry, RelayConnectRequest, RouteOptimizerController,
};
use crate::{current_unix_ms, round1};

const PARIS_PROBE_SAMPLES: usize = 4;
const PARIS_SAMPLE_TIMEOUT: Duration = Duration::from_millis(350);
const SECOND_LEG_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_REGISTERED_NODES: usize = 16;
const SCORE_JITTER_WEIGHT: f64 = 1.8;
const SCORE_LOSS_PCT_WEIGHT: f64 = 2.5;
const RELAY_SWITCH_HYSTERESIS_MS: f64 = 3.0;
const MIN_SWITCH_IMPROVEMENT_MS: f64 = 8.0;
const MIN_SWITCH_IMPROVEMENT_RATIO: f64 = 0.12;
const CONSECUTIVE_SWITCH_CONFIRMATIONS: u8 = 2;
const SWITCH_COOLDOWN: Duration = Duration::from_secs(45);

/// MIT RON / Valve SDR / Mudfish composite route cost (`lower = better`).
/// Penalizes jitter (`1.8x`) and packet loss (`2.5 ms` per `1%` loss) so stable relays beat spiky nodes.
pub fn compute_route_score(total_rtt_ms: f64, jitter_ms: f64, loss_pct: f64) -> f64
{
    round1(
        total_rtt_ms.max(0.0)
            + (SCORE_JITTER_WEIGHT * jitter_ms.max(0.0))
            + (SCORE_LOSS_PCT_WEIGHT * loss_pct.clamp(0.0, 100.0)),
    )
}

#[derive(Clone)]
struct ProbeNodeSnapshot
{
    id: String,
    label: String,
    endpoint: SocketAddr,
    psk: String,
    stealth_profile: StealthProfile,
    is_simulated_local: bool,
}

impl fmt::Debug for ProbeNodeSnapshot
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("ProbeNodeSnapshot")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("endpoint", &self.endpoint)
            .field("psk", &"<redacted>")
            .field("stealth_profile", &self.stealth_profile)
            .field("is_simulated_local", &self.is_simulated_local)
            .finish()
    }
}

struct RegisteredRelayNode
{
    spec: ProbeNodeSnapshot,
    embedded_handle: Option<RunningRelayHandle>,
}

impl RegisteredRelayNode
{
    fn to_public_spec(&self) -> RelayNodeSpec
    {
        RelayNodeSpec
        {
            id: self.spec.id.clone(),
            label: self.spec.label.clone(),
            endpoint: self.spec.endpoint.to_string(),
            stealth_profile: self.spec.stealth_profile,
            is_simulated_local: self.spec.is_simulated_local,
        }
    }
}

#[derive(Default)]
struct OptimizerBenchState
{
    scores: HashMap<String, RelayNodeScore>,
    primary_node_id: Option<String>,
    backup_node_id: Option<String>,
    pending_challenger_id: Option<String>,
    pending_challenger_streak: u8,
    last_primary_switch: Option<Instant>,
    probing: bool,
    last_probed_unix_ms: Option<u64>,
}

/// Executes a Paris-flow (constant 5-tuple UDP socket + constant QUIC DCID) multi-sample probe
/// against one candidate relay node, including an encrypted second-leg `TargetProbeRequest`.
fn paris_probe_single_node(
    node: &ProbeNodeSnapshot,
    target_ip: Ipv4Addr,
    target_port: u16,
) -> RelayNodeScore
{
    let unreachable_score = || RelayNodeScore
    {
        id: node.id.clone(),
        label: node.label.clone(),
        endpoint: node.endpoint.to_string(),
        stealth_profile: node.stealth_profile,
        is_simulated_local: node.is_simulated_local,
        reachable: false,
        client_to_relay_rtt_ms: None,
        relay_to_target_rtt_ms: None,
        estimated_total_rtt_ms: None,
        jitter_ms: None,
        loss_pct: 100.0,
        score: None,
        role: "Unreachable".to_string(),
    };

    let effective_psk = if node.psk.trim().is_empty()
    {
        DEFAULT_DEV_PSK
    }
    else
    {
        node.psk.trim()
    };
    let Ok(master_key) = derive_master_key(effective_psk) else
    {
        return unreachable_score();
    };
    let Ok(socket) = open_client_relay_socket(node.endpoint) else
    {
        return unreachable_score();
    };
    let Ok((session_id, keys)) = perform_handshake(&socket, &master_key, node.stealth_profile)
    else
    {
        return unreachable_score();
    };

    let _ = socket.set_read_timeout(Some(PARIS_SAMPLE_TIMEOUT));
    let epoch = Instant::now();
    let mut rtts_ms: Vec<f64> = Vec::with_capacity(PARIS_PROBE_SAMPLES);
    let mut seq: u64 = 1;
    let mut rx_buf = [0u8; 2048];

    for sample_idx in 0..PARIS_PROBE_SAMPLES
    {
        let sent_us = (epoch.elapsed().as_micros() as u64).max(1);
        let Ok(wire) = encode_transport_frame(
            &master_key,
            &keys.tx_key,
            &keys.quic_dcid,
            node.stealth_profile,
            session_id,
            seq,
            &TransportFrame::ProbePing(sent_us),
        )
        else
        {
            break;
        };
        seq += 1;

        if socket.send(&wire).is_err()
        {
            continue;
        }

        let sample_deadline = Instant::now() + PARIS_SAMPLE_TIMEOUT;
        while Instant::now() < sample_deadline
        {
            match socket.recv(&mut rx_buf)
            {
                Ok(len) =>
                {
                    if let Ok((rx_sid, _, TransportFrame::ProbePong(echo_us))) =
                        decode_transport_frame(
                            &rx_buf[..len],
                            &master_key,
                            &keys.rx_key,
                            node.stealth_profile,
                        )
                    {
                        if rx_sid == session_id && echo_us == sent_us
                        {
                            let now_us = (epoch.elapsed().as_micros() as u64).max(sent_us + 1);
                            let sample_ms = (now_us.saturating_sub(sent_us) as f64) / 1000.0;
                            rtts_ms.push(sample_ms.max(0.1));
                            break;
                        }
                    }
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => break,
            }
        }

        if sample_idx + 1 < PARIS_PROBE_SAMPLES
        {
            thread::sleep(Duration::from_millis(12));
        }
    }

    if rtts_ms.is_empty()
    {
        return unreachable_score();
    }

    let c2r_ms = round1(rtts_ms.iter().sum::<f64>() / (rtts_ms.len() as f64));
    let jitter_opt = compute_jitter_from_rtts(&rtts_ms).map(round1);
    let jitter_val = jitter_opt.unwrap_or(0.0);
    let lost = PARIS_PROBE_SAMPLES.saturating_sub(rtts_ms.len());
    let loss_pct = round1(((lost as f64) / (PARIS_PROBE_SAMPLES as f64)) * 100.0);

    // Measure second leg (Relay -> Game Target IP) over the same authenticated Paris flow
    let _ = socket.set_read_timeout(Some(SECOND_LEG_TIMEOUT));
    let mut second_leg_ms: Option<f64> = None;
    let probe_id: u32 = 0xD701;
    if let Ok(req_wire) = encode_transport_frame(
        &master_key,
        &keys.tx_key,
        &keys.quic_dcid,
        node.stealth_profile,
        session_id,
        seq,
        &TransportFrame::TargetProbeRequest
        {
            probe_id,
            target_ip,
            target_port,
        },
    )
    {
        if socket.send(&req_wire).is_ok()
        {
            let leg_deadline = Instant::now() + SECOND_LEG_TIMEOUT;
            while Instant::now() < leg_deadline
            {
                match socket.recv(&mut rx_buf)
                {
                    Ok(len) =>
                    {
                        if let Ok((
                            rx_sid,
                            _,
                            TransportFrame::TargetProbeResponse
                            {
                                probe_id: rx_pid,
                                reachable,
                                rtt_us,
                            },
                        )) = decode_transport_frame(
                            &rx_buf[..len],
                            &master_key,
                            &keys.rx_key,
                            node.stealth_profile,
                        )
                        {
                            if rx_sid == session_id && rx_pid == probe_id
                            {
                                if reachable
                                {
                                    second_leg_ms = Some(round1((f64::from(rtt_us)) / 1000.0));
                                }
                                break;
                            }
                        }
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
    }

    let total_ms = round1(c2r_ms + second_leg_ms.unwrap_or(0.0));
    let score = compute_route_score(total_ms, jitter_val, loss_pct);

    RelayNodeScore
    {
        id: node.id.clone(),
        label: node.label.clone(),
        endpoint: node.endpoint.to_string(),
        stealth_profile: node.stealth_profile,
        is_simulated_local: node.is_simulated_local,
        reachable: true,
        client_to_relay_rtt_ms: Some(c2r_ms),
        relay_to_target_rtt_ms: second_leg_ms,
        estimated_total_rtt_ms: Some(total_ms),
        jitter_ms: Some(jitter_val),
        loss_pct,
        score: Some(score),
        role: "Candidate".to_string(),
    }
}

fn execute_benchmark_pass(
    snapshots: &[ProbeNodeSnapshot],
    direct: DirectLinkBaseline,
    bench_state: &Mutex<OptimizerBenchState>,
)
{
    if snapshots.is_empty()
    {
        if let Ok(mut state) = bench_state.lock()
        {
            state.scores.clear();
            state.primary_node_id = None;
            state.backup_node_id = None;
            state.probing = false;
            state.last_probed_unix_ms = Some(current_unix_ms());
        }
        return;
    }

    let target_ip = direct.target_ipv4.unwrap_or(SELF_TEST_VERIFY_IPV4);
    let target_port = if direct.target_port == 0
    {
        443
    }
    else
    {
        direct.target_port
    };

    let mut measured: Vec<RelayNodeScore> = thread::scope(|scope|
    {
        let mut handles = Vec::with_capacity(snapshots.len());
        for snap in snapshots
        {
            handles.push(
                scope.spawn(move || paris_probe_single_node(snap, target_ip, target_port)),
            );
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    if let Ok(mut state) = bench_state.lock()
    {
        apply_anti_flap_policy(&mut measured, &mut state, Instant::now());
        state.scores.clear();
        for item in measured
        {
            state.scores.insert(item.id.clone(), item);
        }
        state.probing = false;
        state.last_probed_unix_ms = Some(current_unix_ms());
    }
}

fn exceeds_switch_threshold(incumbent_score: f64, challenger_score: f64) -> bool
{
    let delta = incumbent_score - challenger_score;
    if delta < MIN_SWITCH_IMPROVEMENT_MS
    {
        return false;
    }
    if incumbent_score <= 0.0
    {
        return false;
    }
    (delta / incumbent_score) >= MIN_SWITCH_IMPROVEMENT_RATIO
}

/// Applies anti-flapping hysteresis (minimum improvement margin, consecutive probe confirmations,
/// and switch cooldown) before promoting a challenger over a reachable primary relay.
fn apply_anti_flap_policy(
    results: &mut [RelayNodeScore],
    state: &mut OptimizerBenchState,
    now: Instant,
) -> (Option<String>, Option<String>)
{
    let (best_id_opt, _) = evaluate_and_rank_scores(results);
    let Some(best_id) = best_id_opt else
    {
        state.pending_challenger_id = None;
        state.pending_challenger_streak = 0;
        return (None, None);
    };

    let selected_primary = match state.primary_node_id.clone()
    {
        None =>
        {
            state.pending_challenger_id = None;
            state.pending_challenger_streak = 0;
            state.last_primary_switch = Some(now);
            best_id
        }
        Some(incumbent_id) if incumbent_id == best_id =>
        {
            state.pending_challenger_id = None;
            state.pending_challenger_streak = 0;
            incumbent_id
        }
        Some(incumbent_id) =>
        {
            let incumbent_score = results
                .iter()
                .find(|r| r.id == incumbent_id && r.reachable)
                .and_then(|r| r.score);
            let challenger_score = results
                .iter()
                .find(|r| r.id == best_id && r.reachable)
                .and_then(|r| r.score);

            match (incumbent_score, challenger_score)
            {
                (None, _) =>
                {
                    // Fail over immediately if the active primary disappeared or became unreachable.
                    state.pending_challenger_id = None;
                    state.pending_challenger_streak = 0;
                    state.last_primary_switch = Some(now);
                    best_id
                }
                (Some(inc_s), Some(ch_s)) =>
                {
                    let cooldown_active = state
                        .last_primary_switch
                        .is_some_and(|ts| now.saturating_duration_since(ts) < SWITCH_COOLDOWN);
                    if !exceeds_switch_threshold(inc_s, ch_s)
                    {
                        state.pending_challenger_id = None;
                        state.pending_challenger_streak = 0;
                        incumbent_id
                    }
                    else
                    {
                        if state.pending_challenger_id.as_deref() == Some(best_id.as_str())
                        {
                            state.pending_challenger_streak =
                                state.pending_challenger_streak.saturating_add(1);
                        }
                        else
                        {
                            state.pending_challenger_id = Some(best_id.clone());
                            state.pending_challenger_streak = 1;
                        }

                        if !cooldown_active
                            && state.pending_challenger_streak >= CONSECUTIVE_SWITCH_CONFIRMATIONS
                        {
                            state.pending_challenger_id = None;
                            state.pending_challenger_streak = 0;
                            state.last_primary_switch = Some(now);
                            best_id
                        }
                        else
                        {
                            incumbent_id
                        }
                    }
                }
                _ => incumbent_id,
            }
        }
    };

    let mut ranked_backup_indices: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.reachable && r.score.is_some() && r.id != selected_primary)
        .map(|(i, _)| i)
        .collect();
    ranked_backup_indices.sort_by(|&a, &b|
    {
        let sa = results[a].score.unwrap_or(f64::MAX);
        let sb = results[b].score.unwrap_or(f64::MAX);
        sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
    });

    let backup_id = ranked_backup_indices
        .first()
        .map(|&idx| results[idx].id.clone());

    for node in results.iter_mut()
    {
        if node.id == selected_primary
        {
            node.role = "Primary".to_string();
        }
        else if backup_id.as_deref() == Some(node.id.as_str())
        {
            node.role = "Backup (Warm Standby)".to_string();
        }
        else if node.reachable
        {
            node.role = "Candidate".to_string();
        }
        else
        {
            node.role = "Unreachable".to_string();
        }
    }

    state.primary_node_id = Some(selected_primary.clone());
    state.backup_node_id = backup_id.clone();
    (Some(selected_primary), backup_id)
}

fn evaluate_and_rank_scores(results: &mut [RelayNodeScore]) -> (Option<String>, Option<String>)
{
    let mut ranked_indices: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.reachable && r.score.is_some())
        .map(|(i, _)| i)
        .collect();

    ranked_indices.sort_by(|&a, &b|
    {
        let sa = results[a].score.unwrap_or(f64::MAX);
        let sb = results[b].score.unwrap_or(f64::MAX);
        sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut primary_id = None;
    let mut backup_id = None;

    for (rank, &idx) in ranked_indices.iter().enumerate()
    {
        if rank == 0
        {
            results[idx].role = "Primary".to_string();
            primary_id = Some(results[idx].id.clone());
        }
        else if rank == 1
        {
            results[idx].role = "Backup (Warm Standby)".to_string();
            backup_id = Some(results[idx].id.clone());
        }
        else
        {
            results[idx].role = "Candidate".to_string();
        }
    }

    (primary_id, backup_id)
}

/// Day 7 Multi-Node Route Optimizer managing candidate Linux VPS relays (and local simulated
/// 3-node test clusters), Paris-flow ECMP-locked probing, and Direct vs Relay decision scoring.
pub struct MultiNodeRouteOptimizer
{
    nodes: Arc<Mutex<Vec<RegisteredRelayNode>>>,
    bench_state: Arc<Mutex<OptimizerBenchState>>,
    next_id_seq: Mutex<u64>,
}

impl Default for MultiNodeRouteOptimizer
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl MultiNodeRouteOptimizer
{
    pub fn new() -> Self
    {
        Self
        {
            nodes: Arc::new(Mutex::new(Vec::new())),
            bench_state: Arc::new(Mutex::new(OptimizerBenchState::default())),
            next_id_seq: Mutex::new(1),
        }
    }

    fn alloc_node_id(&self, prefix: &str) -> String
    {
        let seq = if let Ok(mut guard) = self.next_id_seq.lock()
        {
            let cur = *guard;
            *guard += 1;
            cur
        }
        else
        {
            1
        };
        format!("{prefix}-{seq}")
    }

    /// Runs a synchronous Paris-flow benchmark across all registered nodes (used by background
    /// triggers and deterministic integration tests).
    pub fn run_benchmark_blocking(&self, direct: DirectLinkBaseline)
    {
        let snapshots: Vec<ProbeNodeSnapshot> = match self.nodes.lock()
        {
            Ok(guard) => guard.iter().map(|n| n.spec.clone()).collect(),
            Err(_) => return,
        };
        execute_benchmark_pass(&snapshots, direct, &self.bench_state);
    }
}

impl Drop for MultiNodeRouteOptimizer
{
    fn drop(&mut self)
    {
        self.shutdown();
    }
}

impl RouteOptimizerController for MultiNodeRouteOptimizer
{
    fn status(&self, direct: DirectLinkBaseline, red: RedundancyTelemetry) -> RouteOptimizerStatus
    {
        let direct_score = direct.rtt_ms.map(|rtt|
        {
            compute_route_score(rtt, direct.jitter_ms.unwrap_or(0.0), direct.loss_pct)
        });

        let specs: Vec<ProbeNodeSnapshot> = self
            .nodes
            .lock()
            .map(|g| g.iter().map(|n| n.spec.clone()).collect())
            .unwrap_or_default();

        let (mut node_rows, primary_id, backup_id, probing, last_probed) =
            if let Ok(state) = self.bench_state.lock()
            {
                let rows: Vec<RelayNodeScore> = specs
                    .iter()
                    .map(|sp|
                    {
                        state.scores.get(&sp.id).cloned().unwrap_or_else(|| RelayNodeScore
                        {
                            id: sp.id.clone(),
                            label: sp.label.clone(),
                            endpoint: sp.endpoint.to_string(),
                            stealth_profile: sp.stealth_profile,
                            is_simulated_local: sp.is_simulated_local,
                            reachable: false,
                            client_to_relay_rtt_ms: None,
                            relay_to_target_rtt_ms: None,
                            estimated_total_rtt_ms: None,
                            jitter_ms: None,
                            loss_pct: 0.0,
                            score: None,
                            role: "Pending Probe".to_string(),
                        })
                    })
                    .collect();
                (
                    rows,
                    state.primary_node_id.clone(),
                    state.backup_node_id.clone(),
                    state.probing,
                    state.last_probed_unix_ms,
                )
            }
            else
            {
                (Vec::new(), None, None, false, None)
            };

        node_rows.sort_by(|a, b|
        {
            let sa = a.score.unwrap_or(f64::MAX);
            let sb = b.score.unwrap_or(f64::MAX);
            sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
        });

        let best_relay = primary_id
            .as_ref()
            .and_then(|pid| node_rows.iter().find(|n| &n.id == pid));

        let (recommended_action, estimated_improvement_ms) = match (best_relay, direct_score)
        {
            (None, _) if specs.is_empty() => (
                "Add Linux VPS relay nodes or seed the Simulated 3-Node Mesh to benchmark multi-path routes."
                    .to_string(),
                None,
            ),
            (None, _) if probing => (
                "Running Paris-flow constant-5-tuple relay probes...".to_string(),
                None,
            ),
            (None, _) => (
                "Click 'Probe All Nodes' to measure Client->Relay + Relay->Target scores."
                    .to_string(),
                None,
            ),
            (Some(best), Some(d_score)) =>
            {
                let r_score = best.score.unwrap_or(f64::MAX);
                let r_rtt = best.estimated_total_rtt_ms.unwrap_or(r_score);
                let d_rtt = direct.rtt_ms.unwrap_or(d_score);
                let rtt_gain = round1(d_rtt - r_rtt);
                if r_score + RELAY_SWITCH_HYSTERESIS_MS < d_score
                {
                    (
                        format!(
                            "Recommended: Route via '{}' (score {r_score:.1} vs Direct {d_score:.1}, est. {r_rtt:.1} ms total)",
                            best.label
                        ),
                        Some(rtt_gain),
                    )
                }
                else
                {
                    (
                        format!(
                            "Direct ISP path is optimal (score {d_score:.1} vs best relay '{}' {r_score:.1})",
                            best.label
                        ),
                        Some(rtt_gain),
                    )
                }
            }
            (Some(best), None) =>
            {
                let r_score = best.score.unwrap_or(0.0);
                let r_rtt = best.estimated_total_rtt_ms.unwrap_or(0.0);
                (
                    format!(
                        "Best candidate relay: '{}' ({r_rtt:.1} ms total, score {r_score:.1}) — launch Genshin or pin a target IP to compare Direct",
                        best.label
                    ),
                    None,
                )
            }
        };

        RouteOptimizerStatus
        {
            direct_rtt_ms: direct.rtt_ms,
            direct_jitter_ms: direct.jitter_ms,
            direct_loss_pct: direct.loss_pct,
            direct_score,
            recommended_action,
            estimated_improvement_ms,
            redundancy_mode: red.mode,
            active_redundancy: red.active_state,
            primary_node_id: primary_id,
            backup_node_id: backup_id,
            fec_frames_tx: red.fec_frames_tx,
            fec_recoveries: red.fec_recoveries,
            dual_path_duplicates_tx: red.dual_path_duplicates_tx,
            dedup_drops: red.dedup_drops,
            probing,
            last_probed_unix_ms: last_probed,
            nodes: node_rows,
        }
    }

    fn upsert_node(
        &self,
        label: String,
        endpoint: SocketAddr,
        psk: String,
        stealth_profile: StealthProfile,
    ) -> Result<RelayNodeSpec, EngineError>
    {
        if endpoint.ip().is_unspecified() || endpoint.port() == 0
        {
            return Err(EngineError::Platform(format!(
                "Invalid relay node endpoint '{endpoint}'"
            )));
        }

        let clean_label = if label.trim().is_empty()
        {
            format!("Relay {endpoint}")
        }
        else
        {
            label.trim().to_string()
        };
        let clean_psk = if psk.trim().is_empty()
        {
            DEFAULT_DEV_PSK.to_string()
        }
        else
        {
            psk.trim().to_string()
        };
        let _ = derive_master_key(&clean_psk).map_err(|e| EngineError::Platform(e.to_string()))?;

        let mut guard = self
            .nodes
            .lock()
            .map_err(|_| EngineError::LockPoisoned("MultiNodeRouteOptimizer::nodes"))?;

        if let Some(existing) = guard.iter_mut().find(|n| n.spec.endpoint == endpoint)
        {
            existing.spec.label = clean_label;
            existing.spec.psk = clean_psk;
            existing.spec.stealth_profile = stealth_profile;
            return Ok(existing.to_public_spec());
        }

        if guard.len() >= MAX_REGISTERED_NODES
        {
            return Err(EngineError::Platform(format!(
                "Maximum of {MAX_REGISTERED_NODES} relay nodes reached"
            )));
        }

        let id = self.alloc_node_id("vps");
        let entry = RegisteredRelayNode
        {
            spec: ProbeNodeSnapshot
            {
                id,
                label: clean_label,
                endpoint,
                psk: clean_psk,
                stealth_profile,
                is_simulated_local: false,
            },
            embedded_handle: None,
        };
        let pub_spec = entry.to_public_spec();
        guard.push(entry);
        Ok(pub_spec)
    }

    fn remove_node(&self, node_id: &str) -> Result<(), EngineError>
    {
        let mut guard = self
            .nodes
            .lock()
            .map_err(|_| EngineError::LockPoisoned("MultiNodeRouteOptimizer::nodes"))?;

        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(guard.len());
        for mut item in guard.drain(..)
        {
            if item.spec.id == node_id
            {
                if let Some(mut srv) = item.embedded_handle.take()
                {
                    srv.shutdown();
                }
                removed.push(item);
            }
            else
            {
                kept.push(item);
            }
        }
        *guard = kept;
        drop(guard);

        if let Ok(mut state) = self.bench_state.lock()
        {
            state.scores.remove(node_id);
            if state.primary_node_id.as_deref() == Some(node_id)
            {
                state.primary_node_id = None;
            }
            if state.backup_node_id.as_deref() == Some(node_id)
            {
                state.backup_node_id = None;
            }
        }
        let _ = removed;
        Ok(())
    }

    fn seed_local_simulated_mesh(&self) -> Result<Vec<RelayNodeSpec>, EngineError>
    {
        let mut guard = self
            .nodes
            .lock()
            .map_err(|_| EngineError::LockPoisoned("MultiNodeRouteOptimizer::nodes"))?;

        // Shut down any existing local simulated nodes first while preserving user remote VPS nodes.
        let mut retained = Vec::new();
        for mut item in guard.drain(..)
        {
            if item.spec.is_simulated_local
            {
                if let Some(mut srv) = item.embedded_handle.take()
                {
                    srv.shutdown();
                }
            }
            else
            {
                retained.push(item);
            }
        }
        *guard = retained;

        let presets = [
            (
                "Singapore Edge PoP (Sim)",
                StealthProfile::QuicMasque443,
                4u16,
                16u16,
            ),
            (
                "Mumbai Peering PoP (Sim)",
                StealthProfile::QuicMasque443,
                2u16,
                42u16,
            ),
            (
                "Tokyo Transit PoP (Sim)",
                StealthProfile::Standard,
                18u16,
                54u16,
            ),
        ];

        let sim_psk = DEFAULT_DEV_PSK.to_string();
        let mut created_specs = Vec::with_capacity(presets.len());

        for (label, profile, client_delay_ms, target_rtt_ms) in presets
        {
            let srv = spawn_relay_server(RelayConfig
            {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                psk: sim_psk.clone(),
                stealth_profile: profile,
                allow_loopback_targets_for_test: true,
                simulated_client_delay_ms: client_delay_ms,
                simulated_target_rtt_ms: target_rtt_ms,
                ..RelayConfig::default()
            })
            .map_err(EngineError::Platform)?;

            let addr = srv.local_addr();
            let id = self.alloc_node_id("sim");
            let entry = RegisteredRelayNode
            {
                spec: ProbeNodeSnapshot
                {
                    id,
                    label: label.to_string(),
                    endpoint: addr,
                    psk: sim_psk.clone(),
                    stealth_profile: profile,
                    is_simulated_local: true,
                },
                embedded_handle: Some(srv),
            };
            created_specs.push(entry.to_public_spec());
            guard.push(entry);
        }

        Ok(created_specs)
    }

    fn trigger_benchmark(&self, direct: DirectLinkBaseline) -> Result<(), String>
    {
        {
            let Ok(mut state) = self.bench_state.lock() else
            {
                return Err("Failed to acquire route optimizer benchmark lock".to_string());
            };
            if state.probing
            {
                return Ok(());
            }
            state.probing = true;
        }

        let snapshots: Vec<ProbeNodeSnapshot> = self
            .nodes
            .lock()
            .map_err(|_| "Failed to acquire relay nodes lock".to_string())?
            .iter()
            .map(|n| n.spec.clone())
            .collect();

        let bench_state = Arc::clone(&self.bench_state);
        thread::spawn(move ||
        {
            execute_benchmark_pass(&snapshots, direct, &bench_state);
        });

        Ok(())
    }

    fn best_connect_request(&self) -> Result<(String, RelayConnectRequest), EngineError>
    {
        let (primary_id, has_probed) = self
            .bench_state
            .lock()
            .ok()
            .map(|s| (s.primary_node_id.clone(), s.last_probed_unix_ms.is_some()))
            .unwrap_or((None, false));

        if has_probed && primary_id.is_none()
        {
            return Err(EngineError::Platform(
                "All probed relay nodes were unreachable — verify VPS IP:port, UDP firewall, and PSK"
                    .to_string(),
            ));
        }

        let guard = self
            .nodes
            .lock()
            .map_err(|_| EngineError::LockPoisoned("MultiNodeRouteOptimizer::nodes"))?;

        let chosen = if let Some(ref pid) = primary_id
        {
            guard.iter().find(|n| &n.spec.id == pid)
        }
        else
        {
            guard.first()
        };

        let Some(node) = chosen else
        {
            return Err(EngineError::Platform(
                "No reachable relay node available — seed Simulated 3-Node Mesh or add a Linux VPS node first"
                    .to_string(),
            ));
        };

        Ok((
            node.spec.label.clone(),
            RelayConnectRequest
            {
                endpoint: Some(node.spec.endpoint),
                psk: node.spec.psk.clone(),
                stealth_profile: node.spec.stealth_profile,
                use_local_test_relay: false,
            },
        ))
    }

    fn shutdown(&self)
    {
        if let Ok(mut guard) = self.nodes.lock()
        {
            for mut item in guard.drain(..)
            {
                if let Some(mut srv) = item.embedded_handle.take()
                {
                    srv.shutdown();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn composite_route_score_penalizes_jitter_and_loss_over_spiky_min_ping()
    {
        let stable_score = compute_route_score(68.0, 2.0, 0.0);
        let spiky_score = compute_route_score(60.0, 15.0, 4.0);
        assert!(stable_score < spiky_score);
    }

    #[test]
    fn simulated_three_node_mesh_benchmarks_ranks_primary_and_backup_via_paris_flow()
    {
        let opt = MultiNodeRouteOptimizer::new();
        let seeded = opt.seed_local_simulated_mesh().unwrap();
        assert_eq!(seeded.len(), 3);

        let baseline = DirectLinkBaseline
        {
            target_ipv4: Some(SELF_TEST_VERIFY_IPV4),
            target_port: 22101,
            rtt_ms: Some(185.0),
            jitter_ms: Some(12.0),
            loss_pct: 0.0,
        };
        opt.run_benchmark_blocking(baseline);

        let snap = opt.status(
            baseline,
            RedundancyTelemetry
            {
                mode: leyline_shared::RedundancyMode::Adaptive,
                active_state: leyline_shared::ActiveRedundancyState::CleanSinglePath,
                fec_frames_tx: 0,
                fec_recoveries: 0,
                dual_path_duplicates_tx: 0,
                dedup_drops: 0,
            },
        );
        assert_eq!(snap.nodes.len(), 3);
        assert!(snap.nodes.iter().all(|n| n.reachable));
        assert_eq!(snap.nodes[0].role, "Primary");
        assert!(snap.nodes[0].label.contains("Singapore"));
        assert_eq!(snap.nodes[1].role, "Backup (Warm Standby)");
        assert!(snap.nodes[1].label.contains("Mumbai"));
        assert_eq!(snap.nodes[2].role, "Candidate");
        assert!(snap.estimated_improvement_ms.unwrap() > 100.0);

        let (best_label, req) = opt.best_connect_request().unwrap();
        assert!(best_label.contains("Singapore"));
        assert!(req.endpoint.is_some());

        opt.shutdown();
    }

    fn mock_node_score(id: &str, score: f64, reachable: bool) -> RelayNodeScore
    {
        RelayNodeScore
        {
            id: id.to_string(),
            label: id.to_string(),
            endpoint: "127.0.0.1:51820".to_string(),
            stealth_profile: StealthProfile::Standard,
            is_simulated_local: true,
            reachable,
            client_to_relay_rtt_ms: Some(score),
            relay_to_target_rtt_ms: Some(0.0),
            estimated_total_rtt_ms: Some(score),
            jitter_ms: Some(0.0),
            loss_pct: 0.0,
            score: if reachable
            {
                Some(score)
            }
            else
            {
                None
            },
            role: "Candidate".to_string(),
        }
    }

    #[test]
    fn anti_flap_policy_enforces_margin_confirmations_cooldown_and_failover()
    {
        let mut state = OptimizerBenchState::default();
        let t0 = Instant::now();

        let mut pass1 = vec![
            mock_node_score("a", 80.0, true),
            mock_node_score("b", 95.0, true),
        ];
        let (p, b) = apply_anti_flap_policy(&mut pass1, &mut state, t0);
        assert_eq!(p.as_deref(), Some("a"));
        assert_eq!(b.as_deref(), Some("b"));

        // Small improvement (80 -> 75, only 5ms / 6.25%) must not switch.
        let mut pass2 = vec![
            mock_node_score("a", 80.0, true),
            mock_node_score("b", 75.0, true),
        ];
        let (p, _) = apply_anti_flap_policy(&mut pass2, &mut state, t0 + Duration::from_secs(60));
        assert_eq!(p.as_deref(), Some("a"));

        // Large improvement (80 -> 60, 20ms / 25%) on first confirmation still waits for pass 2.
        let mut pass3 = vec![
            mock_node_score("a", 80.0, true),
            mock_node_score("b", 60.0, true),
        ];
        let (p, _) = apply_anti_flap_policy(&mut pass3, &mut state, t0 + Duration::from_secs(61));
        assert_eq!(p.as_deref(), Some("a"));

        // Second consecutive confirmation inside cooldown still waits for cooldown expiry.
        let mut pass4 = vec![
            mock_node_score("a", 80.0, true),
            mock_node_score("b", 60.0, true),
        ];
        let (p, _) = apply_anti_flap_policy(&mut pass4, &mut state, t0 + Duration::from_secs(10));
        assert_eq!(p.as_deref(), Some("a"));

        // Once cooldown has elapsed AND challenger has >=2 confirmations, primary switches to "b".
        let mut pass5 = vec![
            mock_node_score("a", 80.0, true),
            mock_node_score("b", 60.0, true),
        ];
        let (p, bk) = apply_anti_flap_policy(&mut pass5, &mut state, t0 + Duration::from_secs(65));
        assert_eq!(p.as_deref(), Some("b"));
        assert_eq!(bk.as_deref(), Some("a"));
        assert_eq!(pass5[1].role, "Primary");

        // Unreachable incumbent fails over immediately even during cooldown.
        let mut pass6 = vec![
            mock_node_score("a", 82.0, true),
            mock_node_score("b", 60.0, false),
        ];
        let (p, _) = apply_anti_flap_policy(&mut pass6, &mut state, t0 + Duration::from_secs(66));
        assert_eq!(p.as_deref(), Some("a"));
    }
}
