use std::net::IpAddr;
use std::sync::Arc;

use leyline_shared::{TracerouteHop, TracerouteReport};

use crate::traits::{LatencyProber, ProbeOutcome, ProbeStrategy, RouteTracer};
use crate::{current_unix_ms, round1};

const PROBES_PER_HOP: usize = 2;
const HOP_PROBE_TIMEOUT_MS: u32 = 1200;
const BOTTLENECK_JUMP_MS: f64 = 35.0;
const BOTTLENECK_LOSS_PCT: f64 = 20.0;
const MAX_TRAILING_TIMEOUTS: usize = 4;

/// Raw measurements collected for a single TTL hop before bottleneck analysis.
#[derive(Debug, Clone)]
pub struct RawHopMeasurement
{
    pub hop_number: u8,
    pub hop_ip: Option<IpAddr>,
    pub rtts_ms: Vec<f64>,
    pub probes_sent: usize,
    pub reached_destination: bool,
}

/// Concurrent MTR-style hop-by-hop tracer built atop any `LatencyProber`.
pub struct IcmpRouteTracer
{
    prober: Arc<dyn LatencyProber>,
}

impl IcmpRouteTracer
{
    pub fn new(prober: Arc<dyn LatencyProber>) -> Self
    {
        Self { prober }
    }
}

impl RouteTracer for IcmpRouteTracer
{
    fn trace_route(&self, target: IpAddr, max_hops: u8) -> TracerouteReport
    {
        let hops_limit = max_hops.clamp(1, 30);
        let raw_hops: Vec<RawHopMeasurement> = std::thread::scope(|scope|
        {
            let mut handles = Vec::with_capacity(usize::from(hops_limit));
            for ttl in 1..=hops_limit
            {
                let prober = Arc::clone(&self.prober);
                handles.push(scope.spawn(move ||
                {
                    // Slight stagger avoids tripping CGNAT/router ICMP burst rate-limits.
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(ttl) * 15));
                    probe_single_hop(&*prober, target, ttl)
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        build_traceroute_report(target, raw_hops, current_unix_ms())
    }
}

fn probe_single_hop(prober: &dyn LatencyProber, target: IpAddr, ttl: u8) -> RawHopMeasurement
{
    let mut hop_ip = None;
    let mut rtts_ms = Vec::with_capacity(PROBES_PER_HOP);
    let mut reached_destination = false;

    for _ in 0..PROBES_PER_HOP
    {
        match prober.probe(
            target,
            HOP_PROBE_TIMEOUT_MS,
            ProbeStrategy::Icmp
            {
                ttl: Some(ttl),
                tcp_fallback_port: None,
            },
        )
        {
            ProbeOutcome::Reached
            {
                responder, rtt_ms, ..
            } =>
            {
                hop_ip = Some(responder);
                rtts_ms.push(rtt_ms);
                reached_destination = true;
            }
            ProbeOutcome::HopExpired { responder, rtt_ms } =>
            {
                if hop_ip.is_none()
                {
                    hop_ip = Some(responder);
                }
                rtts_ms.push(rtt_ms);
            }
            ProbeOutcome::TimedOut => {}
        }
    }

    RawHopMeasurement
    {
        hop_number: ttl,
        hop_ip,
        rtts_ms,
        probes_sent: PROBES_PER_HOP,
        reached_destination,
    }
}

/// Converts raw per-TTL probe measurements into a trimmed, bottleneck-annotated `TracerouteReport`.
pub fn build_traceroute_report(
    target: IpAddr,
    mut raw_hops: Vec<RawHopMeasurement>,
    completed_at_unix_ms: u64,
) -> TracerouteReport
{
    raw_hops.sort_by_key(|h| h.hop_number);

    let dest_idx = raw_hops.iter().position(|h| h.reached_destination);
    let cutoff = match dest_idx
    {
        Some(idx) => idx + 1,
        None =>
        {
            let last_responsive = raw_hops.iter().rposition(|h| h.hop_ip.is_some());
            match last_responsive
            {
                Some(idx) => (idx + 1 + MAX_TRAILING_TIMEOUTS).min(raw_hops.len()),
                None => raw_hops.len().min(6),
            }
        }
    };

    let trimmed = &raw_hops[..cutoff];
    let mut hops = Vec::with_capacity(trimmed.len());
    let mut prev_avg_rtt: Option<f64> = None;
    let mut worst_jump: Option<(u8, String, f64)> = None;

    for raw in trimmed
    {
        let probes_sent = raw.probes_sent.max(1);
        let lost = probes_sent.saturating_sub(raw.rtts_ms.len());
        let loss_pct = round1((lost as f64 / probes_sent as f64) * 100.0);

        let avg_rtt_ms = if raw.rtts_ms.is_empty()
        {
            None
        }
        else
        {
            Some(round1(
                raw.rtts_ms.iter().sum::<f64>() / raw.rtts_ms.len() as f64,
            ))
        };
        let min_rtt_ms = raw.rtts_ms.iter().copied().reduce(f64::min).map(round1);
        let max_rtt_ms = raw.rtts_ms.iter().copied().reduce(f64::max).map(round1);

        let delta_ms = match (avg_rtt_ms, prev_avg_rtt)
        {
            (Some(curr), Some(prev)) => Some(round1(curr - prev)),
            _ => None,
        };

        let jump_spike = delta_ms.is_some_and(|d| d >= BOTTLENECK_JUMP_MS);
        let loss_spike = raw.hop_ip.is_some() && loss_pct >= BOTTLENECK_LOSS_PCT;
        let is_bottleneck = jump_spike || loss_spike;

        if let (Some(delta), Some(ip)) = (delta_ms, raw.hop_ip)
        {
            if delta >= BOTTLENECK_JUMP_MS
                && worst_jump
                    .as_ref()
                    .is_none_or(|(_, _, best_d)| delta > *best_d)
            {
                worst_jump = Some((raw.hop_number, ip.to_string(), delta));
            }
        }

        if let Some(avg) = avg_rtt_ms
        {
            prev_avg_rtt = Some(avg);
        }

        hops.push(TracerouteHop
        {
            hop_number: raw.hop_number,
            hop_ip: raw.hop_ip.map(|ip| ip.to_string()),
            avg_rtt_ms,
            min_rtt_ms,
            max_rtt_ms,
            loss_pct,
            delta_ms,
            is_destination: raw.reached_destination,
            is_bottleneck,
        });
    }

    let reached_destination = dest_idx.is_some();
    let bottleneck_summary = match worst_jump
    {
        Some((hop, ip, delta)) =>
        {
            format!("Largest latency jump: +{delta:.1} ms at Hop {hop} ({ip})")
        }
        None if reached_destination =>
        {
            "Clean route — no sharp per-hop latency jumps detected".to_string()
        }
        None =>
        {
            "Destination did not reply to ICMP TTL probes (final hop may block ICMP)".to_string()
        }
    };

    TracerouteReport
    {
        target_ip: target.to_string(),
        completed_at_unix_ms,
        reached_destination,
        total_hops: hops.len(),
        bottleneck_summary,
        hops,
    }
}

#[cfg(test)]
mod tests
{
    use std::net::Ipv4Addr;

    use leyline_shared::ProbeMethod;

    use super::*;

    struct MockRouteProber;
    impl LatencyProber for MockRouteProber
    {
        fn probe(&self, target: IpAddr, _timeout_ms: u32, strategy: ProbeStrategy) -> ProbeOutcome
        {
            let ttl = match strategy
            {
                ProbeStrategy::Icmp { ttl, .. } => ttl,
                ProbeStrategy::TcpOnly { .. } => None,
            };
            match ttl.unwrap_or(64)
            {
                1 => ProbeOutcome::HopExpired
                {
                    responder: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                    rtt_ms: 2.0,
                },
                2 => ProbeOutcome::HopExpired
                {
                    responder: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                    rtt_ms: 11.0,
                },
                3 => ProbeOutcome::HopExpired
                {
                    responder: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                    rtt_ms: 68.0,
                },
                4 => ProbeOutcome::Reached
                {
                    responder: target,
                    rtt_ms: 72.0,
                    method: ProbeMethod::Icmp,
                },
                _ => ProbeOutcome::TimedOut,
            }
        }
    }

    #[test]
    fn traces_hops_stops_at_destination_and_flags_bottleneck_jump()
    {
        let tracer = IcmpRouteTracer::new(Arc::new(MockRouteProber));
        let target = IpAddr::V4(Ipv4Addr::new(47, 91, 10, 1));
        let report = tracer.trace_route(target, 16);

        assert!(report.reached_destination);
        assert_eq!(report.total_hops, 4);
        assert!(!report.hops[0].is_bottleneck);
        assert!(!report.hops[1].is_bottleneck);
        // Hop 3 jumped +57.0 ms (11.0 -> 68.0)
        assert!(report.hops[2].is_bottleneck);
        assert_eq!(report.hops[2].delta_ms, Some(57.0));
        assert!(report.hops[3].is_destination);
        assert!(report.bottleneck_summary.contains("Hop 3"));
    }
}
