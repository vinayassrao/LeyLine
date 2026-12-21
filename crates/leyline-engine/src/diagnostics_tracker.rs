use std::collections::VecDeque;
use std::net::IpAddr;

use leyline_shared::{LatencyMetricsSnapshot, PingSample, ProbeMethod, ServerHealthStatus};

use crate::round1;
use crate::traits::ProbeStrategy;

/// Maximum number of recent 1-second samples retained in memory for charts and stats.
pub const MAX_PING_SAMPLES: usize = 45;
/// Recent window size used for live jitter & health recovery so old spikes decay quickly.
pub const RECENT_HEALTH_WINDOW: usize = 10;

/// Green / Yellow / Red health thresholds tuned for real-time action RPG gameplay.
pub const GREEN_MAX_RTT_MS: f64 = 80.0;
pub const YELLOW_MAX_RTT_MS: f64 = 160.0;
pub const GREEN_MAX_JITTER_MS: f64 = 10.0;
pub const YELLOW_MAX_JITTER_MS: f64 = 25.0;
pub const YELLOW_MAX_LOSS_PCT: f64 = 5.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget
{
    pub ip: IpAddr,
    pub strategy: ProbeStrategy,
    pub label: String,
    pub is_custom: bool,
}

/// Pure stateful tracker maintaining rolling RTT samples, jitter, loss %, and server health.
#[derive(Debug, Default)]
pub struct PingHistoryTracker
{
    target: Option<ProbeTarget>,
    samples: VecDeque<PingSample>,
}

impl PingHistoryTracker
{
    pub fn new() -> Self
    {
        Self::default()
    }

    /// Updates the monitored target, resetting the sample history if the target IP or strategy changes.
    pub fn sync_target(&mut self, next: Option<ProbeTarget>)
    {
        let changed = match (&self.target, &next)
        {
            (Some(a), Some(b)) =>
            {
                a.ip != b.ip || a.strategy != b.strategy || a.is_custom != b.is_custom
            }
            (None, None) => false,
            _ => true,
        };
        if changed
        {
            self.samples.clear();
        }
        self.target = next;
    }

    pub fn current_target(&self) -> Option<&ProbeTarget>
    {
        self.target.as_ref()
    }

    /// Pushes a newly measured probe sample into the bounded ring buffer.
    pub fn record_sample(&mut self, sample: PingSample)
    {
        if self.samples.len() >= MAX_PING_SAMPLES
        {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// Builds a full `LatencyMetricsSnapshot` including Green/Yellow/Red health evaluation.
    pub fn snapshot(&self) -> LatencyMetricsSnapshot
    {
        let Some(ref target) = self.target else
        {
            return LatencyMetricsSnapshot
            {
                target_ip: None,
                target_label: None,
                is_custom_target: false,
                current_rtt_ms: None,
                avg_rtt_ms: None,
                min_rtt_ms: None,
                max_rtt_ms: None,
                jitter_ms: None,
                packet_loss_pct: 0.0,
                samples_sent: 0,
                health: ServerHealthStatus::Unknown,
                health_reason: "Waiting for an active Genshin server or custom target IP"
                    .to_string(),
                recent_samples: Vec::new(),
            };
        };

        let samples_slice: Vec<PingSample> = self.samples.iter().cloned().collect();
        let total = samples_slice.len();
        let successful_rtts: Vec<f64> = samples_slice.iter().filter_map(|s| s.rtt_ms).collect();
        let lost_count = total.saturating_sub(successful_rtts.len());

        let packet_loss_pct = if total == 0
        {
            0.0
        }
        else
        {
            round1((lost_count as f64 / total as f64) * 100.0)
        };

        let current_rtt_ms = samples_slice.last().and_then(|s| s.rtt_ms).map(round1);
        let avg_rtt_ms = if successful_rtts.is_empty()
        {
            None
        }
        else
        {
            Some(round1(
                successful_rtts.iter().sum::<f64>() / successful_rtts.len() as f64,
            ))
        };
        let min_rtt_ms = successful_rtts.iter().copied().reduce(f64::min).map(round1);
        let max_rtt_ms = successful_rtts.iter().copied().reduce(f64::max).map(round1);

        let recent_start = total.saturating_sub(RECENT_HEALTH_WINDOW);
        let recent_window = &samples_slice[recent_start..];
        let jitter_ms = compute_jitter_ms(recent_window).map(round1);
        let recent_lost = recent_window.iter().filter(|s| s.rtt_ms.is_none()).count();
        let recent_loss_pct = if recent_window.is_empty()
        {
            0.0
        }
        else
        {
            round1((recent_lost as f64 / recent_window.len() as f64) * 100.0)
        };

        let consecutive_timeouts = samples_slice
            .iter()
            .rev()
            .take_while(|s| s.rtt_ms.is_none())
            .count();

        let (health, health_reason) = evaluate_server_health(
            avg_rtt_ms,
            current_rtt_ms,
            jitter_ms,
            recent_loss_pct,
            consecutive_timeouts,
            total,
        );

        LatencyMetricsSnapshot
        {
            target_ip: Some(target.ip.to_string()),
            target_label: Some(target.label.clone()),
            is_custom_target: target.is_custom,
            current_rtt_ms,
            avg_rtt_ms,
            min_rtt_ms,
            max_rtt_ms,
            jitter_ms,
            packet_loss_pct,
            samples_sent: total,
            health,
            health_reason,
            recent_samples: samples_slice,
        }
    }
}

/// Computes mean consecutive absolute RTT delta (jitter) across raw RTT values in milliseconds.
pub fn compute_jitter_from_rtts(rtts_ms: &[f64]) -> Option<f64>
{
    if rtts_ms.len() < 2
    {
        return None;
    }
    let mut sum_deltas = 0.0;
    for pair in rtts_ms.windows(2)
    {
        sum_deltas += (pair[1] - pair[0]).abs();
    }
    Some(sum_deltas / ((rtts_ms.len() - 1) as f64))
}

/// Computes mean consecutive absolute RTT delta (jitter) across successful samples.
pub fn compute_jitter_ms(samples: &[PingSample]) -> Option<f64>
{
    let rtts: Vec<f64> = samples.iter().filter_map(|s| s.rtt_ms).collect();
    compute_jitter_from_rtts(&rtts)
}

/// Evaluates Green / Yellow / Red server health from RTT, jitter, and packet loss.
pub fn evaluate_server_health(
    avg_rtt_ms: Option<f64>,
    current_rtt_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_pct: f64,
    consecutive_timeouts: usize,
    total_samples: usize,
) -> (ServerHealthStatus, String)
{
    if total_samples == 0
    {
        return (
            ServerHealthStatus::Unknown,
            "Collecting initial latency probes...".to_string(),
        );
    }

    if consecutive_timeouts >= 2
    {
        return (
            ServerHealthStatus::Red,
            format!(
                "Server unreachable or ICMP blocked ({consecutive_timeouts} consecutive timeouts)"
            ),
        );
    }

    let Some(effective_rtt) = current_rtt_ms.or(avg_rtt_ms) else
    {
        return (
            ServerHealthStatus::Red,
            "All recent latency probes timed out".to_string(),
        );
    };
    let jitter = jitter_ms.unwrap_or(0.0);

    if loss_pct > YELLOW_MAX_LOSS_PCT
    {
        return (
            ServerHealthStatus::Red,
            format!("Critical packet loss ({loss_pct:.1}%)"),
        );
    }
    if effective_rtt > YELLOW_MAX_RTT_MS
    {
        return (
            ServerHealthStatus::Red,
            format!("High latency ({effective_rtt:.0} ms > {YELLOW_MAX_RTT_MS:.0} ms)"),
        );
    }
    if jitter > YELLOW_MAX_JITTER_MS
    {
        return (
            ServerHealthStatus::Red,
            format!("Severe jitter ({jitter:.1} ms) — likely Wi-Fi or bufferbloat"),
        );
    }

    if loss_pct > 0.0 || effective_rtt > GREEN_MAX_RTT_MS || jitter > GREEN_MAX_JITTER_MS
    {
        return (
            ServerHealthStatus::Yellow,
            format!(
                "Degraded: {effective_rtt:.0} ms ping · {jitter:.1} ms jitter · {loss_pct:.1}% loss"
            ),
        );
    }

    (
        ServerHealthStatus::Green,
        format!("Optimal: {effective_rtt:.0} ms ping · {jitter:.1} ms jitter · 0.0% loss"),
    )
}

pub fn make_sample(timestamp_unix_ms: u64, rtt_ms: Option<f64>, method: ProbeMethod) -> PingSample
{
    PingSample
    {
        timestamp_unix_ms,
        rtt_ms: rtt_ms.map(round1),
        method,
    }
}

#[cfg(test)]
mod tests
{
    use std::net::Ipv4Addr;

    use super::*;

    fn target(ip: [u8; 4]) -> ProbeTarget
    {
        ProbeTarget
        {
            ip: IpAddr::V4(Ipv4Addr::from(ip)),
            strategy: ProbeStrategy::Icmp
            {
                ttl: None,
                tcp_fallback_port: Some(443),
            },
            label: "Test Server".to_string(),
            is_custom: false,
        }
    }

    #[test]
    fn evaluates_green_yellow_and_red_health_thresholds()
    {
        let (green, _) = evaluate_server_health(Some(42.0), Some(45.0), Some(2.5), 0.0, 0, 10);
        assert_eq!(green, ServerHealthStatus::Green);

        let (yellow_rtt, _) =
            evaluate_server_health(Some(110.0), Some(115.0), Some(4.0), 0.0, 0, 10);
        assert_eq!(yellow_rtt, ServerHealthStatus::Yellow);

        let (yellow_loss, _) =
            evaluate_server_health(Some(40.0), Some(40.0), Some(2.0), 1.5, 0, 20);
        assert_eq!(yellow_loss, ServerHealthStatus::Yellow);

        let (red_jitter, _) =
            evaluate_server_health(Some(55.0), Some(60.0), Some(32.0), 0.0, 0, 10);
        assert_eq!(red_jitter, ServerHealthStatus::Red);

        let (red_timeout, _) = evaluate_server_health(Some(50.0), None, Some(3.0), 10.0, 2, 10);
        assert_eq!(red_timeout, ServerHealthStatus::Red);
    }

    #[test]
    fn tracker_computes_jitter_loss_and_resets_on_target_change()
    {
        let mut tracker = PingHistoryTracker::new();
        tracker.sync_target(Some(target([47, 91, 10, 1])));

        tracker.record_sample(make_sample(1000, Some(50.0), ProbeMethod::Icmp));
        tracker.record_sample(make_sample(2000, Some(60.0), ProbeMethod::Icmp));
        tracker.record_sample(make_sample(3000, Some(54.0), ProbeMethod::Icmp));
        tracker.record_sample(make_sample(4000, None, ProbeMethod::Icmp));

        let snap = tracker.snapshot();
        assert_eq!(snap.samples_sent, 4);
        assert_eq!(snap.min_rtt_ms, Some(50.0));
        assert_eq!(snap.max_rtt_ms, Some(60.0));
        assert_eq!(snap.avg_rtt_ms, Some(54.7));
        // Deltas: |60-50|=10, |54-60|=6 => avg 8.0ms
        assert_eq!(snap.jitter_ms, Some(8.0));
        assert_eq!(snap.packet_loss_pct, 25.0);
        assert_eq!(snap.health, ServerHealthStatus::Red);

        // Changing IP clears previous samples
        tracker.sync_target(Some(target([1, 1, 1, 1])));
        let reset = tracker.snapshot();
        assert_eq!(reset.samples_sent, 0);
        assert_eq!(reset.health, ServerHealthStatus::Unknown);
    }

    #[test]
    fn health_recovers_to_green_once_recent_window_stabilizes()
    {
        let mut tracker = PingHistoryTracker::new();
        tracker.sync_target(Some(target([1, 1, 1, 1])));

        // Initial severe spikes (>25ms jitter, >160ms RTT)
        for i in 0..4
        {
            let rtt = if i % 2 == 0 { 285.0 } else { 40.0 };
            tracker.record_sample(make_sample(i * 1000, Some(rtt), ProbeMethod::Icmp));
        }
        assert_eq!(tracker.snapshot().health, ServerHealthStatus::Red);

        // Followed by 10 calm samples around ~43ms: recent window should recover to Green
        for i in 4..14
        {
            tracker.record_sample(make_sample(i * 1000, Some(43.0), ProbeMethod::Icmp));
        }
        let recovered = tracker.snapshot();
        assert_eq!(recovered.current_rtt_ms, Some(43.0));
        assert_eq!(recovered.jitter_ms, Some(0.0));
        assert_eq!(recovered.health, ServerHealthStatus::Green);
    }
}
