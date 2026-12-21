use std::collections::VecDeque;

use crate::ReplayWindow;

pub const DEFAULT_FEC_WINDOW: usize = 4;
pub const DEFAULT_FEC_STRIDE: usize = 3;
pub const MAX_FEC_WINDOW: usize = 8;
pub const MAX_FEC_PAYLOAD_LEN: usize = 2048;
const MAX_RECENT_CACHE: usize = 32;
const MAX_PENDING_PARITIES: usize = 8;

/// Causal sliding-window parity frame combining `count` contiguous source packets
/// `[base_pkt_id .. base_pkt_id + count)` with `0 ms` source buffering delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalFecParity
{
    pub base_pkt_id: u64,
    pub count: u8,
    pub xor_lengths: u16,
    pub xor_payload: Vec<u8>,
}

/// Outcome of feeding a sequenced packet into `CausalFecDecoder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedIngestOutcome
{
    /// `true` if `pkt_id` was seen for the first time; `false` if duplicate/stale (Dual-Path or post-FEC).
    pub accepted_primary: bool,
    /// Zero or more missing source packets reconstructed immediately via pending causal parities.
    pub fec_recovered: Vec<(u64, Vec<u8>)>,
}

/// Tetrys-inspired causal sliding-window XOR encoder (`0 ms` source delay).
#[derive(Debug, Clone)]
pub struct CausalFecEncoder
{
    window_size: usize,
    stride: usize,
    packets_since_parity: usize,
    history: VecDeque<(u64, Vec<u8>)>,
}

impl Default for CausalFecEncoder
{
    fn default() -> Self
    {
        Self::new(DEFAULT_FEC_WINDOW, DEFAULT_FEC_STRIDE)
    }
}

impl CausalFecEncoder
{
    pub fn new(window_size: usize, stride: usize) -> Self
    {
        let clamped_win = window_size.clamp(2, MAX_FEC_WINDOW);
        let clamped_stride = stride.clamp(1, clamped_win);
        Self
        {
            window_size: clamped_win,
            stride: clamped_stride,
            packets_since_parity: 0,
            history: VecDeque::with_capacity(clamped_win),
        }
    }

    /// Records an already-transmitted source packet (`pkt_id >= 1`) and returns a causal
    /// `CausalFecParity` frame every `stride` packets across the sliding window.
    pub fn record_sent_and_maybe_encode(
        &mut self,
        pkt_id: u64,
        payload: &[u8],
    ) -> Option<CausalFecParity>
    {
        if pkt_id == 0 || payload.is_empty() || payload.len() > MAX_FEC_PAYLOAD_LEN
        {
            return None;
        }

        if let Some(&(last_id, _)) = self.history.back()
        {
            if pkt_id != last_id.saturating_add(1)
            {
                self.history.clear();
                self.packets_since_parity = 0;
            }
        }

        if self.history.len() >= self.window_size
        {
            self.history.pop_front();
        }
        self.history.push_back((pkt_id, payload.to_vec()));
        self.packets_since_parity += 1;

        if self.packets_since_parity < self.stride || self.history.len() < 2
        {
            return None;
        }
        self.packets_since_parity = 0;

        let base_pkt_id = self.history.front().map(|(id, _)| *id)?;
        let count = self.history.len() as u8;
        let max_len = self
            .history
            .iter()
            .map(|(_, data)| data.len())
            .max()
            .unwrap_or(0);

        let mut xor_lengths: u16 = 0;
        let mut xor_payload = vec![0u8; max_len];
        for (_, data) in &self.history
        {
            xor_lengths ^= data.len() as u16;
            for (dst, &src) in xor_payload.iter_mut().zip(data.iter())
            {
                *dst ^= src;
            }
        }

        Some(CausalFecParity
        {
            base_pkt_id,
            count,
            xor_lengths,
            xor_payload,
        })
    }
}

/// Combined 128-packet Dual-Path deduplicator and Tetrys causal sliding-window FEC decoder.
#[derive(Debug, Default, Clone)]
pub struct CausalFecDecoder
{
    dedup: ReplayWindow,
    highest_seen_id: u64,
    recent_packets: VecDeque<(u64, Vec<u8>)>,
    pending_parities: VecDeque<CausalFecParity>,
}

impl CausalFecDecoder
{
    pub fn new() -> Self
    {
        Self::default()
    }

    fn cache_packet(&mut self, pkt_id: u64, payload: Vec<u8>)
    {
        if pkt_id > self.highest_seen_id
        {
            self.highest_seen_id = pkt_id;
        }
        if self.recent_packets.iter().any(|(id, _)| *id == pkt_id)
        {
            return;
        }
        if self.recent_packets.len() >= MAX_RECENT_CACHE
        {
            self.recent_packets.pop_front();
        }
        self.recent_packets.push_back((pkt_id, payload));
    }

    fn lookup_cached(&self, pkt_id: u64) -> Option<&[u8]>
    {
        self.recent_packets
            .iter()
            .find(|(id, _)| *id == pkt_id)
            .map(|(_, buf)| buf.as_slice())
    }

    /// Registers an incoming sequenced source packet, deduplicating Dual-Path / post-FEC copies
    /// and resolving any waiting causal parity windows that become single-erasure solvable.
    pub fn on_sequenced_packet(
        &mut self,
        pkt_id: u64,
        payload: &[u8],
    ) -> SequencedIngestOutcome
    {
        if pkt_id == 0 || payload.is_empty() || payload.len() > MAX_FEC_PAYLOAD_LEN
        {
            return SequencedIngestOutcome
            {
                accepted_primary: false,
                fec_recovered: Vec::new(),
            };
        }

        if !self.dedup.check_and_accept(pkt_id)
        {
            return SequencedIngestOutcome
            {
                accepted_primary: false,
                fec_recovered: Vec::new(),
            };
        }

        self.cache_packet(pkt_id, payload.to_vec());
        let fec_recovered = self.resolve_pending_loop();
        SequencedIngestOutcome
        {
            accepted_primary: true,
            fec_recovered,
        }
    }

    /// Processes an incoming `CausalFecParity` frame and returns any immediately reconstructed
    /// packets (including chained multi-window recoveries).
    pub fn on_parity(&mut self, parity: CausalFecParity) -> Vec<(u64, Vec<u8>)>
    {
        if parity.base_pkt_id == 0
            || parity.count < 2
            || usize::from(parity.count) > MAX_FEC_WINDOW
            || parity.xor_payload.is_empty()
            || parity.xor_payload.len() > MAX_FEC_PAYLOAD_LEN
        {
            return Vec::new();
        }

        if self.pending_parities.len() >= MAX_PENDING_PARITIES
        {
            self.pending_parities.pop_front();
        }
        self.pending_parities.push_back(parity);
        self.resolve_pending_loop()
    }

    fn resolve_pending_loop(&mut self) -> Vec<(u64, Vec<u8>)>
    {
        let mut recovered_all = Vec::new();

        loop
        {
            let mut made_progress = false;
            let mut remaining = VecDeque::with_capacity(self.pending_parities.len());

            while let Some(parity) = self.pending_parities.pop_front()
            {
                match self.try_solve_single_parity(&parity)
                {
                    ParityCheckState::Complete => {}
                    ParityCheckState::Recovered(missing_id, missing_bytes) =>
                    {
                        if self.dedup.check_and_accept(missing_id)
                        {
                            self.cache_packet(missing_id, missing_bytes.clone());
                            recovered_all.push((missing_id, missing_bytes));
                            made_progress = true;
                        }
                    }
                    ParityCheckState::Insufficient =>
                    {
                        remaining.push_back(parity);
                    }
                    ParityCheckState::Invalid => {}
                }
            }

            self.pending_parities = remaining;
            if !made_progress
            {
                break;
            }
        }

        recovered_all
    }

    fn try_solve_single_parity(&self, parity: &CausalFecParity) -> ParityCheckState
    {
        if self.highest_seen_id.saturating_sub(parity.base_pkt_id) >= (MAX_RECENT_CACHE as u64)
        {
            return ParityCheckState::Invalid;
        }

        let mut missing_id: Option<u64> = None;
        let mut missing_count = 0usize;

        for offset in 0..u64::from(parity.count)
        {
            let Some(id) = parity.base_pkt_id.checked_add(offset) else
            {
                return ParityCheckState::Invalid;
            };
            if self.lookup_cached(id).is_none()
            {
                missing_count += 1;
                missing_id = Some(id);
                if missing_count > 1
                {
                    return ParityCheckState::Insufficient;
                }
            }
        }

        let Some(target_id) = missing_id else
        {
            return ParityCheckState::Complete;
        };

        let mut rec_len = parity.xor_lengths;
        let mut rec_buf = parity.xor_payload.clone();

        for offset in 0..u64::from(parity.count)
        {
            let id = parity.base_pkt_id + offset;
            if id == target_id
            {
                continue;
            }
            let Some(known) = self.lookup_cached(id) else
            {
                return ParityCheckState::Insufficient;
            };
            if known.len() > rec_buf.len()
            {
                return ParityCheckState::Invalid;
            }
            rec_len ^= known.len() as u16;
            for (dst, &src) in rec_buf.iter_mut().zip(known.iter())
            {
                *dst ^= src;
            }
        }

        let final_len = usize::from(rec_len);
        if final_len == 0 || final_len > rec_buf.len()
        {
            return ParityCheckState::Invalid;
        }
        rec_buf.truncate(final_len);
        ParityCheckState::Recovered(target_id, rec_buf)
    }
}

enum ParityCheckState
{
    Complete,
    Recovered(u64, Vec<u8>),
    Insufficient,
    Invalid,
}
