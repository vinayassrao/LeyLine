pub const REPLAY_WINDOW_BITS: u64 = 128;

/// RFC 6479 128-packet sliding anti-replay and Dual-Path deduplication bitmap window.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow
{
    highest_seq: u64,
    bitmap: u128,
    initialized: bool,
}

impl ReplayWindow
{
    pub fn new() -> Self
    {
        Self::default()
    }

    /// Validates `seq` against the 128-packet sliding window and marks it received if valid.
    pub fn check_and_accept(&mut self, seq: u64) -> bool
    {
        if seq == 0
        {
            return false;
        }
        if !self.initialized
        {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return true;
        }

        if seq > self.highest_seq
        {
            let shift = seq - self.highest_seq;
            if shift >= REPLAY_WINDOW_BITS
            {
                self.bitmap = 1;
            }
            else
            {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            return true;
        }

        let diff = self.highest_seq - seq;
        if diff >= REPLAY_WINDOW_BITS
        {
            return false;
        }

        let mask = 1u128 << diff;
        if (self.bitmap & mask) != 0
        {
            return false;
        }

        self.bitmap |= mask;
        true
    }
}
