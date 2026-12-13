/// RFC 6479 64-packet sliding anti-replay bitmap window.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow
{
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow
{
    pub fn new() -> Self
    {
        Self::default()
    }

    /// Validates `seq` against the 64-packet anti-replay window and marks it received if valid.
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
            if shift >= 64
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
        if diff >= 64
        {
            return false;
        }

        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0
        {
            return false;
        }

        self.bitmap |= mask;
        true
    }
}
