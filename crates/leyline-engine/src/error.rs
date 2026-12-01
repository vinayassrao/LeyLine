use std::fmt;

/// Typed errors produced by `leyline-engine` inspection and capture modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError
{
    /// A Windows native API call returned a non-zero error status.
    Win32Api { api: &'static str, code: u32 },
    /// An internal synchronization primitive was poisoned.
    LockPoisoned(&'static str),
    /// Generic platform or configuration failure.
    Platform(String),
}

impl fmt::Display for EngineError
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Win32Api { api, code } =>
            {
                write!(f, "Windows API `{api}` failed with error code {code}")
            }
            Self::LockPoisoned(ctx) => write!(f, "Mutex lock poisoned in {ctx}"),
            Self::Platform(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for EngineError {}
