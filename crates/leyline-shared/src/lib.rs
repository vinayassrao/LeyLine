use serde::{Deserialize, Serialize};

/// Supported Genshin Impact client editions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GameEdition {
    Global,
    China,
}

impl GameEdition {
    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "Global (GenshinImpact.exe)",
            Self::China => "CN (YuanShen.exe)",
        }
    }
}

/// Snapshot metadata for a detected Genshin Impact process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GameProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub edition: GameEdition,
    pub exe_path: Option<String>,
    pub uptime_seconds: u64,
    pub memory_mb: f64,
}

/// Complete Day 1 radar snapshot pushed to the UI and system tray.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RadarSnapshot {
    pub detected: bool,
    pub launcher_running: bool,
    pub primary: Option<GameProcessInfo>,
    pub processes: Vec<GameProcessInfo>,
    pub scanned_at_unix_ms: u64,
    pub engine_version: String,
    pub is_elevated: bool,
}
