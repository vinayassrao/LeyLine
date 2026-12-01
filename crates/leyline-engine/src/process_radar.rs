use crate::current_unix_ms;
use crate::traits::ProcessScanner;
use leyline_shared::{GameEdition, GameProcessInfo, RadarSnapshot};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const GLOBAL_EXE: &str = "genshinimpact.exe";
const CN_EXE: &str = "yuanshen.exe";
const LAUNCHER_EXES: &[&str] = &["hyp.exe", "launcher.exe"];

/// Raw process entry extracted from the OS process table before filtering.
#[derive(Debug, Clone)]
pub struct RawProcessEntry
{
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub run_time_secs: u64,
    pub memory_bytes: u64,
}

/// Stateful process radar that scans Windows for Genshin Impact clients.
pub struct ProcessRadar
{
    system: System,
}

impl Default for ProcessRadar
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl ProcessRadar
{
    /// Creates a new process radar backed by `sysinfo::System`.
    pub fn new() -> Self
    {
        Self
        {
            system: System::new(),
        }
    }

    /// Scans the active OS process list and returns a `RadarSnapshot`.
    pub fn scan(&mut self) -> RadarSnapshot
    {
        let refresh_kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_memory();

        self.system
            .refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

        let raw: Vec<RawProcessEntry> = self
            .system
            .processes()
            .iter()
            .map(|(pid, proc_info)| RawProcessEntry
            {
                pid: pid.as_u32(),
                name: proc_info.name().to_string_lossy().into_owned(),
                exe_path: proc_info
                    .exe()
                    .map(|path| path.to_string_lossy().into_owned()),
                run_time_secs: proc_info.run_time(),
                memory_bytes: proc_info.memory(),
            })
            .collect();

        build_snapshot(&raw, current_unix_ms(), is_process_elevated())
    }
}

impl ProcessScanner for ProcessRadar
{
    fn scan(&mut self) -> RadarSnapshot
    {
        ProcessRadar::scan(self)
    }
}

/// Matches a process name against known Genshin Impact client executables.
pub fn match_genshin_edition(process_name: &str) -> Option<GameEdition>
{
    let normalized = process_name.trim().to_ascii_lowercase();
    match normalized.as_str()
    {
        GLOBAL_EXE => Some(GameEdition::Global),
        CN_EXE => Some(GameEdition::China),
        _ => None,
    }
}

/// Checks if a process name corresponds to the HoYoPlay / Genshin launcher.
pub fn is_launcher_process(process_name: &str) -> bool
{
    let normalized = process_name.trim().to_ascii_lowercase();
    LAUNCHER_EXES.contains(&normalized.as_str())
}

/// Builds a `RadarSnapshot` from raw OS process entries (pure function for easy testing).
pub fn build_snapshot(
    entries: &[RawProcessEntry],
    scanned_at_unix_ms: u64,
    is_elevated: bool,
) -> RadarSnapshot
{
    let mut launcher_running = false;
    let mut processes = Vec::new();

    for entry in entries
    {
        if is_launcher_process(&entry.name)
        {
            launcher_running = true;
            continue;
        }

        if let Some(edition) = match_genshin_edition(&entry.name)
        {
            let memory_mb = ((entry.memory_bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0;
            processes.push(GameProcessInfo
            {
                pid: entry.pid,
                process_name: entry.name.clone(),
                edition,
                exe_path: entry.exe_path.clone(),
                uptime_seconds: entry.run_time_secs,
                memory_mb,
            });
        }
    }

    processes.sort_by_key(|p| p.pid);
    let primary = processes.first().cloned();

    RadarSnapshot
    {
        detected: primary.is_some(),
        launcher_running,
        primary,
        processes,
        scanned_at_unix_ms,
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        is_elevated,
    }
}

/// Returns `true` when the current process runs with Administrator privileges on Windows.
#[cfg(target_os = "windows")]
pub fn is_process_elevated() -> bool
{
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe
    {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
        {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_len,
        );
        CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_process_elevated() -> bool
{
    false
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn entry(pid: u32, name: &str, mem_mb: u64) -> RawProcessEntry
    {
        RawProcessEntry
        {
            pid,
            name: name.to_string(),
            exe_path: Some(format!("C:\\Games\\Genshin\\{name}")),
            run_time_secs: 420,
            memory_bytes: mem_mb * 1024 * 1024,
        }
    }

    #[test]
    fn matches_global_and_cn_case_insensitively()
    {
        assert_eq!(
            match_genshin_edition("GenshinImpact.exe"),
            Some(GameEdition::Global)
        );
        assert_eq!(
            match_genshin_edition("genshinimpact.EXE"),
            Some(GameEdition::Global)
        );
        assert_eq!(
            match_genshin_edition("YuanShen.exe"),
            Some(GameEdition::China)
        );
        assert_eq!(match_genshin_edition("chrome.exe"), None);
    }

    #[test]
    fn builds_snapshot_when_idle_with_launcher()
    {
        let raw = vec![entry(101, "explorer.exe", 90), entry(202, "HYP.exe", 180)];

        let snap = build_snapshot(&raw, 1_700_000_000_000, false);
        assert!(!snap.detected);
        assert!(snap.launcher_running);
        assert!(snap.primary.is_none());
        assert!(snap.processes.is_empty());
        assert!(!snap.is_elevated);
    }

    #[test]
    fn detects_active_genshin_and_picks_primary_by_pid()
    {
        let raw = vec![
            entry(5400, "GenshinImpact.exe", 4096),
            entry(1200, "chrome.exe", 512),
            entry(3200, "YuanShen.exe", 3500),
        ];

        let snap = build_snapshot(&raw, 1_700_000_001_000, true);
        assert!(snap.detected);
        assert!(snap.is_elevated);
        assert_eq!(snap.processes.len(), 2);
        let primary = snap.primary.expect("expected primary process");
        assert_eq!(primary.pid, 3200);
        assert_eq!(primary.edition, GameEdition::China);
        assert_eq!(primary.memory_mb, 3500.0);
    }
}
