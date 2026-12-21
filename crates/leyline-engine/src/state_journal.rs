use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use leyline_shared::ActiveSplitRoute;
use serde::{Deserialize, Serialize};

use crate::error::EngineError;
use crate::route_manager::remove_host_split_route;
use crate::traits::QosPolicyController;
use crate::windows_qos::WindowsQosManager;
use crate::wintun_ffi::LEYLINE_ADAPTER_NAME;

#[cfg(windows)]
use crate::process_radar::is_process_elevated;
#[cfg(windows)]
use crate::wintun_ffi::WintunLibrary;

const STATE_FILE_NAME: &str = "state.json";
const TEMP_FILE_NAME: &str = "state.json.tmp";

/// Durable journal persisted atomically to `%LOCALAPPDATA%\Leyline\state.json` before
/// mutating OS routing tables or QoS policies so crash recovery and uninstallers can roll back cleanly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersistedRecoveryState
{
    pub active_routes: Vec<ActiveSplitRoute>,
    pub qos_policies: Vec<String>,
    pub updated_at_unix_ms: u64,
}

/// Resolves `%LOCALAPPDATA%\Leyline\state.json` (or temp dir fallback on non-Windows hosts).
pub fn default_state_journal_path() -> PathBuf
{
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
    {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty()
        {
            return PathBuf::from(trimmed)
                .join("Leyline")
                .join(STATE_FILE_NAME);
        }
    }
    std::env::temp_dir().join("Leyline").join(STATE_FILE_NAME)
}

/// Atomically writes `state` to `path` using a sibling temp file + `fs::rename`.
pub fn write_state_journal_atomic(
    path: &Path,
    state: &PersistedRecoveryState,
) -> Result<(), EngineError>
{
    if let Some(parent) = path.parent()
    {
        fs::create_dir_all(parent).map_err(|e|
        {
            EngineError::Platform(format!(
                "Failed to create state journal directory {}: {e}",
                parent.display()
            ))
        })?;
    }

    let tmp_path = path.with_file_name(TEMP_FILE_NAME);
    let json = serde_json::to_vec_pretty(state)
        .map_err(|e| EngineError::Platform(format!("Failed to serialize state journal: {e}")))?;

    let mut file = fs::File::create(&tmp_path).map_err(|e|
    {
        EngineError::Platform(format!(
            "Failed to create temp journal file {}: {e}",
            tmp_path.display()
        ))
    })?;
    file.write_all(&json).map_err(|e|
    {
        EngineError::Platform(format!(
            "Failed to write temp journal file {}: {e}",
            tmp_path.display()
        ))
    })?;
    let _ = file.sync_all();
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e|
    {
        let _ = fs::remove_file(&tmp_path);
        EngineError::Platform(format!(
            "Failed to atomically commit state journal {}: {e}",
            path.display()
        ))
    })?;

    Ok(())
}

/// Reads the persisted recovery journal from `path`, returning default empty state if absent or unreadable.
pub fn read_state_journal(path: &Path) -> PersistedRecoveryState
{
    let Ok(bytes) = fs::read(path) else
    {
        return PersistedRecoveryState::default();
    };
    serde_json::from_slice::<PersistedRecoveryState>(&bytes).unwrap_or_default()
}

/// Removes the persisted recovery journal file if present.
pub fn clear_state_journal(path: &Path)
{
    let _ = fs::remove_file(path);
}

/// Startup recovery sweep: removes any persisted `/32` routes *before* sweeping a stale `LeylineTun` adapter.
pub fn recover_stale_network_state(path: &Path) -> usize
{
    let journal = read_state_journal(path);
    let mut removed_routes = 0usize;

    for route in &journal.active_routes
    {
        if remove_host_split_route(route).is_ok()
        {
            removed_routes += 1;
        }
    }

    #[cfg(windows)]
    if is_process_elevated()
    {
        if let Ok(lib) = WintunLibrary::load()
        {
            lib.sweep_stale_adapter(LEYLINE_ADAPTER_NAME);
        }
    }

    if !journal.active_routes.is_empty()
    {
        let updated = PersistedRecoveryState
        {
            active_routes: Vec::new(),
            qos_policies: journal.qos_policies,
            updated_at_unix_ms: crate::current_unix_ms(),
        };
        let _ = write_state_journal_atomic(path, &updated);
    }

    removed_routes
}

/// Headless full cleanup invoked by `leyline-desktop.exe --cleanup`, NSIS uninstallers,
/// and the one-click "Reset Network" button in Settings.
pub fn run_headless_cleanup() -> String
{
    let path = default_state_journal_path();
    let routes_removed = recover_stale_network_state(&path);

    let qos = WindowsQosManager::new();
    let qos_msg = match qos.remove_policy()
    {
        Ok(_) => "QoS policies cleared",
        Err(_) => "QoS clear skipped (requires Admin if policies exist)",
    };

    clear_state_journal(&path);

    format!(
        "Reset complete: {routes_removed} persisted /32 route(s) removed, {LEYLINE_ADAPTER_NAME} swept, {qos_msg}, state journal cleared."
    )
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn state_journal_writes_atomically_reads_back_and_clears()
    {
        let unique_dir = std::env::temp_dir().join(format!(
            "leyline-journal-test-{}",
            crate::current_unix_ms()
        ));
        let path = unique_dir.join(STATE_FILE_NAME);

        let sample = PersistedRecoveryState
        {
            active_routes: vec![ActiveSplitRoute
            {
                destination_ip: "198.18.0.254".to_string(),
                prefix_len: 32,
                interface_luid: 42,
                interface_index: 9,
                metric: 5,
            }],
            qos_policies: vec!["Leyline-GenshinImpact".to_string()],
            updated_at_unix_ms: 1_700_000_000_000,
        };

        write_state_journal_atomic(&path, &sample).unwrap();
        assert!(path.is_file());
        assert!(!path.with_file_name(TEMP_FILE_NAME).exists());

        let loaded = read_state_journal(&path);
        assert_eq!(loaded, sample);

        clear_state_journal(&path);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&unique_dir);
    }
}
