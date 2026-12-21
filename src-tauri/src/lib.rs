use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use leyline_engine::{
    flush_windows_dns_cache, run_headless_cleanup, DiagnosticsCoordinator, RelayConnectRequest,
    DEFAULT_GAMING_DSCP,
};
use leyline_shared::{
    DiagnosticsSnapshot, RedundancyMode, ServerHealthStatus, SplitTunnelMode, StealthProfile,
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};

const DIAGNOSTICS_EVENT: &str = "leyline://diagnostics-snapshot";

struct AppState
{
    coordinator: Arc<Mutex<DiagnosticsCoordinator>>,
}

fn poll_coordinator(
    coordinator: &Mutex<DiagnosticsCoordinator>,
) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn get_diagnostics_snapshot(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    poll_coordinator(&state.coordinator)
}

fn parse_optional_ip(raw: Option<String>, ctx: &str) -> Result<Option<IpAddr>, String>
{
    match raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    {
        Some(text) => text
            .parse::<IpAddr>()
            .map(Some)
            .map_err(|_| format!("Invalid IP address for {ctx}: {text}")),
        None => Ok(None),
    }
}

fn parse_optional_socket_addr(
    raw: Option<String>,
    default_port: u16,
) -> Result<Option<SocketAddr>, String>
{
    let Some(text) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else
    {
        return Ok(None);
    };

    if let Ok(addr) = text.parse::<SocketAddr>()
    {
        return Ok(Some(addr));
    }
    if let Ok(ip) = text.parse::<IpAddr>()
    {
        return Ok(Some(SocketAddr::new(ip, default_port)));
    }
    Err(format!(
        "Invalid relay endpoint '{text}' (expected IP:PORT such as 203.0.113.10:{default_port})"
    ))
}

#[tauri::command]
fn set_custom_probe_target(
    state: State<'_, AppState>,
    ip: Option<String>,
    port: Option<u16>,
    label: Option<String>,
) -> Result<DiagnosticsSnapshot, String>
{
    let parsed = parse_optional_ip(ip, "custom target")?.map(|addr|
    {
        let display_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Custom Target ({addr})"));
        (addr, port.or(Some(443)), display_label)
    });

    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.set_custom_target(parsed);
    Ok(guard.tick())
}

#[tauri::command]
fn trigger_traceroute(state: State<'_, AppState>, ip: Option<String>) -> Result<(), String>
{
    let parsed_ip = parse_optional_ip(ip, "traceroute")?;

    let guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.trigger_traceroute(parsed_ip)
}

#[tauri::command]
fn enable_qos_policy(
    state: State<'_, AppState>,
    dscp_value: Option<u8>,
) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .enable_qos(dscp_value.unwrap_or(DEFAULT_GAMING_DSCP))
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn disable_qos_policy(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.disable_qos().map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn refresh_qos_status(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    let _ = guard.refresh_qos_status();
    Ok(guard.tick())
}

#[tauri::command]
fn trigger_dns_benchmark(
    state: State<'_, AppState>,
    domain: Option<String>,
    region_label: Option<String>,
) -> Result<(), String>
{
    let guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.trigger_dns_benchmark(domain, region_label)
}

#[tauri::command]
fn flush_dns_cache() -> Result<String, String>
{
    flush_windows_dns_cache().map_err(|e| e.to_string())
}

#[tauri::command]
fn enable_split_tunnel(
    state: State<'_, AppState>,
    target_ip: Option<String>,
    mode: Option<SplitTunnelMode>,
) -> Result<DiagnosticsSnapshot, String>
{
    let parsed_ip = parse_optional_ip(target_ip, "split-tunnel target")?;
    let selected_mode = mode.unwrap_or(SplitTunnelMode::VerifyLoopback);

    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .enable_split_tunnel(parsed_ip, selected_mode)
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn disable_split_tunnel(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.disable_split_tunnel().map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn test_split_tunnel_loopback(state: State<'_, AppState>) -> Result<String, String>
{
    let guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.verify_split_tunnel_loopback()
}

#[tauri::command]
fn connect_relay_tunnel(
    state: State<'_, AppState>,
    endpoint: Option<String>,
    psk: Option<String>,
    stealth_profile: Option<StealthProfile>,
    use_local_test_relay: bool,
    attach_wintun_route: Option<bool>,
    route_target_ip: Option<String>,
) -> Result<DiagnosticsSnapshot, String>
{
    let profile = stealth_profile.unwrap_or(StealthProfile::Standard);
    let default_port = profile.default_port();
    let parsed_endpoint = if use_local_test_relay
    {
        None
    }
    else
    {
        parse_optional_socket_addr(endpoint, default_port)?
    };
    let parsed_route_ip = parse_optional_ip(route_target_ip, "relay /32 route target")?;

    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .connect_relay_tunnel(
            RelayConnectRequest
            {
                endpoint: parsed_endpoint,
                psk: psk.unwrap_or_default(),
                stealth_profile: profile,
                use_local_test_relay,
            },
            attach_wintun_route.unwrap_or(false),
            parsed_route_ip,
        )
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn disconnect_relay_tunnel(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .disconnect_relay_tunnel()
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn ping_relay_tunnel(state: State<'_, AppState>) -> Result<String, String>
{
    let guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.ping_relay_tunnel()
}

#[tauri::command]
fn set_redundancy_mode(
    state: State<'_, AppState>,
    mode: RedundancyMode,
) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.set_redundancy_mode(mode);
    Ok(guard.tick())
}

#[tauri::command]
fn upsert_relay_node(
    state: State<'_, AppState>,
    label: String,
    endpoint: String,
    psk: Option<String>,
    stealth_profile: Option<StealthProfile>,
) -> Result<DiagnosticsSnapshot, String>
{
    let profile = stealth_profile.unwrap_or(StealthProfile::QuicMasque443);
    let addr = parse_optional_socket_addr(Some(endpoint), profile.default_port())?
        .ok_or_else(|| "Enter a valid relay endpoint (e.g. 203.0.113.10:443)".to_string())?;

    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .upsert_relay_node(label, addr, psk.unwrap_or_default(), profile)
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn remove_relay_node(
    state: State<'_, AppState>,
    node_id: String,
) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .remove_relay_node(&node_id)
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn seed_simulated_relay_mesh(state: State<'_, AppState>) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard
        .seed_simulated_relay_mesh()
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn probe_relay_nodes(state: State<'_, AppState>) -> Result<(), String>
{
    let guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.trigger_route_optimizer_probe()
}

#[tauri::command]
fn connect_best_relay_node(
    state: State<'_, AppState>,
    attach_wintun_route: Option<bool>,
    route_target_ip: Option<String>,
) -> Result<DiagnosticsSnapshot, String>
{
    let parsed_route_ip = parse_optional_ip(route_target_ip, "best relay /32 route target")?;
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    let _ = guard
        .connect_best_relay_node(attach_wintun_route.unwrap_or(false), parsed_route_ip)
        .map_err(|e| e.to_string())?;
    Ok(guard.tick())
}

#[tauri::command]
fn set_auto_boost_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<DiagnosticsSnapshot, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    guard.set_auto_boost_enabled(enabled);
    Ok(guard.tick())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ResetNetworkResult
{
    snapshot: DiagnosticsSnapshot,
    message: String,
}

#[tauri::command]
fn reset_network_state(state: State<'_, AppState>) -> Result<ResetNetworkResult, String>
{
    let mut guard = state
        .coordinator
        .lock()
        .map_err(|_| "Failed to acquire diagnostics coordinator lock".to_string())?;
    let message = guard.reset_network_state();
    let snapshot = guard.tick();
    Ok(ResetNetworkResult { snapshot, message })
}

#[tauri::command]
fn minimize_to_tray(app: AppHandle) -> Result<(), String>
{
    if let Some(window) = app.get_webview_window("main")
    {
        window.hide().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn show_main_window(app: &AppHandle)
{
    if let Some(window) = app.get_webview_window("main")
    {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()>
{
    let open_item = MenuItem::with_id(app, "open", "Open Leyline", true, None::<&str>)?;
    let auto_boost_item = MenuItem::with_id(
        app,
        "toggle_auto_boost",
        "Auto-Boost: Off (Click to Arm)",
        true,
        None::<&str>,
    )?;
    let reset_item = MenuItem::with_id(
        app,
        "reset_network",
        "Reset Network (Clear Routes & QoS)",
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Leyline", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&open_item, &auto_boost_item, &reset_item, &quit_item],
    )?;

    let auto_boost_item_for_menu = auto_boost_item.clone();
    let mut builder = TrayIconBuilder::with_id("leyline-tray")
        .menu(&menu)
        .tooltip("Leyline — Scanning for Genshin Impact")
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.as_ref()
        {
            "open" => show_main_window(app),
            "toggle_auto_boost" =>
            {
                if let Some(state) = app.try_state::<AppState>()
                {
                    if let Ok(mut guard) = state.coordinator.lock()
                    {
                        let next_enabled = !guard.auto_boost_enabled();
                        guard.set_auto_boost_enabled(next_enabled);
                        let label = if next_enabled
                        {
                            "Auto-Boost: Armed (Click to Disarm)"
                        }
                        else
                        {
                            "Auto-Boost: Off (Click to Arm)"
                        };
                        let _ = auto_boost_item_for_menu.set_text(label);
                        let snapshot = guard.tick();
                        let _ = app.emit(DIAGNOSTICS_EVENT, &snapshot);
                    }
                }
            }
            "reset_network" =>
            {
                if let Some(state) = app.try_state::<AppState>()
                {
                    if let Ok(mut guard) = state.coordinator.lock()
                    {
                        let _ = guard.reset_network_state();
                        let _ = auto_boost_item_for_menu
                            .set_text("Auto-Boost: Off (Click to Arm)");
                        let snapshot = guard.tick();
                        let _ = app.emit(DIAGNOSTICS_EVENT, &snapshot);
                    }
                }
            }
            "quit" =>
            {
                if let Some(state) = app.try_state::<AppState>()
                {
                    if let Ok(guard) = state.coordinator.lock()
                    {
                        guard.shutdown_all();
                    }
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event|
        {
            if let TrayIconEvent::Click
            {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    let icon = app
        .default_window_icon()
        .cloned()
        .unwrap_or_else(|| tauri::include_image!("icons/32x32.png"));
    builder = builder.icon(icon);

    builder.build(app)?;
    Ok(())
}

fn format_tray_tooltip(snapshot: &DiagnosticsSnapshot) -> String
{
    let health = snapshot.latency.health;
    let rtt_text = snapshot
        .latency
        .current_rtt_ms
        .map(|r| format!("{r:.0} ms"))
        .unwrap_or_else(|| "--".to_string());

    if let Some(ref server) = snapshot.locator.active_game_server
    {
        let region = server.geo.region.short_label();
        let city = server.geo.city.as_deref().unwrap_or("Locating");
        return format!(
            "Leyline — [{} · {}] {} ({}) · {}:{}",
            health.label(),
            rtt_text,
            region,
            city,
            server.remote_addr,
            server.remote_port
        );
    }

    if health != ServerHealthStatus::Unknown
    {
        if let Some(ref target) = snapshot.latency.target_ip
        {
            return format!("Leyline — [{} · {}] {}", health.label(), rtt_text, target);
        }
    }

    if let Some(ref proc_info) = snapshot.locator.radar.primary
    {
        return format!(
            "Leyline — {} (PID {}) · Locating game server",
            proc_info.process_name, proc_info.pid
        );
    }

    if snapshot.locator.radar.launcher_running
    {
        return "Leyline — HoYoPlay open, waiting for game launch".to_string();
    }

    "Leyline — Waiting for GenshinImpact.exe".to_string()
}

fn spawn_diagnostics_loop(app: AppHandle, coordinator: Arc<Mutex<DiagnosticsCoordinator>>)
{
    std::thread::spawn(move || loop
    {
        if let Ok(snapshot) = poll_coordinator(&coordinator)
        {
            if let Some(tray) = app.tray_by_id("leyline-tray")
            {
                let _ = tray.set_tooltip(Some(format_tray_tooltip(&snapshot)));
            }
            let _ = app.emit(DIAGNOSTICS_EVENT, &snapshot);
        }
        std::thread::sleep(Duration::from_secs(1));
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run()
{
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info|
    {
        let _ = run_headless_cleanup();
        prev_hook(info);
    }));

    let coordinator = Arc::new(Mutex::new(DiagnosticsCoordinator::windows_default()));
    let coordinator_for_thread = Arc::clone(&coordinator);

    let app = match tauri::Builder::default()
        .manage(AppState { coordinator })
        .setup(move |app|
        {
            setup_tray(app.handle())?;
            spawn_diagnostics_loop(app.handle().clone(), coordinator_for_thread);
            Ok(())
        })
        .on_window_event(|window, event|
        {
            if let WindowEvent::CloseRequested { api, .. } = event
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_diagnostics_snapshot,
            set_custom_probe_target,
            trigger_traceroute,
            enable_qos_policy,
            disable_qos_policy,
            refresh_qos_status,
            trigger_dns_benchmark,
            flush_dns_cache,
            enable_split_tunnel,
            disable_split_tunnel,
            test_split_tunnel_loopback,
            connect_relay_tunnel,
            disconnect_relay_tunnel,
            ping_relay_tunnel,
            set_redundancy_mode,
            upsert_relay_node,
            remove_relay_node,
            seed_simulated_relay_mesh,
            probe_relay_nodes,
            connect_best_relay_node,
            set_auto_boost_enabled,
            reset_network_state,
            minimize_to_tray
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) =>
        {
            eprintln!("error while building Leyline desktop application: {err}");
            std::process::exit(1);
        }
    };

    app.run(|app_handle, event|
    {
        if matches!(event, tauri::RunEvent::Exit)
        {
            if let Some(state) = app_handle.try_state::<AppState>()
            {
                if let Ok(guard) = state.coordinator.lock()
                {
                    guard.shutdown_all();
                }
            }
        }
    });
}
