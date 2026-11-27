use std::sync::{Arc, Mutex};
use std::time::Duration;

use leyline_engine::ServerLocator;
use leyline_shared::ServerLocatorSnapshot;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};

const LOCATOR_EVENT: &str = "leyline://locator-snapshot";

struct AppState {
    locator: Arc<Mutex<ServerLocator>>,
}

fn poll_locator(locator: &Mutex<ServerLocator>) -> Result<ServerLocatorSnapshot, String> {
    let mut guard = locator
        .lock()
        .map_err(|_| "Failed to acquire server locator lock".to_string())?;
    Ok(guard.locate())
}

#[tauri::command]
fn get_locator_snapshot(state: State<'_, AppState>) -> Result<ServerLocatorSnapshot, String> {
    poll_locator(&state.locator)
}

#[tauri::command]
fn minimize_to_tray(app: AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("main") {
        window.hide().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "Open Leyline", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Leyline", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("leyline-tray")
        .menu(&menu)
        .tooltip("Leyline — Scanning for Genshin Impact")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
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

fn format_tray_tooltip(snapshot: &ServerLocatorSnapshot) -> String {
    if let Some(ref server) = snapshot.active_game_server {
        let region = server.geo.region.short_label();
        let city = server.geo.city.as_deref().unwrap_or("Locating");
        return format!(
            "Leyline — {} ({}) · {}:{}",
            region, city, server.remote_addr, server.remote_port
        );
    }

    if let Some(ref proc_info) = snapshot.radar.primary {
        return format!(
            "Leyline — {} (PID {}) · Locating game server",
            proc_info.process_name, proc_info.pid
        );
    }

    if snapshot.radar.launcher_running {
        return "Leyline — HoYoPlay open, waiting for game launch".to_string();
    }

    "Leyline — Waiting for GenshinImpact.exe".to_string()
}

fn spawn_locator_loop(app: AppHandle, locator: Arc<Mutex<ServerLocator>>) {
    std::thread::spawn(move || loop {
        if let Ok(snapshot) = poll_locator(&locator) {
            if let Some(tray) = app.tray_by_id("leyline-tray") {
                let _ = tray.set_tooltip(Some(format_tray_tooltip(&snapshot)));
            }
            let _ = app.emit(LOCATOR_EVENT, &snapshot);
        }
        std::thread::sleep(Duration::from_secs(2));
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let locator = Arc::new(Mutex::new(ServerLocator::windows_default()));
    let locator_for_thread = Arc::clone(&locator);

    tauri::Builder::default()
        .manage(AppState { locator })
        .setup(move |app| {
            setup_tray(app.handle())?;
            spawn_locator_loop(app.handle().clone(), locator_for_thread);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_locator_snapshot,
            minimize_to_tray
        ])
        .run(tauri::generate_context!())
        .expect("error while running Leyline desktop application");
}
