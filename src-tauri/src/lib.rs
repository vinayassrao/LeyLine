use std::sync::{Arc, Mutex};
use std::time::Duration;

use leyline_engine::ProcessRadar;
use leyline_shared::RadarSnapshot;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};

const RADAR_EVENT: &str = "leyline://radar-snapshot";

struct AppState {
    radar: Arc<Mutex<ProcessRadar>>,
    latest_snapshot: Arc<Mutex<RadarSnapshot>>,
}

#[tauri::command]
fn get_radar_snapshot(state: State<'_, AppState>) -> Result<RadarSnapshot, String> {
    let mut radar = state
        .radar
        .lock()
        .map_err(|_| "Failed to acquire process radar lock".to_string())?;
    let snapshot = radar.scan();
    if let Ok(mut latest) = state.latest_snapshot.lock() {
        *latest = snapshot.clone();
    }
    Ok(snapshot)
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

fn spawn_radar_loop(
    app: AppHandle,
    radar: Arc<Mutex<ProcessRadar>>,
    latest_snapshot: Arc<Mutex<RadarSnapshot>>,
) {
    std::thread::spawn(move || loop {
        let snapshot = {
            let mut guard = match radar.lock() {
                Ok(g) => g,
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            guard.scan()
        };

        if let Ok(mut latest) = latest_snapshot.lock() {
            *latest = snapshot.clone();
        }

        if let Some(tray) = app.tray_by_id("leyline-tray") {
            let tooltip = if let Some(ref proc_info) = snapshot.primary {
                format!(
                    "Leyline — Connected to {} (PID {})",
                    proc_info.process_name, proc_info.pid
                )
            } else if snapshot.launcher_running {
                "Leyline — HoYoPlay open, waiting for game launch".to_string()
            } else {
                "Leyline — Waiting for GenshinImpact.exe".to_string()
            };
            let _ = tray.set_tooltip(Some(tooltip));
        }

        let _ = app.emit(RADAR_EVENT, &snapshot);
        std::thread::sleep(Duration::from_secs(2));
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut initial_radar = ProcessRadar::new();
    let initial_snapshot = initial_radar.scan();

    let radar = Arc::new(Mutex::new(initial_radar));
    let latest_snapshot = Arc::new(Mutex::new(initial_snapshot));

    let radar_for_thread = Arc::clone(&radar);
    let latest_for_thread = Arc::clone(&latest_snapshot);

    tauri::Builder::default()
        .manage(AppState {
            radar,
            latest_snapshot,
        })
        .setup(move |app| {
            setup_tray(app.handle())?;
            spawn_radar_loop(app.handle().clone(), radar_for_thread, latest_for_thread);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_radar_snapshot,
            minimize_to_tray
        ])
        .run(tauri::generate_context!())
        .expect("error while running Leyline desktop application");
}
