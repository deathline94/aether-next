//! Tray and run composition: startup recovery, tray menu, and exit teardown.

use crate::settings::{
    config_dir, describe_settings, load_settings_file, settings_age, start_minimized_requested,
    Settings,
};
use crate::state::{emit_log, AppState};
use crate::supervision::{connect_blocking, disconnect_blocking, PersistSettings};
use std::sync::atomic::Ordering;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, Window, WindowEvent};

#[cfg(windows)]
use crate::proxy::windows_proxy;

pub(crate) fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let dir = config_dir(app.handle())
        .map_err(|e| Box::new(std::io::Error::other(e)) as Box<dyn std::error::Error>)?;
    std::fs::create_dir_all(&dir).map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
    crate::acl::restrict_directory_acl(&dir)
        .map_err(|e| Box::new(std::io::Error::other(e)) as Box<dyn std::error::Error>)?;
    crate::startup::note(&format!(
        "startup: configuration directory {}",
        dir.display()
    ));

    #[cfg(windows)]
    {
        let recovery_path = crate::settings::proxy_recovery_path(app.handle()).ok();
        let report = windows_proxy::recover_interrupted_session(recovery_path.as_deref());
        for line in report.logs {
            emit_log(app.handle(), line);
        }
    }
    crate::supervision::watch_child(app.handle().clone());
    let settings = crate::settings::load_settings_or_defaults(app.handle());
    if let Some(window) = app.get_webview_window("main") {
        if settings.start_minimized || start_minimized_requested() {
            let _ = window.hide();
        } else {
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
    let show = MenuItem::with_id(app, "show", "Open Aether Next", true, None::<&str>)?;
    let connect_item = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
    let disconnect_item = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &connect_item, &disconnect_item, &quit])?;
    let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/128x128.png"))
        .or_else(|_| {
            app.default_window_icon()
                .cloned()
                .ok_or_else(|| tauri::Error::AssetNotFound("window icon".into()))
        })
        .map_err(|e| {
            Box::new(std::io::Error::other(format!("tray icon: {e}"))) as Box<dyn std::error::Error>
        })?;
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_icon(tray_icon.clone());
    }
    TrayIconBuilder::new()
        .icon(tray_icon)
        .tooltip("Aether Next")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "connect" => tray_connect(app),
            "disconnect" => tray_disconnect(app),
            "quit" => tray_quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                if let Some(window) = tray.app_handle().get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
        })
        .build(app)?;

    if let Ok(saved) = load_settings_file(app.handle()) {
        if saved.connect_on_startup {
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                emit_log(
                    &handle,
                    format!(
                        "Connect on Startup: starting core with saved settings ({})",
                        describe_settings(&saved),
                    ),
                );
                if let Err(error) = connect_blocking(
                    handle.clone(),
                    saved,
                    "startup",
                    "settings.json",
                    PersistSettings::No,
                ) {
                    emit_log(
                        &handle,
                        format!("Connect on Startup did not start a session: {error}"),
                    );
                }
            });
        }
    }
    Ok(())
}

fn tray_connect(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let (on_disk, persist) = match load_settings_file(&app) {
            Ok(settings) => {
                emit_log(
                    &app,
                    format!(
                        "Tray Connect: starting core with saved settings ({}), last written {}",
                        describe_settings(&settings),
                        settings_age(&app),
                    ),
                );
                (settings, PersistSettings::Yes)
            }
            Err(error) => {
                emit_log(
                    &app,
                    format!(
                        "Tray Connect: settings.json is unusable ({error}); using defaults without overwriting disk",
                    ),
                );
                (Settings::default(), PersistSettings::No)
            }
        };
        warn_if_disk_disagrees_with_session(&app, &on_disk, "Tray Connect");
        if let Err(error) = connect_blocking(app.clone(), on_disk, "tray", "settings.json", persist)
        {
            emit_log(&app, format!("Tray Connect did not start a session: {error}"));
        }
    });
}

fn tray_disconnect(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let origin = app
            .state::<AppState>()
            .session_origin
            .lock()
            .as_ref()
            .map(|origin| {
                (
                    origin.source,
                    origin.provenance,
                    origin.settings.clone(),
                    origin.started.elapsed(),
                )
            });
        match origin {
            Some((source, provenance, settings, age)) => {
                emit_log(
                    &app,
                    format!(
                        "Tray Disconnect: stopping session started {} ago by {source} from {provenance} ({})",
                        format_duration(age),
                        describe_settings(&settings),
                    ),
                );
                if let Ok(on_disk) = load_settings_file(&app) {
                    warn_if_disk_disagrees_with_session(&app, &on_disk, "Tray Disconnect");
                }
            }
            None => emit_log(
                &app,
                "Tray Disconnect: clearing any leftover Windows proxy state".into(),
            ),
        }
        if let Err(error) = disconnect_blocking(app.clone()) {
            emit_log(&app, format!("Tray Disconnect reported a problem: {error}"));
        }
    });
}

fn tray_quit(app: &AppHandle) {
    emit_log(app, "Tray Quit: requesting shutdown".into());
    app.exit(0);
}

fn warn_if_disk_disagrees_with_session(app: &AppHandle, on_disk: &Settings, who: &str) {
    let running = app
        .state::<AppState>()
        .session_origin
        .lock()
        .as_ref()
        .map(|origin| origin.settings.clone());
    let Some(running) = running else { return };
    let differences = crate::settings::settings_differences(&running, on_disk);
    if differences.is_empty() {
        return;
    }
    emit_log(
        app,
        format!(
            "{who}: settings.json and the running session disagree on {}",
            differences.join(", ")
        ),
    );
}

pub(crate) fn on_window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        let exiting = window
            .app_handle()
            .state::<AppState>()
            .exiting
            .load(Ordering::SeqCst);
        if exiting {
            return;
        }
        let _ = window.hide();
        api.prevent_close();
    }
}

pub(crate) fn on_run_event(app: &AppHandle, event: RunEvent) {
    match event {
        RunEvent::ExitRequested { code, api, .. } => {
            let state = app.state::<AppState>();
            if state.exiting.swap(true, Ordering::SeqCst) {
                return;
            }
            api.prevent_exit();
            let app = app.clone();
            std::thread::spawn(move || {
                emit_log(
                    &app,
                    format!(
                        "Exiting{}: stopping the session and putting the host back",
                        match code {
                            Some(code) => format!(" (code {code})"),
                            None => String::new(),
                        }
                    ),
                );
                crate::startup::note("exit requested: running teardown");
                if let Err(error) = disconnect_blocking(app.clone()) {
                    emit_log(&app, format!("exit teardown reported a problem: {error}"));
                    crate::startup::note(&format!("exit teardown reported a problem: {error}"));
                }
                crate::startup::note("exit teardown complete");
                app.exit(code.unwrap_or(0));
            });
        }
        RunEvent::Exit => {
            #[cfg(windows)]
            app.state::<AppState>().job.lock().take();
            #[cfg(not(windows))]
            let _ = app;
        }
        _ => {}
    }
}

fn format_duration(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs();
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3600 {
        format!("{} m {} s", secs / 60, secs % 60)
    } else {
        format!("{} h", secs / 3600)
    }
}
