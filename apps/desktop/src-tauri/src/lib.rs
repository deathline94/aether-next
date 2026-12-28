//! Aether Next desktop shell over the official `CluvexStudio/Aether` core.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod acl;
#[cfg(windows)]
mod autostart;
mod engine;
#[cfg(windows)]
mod engine_job;
mod error;
mod events;
mod probes;
mod proxy;
mod settings;
mod startup;
mod state;
mod supervision;
pub(crate) mod tray;
mod trust;
mod updater;

pub use acl::restrict_directory_acl;
pub use engine::write_aux_config_files;
pub use error::CommandError;
pub use events::{
    is_tunnel_ready_line, log_level_for, parse_exit_info, parse_selected_endpoint,
    parse_upstream_stats,
};
pub use proxy::sanitize_proxy_bypass_host;
#[cfg(windows)]
pub use proxy::windows_proxy;
pub use settings::{
    build_engine_env, decode_settings_text, save_settings_at, validate_settings, write_atomic,
    CarrierMode, CoreLogLevel, IpVersion, NoizeProfile, OpenerMode, PerfProfile, Protocol,
    PsiphonTransport, RoutingMode, ScanMode, Settings, TorBridgeMode, TorRelayPorts, TransportKind,
};
pub use supervision::{
    connect_watchdog_action, engine_exit_outcome, watchdog_timeout_for, EngineExit,
    WatchdogAction, CARRIER_WATCHDOG_TIMEOUT, CONNECT_WATCHDOG_TIMEOUT,
};
pub use trust::{allowed_binary_roots, file_sha256_hex, validate_trusted_binary};

use crate::state::{note_webview_ready, AppState, RuntimeState};
use tauri::{AppHandle, Manager, State};

async fn command_blocking<T: Send + 'static>(
    name: &'static str,
    task: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|e| CommandError::new("internal", format!("{name} task did not run: {e}")))?
}

#[tauri::command]
async fn get_settings(app: AppHandle) -> Result<Settings, CommandError> {
    command_blocking("get_settings", move || {
        note_webview_ready(&app);
        settings::load_settings_file(&app)
    })
    .await
}

#[tauri::command]
async fn save_settings(app: AppHandle, settings: serde_json::Value) -> Result<(), CommandError> {
    command_blocking("save_settings", move || {
        let parsed = settings::parse_ipc_settings(settings)?;
        settings::save_settings_blocking(app, parsed)
    })
    .await
}

#[tauri::command]
async fn reset_settings(app: AppHandle) -> Result<Settings, CommandError> {
    command_blocking("reset_settings", move || {
        settings::reset_corrupt_settings_blocking(app)
    })
    .await
}

#[tauri::command]
fn get_state(app: AppHandle, state: State<'_, AppState>) -> RuntimeState {
    note_webview_ready(&app);
    state.runtime.lock().clone()
}

#[tauri::command]
async fn connect(app: AppHandle, settings: Settings) -> Result<(), CommandError> {
    command_blocking("connect", move || {
        supervision::connect_blocking(
            app,
            settings,
            "window",
            "the window's form",
            supervision::PersistSettings::Yes,
        )
    })
    .await
}

#[tauri::command]
async fn disconnect(app: AppHandle) -> Result<(), CommandError> {
    command_blocking("disconnect", move || supervision::disconnect_blocking(app)).await
}

#[tauri::command]
fn app_info(app: AppHandle) -> serde_json::Value {
    note_webview_ready(&app);
    serde_json::json!({
        "name": "Aether Next",
        "version": env!("CARGO_PKG_VERSION"),
        "author": "deathline94",
        "engine": "CluvexStudio/Aether",
    })
}

#[tauri::command]
async fn get_core_info(app: AppHandle) -> Result<serde_json::Value, CommandError> {
    command_blocking("get_core_info", move || {
        let settings = settings::load_settings_or_defaults(&app);
        let path = engine::engine_path(&app, &settings)?;
        let version = engine::read_core_version(&app, &settings)?;
        Ok(serde_json::json!({
            "version": version,
            "path": path.to_string_lossy(),
            "repo": "CluvexStudio/Aether",
        }))
    })
    .await
}

#[tauri::command]
async fn test_connection(settings: Settings) -> Result<String, CommandError> {
    command_blocking("test_connection", move || {
        probes::test_connection_blocking(settings)
    })
    .await
}

#[tauri::command]
async fn diagnostics(app: AppHandle) -> Result<serde_json::Value, CommandError> {
    command_blocking("diagnostics", move || probes::diagnostics_blocking(app)).await
}

#[tauri::command]
async fn register_identities(
    app: AppHandle,
    which: String,
    settings: Settings,
) -> Result<String, CommandError> {
    command_blocking("register_identities", move || {
        engine::register_identities_blocking(app, which, settings)
    })
    .await
}

#[tauri::command]
async fn check_update(
    http_port: Option<u16>,
    use_local_proxy: bool,
) -> Result<updater::UpdateInfo, CommandError> {
    command_blocking("check_update", move || {
        updater::check_update_blocking(http_port, use_local_proxy)
    })
    .await
}

#[tauri::command]
async fn check_core_update(
    app: AppHandle,
    http_port: Option<u16>,
    use_local_proxy: bool,
) -> Result<updater::CoreUpdateInfo, CommandError> {
    command_blocking("check_core_update", move || {
        updater::check_core_update_blocking(app, http_port, use_local_proxy)
    })
    .await
}

#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    asset_url: String,
    asset_name: String,
    sha256: Option<String>,
    http_port: Option<u16>,
    use_local_proxy: bool,
) -> Result<updater::InstallOutcome, CommandError> {
    command_blocking("download_and_install_update", move || {
        updater::download_and_install_blocking(
            app,
            asset_url,
            asset_name,
            sha256,
            http_port,
            use_local_proxy,
        )
    })
    .await
}

fn run_headless_proxy_repair() -> ! {
    #[cfg(windows)]
    {
        if let Some(pid) = proxy::windows_proxy::live_holder_pid() {
            startup::note(&format!(
                "--repair-proxy: Aether (pid {pid}) is running and owns the system proxy; \
                 leaving the journal and the proxy alone"
            ));
            std::process::exit(0);
        }
        let recovery_path = startup::default_config_dir().map(|dir| dir.join("proxy-recovery.json"));
        let report = proxy::windows_proxy::recover_interrupted_session(recovery_path.as_deref());
        for line in &report.logs {
            startup::note(line);
        }
        startup::note(if report.failed {
            "--repair-proxy: Windows proxy repair encountered an error"
        } else {
            "--repair-proxy: Windows proxy state restored"
        });
        std::process::exit(if report.failed { 1 } else { 0 });
    }
    #[cfg(not(windows))]
    {
        startup::note("--repair-proxy: nothing to do; system proxy integration is Windows-only");
        std::process::exit(0);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if settings::repair_proxy_requested() {
        run_headless_proxy_repair();
    }
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
                let _ = window.unminimize();
            }
        }));
    let app = builder
        .manage(AppState::default())
        .setup(tray::setup)
        .on_window_event(tray::on_window_event)
        .invoke_handler(tauri::generate_handler![
            get_settings,
            save_settings,
            reset_settings,
            get_state,
            connect,
            disconnect,
            app_info,
            get_core_info,
            test_connection,
            diagnostics,
            register_identities,
            check_update,
            check_core_update,
            download_and_install_update
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(tray::on_run_event),
        Err(error) => startup::report_and_exit("Aether Next failed to start", &error.to_string()),
    }
}

#[cfg(all(test, windows))]
#[link(name = "resource", kind = "static")]
extern "C" {}
