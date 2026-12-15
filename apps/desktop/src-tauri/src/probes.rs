//! Connectivity probe and lightweight shell/core diagnostics.
use crate::engine::{engine_path, read_core_version};
use crate::error::CommandError;
use crate::settings::{load_settings_or_defaults, validate_settings, Settings};
use tauri::AppHandle;

pub(crate) fn diagnostics_blocking(app: AppHandle) -> Result<serde_json::Value, CommandError> {
    let settings = load_settings_or_defaults(&app);
    let core_path = engine_path(&app, &settings)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let core_version = read_core_version(&app, &settings).ok();
    Ok(serde_json::json!({
        "appVersion": env!("CARGO_PKG_VERSION"),
        "coreRepo": "CluvexStudio/Aether",
        "coreVersion": core_version,
        "corePath": core_path,
        "protocol": settings.protocol.as_str(),
        "transport": settings.transport.as_str(),
        "routingMode": settings.routing_mode.as_str(),
    }))
}

pub(crate) fn test_connection_blocking(settings: Settings) -> Result<String, CommandError> {
    validate_settings(&settings)?;
    if !settings.http_proxy_enabled {
        return Err(CommandError::validation(
            "httpProxyEnabled",
            "Enable the local HTTP proxy listener in Settings to run the built-in connectivity check.",
        ));
    }
    let url = "https://www.cloudflare.com/cdn-cgi/trace";
    let proxy = format!("http://127.0.0.1:{}", settings.http_port);
    let client = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(12))
        .proxy(ureq::Proxy::new(&proxy).map_err(CommandError::from)?)
        .build();

    let body = client
        .get(url)
        .call()
        .map_err(|e| format!("connection test failed: {e}"))?
        .into_string()
        .map_err(CommandError::from)?;
    let ip = body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .unwrap_or("unknown");
    let loc = body
        .lines()
        .find_map(|l| l.strip_prefix("loc="))
        .unwrap_or("?");
    Ok(format!("OK via {proxy} · ip={ip} loc={loc}"))
}
