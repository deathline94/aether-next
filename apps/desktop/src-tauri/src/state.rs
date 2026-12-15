//! Process-wide session state, and the channels the webview listens to.
use crate::settings::Settings;
use parking_lot::Mutex;
use serde::Serialize;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager};

#[cfg(windows)]
use crate::engine_job;
#[cfg(windows)]
use crate::proxy::windows_proxy;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeState {
    pub(crate) status: String,
    pub(crate) detail: String,
    pub(crate) pid: Option<u32>,
    pub(crate) endpoint: Option<String>,
    pub(crate) handshake_rtt_ms: Option<u32>,
    pub(crate) exit_info: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogEvent {
    pub(crate) level: String,
    pub(crate) message: String,
}

pub(crate) struct SessionOrigin {
    pub(crate) source: &'static str,
    pub(crate) provenance: &'static str,
    pub(crate) settings: Settings,
    pub(crate) started: Instant,
}

pub(crate) struct AppState {
    pub(crate) child: Mutex<Option<Child>>,
    pub(crate) runtime: Mutex<RuntimeState>,
    pub(crate) proxy_enabled: AtomicBool,
    #[cfg(windows)]
    pub(crate) proxy_snapshot: Mutex<Option<windows_proxy::ProxySnapshot>>,
    #[cfg(windows)]
    pub(crate) proxy_applied: Mutex<Option<windows_proxy::ProxySnapshot>>,
    pub(crate) connected_once: AtomicBool,
    pub(crate) connecting: AtomicBool,
    pub(crate) tearing_down: AtomicBool,
    pub(crate) generation: AtomicU64,
    pub(crate) connect_since: Mutex<Option<(u64, Instant, std::time::Duration)>>,
    pub(crate) handshake_rtt_ms: Mutex<Option<u32>>,
    pub(crate) exit_info: Mutex<Option<String>>,
    pub(crate) last_error: Mutex<Option<String>>,
    pub(crate) last_stats_sample: Mutex<Option<(Instant, u64, u64)>>,
    pub(crate) operation: Mutex<()>,
    #[cfg(windows)]
    pub(crate) job: Mutex<Option<engine_job::Job>>,
    pub(crate) session_origin: Mutex<Option<SessionOrigin>>,
    pub(crate) pending_logs: Mutex<Vec<LogEvent>>,
    pub(crate) log_ready: AtomicBool,
    pub(crate) exiting: AtomicBool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            runtime: Mutex::new(RuntimeState {
                status: "disconnected".into(),
                detail: "Ready".into(),
                pid: None,
                endpoint: None,
                handshake_rtt_ms: None,
                exit_info: None,
            }),
            proxy_enabled: AtomicBool::new(false),
            #[cfg(windows)]
            proxy_snapshot: Mutex::new(None),
            #[cfg(windows)]
            proxy_applied: Mutex::new(None),
            connected_once: AtomicBool::new(false),
            connecting: AtomicBool::new(false),
            tearing_down: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            connect_since: Mutex::new(None),
            handshake_rtt_ms: Mutex::new(None),
            exit_info: Mutex::new(None),
            last_error: Mutex::new(None),
            last_stats_sample: Mutex::new(None),
            operation: Mutex::new(()),
            #[cfg(windows)]
            job: Mutex::new(None),
            session_origin: Mutex::new(None),
            pending_logs: Mutex::new(Vec::new()),
            log_ready: AtomicBool::new(false),
            exiting: AtomicBool::new(false),
        }
    }
}

pub(crate) fn emit_state(
    app: &AppHandle,
    state: &AppState,
    status: &str,
    detail: &str,
    pid: Option<u32>,
    endpoint: Option<String>,
) {
    if !status.eq_ignore_ascii_case("connected") {
        *state.handshake_rtt_ms.lock() = None;
        *state.exit_info.lock() = None;
        *state.last_stats_sample.lock() = None;
        let _ = app.emit(
            "session://stats",
            crate::events::StatsEvent {
                up_bps: 0,
                down_bps: 0,
                up_bytes: 0,
                down_bytes: 0,
                uptime_secs: 0,
            },
        );
    }
    let value = RuntimeState {
        status: status.into(),
        detail: detail.into(),
        pid,
        endpoint,
        handshake_rtt_ms: *state.handshake_rtt_ms.lock(),
        exit_info: state.exit_info.lock().clone(),
    };
    *state.runtime.lock() = value.clone();
    let _ = app.emit("session://state", value);
}

const PENDING_LOG_LIMIT: usize = 256;

pub(crate) fn emit_log(app: &AppHandle, line: String) {
    let event = LogEvent {
        level: crate::events::log_level_for(&line).into(),
        message: line,
    };
    let state = app.state::<AppState>();
    if !state.log_ready.load(Ordering::SeqCst) {
        let mut pending = state.pending_logs.lock();
        if !state.log_ready.load(Ordering::SeqCst) {
            crate::startup::note(&event.message);
            pending.push(event);
            if pending.len() > PENDING_LOG_LIMIT {
                pending.remove(0);
            }
            return;
        }
    }
    let _ = app.emit("session://log", event);
}

pub(crate) fn note_webview_ready(app: &AppHandle) {
    let state = app.state::<AppState>();
    let mut pending = state.pending_logs.lock();
    state.log_ready.store(true, Ordering::SeqCst);
    let buffered = std::mem::take(&mut *pending);
    for event in buffered {
        let _ = app.emit("session://log", event);
    }
}
