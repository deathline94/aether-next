//! Session supervision: launch official `CluvexStudio/Aether` core with clean
//! `AETHER_*` environment variables, watch stdout/stderr, manage Windows System
//! Proxy + Job Object containment, and tear down cleanly.
use crate::acl::restrict_directory_acl;
use crate::engine::{
    engine_path, quarantine_legacy_encrypted_configs, scrub_ambient_engine_env,
    write_aux_config_files,
};
use crate::error::CommandError;
use crate::events::handle_engine_line;
use crate::settings::{
    build_engine_env, config_dir, proxy_recovery_path, save_settings_file, validate_settings,
    CarrierMode, Protocol, RoutingMode, ScanMode, Settings,
};
use crate::state::{emit_log, emit_state, AppState, SessionOrigin};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};

#[cfg(windows)]
use crate::autostart;
#[cfg(windows)]
use crate::engine_job;
#[cfg(windows)]
use crate::proxy::windows_proxy;

pub const CONNECT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(150);
pub const CARRIER_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(240);

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

pub fn watchdog_timeout_for(settings: &Settings) -> Duration {
    if settings.tor_mode != CarrierMode::Off
        || settings.psiphon_mode != CarrierMode::Off
        || matches!(settings.protocol, Protocol::TorOnly | Protocol::PsiphonOnly)
        || !settings.handshake_via.trim().is_empty()
        || matches!(
            settings.scan_mode,
            ScanMode::Thorough | ScanMode::Verified | ScanMode::Ironclad
        )
    {
        CARRIER_WATCHDOG_TIMEOUT
    } else {
        CONNECT_WATCHDOG_TIMEOUT
    }
}

pub(crate) fn mark_connected(app: &AppHandle, state: &AppState, settings: &Settings) {
    if state.connected_once.swap(true, Ordering::SeqCst) {
        return;
    }
    *state.connect_since.lock() = None;
    let endpoint = state.runtime.lock().endpoint.clone();
    if settings.routing_mode == RoutingMode::SystemProxy {
        #[cfg(windows)]
        {
            let recovery_path = proxy_recovery_path(app).ok();
            match windows_proxy::enable(
                settings.http_port,
                endpoint.as_deref(),
                settings.bypass_lan,
                recovery_path.as_deref(),
            ) {
                Ok((snapshot, applied)) => {
                    *state.proxy_snapshot.lock() = Some(snapshot);
                    *state.proxy_applied.lock() = Some(applied);
                    state.proxy_enabled.store(true, Ordering::SeqCst);
                    static STORE_LOOPBACK_CHECKED: AtomicBool = AtomicBool::new(false);
                    if !STORE_LOOPBACK_CHECKED.swap(true, Ordering::SeqCst) {
                        match windows_proxy::ensure_store_loopback_exempt() {
                            windows_proxy::StoreLoopbackStatus::AlreadyExempt => {}
                            windows_proxy::StoreLoopbackStatus::Exempted => {
                                emit_log(
                                    app,
                                    "Enabled Windows Store UWP loopback exemption so Microsoft Store routes through System Proxy."
                                        .into(),
                                );
                            }
                            windows_proxy::StoreLoopbackStatus::NeedsAdmin => {
                                emit_log(
                                    app,
                                    "Microsoft Store may show a blank screen in System Proxy mode until Windows UWP loopback exemption is enabled: install via Setup or run Aether Next once as Administrator."
                                        .into(),
                                );
                            }
                            windows_proxy::StoreLoopbackStatus::Unavailable(reason) => {
                                emit_log(
                                    app,
                                    format!("Could not check Windows Store loopback exemption: {reason}"),
                                );
                            }
                        }
                    }
                }
                Err((error, snapshot)) => {
                    if let Some(snapshot) = snapshot {
                        *state.proxy_snapshot.lock() = Some(snapshot);
                        state.proxy_enabled.store(true, Ordering::SeqCst);
                    }
                    emit_log(app, format!("System proxy failed: {error}"));
                    state.generation.fetch_add(1, Ordering::SeqCst);
                    state.connecting.store(false, Ordering::SeqCst);
                    *state.session_origin.lock() = None;
                    if let Some(mut child) = state.child.lock().take() {
                        terminate_child(&mut child);
                    }
                    let problems = cleanup_routing(app, state);
                    for problem in &problems {
                        crate::startup::note(&format!("[aether] {problem}"));
                    }
                    let detail = if problems.is_empty() {
                        "System proxy setup failed".to_string()
                    } else {
                        format!("System proxy setup failed · {}", problems.join(" · "))
                    };
                    emit_state(app, state, "error", &detail, None, endpoint);
                    return;
                }
            }
        }
    }
    let pid = state.runtime.lock().pid;
    let detail = match settings.routing_mode {
        RoutingMode::SystemProxy => "System proxy active",
        RoutingMode::ProxyOnly => "Proxy only active",
    };
    emit_state(app, state, "connected", detail, pid, endpoint);
}

fn stream_output<R: std::io::Read + Send + 'static>(
    app: AppHandle,
    reader: R,
    settings: Settings,
    socks_seen: Arc<AtomicBool>,
    tunnel_seen: Arc<AtomicBool>,
    generation: u64,
) {
    std::thread::spawn(move || {
        let mut lines = BufReader::new(reader).lines();
        loop {
            let line = match lines.next() {
                Some(Ok(line)) => line,
                None => break,
                Some(Err(e)) => {
                    emit_log(&app, format!("ERROR engine output pipe failed ({e})"));
                    let state = app.state::<AppState>();
                    let mut rt = state.runtime.lock();
                    rt.detail = format!("{} · engine log stream lost", rt.detail);
                    let snapshot = rt.clone();
                    drop(rt);
                    let _ = app.emit("session://state", snapshot);
                    break;
                }
            };
            let state = app.state::<AppState>();
            {
                let _operation = state.operation.lock();
                if state.generation.load(Ordering::SeqCst) != generation {
                    break;
                }
                handle_engine_line(&app, &line, &settings, &socks_seen, &tunnel_seen);
            }
            emit_log(&app, line);
        }
    });
}

pub(crate) fn cleanup_routing(app: &AppHandle, state: &AppState) -> Vec<String> {
    let mut problems = Vec::new();
    #[cfg(windows)]
    if state.proxy_enabled.swap(false, Ordering::SeqCst) {
        let mut snapshot = state.proxy_snapshot.lock();
        if let Some(saved) = snapshot.take() {
            let applied = state.proxy_applied.lock().clone();
            match windows_proxy::restore_if_ours(applied.as_ref(), saved.clone()) {
                Ok(true) => {
                    if let Ok(path) = proxy_recovery_path(app) {
                        let _ = fs::remove_file(path);
                    }
                }
                Ok(false) => {
                    if let Ok(path) = proxy_recovery_path(app) {
                        let _ = fs::remove_file(path);
                    }
                    emit_log(
                        app,
                        "The Windows proxy was left as it is: it changed outside Aether while \
                         this session was up"
                            .into(),
                    );
                }
                Err(error) => {
                    *snapshot = Some(saved);
                    state.proxy_enabled.store(true, Ordering::SeqCst);
                    problems.push(format!(
                        "system proxy restore failed ({error}); run Aether with --repair-proxy"
                    ));
                }
            }
        }
    }
    #[cfg(windows)]
    state.proxy_applied.lock().take();
    state.connected_once.store(false, Ordering::SeqCst);
    #[cfg(windows)]
    {
        state.job.lock().take();
    }
    problems
}

#[cfg(windows)]
const PROXY_COHERENCE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
pub enum WatchdogAction {
    LeaveAlone,
    TimedOut,
}

pub fn connect_watchdog_action(
    stamp: Option<(u64, Duration)>,
    current_generation: u64,
    status: &str,
    timeout: Duration,
) -> WatchdogAction {
    let Some((generation, elapsed)) = stamp else {
        return WatchdogAction::LeaveAlone;
    };
    if generation != current_generation {
        return WatchdogAction::LeaveAlone;
    }
    if !status.eq_ignore_ascii_case("connecting") {
        return WatchdogAction::LeaveAlone;
    }
    if elapsed >= timeout {
        return WatchdogAction::TimedOut;
    }
    WatchdogAction::LeaveAlone
}

enum Reaped {
    Clean,
    Failed(Option<i32>),
    Lost(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineExit {
    pub status: &'static str,
    pub detail: String,
}

pub fn engine_exit_outcome(
    code: Option<i32>,
    ever_connected: bool,
    last_error: Option<&str>,
) -> EngineExit {
    let err_hint = last_error.map(str::trim).filter(|s| !s.is_empty());
    match code {
        Some(0) => EngineExit {
            status: "disconnected",
            detail: "Engine stopped".to_string(),
        },
        Some(code) => EngineExit {
            status: if ever_connected {
                "disconnected"
            } else {
                "error"
            },
            detail: if let Some(msg) = err_hint {
                msg.to_string()
            } else if ever_connected {
                format!("Engine exited (status {code})")
            } else {
                format!("Engine stopped before connecting (exit {code}); check Activity logs.")
            },
        },
        None => EngineExit {
            status: if ever_connected {
                "disconnected"
            } else {
                "error"
            },
            detail: if let Some(msg) = err_hint {
                msg.to_string()
            } else if ever_connected {
                "Engine exited without reporting a status".to_string()
            } else {
                "Engine stopped before connecting without reporting an exit code.".to_string()
            },
        },
    }
}

#[cfg(windows)]
fn check_proxy_coherence(app: &AppHandle, state: &AppState) {
    let owned =
        || state.proxy_enabled.load(Ordering::SeqCst) && !state.tearing_down.load(Ordering::SeqCst);
    if !owned() {
        return;
    }
    let Some(want) = state.proxy_applied.lock().clone() else {
        return;
    };
    if let Err(drift) = windows_proxy::read_current()
        .and_then(|current| windows_proxy::verify_readback_values(&want, &current))
    {
        let _operation = state.operation.lock();
        if !owned() {
            return;
        }
        emit_log(
            app,
            format!("The Windows proxy was changed outside Aether ({drift}); re-asserting it"),
        );
        if let Err(error) = windows_proxy::reassert(&want) {
            emit_log(
                app,
                format!("Could not re-assert the Windows proxy: {error}"),
            );
        }
    }
}

fn connect_watchdog_expired(state: &AppState, session: u64) -> Option<Duration> {
    let (generation, started, budget) = (*state.connect_since.lock())?;
    if generation != session {
        return None;
    }
    let status = state.runtime.lock().status.clone();
    let action = connect_watchdog_action(
        Some((generation, started.elapsed())),
        state.generation.load(Ordering::SeqCst),
        &status,
        budget,
    );
    if action != WatchdogAction::TimedOut {
        return None;
    }
    let mut stamp = state.connect_since.lock();
    if matches!(*stamp, Some((g, _, _)) if g == generation) {
        *stamp = None;
    }
    Some(budget)
}

fn stop_stalled_session(app: &AppHandle, state: &AppState, reason: &str, session: u64) {
    let child = {
        let _operation = state.operation.lock();
        if state.generation.load(Ordering::SeqCst) != session
            || state.tearing_down.load(Ordering::SeqCst)
        {
            return;
        }
        state.generation.fetch_add(1, Ordering::SeqCst);
        state.connecting.store(false, Ordering::SeqCst);
        state.tearing_down.store(true, Ordering::SeqCst);
        *state.connect_since.lock() = None;
        *state.session_origin.lock() = None;
        state.child.lock().take()
    };
    if let Some(mut child) = child {
        terminate_child(&mut child);
    }
    let endpoint = state.runtime.lock().endpoint.clone();
    let problems = cleanup_routing(app, state);
    for problem in &problems {
        crate::startup::note(&format!("[aether] {problem}"));
    }
    let detail = if problems.is_empty() {
        reason.to_string()
    } else {
        format!("{reason} · {}", problems.join(" · "))
    };
    emit_state(app, state, "error", &detail, None, endpoint);
    {
        let _operation = state.operation.lock();
        state.tearing_down.store(false, Ordering::SeqCst);
    }
}

pub(crate) fn watch_child(app: AppHandle) {
    #[cfg(windows)]
    let mut last_coherence = Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(500));
        let state = app.state::<AppState>();
        let session = state.generation.load(Ordering::SeqCst);

        #[cfg(windows)]
        if last_coherence.elapsed() >= PROXY_COHERENCE_INTERVAL {
            last_coherence = Instant::now();
            check_proxy_coherence(&app, &state);
        }

        if let Some(budget) = connect_watchdog_expired(&state, session) {
            let detail = format!(
                "Connection timed out after {} s: the core reported no ready tunnel.",
                budget.as_secs()
            );
            emit_log(&app, detail.clone());
            stop_stalled_session(&app, &state, &detail, session);
        }

        let (reaped, uncertain_child) = {
            let mut child_slot = state.child.lock();
            match child_slot.as_mut() {
                None => continue,
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => {
                        *child_slot = None;
                        if status.success() {
                            (Reaped::Clean, None)
                        } else {
                            (Reaped::Failed(status.code()), None)
                        }
                    }
                    Ok(None) => continue,
                    Err(error) => (Reaped::Lost(error.to_string()), child_slot.take()),
                },
            }
        };
        if let Some(mut child) = uncertain_child {
            terminate_child(&mut child);
        }
        let (ever_connected, last_err) = {
            let _operation = state.operation.lock();
            if state.generation.load(Ordering::SeqCst) != session
                || state.tearing_down.load(Ordering::SeqCst)
            {
                continue;
            }
            state.connecting.store(false, Ordering::SeqCst);
            state.generation.fetch_add(1, Ordering::SeqCst);
            *state.connect_since.lock() = None;
            *state.session_origin.lock() = None;
            (
                state.connected_once.load(Ordering::SeqCst),
                state.last_error.lock().take(),
            )
        };
        let problems = cleanup_routing(&app, &state);
        if state.runtime.lock().status.eq_ignore_ascii_case("error") {
            for problem in &problems {
                crate::startup::note(&format!("[aether] {problem}"));
            }
            continue;
        }
        let outcome = match reaped {
            Reaped::Clean => EngineExit {
                status: "disconnected",
                detail: "Engine stopped".to_string(),
            },
            Reaped::Failed(code) => {
                let outcome = engine_exit_outcome(code, ever_connected, last_err.as_deref());
                emit_log(&app, format!("engine exit: {}", outcome.detail));
                outcome
            }
            Reaped::Lost(error) => EngineExit {
                status: if ever_connected {
                    "disconnected"
                } else {
                    "error"
                },
                detail: if ever_connected {
                    format!("Engine lost ({error})")
                } else {
                    format!("Engine lost before connect finished ({error})")
                },
            },
        };
        let detail = if problems.is_empty() {
            outcome.detail
        } else {
            for problem in &problems {
                crate::startup::note(&format!("[aether] {problem}"));
            }
            format!("{} · {}", outcome.detail, problems.join(" · "))
        };
        emit_state(&app, &state, outcome.status, &detail, None, None);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistSettings {
    Yes,
    No,
}

pub(crate) fn connect_blocking(
    app: AppHandle,
    settings: Settings,
    source: &'static str,
    provenance: &'static str,
    persist: PersistSettings,
) -> Result<(), CommandError> {
    let state = app.state::<AppState>();
    let _operation = state.operation.lock();
    if state.exiting.load(Ordering::SeqCst) {
        return Err("Aether is shutting down.".into());
    }
    if state.tearing_down.load(Ordering::SeqCst) {
        return Err("Aether is still finishing the previous disconnect; try again".into());
    }
    if state
        .connecting
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Aether is already running".into());
    }
    let result = (|| -> Result<(), CommandError> {
        if state.child.lock().is_some() {
            return Err("Aether is already running".into());
        }
        validate_settings(&settings)?;
        if persist == PersistSettings::Yes {
            save_settings_file(&app, &settings)?;
            #[cfg(windows)]
            autostart::set(settings.launch_at_login, settings.start_minimized)?;
        }

        let executable = engine_path(&app, &settings)?;
        let dir = config_dir(&app)?;
        fs::create_dir_all(&dir).map_err(CommandError::from)?;
        restrict_directory_acl(&dir)?;
        let migrated = quarantine_legacy_encrypted_configs(&dir)?;
        if !migrated.is_empty() {
            emit_log(
                &app,
                format!(
                    "Migrated {} legacy encrypted core identity file(s) ({}) to *.legacy-encrypted.bak; official Aether core will register fresh identities automatically.",
                    migrated.len(),
                    migrated.join(", ")
                ),
            );
        }
        write_aux_config_files(&dir, &settings)?;

        let canonical_exe = executable.canonicalize().unwrap_or(executable);
        let mut command = Command::new(&canonical_exe);
        scrub_ambient_engine_env(&mut command);
        command
            .current_dir(canonical_exe.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in build_engine_env(&settings, &dir) {
            command.env(k, v);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }

        #[cfg(windows)]
        let job = engine_job::Job::create().map_err(|error| {
            CommandError::new(
                "job_unavailable",
                format!(
                    "Cannot start the engine: the kill-on-close job object could not be created ({error})"
                ),
            )
        })?;

        let mut child = command
            .spawn()
            .map_err(|e| format!("Could not start aether.exe: {e}"))?;
        #[cfg(windows)]
        if let Err(error) = job.assign_child(&child) {
            terminate_child(&mut child);
            return Err(CommandError::new(
                "job_unavailable",
                format!(
                    "Cannot start the engine: the spawned process could not be placed in the job object ({error})"
                ),
            ));
        }
        #[cfg(windows)]
        {
            *state.job.lock() = Some(job);
        }

        let pid = child.id();
        let generation = state.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let socks_seen = Arc::new(AtomicBool::new(false));
        let tunnel_seen = Arc::new(AtomicBool::new(false));
        state.connected_once.store(false, Ordering::SeqCst);
        *state.handshake_rtt_ms.lock() = None;
        *state.exit_info.lock() = None;
        *state.last_error.lock() = None;
        *state.last_stats_sample.lock() = None;
        *state.session_origin.lock() = Some(SessionOrigin {
            source,
            provenance,
            settings: settings.clone(),
            started: Instant::now(),
        });

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        *state.child.lock() = Some(child);
        emit_state(
            &app,
            &state,
            "connecting",
            "Starting official Aether core",
            Some(pid),
            None,
        );
        let budget = watchdog_timeout_for(&settings);
        *state.connect_since.lock() = Some((generation, Instant::now(), budget));

        if let Some(stdout) = stdout {
            stream_output(
                app.clone(),
                stdout,
                settings.clone(),
                socks_seen.clone(),
                tunnel_seen.clone(),
                generation,
            );
        }
        if let Some(stderr) = stderr {
            stream_output(
                app.clone(),
                stderr,
                settings,
                socks_seen,
                tunnel_seen,
                generation,
            );
        }
        Ok(())
    })();
    state.connecting.store(false, Ordering::SeqCst);
    result
}

pub(crate) fn disconnect_blocking(app: AppHandle) -> Result<(), CommandError> {
    let state = app.state::<AppState>();
    let mut child = {
        let _operation = state.operation.lock();
        if state.tearing_down.swap(true, Ordering::SeqCst) {
            drop(_operation);
            while state.tearing_down.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
            return Ok(());
        }
        state.generation.fetch_add(1, Ordering::SeqCst);
        state.connecting.store(false, Ordering::SeqCst);
        *state.connect_since.lock() = None;
        *state.session_origin.lock() = None;
        state.child.lock().take()
    };
    let outcome = (|| -> Result<(), CommandError> {
        if let Some(child) = child.as_mut() {
            terminate_child(child);
        }
        let problems = cleanup_routing(&app, &state);
        if problems.is_empty() {
            emit_state(&app, &state, "disconnected", "Ready", None, None);
            return Ok(());
        }
        let detail = problems.join(" · ");
        emit_state(&app, &state, "disconnected", &detail, None, None);
        Err(CommandError::new("disconnect_incomplete", detail))
    })();
    {
        let _operation = state.operation.lock();
        state.tearing_down.store(false, Ordering::SeqCst);
    }
    outcome
}
