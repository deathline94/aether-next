//! Locating the official `CluvexStudio/Aether` core binary, scrubbing ambient
//! `AETHER_*` environment variables, reading the core version, writing auxiliary
//! route/bridge files, and running `--register`.
use crate::error::CommandError;
use crate::settings::{
    build_engine_env, config_dir, load_settings_or_defaults, write_atomic, Settings,
};
use crate::state::{emit_log, AppState};
use crate::trust::validate_trusted_binary;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tauri::{path::BaseDirectory, AppHandle, Manager};

pub(crate) fn resolve_resource(app: &AppHandle, name: &str) -> Option<PathBuf> {
    app.path()
        .resolve(name, BaseDirectory::Resource)
        .ok()
        .filter(|p| p.is_file())
}

pub(crate) fn scrub_ambient_engine_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy().into_owned();
        if name.to_ascii_uppercase().starts_with("AETHER_") {
            command.env_remove(name);
        }
    }
}

pub(crate) fn engine_path(app: &AppHandle, settings: &Settings) -> Result<PathBuf, CommandError> {
    if !settings.engine_path.trim().is_empty() {
        let path = PathBuf::from(settings.engine_path.trim());
        if !path.exists() {
            return Err("Configured aether.exe was not found".into());
        }
        validate_trusted_binary(&path, "aether.exe", true)?;
        return Ok(path);
    }
    if let Some(path) = resolve_resource(app, "aether.exe") {
        validate_trusted_binary(&path, "aether.exe", false)?;
        return Ok(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for rel in [
                "resources\\aether.exe",
                "resources/aether.exe",
                "engine\\aether.exe",
                "engine/aether.exe",
                "aether.exe",
            ] {
                let path = dir.join(rel);
                if path.exists() {
                    validate_trusted_binary(&path, "aether.exe", false)?;
                    return Ok(path);
                }
            }
        }
    }
    Err("Official aether.exe not found. Run `npm run stage-engine` or configure Engine Binary Path in Settings.".into())
}

/// Quarantine legacy forked-core encrypted `aether*.toml` identity files
/// (`AETHERCFG*` header or invalid UTF-8) before spawning the official core.
pub(crate) fn quarantine_legacy_encrypted_configs(dir: &Path) -> Result<Vec<String>, CommandError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut migrated = Vec::new();
    for entry in fs::read_dir(dir).map_err(CommandError::from)? {
        let entry = entry.map_err(CommandError::from)?;
        if !entry.file_type().map_err(CommandError::from)?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("aether") || !lower.ends_with(".toml") {
            continue;
        }
        let path = entry.path();
        let bytes = fs::read(&path).map_err(CommandError::from)?;
        if !bytes.starts_with(b"AETHERCFG") && std::str::from_utf8(&bytes).is_ok() {
            continue;
        }
        let backup = dir.join(format!("{name}.legacy-encrypted.bak"));
        if backup.exists() {
            fs::remove_file(&backup).map_err(CommandError::from)?;
        }
        fs::rename(&path, &backup).map_err(CommandError::from)?;
        migrated.push(name);
    }
    migrated.sort();
    Ok(migrated)
}

/// Write `routes.txt` and `tor-bridges.txt` inside `dir` when rules/bridges are set.
pub fn write_aux_config_files(dir: &Path, settings: &Settings) -> Result<(), CommandError> {
    let block = settings.route_block.trim();
    let direct = settings.route_direct.trim();
    if settings.bypass_lan || !block.is_empty() || !direct.is_empty() {
        let mut content = String::new();
        if !block.is_empty() {
            content.push_str("[block]\n");
            for entry in block.split([',', '\n', '\r']) {
                let t = entry.trim();
                if !t.is_empty() {
                    content.push_str(t);
                    content.push('\n');
                }
            }
        }
        if settings.bypass_lan || !direct.is_empty() {
            if !content.is_empty() {
                content.push('\n');
            }
            content.push_str("[direct]\n");
            if settings.bypass_lan {
                content.push_str("private\n");
                content.push_str("local\n");
            }
            for entry in direct.split([',', '\n', '\r']) {
                let t = entry.trim();
                if t.is_empty() {
                    continue;
                }
                if settings.bypass_lan
                    && (t.eq_ignore_ascii_case("private") || t.eq_ignore_ascii_case("local"))
                {
                    continue;
                }
                content.push_str(t);
                content.push('\n');
            }
        }
        write_atomic(&dir.join("routes.txt"), content.as_bytes()).map_err(CommandError::from)?;
    }

    let bridges = settings.tor_custom_bridges.trim();
    if !bridges.is_empty() {
        let mut content = String::new();
        for line in bridges.lines() {
            let t = line.trim();
            if !t.is_empty() {
                content.push_str(t);
                content.push('\n');
            }
        }
        write_atomic(&dir.join("tor-bridges.txt"), content.as_bytes())
            .map_err(CommandError::from)?;
    }

    Ok(())
}

/// Parse `aether 2.5.0` -> `2.5.0`.
pub fn parse_version_output(raw: &str) -> Option<String> {
    let token = raw
        .split_whitespace()
        .find(|part| part.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let clean = token.trim().strip_prefix('v').unwrap_or(token.trim());
    if clean.split('.').count() >= 2 {
        Some(clean.to_string())
    } else {
        None
    }
}

pub(crate) fn read_core_version(app: &AppHandle, settings: &Settings) -> Result<String, CommandError> {
    let executable = engine_path(app, settings)?;
    let canonical = executable.canonicalize().unwrap_or(executable);
    let mut cmd = Command::new(&canonical);
    scrub_ambient_engine_env(&mut cmd);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd
        .output()
        .map_err(|e| CommandError::new("core_version_failed", format!("Could not run core: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Some(ver) = parse_version_output(&stdout) {
        return Ok(ver);
    }
    let sidecar = canonical.parent().map(|d| d.join("core-version.txt"));
    if let Some(p) = sidecar.filter(|p| p.is_file()) {
        if let Ok(txt) = fs::read_to_string(p) {
            if let Some(ver) = parse_version_output(&txt) {
                return Ok(ver);
            }
        }
    }
    Err(CommandError::new(
        "core_version_unknown",
        format!("Unexpected output from aether --version: {}", stdout.trim()),
    ))
}

pub(crate) fn register_identities_blocking(
    app: AppHandle,
    which: String,
    settings: Settings,
) -> Result<String, CommandError> {
    let target = which.trim().to_ascii_lowercase();
    if !matches!(
        target.as_str(),
        "masque" | "wg" | "gool" | "gool-classic" | "mim" | "all"
    ) {
        return Err(CommandError::validation(
            "register",
            format!("Unsupported registration target '{target}'"),
        ));
    }

    let state = app.state::<AppState>();
    let _operation = state.operation.lock();
    if state.child.lock().is_some() || state.connecting.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(CommandError::new(
            "busy",
            "Disconnect the active session before registering identities.",
        ));
    }

    let resolved = if settings.protocol.as_str().is_empty() {
        load_settings_or_defaults(&app)
    } else {
        settings
    };
    let executable = engine_path(&app, &resolved)?;
    let canonical = executable.canonicalize().unwrap_or(executable);
    let dir = config_dir(&app)?;
    fs::create_dir_all(&dir).map_err(CommandError::from)?;
    crate::acl::restrict_directory_acl(&dir)?;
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
    write_aux_config_files(&dir, &resolved)?;

    let mut command = Command::new(&canonical);
    scrub_ambient_engine_env(&mut command);
    command
        .current_dir(canonical.parent().unwrap_or(Path::new(".")))
        .arg("--register")
        .arg(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in build_engine_env(&resolved, &dir) {
        command.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    #[cfg(windows)]
    let job = crate::engine_job::Job::create()?;

    emit_log(&app, format!("Registering identities ({target})..."));
    let mut child = command
        .spawn()
        .map_err(|e| CommandError::new("register_failed", format!("Could not start core: {e}")))?;
    #[cfg(windows)]
    if let Err(err) = job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let app_out = app.clone();
    let t_out = std::thread::spawn(move || {
        if let Some(pipe) = stdout {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                emit_log(&app_out, line);
            }
        }
    });
    let app_err = app.clone();
    let t_err = std::thread::spawn(move || {
        let mut last_err = None;
        if let Some(pipe) = stderr {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if !line.trim().is_empty() {
                    last_err = Some(line.clone());
                }
                emit_log(&app_err, line);
            }
        }
        last_err
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CommandError::new(
                    "register_timeout",
                    "Identity registration timed out after 120 s.",
                ));
            }
        }
    };
    let _ = t_out.join();
    let last_err = t_err.join().ok().flatten();
    if status.success() {
        Ok(format!("Registered {target} identity configuration in {}", dir.display()))
    } else {
        Err(CommandError::new(
            "register_failed",
            last_err.unwrap_or_else(|| format!("Registration exited with {status}")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::quarantine_legacy_encrypted_configs;
    use std::fs;

    #[test]
    fn quarantine_moves_legacy_encrypted_toml_and_preserves_valid_files() {
        let dir = std::env::temp_dir().join(format!(
            "aether-quarantine-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&dir).unwrap();

        let encrypted = b"AETHERCFG2\n\x01\xfe\xff";
        for name in [
            "aether.toml",
            "aether-secondary.toml",
            "aether-masque.toml",
            "aether-masque-secondary.toml",
        ] {
            fs::write(dir.join(name), encrypted).unwrap();
        }
        // Pre-existing backup must be cleanly replaced rather than failing rename.
        fs::write(dir.join("aether.toml.legacy-encrypted.bak"), b"stale").unwrap();

        fs::write(dir.join("aether.lastconn.toml"), b"[h2]\npeer = \"1.2.3.4:443\"\n").unwrap();
        fs::write(dir.join("settings.json"), b"{\"protocol\":\"masque\"}").unwrap();
        fs::write(dir.join("config_key.dpapi"), b"DP01\x01\xff\x00").unwrap();

        let migrated = quarantine_legacy_encrypted_configs(&dir).unwrap();
        assert_eq!(
            migrated,
            vec![
                "aether-masque-secondary.toml",
                "aether-masque.toml",
                "aether-secondary.toml",
                "aether.toml",
            ]
        );
        for name in &migrated {
            assert!(!dir.join(name).exists(), "{name} should be moved");
            assert_eq!(
                fs::read(dir.join(format!("{name}.legacy-encrypted.bak"))).unwrap(),
                encrypted
            );
        }

        // Plain UTF-8 core files, settings.json, and non-toml binary files remain untouched.
        assert!(dir.join("aether.lastconn.toml").is_file());
        assert!(dir.join("settings.json").is_file());
        assert!(dir.join("config_key.dpapi").is_file());

        // Plain UTF-8 identity files created afterwards are not touched on re-run.
        fs::write(dir.join("aether.toml"), b"device_id = \"abc\"\n").unwrap();
        assert!(quarantine_legacy_encrypted_configs(&dir).unwrap().is_empty());
        assert!(dir.join("aether.toml").is_file());

        let _ = fs::remove_dir_all(&dir);
    }
}
