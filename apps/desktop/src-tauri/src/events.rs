//! Official `CluvexStudio/Aether` stdout/stderr log & stats parser.
use crate::settings::{Protocol, Settings};
use crate::state::{emit_log, AppState};
use crate::supervision::mark_connected;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StatsEvent {
    pub(crate) up_bps: u64,
    pub(crate) down_bps: u64,
    pub(crate) up_bytes: u64,
    pub(crate) down_bytes: u64,
    pub(crate) uptime_secs: u64,
}

fn parse_byte_size(num_str: &str, unit: &str) -> Option<u64> {
    let val: f64 = num_str.parse().ok()?;
    let mult: f64 = match unit {
        "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult).round().max(0.0) as u64)
}

fn parse_uptime_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let (days, clock) = if let Some((d, rest)) = trimmed.split_once("d ") {
        (d.trim().parse::<u64>().ok()?, rest.trim())
    } else {
        (0, trimmed)
    };
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h: u64 = parts[0].parse().ok()?;
    let m: u64 = parts[1].parse().ok()?;
    let s: u64 = parts[2].parse().ok()?;
    Some(days * 86_400 + h * 3600 + m * 60 + s)
}

/// Parse `[=] up <val> <unit> down <val> <unit> uptime [<d>d ]<hh>:<mm>:<ss>`
pub fn parse_upstream_stats(line: &str) -> Option<(u64, u64, u64)> {
    let body = line.split("[=] up ").nth(1)?;
    let (up_part, rest) = body.split_once(" down ")?;
    let (down_part, uptime_part) = rest.split_once(" uptime ")?;
    let mut up_tokens = up_part.split_whitespace();
    let up_bytes = parse_byte_size(up_tokens.next()?, up_tokens.next()?)?;
    let mut down_tokens = down_part.split_whitespace();
    let down_bytes = parse_byte_size(down_tokens.next()?, down_tokens.next()?)?;
    let uptime_secs = parse_uptime_secs(uptime_part)?;
    Some((up_bytes, down_bytes, uptime_secs))
}

/// Parse Rust `Duration` debug output (`42.5ms`, `1.23s`, `850µs`, `850us`) into ms.
pub fn parse_duration_ms(raw: &str) -> Option<u32> {
    let s = raw.trim().trim_end_matches(')');
    if let Some(v) = s.strip_suffix("ms") {
        return v.trim().parse::<f64>().ok().map(|n| n.round().max(1.0) as u32);
    }
    if let Some(v) = s.strip_suffix("µs").or_else(|| s.strip_suffix("us")) {
        return v
            .trim()
            .parse::<f64>()
            .ok()
            .map(|n| (n / 1000.0).round().max(1.0) as u32);
    }
    if let Some(v) = s.strip_suffix('s') {
        return v
            .trim()
            .parse::<f64>()
            .ok()
            .map(|n| (n * 1000.0).round().max(1.0) as u32);
    }
    None
}

/// Parse selected endpoint and optional RTT from official core log lines.
pub fn parse_selected_endpoint(line: &str) -> Option<(String, Option<u32>)> {
    for prefix in [
        "[+] selected MASQUE gateway ",
        "[+] selected WireGuard endpoint ",
    ] {
        if let Some(rest) = line.split(prefix).nth(1) {
            if let Some((addr, rtt_part)) = rest.split_once(" (rtt ") {
                let rtt_ms = rtt_part.split(')').next().and_then(parse_duration_ms);
                return Some((addr.trim().to_string(), rtt_ms));
            }
            if let Some(addr) = rest.split_whitespace().next() {
                return Some((addr.to_string(), None));
            }
        }
    }
    if let Some(rest) = line.split("[+] using cloudflare edge ").nth(1) {
        if let Some(addr) = rest.split_whitespace().next() {
            return Some((addr.to_string(), None));
        }
    }
    if let Some(rest) = line.split("[+] using forced peer ").nth(1) {
        if let Some(addr) = rest.split_whitespace().next() {
            return Some((addr.to_string(), None));
        }
    }
    None
}

pub fn parse_exit_info(line: &str) -> Option<String> {
    let (_, after_plus) = line.split_once("[+] ")?;
    let (label, desc) = after_plus.split_once(" exit: ")?;
    if !label.is_empty() && !desc.trim().is_empty() {
        return Some(desc.trim().to_string());
    }
    None
}

pub fn is_tunnel_ready_line(line: &str, protocol: Protocol) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("masque tunnel validated")
        || lower.contains("[h2] tunnel validated")
        || lower.contains("wireguard tunnel validated")
        || lower.contains("[+] gool ready:")
        || lower.contains("[+] masque-in-masque ready:")
    {
        return true;
    }
    match protocol {
        Protocol::TorOnly => lower.contains("[+] tor is ready;"),
        Protocol::PsiphonOnly => lower.contains("[+] psiphon is ready;"),
        _ => false,
    }
}

pub(crate) fn handle_engine_line(
    app: &AppHandle,
    line: &str,
    settings: &Settings,
    socks_seen: &AtomicBool,
    tunnel_seen: &AtomicBool,
) {
    let state = app.state::<AppState>();

    if let Some(err) = line.strip_prefix("Error: ") {
        let trimmed = err.trim();
        if !trimmed.is_empty() {
            *state.last_error.lock() = Some(trimmed.to_string());
        }
    }

    if let Some((up_bytes, down_bytes, uptime_secs)) = parse_upstream_stats(line) {
        let now = Instant::now();
        let mut prev_guard = state.last_stats_sample.lock();
        let (up_bps, down_bps) = if let Some((prev_at, prev_up, prev_down)) = *prev_guard {
            let dt = now.duration_since(prev_at).as_secs_f64();
            if dt > 0.05 {
                let du = up_bytes.saturating_sub(prev_up) as f64 * 8.0 / dt;
                let dd = down_bytes.saturating_sub(prev_down) as f64 * 8.0 / dt;
                (du.round() as u64, dd.round() as u64)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        *prev_guard = Some((now, up_bytes, down_bytes));
        drop(prev_guard);
        let _ = app.emit(
            "session://stats",
            StatsEvent {
                up_bps,
                down_bps,
                up_bytes,
                down_bytes,
                uptime_secs,
            },
        );
        return;
    }

    if let Some((addr, rtt_ms)) = parse_selected_endpoint(line) {
        if let Some(ms) = rtt_ms {
            *state.handshake_rtt_ms.lock() = Some(ms);
        }
        let mut rt = state.runtime.lock();
        if rt.endpoint.is_none() || rtt_ms.is_some() {
            rt.endpoint = Some(addr);
        }
        rt.handshake_rtt_ms = *state.handshake_rtt_ms.lock();
        let snap = rt.clone();
        drop(rt);
        let _ = app.emit("session://state", snap);
    }

    if let Some(exit_desc) = parse_exit_info(line) {
        *state.exit_info.lock() = Some(exit_desc.clone());
        let mut rt = state.runtime.lock();
        rt.exit_info = Some(exit_desc);
        let snap = rt.clone();
        drop(rt);
        let _ = app.emit("session://state", snap);
    }

    if line.to_ascii_lowercase().contains("socks5 server listening on ") {
        socks_seen.store(true, Ordering::SeqCst);
        if settings.no_data_check && matches!(settings.protocol, Protocol::Masque | Protocol::Wg) {
            tunnel_seen.store(true, Ordering::SeqCst);
        }
    }

    if is_tunnel_ready_line(line, settings.protocol) {
        if matches!(settings.protocol, Protocol::TorOnly | Protocol::PsiphonOnly) {
            socks_seen.store(true, Ordering::SeqCst);
        }
        tunnel_seen.store(true, Ordering::SeqCst);
    }

    if line.contains("[-] ") && !state.connected_once.load(Ordering::SeqCst) {
        if let Some(msg) = line.split("[-] ").nth(1) {
            emit_log(app, format!("core: {}", msg.trim()));
        }
    }

    if socks_seen.load(Ordering::SeqCst) && tunnel_seen.load(Ordering::SeqCst) {
        mark_connected(app, &state, settings);
    }
}

fn env_logger_level(line: &str) -> Option<&'static str> {
    if line.contains(" ERROR ")
        || line.starts_with("ERROR ")
        || line.starts_with("Error:")
        || line.contains(" FATAL ")
        || line.starts_with("FATAL ")
    {
        Some("error")
    } else if line.contains(" WARN ") || line.starts_with("WARN ") {
        Some("warn")
    } else if line.contains(" INFO ")
        || line.starts_with("INFO ")
        || line.contains(" DEBUG ")
        || line.starts_with("DEBUG ")
        || line.contains(" TRACE ")
        || line.starts_with("TRACE ")
    {
        Some("info")
    } else {
        None
    }
}

pub fn log_level_for(line: &str) -> &'static str {
    if let Some(level) = env_logger_level(line) {
        return level;
    }
    let lower = line.to_ascii_lowercase();
    if lower.contains("error:")
        || lower.contains(": error")
        || lower.contains("errors occurred")
        || lower.contains("failed")
        || lower.contains("failure")
        || lower.contains("fatal")
        || lower.contains("panic")
        || lower.contains("cannot")
        || lower.contains("refused")
    {
        return "error";
    }
    if lower.contains("warn") || lower.contains("[-]") || lower.contains("retrying") {
        return "warn";
    }
    "info"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_stats_line() {
        let line = "[2026-12-12T14:00:00Z INFO aether::stats] [=] up 1.5 MiB down 10.0 MiB uptime 01:02:03";
        assert_eq!(
            parse_upstream_stats(line),
            Some((1_572_864, 10_485_760, 3723))
        );
    }

    #[test]
    fn parses_selected_endpoint_and_rtt() {
        assert_eq!(
            parse_selected_endpoint("[+] selected MASQUE gateway 162.159.198.1:443 (rtt 42.3ms)"),
            Some(("162.159.198.1:443".into(), Some(42)))
        );
        assert_eq!(
            parse_selected_endpoint("[+] selected WireGuard endpoint 188.114.96.1:2408 (rtt 1.2s)"),
            Some(("188.114.96.1:2408".into(), Some(1200)))
        );
        assert_eq!(
            parse_selected_endpoint("[+] using cloudflare edge 162.159.192.1:2408"),
            Some(("162.159.192.1:2408".into(), None))
        );
    }

    #[test]
    fn detects_tunnel_ready_across_all_modes() {
        assert!(is_tunnel_ready_line(
            "[+] masque tunnel validated (end-to-end data confirmed); exposing socks5",
            Protocol::Masque
        ));
        assert!(is_tunnel_ready_line(
            "[h2] tunnel validated (end-to-end data confirmed); exposing socks5",
            Protocol::Masque
        ));
        assert!(is_tunnel_ready_line(
            "[+] wireguard tunnel validated (end-to-end data confirmed); serving socks5",
            Protocol::Wg
        ));
        assert!(is_tunnel_ready_line(
            "[+] gool ready: masque 162.159.198.1:443 carries wireguard ...",
            Protocol::Gool
        ));
        assert!(is_tunnel_ready_line(
            "[+] masque-in-masque ready: 1.1.1.1:443 (outer) and 1.0.0.1:443 (inner)",
            Protocol::Mim
        ));
        assert!(is_tunnel_ready_line(
            "[+] tor is ready; 127.0.0.1:1819 leaves through tor",
            Protocol::TorOnly
        ));
        assert!(is_tunnel_ready_line(
            "[+] psiphon is ready; 127.0.0.1:1819 leaves through psiphon",
            Protocol::PsiphonOnly
        ));
    }
}
