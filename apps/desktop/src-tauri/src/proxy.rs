//! The Windows system-proxy integration: the registry journal, its HKCU mirror,
//! the read-back verification every write is checked against, and the restore a
//! crash cannot skip.

/// Only allow safe host tokens into Windows ProxyOverride (no `;` injection).
pub fn sanitize_proxy_bypass_host(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6: `[::1]` or `[::1]:8080`. The port lives *outside* the
        // brackets, so the plain `rsplit_once(':')` below would have cut the
        // address itself in half.
        let (addr, suffix) = rest.split_once(']')?;
        let port_is_well_formed = suffix.is_empty()
            || (suffix.len() > 1
                && suffix.starts_with(':')
                && suffix[1..].bytes().all(|b| b.is_ascii_digit()));
        if !port_is_well_formed {
            return None;
        }
        addr
    } else {
        match trimmed.rsplit_once(':') {
            // `host:port` — but only when the head holds no colon of its own.
            // A bare, unbracketed IPv6 address (`2001:db8::1`, no port at all)
            // used to come back as `2001:db8:`, i.e. a wrong host written into
            // the system bypass list.
            Some((head, port))
                if !head.is_empty()
                    && !head.contains(':')
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit()) =>
            {
                head
            }
            _ => trimmed,
        }
    };
    let host = host.trim();
    if host.is_empty() || host.len() > 253 || host.ends_with(':') {
        return None;
    }
    // This character class *is* the filter. `;`, `<` and `>` — and every other
    // delimiter ProxyOverride could mis-parse — are not in it, so they need no
    // separate (and unreachable) `contains` checks beside it.
    let allowed = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    allowed.then(|| host.to_string())
}

/// The registry journal and its mirror.
///
/// `#[cfg(windows)]` because everything below is `HKCU\Software\...\Internet
/// Settings` traffic and the `winreg`/`windows-sys` dependencies behind it are
/// declared under `[target.'cfg(windows)'.dependencies]`: an ungated module here
/// would make the shell unbuildable for every other target, which is exactly how
/// the cross-platform `--repair-proxy` reading came to be pointless.
#[cfg(windows)]
pub mod windows_proxy {
    use crate::CommandError;

    use serde::{Deserialize, Serialize};
    use std::io;
    use std::path::Path;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ProxySnapshot {
        pub enabled: u32,
        pub server: Option<String>,
        pub bypass: Option<String>,
        /// The PAC URL, which WinINet honours *ahead* of `ProxyServer`. It was not
        /// part of the snapshot at all, so enabling Aether on a machine with a
        /// corporate PAC left the PAC in charge — traffic went direct while the UI
        /// reported the proxy as active — and disconnecting deleted a `ProxyServer`
        /// that had been ours for the whole session.
        ///
        /// `#[serde(default)]`: a recovery file written by an older build has no
        /// such field, and a missing optional field must not fatal the read that is
        /// trying to undo the proxy.
        #[serde(default)]
        pub auto_config_url: Option<String>,
    }

    /// `ProxyEnable` absent is a real state ("this profile never enabled a proxy"),
    /// so it maps to 0. Any *other* read failure must propagate: `unwrap_or(0)`
    /// turned a transient registry error into "the user's proxy was off", which the
    /// restore path then honoured by switching a live proxy off permanently.
    fn read_enable(key: &RegKey) -> Result<u32, CommandError> {
        match key.get_value::<u32, _>("ProxyEnable") {
            Ok(v) => Ok(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(format!("read ProxyEnable: {e}").into()),
        }
    }

    fn key() -> io::Result<RegKey> {
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            winreg::enums::KEY_READ | winreg::enums::KEY_SET_VALUE,
        )
    }

    fn refresh() {
        unsafe {
            InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }

    const LAN_BYPASS_ENTRIES: &str = "10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;*.local";

    /// The four registry values that say "Aether owns the proxy right now".
    ///
    /// One definition, used by the writer, by the 30 s coherence check and by any
    /// later re-assert. Having the expectation computed in two places is how a
    /// checker ends up validating a string the writer never wrote.
    pub fn applied_expectation(
        port: u16,
        endpoint: Option<&str>,
        bypass_lan: bool,
    ) -> ProxySnapshot {
        let mut bypass = String::from("localhost;127.*");
        if bypass_lan {
            bypass.push(';');
            bypass.push_str(LAN_BYPASS_ENTRIES);
        }
        bypass.push_str(";<local>");
        if let Some(ep) = endpoint {
            if let Some(host) = super::sanitize_proxy_bypass_host(ep) {
                bypass.push(';');
                bypass.push_str(&host);
            }
        }
        ProxySnapshot {
            enabled: 1,
            server: Some(format!("127.0.0.1:{port}")),
            bypass: Some(bypass),
            // We deleted it on purpose; it must stay deleted while we own the proxy.
            auto_config_url: None,
        }
    }

    /// Read the proxy state as it is right now. Every read is hard-fail: a snapshot
    /// that silently lost a value is a snapshot that will delete that value on
    /// restore.
    fn read_snapshot(key: &RegKey) -> Result<ProxySnapshot, CommandError> {
        Ok(ProxySnapshot {
            enabled: read_enable(key)?,
            server: read_optional_reg_value(key.get_value("ProxyServer"), "ProxyServer")?,
            bypass: read_optional_reg_value(key.get_value("ProxyOverride"), "ProxyOverride")?,
            auto_config_url: read_optional_reg_value(
                key.get_value("AutoConfigURL"),
                "AutoConfigURL",
            )?,
        })
    }

    /// What the registry says now, for the coherence check and for reports.
    pub fn read_current() -> Result<ProxySnapshot, CommandError> {
        read_snapshot(&key()?)
    }

    /// A connection's own proxy settings, decoded far enough to *detect* a
    /// conflict with the per-user proxy this module owns.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PerConnectionProxy {
        pub connection: String,
        /// The proxy server, or the PAC URL when the connection is script-driven.
        pub effective: String,
        pub via_script: bool,
    }

    const DEFAULT_CONNECTION_SETTINGS: &str = "DefaultConnectionSettings";
    const SAVED_LEGACY_SETTINGS: &str = "SavedLegacySettings";
    /// Real WinINet `INTERNET_PER_CONN_OPTION` flag bits in `Connections` blobs:
    /// `0x1` = PROXY_TYPE_DIRECT (not a conflict), `0x2` = PROXY_TYPE_PROXY,
    /// `0x4` = PROXY_TYPE_AUTO_PROXY_URL (PAC), `0x8` = PROXY_TYPE_AUTO_DETECT (WPAD).
    const FLAG_USE_PROXY: u32 = 0x2;
    const FLAG_USE_SCRIPT: u32 = 0x4;
    const MIN_VERSION: u32 = 0x3C;
    const MAX_VERSION: u32 = 0x50;

    fn read_len_prefixed_str(blob: &[u8], pos: &mut usize) -> Result<String, String> {
        let len = blob
            .get(*pos..*pos + 4)
            .ok_or_else(|| "truncated WinINet string length header".to_string())?;
        let n = u32::from_le_bytes(len.try_into().expect("4 bytes")) as usize;
        *pos += 4;
        let bytes = blob
            .get(*pos..*pos + n)
            .ok_or_else(|| format!("truncated WinINet string body (need {n} bytes)"))?;
        *pos += n;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    /// Decode a real Windows `HKCU\...\Connections` `REG_BINARY` value:
    /// `[u32 version (0x3C..=0x50), u32 counter, u32 flags, len+server, len+bypass, len+pac, ...]`.
    pub fn decode_connection_proxy(
        blob: &[u8],
        connection: &str,
    ) -> Result<Option<PerConnectionProxy>, String> {
        if blob.len() < 24 {
            return Err(format!(
                "{connection}: connection settings is {} bytes, too short to hold a proxy header",
                blob.len()
            ));
        }
        let version = u32::from_le_bytes(blob[0..4].try_into().expect("4 bytes"));
        if !(MIN_VERSION..=MAX_VERSION).contains(&version) {
            return Err(format!(
                "{connection}: connection settings version 0x{version:x} is not one this decoder knows"
            ));
        }
        let flags = u32::from_le_bytes(blob[8..12].try_into().expect("4 bytes"));
        let use_proxy = flags & FLAG_USE_PROXY != 0;
        let use_script = flags & FLAG_USE_SCRIPT != 0;
        // Bare FLAG_AUTO_DETECT (WPAD) without an explicit proxy server or PAC
        // script leaves DefaultConnectionSettings in charge, so ignore WPAD-only
        // bits (which Windows sets by default on idle adapters and VPN dials).
        if !use_proxy && !use_script {
            return Ok(None);
        }
        let mut pos = 12usize;
        let server = read_len_prefixed_str(blob, &mut pos)
            .map_err(|e| format!("{connection}: server field: {e}"))?;
        let _bypass = read_len_prefixed_str(blob, &mut pos)
            .map_err(|e| format!("{connection}: bypass field: {e}"))?;
        let pac = read_len_prefixed_str(blob, &mut pos)
            .map_err(|e| format!("{connection}: PAC field: {e}"))?;

        if use_script {
            if pac.trim().is_empty() {
                return Err(format!(
                    "{connection}: flags claim a PAC script but the string is empty"
                ));
            }
            return Ok(Some(PerConnectionProxy {
                connection: connection.to_string(),
                effective: pac,
                via_script: true,
            }));
        }
        if use_proxy {
            if server.trim().is_empty() {
                return Err(format!(
                    "{connection}: flags claim a proxy server but the string is empty"
                ));
            }
            return Ok(Some(PerConnectionProxy {
                connection: connection.to_string(),
                effective: server,
                via_script: false,
            }));
        }
        Ok(None)
    }

    /// Lowercased active dial-up / RAS connection names from `RasEnumConnectionsW`.
    ///
    /// Returns `None` when enumeration cannot complete so callers fail closed.
    fn active_ras_connection_names() -> Option<std::collections::HashSet<String>> {
        use std::collections::HashSet;
        use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RASCONNW};

        // Windows 11 rasapi32 rejects the newer 1388-byte struct size with
        // ERROR_INVALID_SIZE (632) and expects the Win7 size ending before
        // `guidCorrelationId` (1372 bytes on x64). Try both in raw storage so
        // entry stride always matches `dwSize`.
        const ERROR_BUFFER_TOO_SMALL: u32 = 603;
        const ERROR_INVALID_SIZE: u32 = 632;

        let win7_size = core::mem::offset_of!(RASCONNW, guidCorrelationId);
        let full_size = std::mem::size_of::<RASCONNW>();
        let name_offset = core::mem::offset_of!(RASCONNW, szEntryName);

        for stride in [win7_size, full_size] {
            let mut count = 16usize;
            for _ in 0..3 {
                let words_len = (count * stride).div_ceil(4);
                let mut words = vec![0u32; words_len];
                let raw = unsafe {
                    std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words_len * 4)
                };
                let size_bytes = (stride as u32).to_le_bytes();
                for i in 0..count {
                    let off = i * stride;
                    raw[off..off + 4].copy_from_slice(&size_bytes);
                }
                let mut bytes = (count * stride) as u32;
                let mut written = 0u32;
                let rc = unsafe {
                    RasEnumConnectionsW(
                        words.as_mut_ptr().cast::<RASCONNW>(),
                        &mut bytes,
                        &mut written,
                    )
                };
                match rc {
                    0 => {
                        let mut active = HashSet::with_capacity(written as usize);
                        for i in 0..(written as usize).min(count) {
                            let start = i * stride + name_offset;
                            let mut units = Vec::with_capacity(257);
                            for j in 0..257 {
                                let lo = raw[start + j * 2];
                                let hi = raw[start + j * 2 + 1];
                                let ch = u16::from_le_bytes([lo, hi]);
                                if ch == 0 {
                                    break;
                                }
                                units.push(ch);
                            }
                            let name = String::from_utf16_lossy(&units).trim().to_lowercase();
                            if !name.is_empty() {
                                active.insert(name);
                            }
                        }
                        return Some(active);
                    }
                    ERROR_BUFFER_TOO_SMALL => {
                        count = (bytes as usize).div_ceil(stride).max(count * 2);
                    }
                    ERROR_INVALID_SIZE => break,
                    _ => return None,
                }
            }
        }
        None
    }

    fn filter_active_connection_names(
        conflicts: Vec<PerConnectionProxy>,
        active_names: Option<&std::collections::HashSet<String>>,
    ) -> Vec<PerConnectionProxy> {
        let Some(active) = active_names else {
            return conflicts;
        };
        conflicts
            .into_iter()
            .filter(|c| active.contains(&c.connection.to_lowercase()))
            .collect()
    }

    /// Which of this user's dial-up/VPN connections under
    /// `HKCU\...\Internet Settings\Connections` would ignore the per-user proxy.
    pub fn per_connection_conflicts() -> Result<Vec<PerConnectionProxy>, String> {
        let root = match RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections",
            winreg::enums::KEY_READ,
        ) {
            Ok(root) => root,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("open the Connections key: {e}")),
        };
        let mut out = Vec::new();
        for entry in root.enum_values() {
            let (name, value) = match entry {
                Ok(v) => v,
                Err(e) => return Err(format!("enumerate Connections values: {e}")),
            };
            // DefaultConnectionSettings & SavedLegacySettings are the default LAN
            // connection mirror updated by InternetSetOptionW; only named RAS/VPN
            // entries override per-user settings independently.
            if name.eq_ignore_ascii_case(DEFAULT_CONNECTION_SETTINGS)
                || name.eq_ignore_ascii_case(SAVED_LEGACY_SETTINGS)
            {
                continue;
            }
            if value.vtype != winreg::enums::RegType::REG_BINARY {
                return Err(format!(
                    "{name}: connection value is {:?}, not REG_BINARY",
                    value.vtype
                ));
            }
            match decode_connection_proxy(&value.bytes, &name) {
                Ok(Some(conflict)) => out.push(conflict),
                Ok(None) => {}
                Err(why) => return Err(why),
            }
        }
        let active = active_ras_connection_names();
        Ok(filter_active_connection_names(out, active.as_ref()))
    }
    /// Refuse to take over the system proxy on a machine whose connections decide
    /// their own route.
    ///
    /// The alternative this replaced: mutate the per-user values anyway and let
    /// the 30 s coherence check *report* the conflict afterwards. That leaves a
    /// window in which the UI reads Connected while that connection's traffic
    /// follows a proxy Aether never set — the fail-open this module exists to
    /// avoid, discovered late rather than refused up front.
    ///
    /// Refusing rather than snapshot-and-restoring is the option the code can
    /// actually honour. A `DefaultConnectionSettings` blob is authored by the
    /// connection manager for a profile this process does not own; writing one
    /// back means either restoring bytes captured before the session (clobbering
    /// any change the user or the dialer made while we were up) or rebuilding a
    /// versioned layout this decoder only reads the head of. So the module never
    /// writes them — which is only honest if it also never *assumes* it owns them.
    ///
    /// An unreadable blob refuses too: a connection this decoder cannot read is a
    /// connection whose route it cannot promise anything about, and "cannot tell"
    /// has to cost a session rather than a lie.
    ///
    /// `Option<String>` rather than a `Result` because the success case carries
    /// nothing, and because a `Result` with a `String` failure in this crate is
    /// what the repo's `ipc-typed-errors` gate reads as a stringly-typed IPC
    /// error — which this is not: it never crosses the boundary, it only decides
    /// whether the registry gets touched.
    pub fn preflight_per_connection(
        checked: Result<Vec<PerConnectionProxy>, String>,
    ) -> Option<String> {
        match checked {
            Ok(conflicts) if conflicts.is_empty() => None,
            Ok(conflicts) => {
                let listed = conflicts
                    .iter()
                    .map(|c| {
                        format!(
                            "{} → {} via {}",
                            c.connection,
                            c.effective,
                            if c.via_script { "PAC" } else { "proxy server" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                Some(format!(
                    "this machine has per-connection proxy settings ({listed}) that take precedence \
                     over the system proxy Aether sets. Those settings are owned by the connection \
                     manager and are neither snapshotted nor restored here, so the system proxy \
                     cannot be managed on this machine without leaving one connection unswept: \
                     refuse to enable it. Full-device (tun) mode does not depend on these values."
                ))
            }
            Err(why) => Some(format!(
                "this machine's per-connection proxy settings cannot be read ({why}), so Aether \
                 cannot tell whether a connection would outrank the system proxy. Changing the \
                 proxy without knowing that is the difference between a tunnel and a Connected \
                 badge over raw traffic, so nothing is changed. Full-device (tun) mode does not \
                 depend on those settings."
            )),
        }
    }

    #[cfg(test)]
    mod per_connection_tests {
        use super::*;

        /// A real Windows `HKCU\...\Connections` `REG_BINARY` value:
        /// `[u32 LE version, u32 LE counter, u32 LE flags, len+server, len+bypass, len+pac]`.
        fn blob(version: u32, flags: u32, server: Option<&str>, pac: Option<&str>) -> Vec<u8> {
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&version.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes()); // counter
            out.extend_from_slice(&flags.to_le_bytes());
            for val in [server, Some(""), pac] {
                let s = val.unwrap_or("");
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            out.extend_from_slice(&[0u8; 16]);
            out
        }

        #[test]
        fn a_connection_with_its_own_proxy_outranks_ours() {
            let b = blob(0x46, 0x1 | FLAG_USE_PROXY, Some("198.51.100.9:3128"), None);
            let found = decode_connection_proxy(&b, "Ethernet").unwrap();
            assert_eq!(
                Some(PerConnectionProxy {
                    connection: "Ethernet".into(),
                    effective: "198.51.100.9:3128".into(),
                    via_script: false,
                }),
                found
            );
        }

        #[test]
        fn a_connection_script_outranks_ours_too_and_is_named_as_one() {
            let b = blob(
                0x46,
                FLAG_USE_SCRIPT,
                Some("ignored:80"),
                Some("http://corp/pac.js"),
            );
            let found = decode_connection_proxy(&b, "VPN").unwrap().unwrap();
            assert!(found.via_script, "a PAC is not a proxy server");
            assert_eq!("http://corp/pac.js", found.effective);
        }

        #[test]
        fn a_direct_connection_is_not_a_conflict() {
            // Flag 0x1 is PROXY_TYPE_DIRECT in WinINet — not a proxy conflict.
            let b = blob(0x46, 0x1, Some("stale:1"), None);
            assert_eq!(None, decode_connection_proxy(&b, "WiFi").unwrap());
        }

        #[test]
        fn a_layout_this_decoder_does_not_know_is_a_problem_not_an_all_clear() {
            let b = blob(0x99, FLAG_USE_PROXY, Some("198.51.100.9:3128"), None);
            assert!(decode_connection_proxy(&b, "WiFi").is_err());
            assert!(decode_connection_proxy(&b[..12], "WiFi").is_err());
        }

        #[test]
        fn flags_that_claim_a_value_the_blob_does_not_carry_are_a_problem() {
            let mut b = blob(0x46, FLAG_USE_PROXY, None, None);
            assert!(decode_connection_proxy(&b, "WiFi").is_err());
            b = blob(0x46, FLAG_USE_PROXY, Some("   "), None);
            assert!(decode_connection_proxy(&b, "WiFi").is_err());
        }

        #[test]
        fn a_connection_with_its_own_server_and_pac_refuses_the_takeover_up_front() {
            let both = blob(
                0x46,
                FLAG_USE_PROXY | FLAG_USE_SCRIPT,
                Some("198.51.100.9:3128"),
                Some("http://corp/conn.pac"),
            );
            let server = blob(0x46, FLAG_USE_PROXY, Some("proxy.isp:8080"), None);
            let direct = blob(0x46, 0x1, Some("stale:1"), None);

            let mut conflicts = Vec::new();
            for (name, b) in [("VPN", &both), ("Ethernet", &server), ("WiFi", &direct)] {
                if let Some(c) = decode_connection_proxy(b, name).unwrap() {
                    conflicts.push(c);
                }
            }
            assert_eq!(2, conflicts.len(), "a direct connection is not a conflict");
            let vpn = &conflicts[0];
            assert!(
                vpn.via_script,
                "WinINet consults the PAC ahead of the server, so the refusal names the PAC"
            );

            let refusal = preflight_per_connection(Ok(conflicts)).expect("a conflict refuses");
            for named in ["VPN", "Ethernet", "http://corp/conn.pac", "proxy.isp:8080"] {
                assert!(
                    refusal.contains(named),
                    "the refusal must not hide which connection: {named}"
                );
            }
            assert!(
                !refusal.contains("198.51.100.9:3128"),
                "the server a script outranks is not the route, so naming it would \
                 misdescribe the conflict"
            );
            assert!(
                refusal.contains("tun"),
                "the only way off this machine's registry is the mode that does not read it"
            );
        }

        #[test]
        fn a_machine_with_no_per_connection_proxy_is_not_blocked() {
            assert!(preflight_per_connection(Ok(Vec::new())).is_none());
        }

        #[test]
        fn wpad_only_auto_detect_is_not_a_conflict() {
            const FLAG_AUTO_DETECT: u32 = 0x8;
            let b = blob(0x46, 0x1 | FLAG_AUTO_DETECT, None, None);
            assert!(decode_connection_proxy(&b, "s1ppp.we-love-vitamin.com")
                .unwrap()
                .is_none());
        }

        #[test]
        fn disconnected_ras_profiles_do_not_block_system_proxy() {
            let mut active = std::collections::HashSet::new();
            active.insert("active-vpn".to_string());
            let candidates = vec![
                PerConnectionProxy {
                    connection: "144.126.151.157".to_string(),
                    effective: "127.0.0.1:8080".to_string(),
                    via_script: false,
                },
                PerConnectionProxy {
                    connection: "Active-VPN".to_string(),
                    effective: "198.51.100.2:3128".to_string(),
                    via_script: false,
                },
            ];
            let filtered = filter_active_connection_names(candidates.clone(), Some(&active));
            assert_eq!(filtered.len(), 1);
            assert_eq!(filtered[0].connection, "Active-VPN");
            assert_eq!(
                filter_active_connection_names(candidates, None).len(),
                2,
                "unknown active set must fail closed"
            );
        }

        #[test]
        fn a_blob_nobody_can_read_refuses_rather_than_passing_the_connection() {
            let b = blob(0x99, FLAG_USE_PROXY, Some("198.51.100.9:3128"), None);
            let unreadable = decode_connection_proxy(&b, "VPN").unwrap_err();
            assert!(preflight_per_connection(Err(unreadable)).is_some());
            let why = preflight_per_connection(Err("truncated WinINet header".into()))
                .expect("an unreadable blob refuses");
            assert!(why.contains("truncated WinINet header"), "{why}");
        }

        /// What makes "restore does not cover per-connections" a complete answer
        /// instead of a half-truth: this module has no per-connection writer, so a
        /// teardown has nothing to leave behind. Pinned against the source because
        /// `winreg` gives the tests no seam — and a future `set_raw_value` on a
        /// `Connections` subkey is precisely the edit this refuses to let slip in.
        #[test]
        fn per_connection_state_is_never_written_so_there_is_nothing_to_restore() {
            let src = include_str!("proxy.rs");
            // The shipped code, not this file's own assertions: the strings named
            // below appear in this test by design, so a whole-file search would
            // report the test as the violation.
            let shipped = src.split_once("#[cfg(test)]").map_or(src, |head| head.0);
            let reader = shipped
                .split_once("pub fn per_connection_conflicts()")
                .expect("the reader, by name")
                .1
                .split_once("\n    }")
                .expect("the end of its body")
                .0;
            for writer in [
                "set_value",
                "set_raw_value",
                "delete_value",
                "delete_subkey",
                "create_subkey",
            ] {
                assert!(
                    !reader.contains(writer),
                    "the per-connection reader now calls {writer}: per-connection state would then \
                     need a snapshot and a restore, and `preflight_per_connection`'s reason for \
                     refusing would be gone"
                );
            }
            assert!(
                reader.contains("winreg::enums::KEY_READ"),
                "the Connections key is opened read-only"
            );
            assert!(
                !shipped.contains("set_raw_value"),
                "no blob write exists anywhere in the shipped module"
            );
        }
    }

    /// Write `want` over the current values and confirm it stuck. Used when a third
    /// party (another VPN client, a login script, GPO) has changed the proxy out
    /// from under a session that still claims to own it.
    pub fn reassert(want: &ProxySnapshot) -> Result<(), CommandError> {
        let key = key()?;
        let server = want.server.clone().unwrap_or_default();
        let bypass = want.bypass.clone().unwrap_or_default();
        key.set_value("ProxyServer", &server)
            .map_err(CommandError::from)?;
        key.set_value("ProxyOverride", &bypass)
            .map_err(CommandError::from)?;
        match want.auto_config_url.as_ref() {
            Some(v) => key
                .set_value("AutoConfigURL", v)
                .map_err(CommandError::from)?,
            None => match key.delete_value("AutoConfigURL") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("delete AutoConfigURL: {e}").into()),
            },
        }
        key.set_value("ProxyEnable", &want.enabled)
            .map_err(CommandError::from)?;
        let actual = read_snapshot(&key)?;
        verify_readback_values(want, &actual)?;
        refresh();
        Ok(())
    }

    /// What `enable` leaves behind: the values found before the session and the
    /// values it wrote. The recovery reader needs both: without `applied` it
    /// cannot tell "still Aether's dead proxy" from "the user changed it".
    ///
    /// A recovery file from an older build is a bare [`ProxySnapshot`]; the decoder
    /// below still reads it, with `applied` absent.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RecoveryJournal {
        pub snapshot: ProxySnapshot,
        #[serde(default)]
        pub applied: Option<ProxySnapshot>,
    }

    fn decode_recovery(data: &[u8]) -> Result<RecoveryJournal, CommandError> {
        if let Ok(journal) = serde_json::from_slice::<RecoveryJournal>(data) {
            return Ok(journal);
        }
        let snapshot: ProxySnapshot = serde_json::from_slice(data).map_err(CommandError::from)?;
        Ok(RecoveryJournal {
            snapshot,
            applied: None,
        })
    }

    pub fn enable(
        port: u16,
        endpoint: Option<&str>,
        bypass_lan: bool,
        recovery_path: Option<&Path>,
    ) -> Result<(ProxySnapshot, ProxySnapshot), (String, Option<ProxySnapshot>)> {
        // Fail closed *before* anything is touched. The mirror, the recovery file
        // and the four values all sit below this line, so a refusal here leaves
        // nothing half-written and no journal claiming a change that never
        // happened. See `preflight_per_connection` for why this is a refusal
        // rather than a per-connection snapshot.
        if let Some(why) = preflight_per_connection(per_connection_conflicts()) {
            return Err((why, None));
        }
        let key = key().map_err(|e| (e.to_string(), None))?;
        let snapshot = read_snapshot(&key).map_err(|e| (e.message, None))?;
        let applied = applied_expectation(port, endpoint, bypass_lan);
        // Registry mirror first: from this moment on, a deleted recovery file is
        // an inconvenience rather than an unrecoverable loss.
        write_mirror(&snapshot, &applied);
        if let Some(path) = recovery_path {
            if let Some(parent) = path.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    clear_mirror();
                    return Err((format!("proxy recovery directory: {e}"), None));
                }
            }
            let journal = RecoveryJournal {
                snapshot: snapshot.clone(),
                applied: Some(applied.clone()),
            };
            let json = match serde_json::to_vec_pretty(&journal) {
                Ok(j) => j,
                Err(e) => {
                    clear_mirror();
                    return Err((format!("proxy recovery encode: {e}"), None));
                }
            };
            if let Err(e) = crate::write_atomic(path, &json) {
                clear_mirror();
                return Err((format!("proxy recovery write/commit: {e}"), None));
            }
        }
        // Register the at-logon repair before mutating WinINet settings so a
        // sudden power cut cannot persist ProxyEnable=1 without the recovery
        // journal and logon hook already written and flushed.
        register_repair_at_logon();
        let result = (|| -> Result<(), CommandError> {
            let server = applied.server.clone().unwrap_or_default();
            let bypass = applied.bypass.clone().unwrap_or_default();
            key.set_value("ProxyServer", &server)
                .map_err(CommandError::from)?;
            key.set_value("ProxyOverride", &bypass)
                .map_err(CommandError::from)?;
            match key.delete_value("AutoConfigURL") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("delete AutoConfigURL: {e}").into()),
            }
            key.set_value("ProxyEnable", &1u32)
                .map_err(CommandError::from)?;
            let actual = read_snapshot(&key)?;
            verify_readback_values(&applied, &actual)?;
            Ok(())
        })();
        if let Err(error) = result {
            clear_mirror();
            return match restore(snapshot.clone()) {
                Ok(()) => {
                    clear_repair_at_logon();
                    if let Some(path) = recovery_path {
                        let _ = std::fs::remove_file(path);
                    }
                    Err((error.message, None))
                }
                Err(rollback) => Err((
                    format!("{error}; rollback failed: {rollback}"),
                    Some(snapshot),
                )),
            };
        }
        refresh();
        // The caller keeps the *applied* values so it can tell, later, whether
        // something else changed the proxy underneath it.
        Ok((snapshot, applied))
    }

    /// Compare what the registry says now against what was intended, in full.
    ///
    /// Takes two snapshots rather than three loose parameters so that adding a
    /// field to `ProxySnapshot` cannot leave the comparison checking one value
    /// fewer than the writer wrote — which is how `AutoConfigURL` came to be
    /// restored, cleared and verified by nobody at the same time.
    pub fn verify_readback_values(
        expected: &ProxySnapshot,
        actual: &ProxySnapshot,
    ) -> Result<(), CommandError> {
        if actual.enabled != expected.enabled {
            return Err(format!(
                "ProxyEnable read-back mismatch: expected {}, got {}",
                expected.enabled, actual.enabled
            )
            .into());
        }
        for (name, want, got) in [
            ("ProxyServer", &expected.server, &actual.server),
            ("ProxyOverride", &expected.bypass, &actual.bypass),
            (
                "AutoConfigURL",
                &expected.auto_config_url,
                &actual.auto_config_url,
            ),
        ] {
            if want != got {
                return Err(format!(
                    "{name} read-back mismatch: expected {:?}, got {:?}",
                    want.as_deref(),
                    got.as_deref()
                )
                .into());
            }
        }
        Ok(())
    }

    pub fn restore(snapshot: ProxySnapshot) -> Result<(), CommandError> {
        let key = key().map_err(CommandError::from)?;
        match snapshot.server.as_ref() {
            Some(value) => key
                .set_value("ProxyServer", value)
                .map_err(CommandError::from)?,
            None => match key.delete_value("ProxyServer") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("delete ProxyServer: {e}").into()),
            },
        }
        match snapshot.bypass.as_ref() {
            Some(value) => key
                .set_value("ProxyOverride", value)
                .map_err(CommandError::from)?,
            None => match key.delete_value("ProxyOverride") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("delete ProxyOverride: {e}").into()),
            },
        }
        match snapshot.auto_config_url.as_ref() {
            Some(value) => key
                .set_value("AutoConfigURL", value)
                .map_err(CommandError::from)?,
            None => match key.delete_value("AutoConfigURL") {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("delete AutoConfigURL: {e}").into()),
            },
        }
        key.set_value("ProxyEnable", &snapshot.enabled)
            .map_err(CommandError::from)?;

        // Read every value back before deciding the restore worked.
        let actual = ProxySnapshot {
            enabled: read_enable(&key)?,
            server: read_optional_reg_value(key.get_value("ProxyServer"), "ProxyServer")?,
            bypass: read_optional_reg_value(key.get_value("ProxyOverride"), "ProxyOverride")?,
            auto_config_url: read_optional_reg_value(
                key.get_value("AutoConfigURL"),
                "AutoConfigURL",
            )?,
        };

        verify_readback_values(&snapshot, &actual)?;
        flush_key(&key);
        // Only now: the mirror is what a later start restores *from*, and clearing
        // it before the values are back would lose the only remaining record.
        clear_mirror();
        // The proxy is no longer Aether's, so a logon repair would find nothing.
        clear_repair_at_logon();

        refresh();
        Ok(())
    }

    /// Whether putting `snapshot` back may proceed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RestoreDecision {
        Restore,
        LeaveAlone,
    }

    /// Compare-and-swap: the pre-session values may only go back while the
    /// registry still holds what Aether wrote.
    ///
    /// `applied` is what this session (or the journal it left) wrote; `None` is a
    /// journal from a build that did not record it. Then the only state in which
    /// restoring `snapshot` is provably harmless is the one where the registry
    /// already equals it — restoring is a no-op, so it can neither clobber a
    /// change nor lose one.
    pub fn decide_restore(
        current: &ProxySnapshot,
        applied: Option<&ProxySnapshot>,
        snapshot: &ProxySnapshot,
    ) -> RestoreDecision {
        match applied {
            Some(applied) if current != applied => RestoreDecision::LeaveAlone,
            Some(_) => RestoreDecision::Restore,
            None if current == snapshot => RestoreDecision::Restore,
            None => RestoreDecision::LeaveAlone,
        }
    }

    /// Restore `snapshot`, but only if the live registry is still what Aether
    /// applied. Returns whether the snapshot was written.
    ///
    /// On a mismatch the journal is closed anyway: it describes a proxy that is
    /// no longer in place, so keeping it would only make every later start try the
    /// same clobber again. The values found instead are the user's now.
    pub fn restore_if_ours(
        applied: Option<&ProxySnapshot>,
        snapshot: ProxySnapshot,
    ) -> Result<bool, CommandError> {
        let current = read_current()?;
        if decide_restore(&current, applied, &snapshot) == RestoreDecision::LeaveAlone {
            clear_mirror();
            clear_repair_at_logon();
            return Ok(false);
        }
        restore(snapshot)?;
        Ok(true)
    }

    pub fn read_optional_reg_value(
        res: io::Result<String>,
        val_name: &str,
    ) -> Result<Option<String>, CommandError> {
        match res {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("verify read {val_name}: {e}").into()),
        }
    }

    /// What this session's proxy journal looks like in `HKCU`, next to the
    /// recovery *file*.
    ///
    /// The file is the primary record and the registry is the copy, because an
    /// antivirus real-time scan is known to quarantine a JSON file a process just
    /// wrote while leaving the process running. When that happens the *only* sign
    /// that Windows is still pointed at a port is the setting itself, and the next
    /// launch finds nothing to recover from: the user's browser keeps failing with
    /// no Aether running and no record of why.
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct JournalMirror {
        pub creator_pid: u32,
        pub written_unix: u64,
        /// Process creation timestamp (Windows FILETIME, 100-ns ticks since 1601)
        /// of `creator_pid`, used to distinguish the original session from a
        /// reused PID across restarts or same-boot process turnover.
        #[serde(default)]
        pub creator_start_filetime: Option<u64>,
        pub snapshot: ProxySnapshot,
        /// What the writer put in the registry. A restore may only put `snapshot`
        /// back while the live values still equal this; `None` in a mirror from an
        /// older build, where the restore falls back to comparing with `snapshot`.
        #[serde(default)]
        pub applied: Option<ProxySnapshot>,
    }

    const JOURNAL_SUBKEY: &str = "Software\\AetherNext";
    const JOURNAL_VALUE: &str = "ProxyJournal";

    fn flush_key(key: &RegKey) {
        use windows_sys::Win32::System::Registry::{RegFlushKey, HKEY};
        unsafe {
            RegFlushKey(key.raw_handle() as HKEY);
        }
    }

    fn filetime_to_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn filetime_to_unix_secs(ft: u64) -> u64 {
        (ft / 10_000_000).saturating_sub(11_644_473_600)
    }

    fn process_start_filetime(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        (ok != 0).then(|| filetime_to_u64(creation))
    }

    fn current_process_start_filetime() -> Option<u64> {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        process_start_filetime(unsafe { GetCurrentProcess() })
    }

    fn write_mirror(snapshot: &ProxySnapshot, applied: &ProxySnapshot) {
        let mirror = JournalMirror {
            creator_pid: std::process::id(),
            written_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            creator_start_filetime: current_process_start_filetime(),
            snapshot: snapshot.clone(),
            applied: Some(applied.clone()),
        };
        let json = match serde_json::to_string(&mirror) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("[proxy] cannot encode the registry journal mirror: {e}");
                return;
            }
        };
        match RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(JOURNAL_SUBKEY)
            .map(|(k, _)| k)
        {
            Ok(key) => {
                if let Err(e) = key.set_value::<String, _>(JOURNAL_VALUE, &json) {
                    eprintln!("[proxy] cannot write the registry journal mirror: {e}");
                } else {
                    flush_key(&key);
                }
            }
            Err(e) => eprintln!("[proxy] cannot open {JOURNAL_SUBKEY} for the journal mirror: {e}"),
        }
    }

    fn read_mirror() -> Option<JournalMirror> {
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(JOURNAL_SUBKEY)
            .ok()?;
        let raw: String = key.get_value(JOURNAL_VALUE).ok()?;
        match serde_json::from_str(&raw) {
            Ok(m) => Some(m),
            Err(e) => {
                // Unparseable is not "restore with defaults": a mirror nobody can
                // read says nothing about what the previous session changed.
                eprintln!("[proxy] registry journal mirror is unreadable ({e}); clearing it");
                clear_mirror();
                None
            }
        }
    }

    fn clear_mirror() {
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            JOURNAL_SUBKEY,
            winreg::enums::KEY_SET_VALUE | winreg::enums::KEY_QUERY_VALUE,
        ) {
            match key.delete_value(JOURNAL_VALUE) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("[proxy] cannot clear registry journal mirror: {e}"),
            }
        }
    }

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUNONCE_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
    const REPAIR_VALUE: &str = "AetherProxyRepair";

    /// The command Windows runs at the next logon to repair a proxy this process
    /// could not put back. Quoted: a normal install lives under `C:\Program
    /// Files\...`, and an unquoted path with spaces names a different program.
    pub fn repair_command(exe: &Path) -> String {
        format!("\"{}\" --repair-proxy --minimized", exe.display())
    }

    /// Ask Windows to run a self-cleaning repair pass at the next logon.
    ///
    /// Uses `HKCU\...\Run` rather than `RunOnce` because `RunOnce` may be
    /// skipped for standard users and is deleted before execution. The entry is
    /// removed on clean disconnect or once recovery finishes. Best effort: a
    /// locked-down key must not fail a connect whose proxy is about to go up.
    fn register_repair_at_logon() {
        let command = match std::env::current_exe() {
            Ok(exe) => repair_command(&exe),
            Err(error) => {
                crate::startup::note(&format!(
                    "could not resolve this executable for the at-logon proxy repair: {error}"
                ));
                return;
            }
        };
        let written = RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(RUN_KEY)
            .and_then(|(key, _)| {
                key.set_value(REPAIR_VALUE, &command)?;
                flush_key(&key);
                Ok(())
            });
        if let Err(error) = written {
            crate::startup::note(&format!(
                "could not register the at-logon proxy repair ({error}); the recovery journal \
                 still covers the next start of Aether"
            ));
        }
    }

    fn clear_repair_at_logon() {
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE)
        {
            match key.delete_value(REPAIR_VALUE) {
                Ok(()) => flush_key(&key),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => crate::startup::note(&format!(
                    "could not remove the at-logon proxy repair from Run: {error}"
                )),
            }
        }
        // Also clear any legacy RunOnce entry written by older builds.
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(RUNONCE_KEY, winreg::enums::KEY_SET_VALUE)
        {
            match key.delete_value(REPAIR_VALUE) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => crate::startup::note(&format!(
                    "could not remove the legacy at-logon proxy repair from RunOnce: {error}"
                )),
            }
        }
    }

    /// Whether a leftover mirror justifies restoring the proxy on this start.
    ///
    /// Kept free of I/O so the decision — and the case it exists for, "the file is
    /// gone, the session that made the change is dead" — is testable on any machine.
    pub fn decide_sweep(
        mirror: Option<&JournalMirror>,
        recovery_file_present: bool,
        holder_alive: bool,
    ) -> Sweep {
        if mirror.is_none() {
            // No mirror at all: the recovery file, if any, was already consumed by
            // the caller, and a proxy change with no record anywhere is a different
            // bug than the one this sweep exists for.
            return Sweep::Nothing;
        }
        if recovery_file_present {
            return Sweep::Nothing;
        }
        if holder_alive {
            // Another session owns the proxy right now. Restoring would take the
            // machine off a tunnel that is demonstrably up.
            return Sweep::Nothing;
        }
        Sweep::RestoreFromMirror
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Sweep {
        Nothing,
        /// The recovery file is gone, the mirror says a session changed the proxy,
        /// and the process that did it is no longer alive.
        RestoreFromMirror,
    }

    /// Result of inspecting the PID recorded in [`JournalMirror`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HolderProbe {
        NotRunning,
        AccessDenied,
        Running { start_filetime: Option<u64> },
    }

    /// Pure decision for whether the process recorded in `mirror` is still alive,
    /// guarding against PID reuse across reboots and same-boot turnover.
    pub fn is_holder_alive_for_mirror(
        mirror: &JournalMirror,
        current_pid: u32,
        boot_unix: Option<u64>,
        probe: HolderProbe,
    ) -> bool {
        if mirror.creator_pid == 0 {
            return false;
        }
        if mirror.creator_pid == current_pid {
            return true;
        }
        let predates_boot = boot_unix
            .is_some_and(|boot| mirror.written_unix > 0 && mirror.written_unix.saturating_add(2) < boot);
        match probe {
            HolderProbe::NotRunning => false,
            HolderProbe::Running { start_filetime } => {
                if let Some(expected) = mirror.creator_start_filetime {
                    return start_filetime == Some(expected);
                }
                if predates_boot {
                    return false;
                }
                if let Some(ft) = start_filetime {
                    if mirror.written_unix > 0
                        && filetime_to_unix_secs(ft) > mirror.written_unix.saturating_add(5)
                    {
                        return false;
                    }
                }
                true
            }
            HolderProbe::AccessDenied => !predates_boot,
        }
    }

    fn current_boot_unix() -> Option<u64> {
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let uptime_secs = unsafe { GetTickCount64() } / 1000;
        Some(now.saturating_sub(uptime_secs))
    }

    fn probe_process(pid: u32) -> HolderProbe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // `STILL_ACTIVE` is the exit code a running process reports; windows-sys
        // does not export the constant, and a magic 259 with no name is unreadable.
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                // Access denied means the process exists and is someone else's.
                return if std::io::Error::last_os_error().raw_os_error() == Some(5) {
                    HolderProbe::AccessDenied
                } else {
                    HolderProbe::NotRunning
                };
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code);
            if ok == 0 || code != STILL_ACTIVE {
                CloseHandle(handle);
                return HolderProbe::NotRunning;
            }
            let start_filetime = process_start_filetime(handle);
            CloseHandle(handle);
            HolderProbe::Running { start_filetime }
        }
    }

    /// Is the session recorded in the mirror still running?
    fn holder_alive(mirror: &JournalMirror) -> bool {
        is_holder_alive_for_mirror(
            mirror,
            std::process::id(),
            current_boot_unix(),
            probe_process(mirror.creator_pid),
        )
    }

    /// Startup orphan sweep: restore from the mirror when the file was lost.
    ///
    /// `Ok(Some(true))` restored, `Ok(Some(false))` closed the journal without
    /// writing because the registry no longer held Aether's values, `Ok(None)`
    /// nothing to sweep. An `Err` keeps the mirror for the next start.
    pub fn sweep_orphan() -> Result<Option<bool>, CommandError> {
        let Some(mirror) = read_mirror() else {
            return Ok(None);
        };
        match decide_sweep(Some(&mirror), false, holder_alive(&mirror)) {
            Sweep::RestoreFromMirror => {
                eprintln!(
                "[proxy] recovery file missing but HKCU\\{JOURNAL_SUBKEY} still records a change \
                 by dead pid {}; checking the live values before restoring from the mirror",
                mirror.creator_pid
            );
                restore_if_ours(mirror.applied.as_ref(), mirror.snapshot).map(Some)
            }
            Sweep::Nothing => Ok(None),
        }
    }

    /// The outcome of consuming a recovery file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RecoverOutcome {
        Nothing,
        Restored,
        /// The file was consumed but the snapshot was not written: the registry
        /// no longer held the values the journal's session applied.
        LeftAlone,
    }

    /// Consume a recovery file: restore, and only then unlink. A restore that
    /// reports failure leaves the file in place, so the next start tries again.
    pub fn recover_internal<F: Fn(RecoveryJournal) -> Result<bool, CommandError>>(
        path: &Path,
        restorer: F,
    ) -> Result<RecoverOutcome, CommandError> {
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(RecoverOutcome::Nothing);
            }
            Err(e) => return Err(CommandError::from(e)),
        };
        let journal = decode_recovery(&data)?;
        let restored = restorer(journal)?;
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CommandError::from(e)),
        }
        Ok(if restored {
            RecoverOutcome::Restored
        } else {
            RecoverOutcome::LeftAlone
        })
    }

    pub fn recover(path: &Path) -> Result<RecoverOutcome, CommandError> {
        if !path.exists() {
            // The common first start: nothing to read.
            return Ok(RecoverOutcome::Nothing);
        }
        recover_internal(path, |journal| {
            restore_if_ours(journal.applied.as_ref(), journal.snapshot)
        })
    }

    #[derive(Debug, Default)]
    pub struct RecoveryReport {
        pub logs: Vec<String>,
        pub failed: bool,
    }

    /// Recover proxy state from `proxy-recovery.json`, falling back to the
    /// HKCU journal mirror when the file is missing or corrupted after power loss.
    pub fn recover_interrupted_session(recovery_path: Option<&Path>) -> RecoveryReport {
        let mut report = RecoveryReport::default();
        let mut consumed = false;
        let mut file_error: Option<CommandError> = None;
        if let Some(path) = recovery_path {
            match recover(path) {
                Ok(RecoverOutcome::Restored) => {
                    consumed = true;
                    report
                        .logs
                        .push("Recovered Windows proxy after interrupted session".into());
                }
                Ok(RecoverOutcome::LeftAlone) => {
                    consumed = true;
                    report.logs.push(
                        "The Windows proxy changed outside Aether while no session was up; \
                         interrupted journal cleared without overwriting it"
                            .into(),
                    );
                }
                Ok(RecoverOutcome::Nothing) => {}
                Err(error) => {
                    file_error = Some(error);
                }
            }
        }
        if !consumed {
            match sweep_orphan() {
                Ok(Some(true)) => {
                    report
                        .logs
                        .push("Restored the Windows proxy from the registry journal".into());
                    if file_error.is_some() {
                        if let Some(path) = recovery_path {
                            let _ = std::fs::remove_file(path);
                        }
                        file_error = None;
                    }
                }
                Ok(Some(false)) => {
                    report.logs.push(
                        "The Windows proxy changed outside Aether; registry journal cleared".into(),
                    );
                    if file_error.is_some() {
                        if let Some(path) = recovery_path {
                            let _ = std::fs::remove_file(path);
                        }
                        file_error = None;
                    }
                }
                Ok(None) => {
                    if file_error.is_none() {
                        clear_repair_at_logon();
                    }
                }
                Err(error) => {
                    report.failed = true;
                    report
                        .logs
                        .push(format!("Registry-journal proxy restore failed: {error}"));
                }
            }
        }
        if let Some(error) = file_error {
            report.failed = true;
            report
                .logs
                .push(format!("Windows proxy recovery failed: {error}"));
        }
        report
    }

    /// The holder a `--repair-proxy` run must not disturb, if any.
    ///
    /// That flag is the one entry point that runs beside a live tray instance, so
    /// it may consume the journal — and restore the proxy — only while the
    /// process that wrote it is gone. Pure so the rule is testable; the liveness
    /// probe is the same one `decide_sweep` trusts.
    pub fn repair_refusal(mirror: Option<&JournalMirror>, holder_alive: bool) -> Option<u32> {
        let mirror = mirror?;
        holder_alive.then_some(mirror.creator_pid)
    }

    /// The pid of a live Aether recorded by the registry journal, if any.
    pub fn live_holder_pid() -> Option<u32> {
        let mirror = read_mirror()?;
        repair_refusal(Some(&mirror), holder_alive(&mirror))
    }

    pub const STORE_UWP_PACKAGES: &[&str] = &[
        "Microsoft.WindowsStore_8wekyb3d8bbwe",
        "Microsoft.StorePurchaseApp_8wekyb3d8bbwe",
        "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
        "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
        "Microsoft.Windows.CloudExperienceHost_cw5n1h2txyewy",
        "Microsoft.XboxApp_8wekyb3d8bbwe",
        "Microsoft.GamingApp_8wekyb3d8bbwe",
    ];

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum StoreLoopbackStatus {
        AlreadyExempt,
        Exempted,
        NeedsAdmin,
        Unavailable(String),
    }

    /// Extract lowercased UWP AppContainer package names from `CheckNetIsolation LoopbackExempt -s`.
    pub fn parse_loopback_exempt_names(stdout: &str) -> std::collections::HashSet<String> {
        stdout
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                let name = trimmed.strip_prefix("Name:")?.trim();
                (!name.is_empty()).then(|| name.to_ascii_lowercase())
            })
            .collect()
    }

    /// Ensure Microsoft Store & sibling UWP containers can reach `127.0.0.1` System Proxy.
    pub fn ensure_store_loopback_exempt() -> StoreLoopbackStatus {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let checknetisolation = match crate::acl::system32("CheckNetIsolation.exe") {
            Ok(p) => p,
            Err(e) => return StoreLoopbackStatus::Unavailable(e.to_string()),
        };

        let mut list_cmd = Command::new(&checknetisolation);
        list_cmd
            .args(["LoopbackExempt", "-s"])
            .creation_flags(CREATE_NO_WINDOW);
        let Ok(list_out) = list_cmd.output() else {
            return StoreLoopbackStatus::Unavailable("CheckNetIsolation -s failed to start".into());
        };
        if !list_out.status.success() {
            return StoreLoopbackStatus::Unavailable(format!(
                "CheckNetIsolation -s exited with {}",
                list_out.status
            ));
        }
        let exempt = parse_loopback_exempt_names(&String::from_utf8_lossy(&list_out.stdout));
        if exempt.contains("microsoft.windowsstore_8wekyb3d8bbwe") {
            return StoreLoopbackStatus::AlreadyExempt;
        }

        let mut store_added = false;
        for pkg in STORE_UWP_PACKAGES {
            let mut add_cmd = Command::new(&checknetisolation);
            add_cmd
                .args(["LoopbackExempt", "-a", &format!("-n={pkg}")])
                .creation_flags(CREATE_NO_WINDOW);
            if let Ok(out) = add_cmd.output() {
                if out.status.success() && *pkg == "Microsoft.WindowsStore_8wekyb3d8bbwe" {
                    store_added = true;
                }
            }
        }
        if store_added {
            StoreLoopbackStatus::Exempted
        } else {
            StoreLoopbackStatus::NeedsAdmin
        }
    }

    #[cfg(test)]
    mod store_loopback_tests {
        use super::parse_loopback_exempt_names;

        #[test]
        fn parses_package_names_from_checknetisolation_output() {
            let sample = "\r\nList Loopback Exempted AppContainers \r\n\r\n[1] ---\r\n    Name: Microsoft.WindowsStore_8wekyb3d8bbwe\r\n    SID: S-1-15-2-1\r\n\r\n[2] ---\r\n    Name: AppContainer NOT FOUND\r\n";
            let names = parse_loopback_exempt_names(sample);
            assert!(names.contains("microsoft.windowsstore_8wekyb3d8bbwe"));
            assert!(names.contains("appcontainer not found"));
        }
    }
}
