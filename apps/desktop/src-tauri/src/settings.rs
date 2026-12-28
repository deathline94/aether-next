//! Persisted configuration, validation, and 1-to-1 translation to official
//! `CluvexStudio/Aether` v2.5.0 environment variables.
use crate::acl::restrict_directory_acl;
use crate::error::CommandError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

#[cfg(windows)]
use crate::autostart;

macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        enum $name:ident {
            $($variant:ident = $wire:literal $(| $alias:literal)* $(,)?)*
        }
        default $default:ident
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant),*
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $( $name::$variant => $wire, )* }
            }

            pub fn parse(raw: &str) -> Option<Self> {
                let value = raw.trim().to_ascii_lowercase();
                $(
                    if value == $wire $(|| value == $alias)* {
                        return Some($name::$variant);
                    }
                )*
                None
            }

            pub const ALL: &'static [$name] = &[$( $name::$variant ),*];
        }

        impl Default for $name {
            fn default() -> Self {
                $name::$default
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = <String as serde::Deserialize>::deserialize(d)?;
                let value = Self::parse(&raw).unwrap_or_default();
                if Self::parse(&raw).is_none() && !raw.trim().is_empty() {
                    eprintln!(
                        "settings: {raw:?} is not a {} and was read as {:?}",
                        stringify!($name),
                        value,
                    );
                }
                Ok(value)
            }
        }
    };
}

wire_enum! {
    enum Protocol {
        Masque = "masque",
        Wg = "wg" | "wireguard" | "warp",
        Gool = "gool" | "wiw",
        GoolClassic = "gool-classic",
        Mim = "mim",
        TorOnly = "tor-only",
        PsiphonOnly = "psiphon-only",
    }
    default Masque
}

wire_enum! {
    enum TransportKind {
        H3 = "h3" | "auto",
        H2 = "h2",
    }
    default H3
}

wire_enum! {
    enum ScanMode {
        Turbo = "turbo" | "fast",
        Balanced = "balanced" | "auto",
        Thorough = "thorough" | "deep",
        Verified = "verified" | "proven" | "stealth" | "quiet",
        Ironclad = "ironclad" | "verify",
    }
    default Balanced
}

wire_enum! {
    enum IpVersion {
        V4 = "v4" | "4" | "ipv4" | "auto",
        V6 = "v6" | "6" | "ipv6",
        Dual = "both" | "dual" | "all",
    }
    default V4
}

wire_enum! {
    enum RoutingMode {
        SystemProxy = "system-proxy" | "system" | "tun" | "wintun",
        ProxyOnly = "proxy-only" | "proxy" | "none",
    }
    default SystemProxy
}

wire_enum! {
    enum NoizeProfile {
        Off = "off" | "none",
        Light = "light" | "low",
        Firewall = "firewall" | "default" | "medium",
        Balanced = "balanced",
        Gfw = "gfw" | "high",
        Aggressive = "aggressive" | "heavy" | "max" | "custom",
    }
    default Firewall
}

wire_enum! {
    enum OpenerMode {
        Auto = "auto",
        Stun = "stun",
        QuicV2 = "quic-v2",
        Off = "off",
    }
    default Auto
}

wire_enum! {
    enum CarrierMode {
        Off = "off",
        Chain = "chain",
        Reverse = "reverse",
    }
    default Off
}

wire_enum! {
    enum TorBridgeMode {
        Auto = "auto",
        Force = "force",
        Off = "off",
    }
    default Auto
}

wire_enum! {
    enum TorRelayPorts {
        Web = "web",
        Any = "any",
    }
    default Web
}

wire_enum! {
    enum PsiphonTransport {
        Auto = "auto",
        Cdn = "cdn",
        Direct = "direct",
    }
    default Auto
}

wire_enum! {
    enum PerfProfile {
        Auto = "auto",
        Low = "low",
        Medium = "medium",
        High = "high",
    }
    default Auto
}

wire_enum! {
    enum CoreLogLevel {
        Error = "error",
        Warn = "warn",
        Info = "info",
        Debug = "debug",
        Trace = "trace",
    }
    default Info
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    // Protocol & Discovery
    pub protocol: Protocol,
    pub transport: TransportKind,
    pub scan_mode: ScanMode,
    pub ip_version: IpVersion,
    pub quick_reconnect: bool,

    // Peers
    pub peer: String,
    pub h2_peer: String,
    pub wg_peer: String,
    pub gool_peer: String,
    pub wiw_outer: String,
    pub wiw_inner: String,
    pub mim_outer: String,
    pub mim_inner: String,

    // Foreign exit & NAT64
    pub handshake_via: String,
    pub nat64: String,
    pub exit_loc: String,
    pub exit_loc_secs: u32,

    // Anti-DPI & Obfuscation
    pub noize: NoizeProfile,
    pub opener: OpenerMode,
    pub no_quic_v2: bool,
    pub fragment: bool,
    pub fragment_size: String,
    pub fragment_delay: String,
    pub masque_sni: String,

    // ECH & TLS
    pub ech: String,
    pub ech_dns: String,
    pub ech_domain: String,
    pub tls_verify: bool,
    pub insecure: bool,
    pub tls_ciphers: String,
    pub tls13_ciphers: String,
    pub tls_groups: String,
    pub tls_key_shares: String,
    pub tls_sigalgs: String,
    pub tls_cert_compression: String,
    pub tls_alps: String,
    pub tls_trust_anchors: String,
    pub tls_server_padding: Option<u16>,
    pub disable_grease: bool,
    pub enable_grease_sigalgs: bool,
    pub enable_ech_grease: bool,
    pub disable_ocsp_stapling: bool,
    pub disable_sct: bool,
    pub disable_session_ticket: bool,
    pub disable_extension_permutation: bool,

    // Tor
    pub tor_mode: CarrierMode,
    pub tor_bind_port: u16,
    pub tor_http_port: Option<u16>,
    pub tor_bridges: TorBridgeMode,
    pub tor_custom_bridges: String,
    pub tor_relays: String,
    pub tor_relay_ports: TorRelayPorts,

    // Psiphon
    pub psiphon_mode: CarrierMode,
    pub psiphon_bind_port: u16,
    pub psiphon_http_port: Option<u16>,
    pub psiphon_region: String,
    pub psiphon_transport: PsiphonTransport,
    pub psiphon_cdn_ips: String,
    pub psiphon_cdn_sni: String,
    pub psiphon_cdn_sets: String,
    pub psiphon_config_path: String,
    pub psiphon_server_entries_path: String,

    // Routing rules & Upstream
    pub route_block: String,
    pub route_direct: String,
    pub route_sniff: bool,
    pub bypass_lan: bool,
    pub upstream: String,

    // Zero Trust & WARP API
    pub team: String,
    pub access_email: String,
    pub access_token: String,
    pub access_client_id: String,
    pub access_client_secret: String,
    pub gateway: bool,
    pub api_address: String,
    pub api_host: String,
    pub api_sni: String,

    // Local listeners & Engine tuning
    pub routing_mode: RoutingMode,
    pub bind_host: String,
    pub socks_port: u16,
    pub http_proxy_enabled: bool,
    pub http_port: u16,
    pub dns: String,
    pub keepalive_secs: u32,
    pub no_profile_retry: bool,
    pub no_data_check: bool,
    pub validate_secs: u32,
    pub startup_secs: u32,
    pub reconnect_secs: u32,
    pub perf_profile: PerfProfile,
    pub log_level: CoreLogLevel,

    // Desktop shell
    pub start_minimized: bool,
    pub launch_at_login: bool,
    pub connect_on_startup: bool,
    pub engine_path: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            protocol: Protocol::Masque,
            transport: TransportKind::H3,
            scan_mode: ScanMode::Balanced,
            ip_version: IpVersion::V4,
            quick_reconnect: true,

            peer: String::new(),
            h2_peer: String::new(),
            wg_peer: String::new(),
            gool_peer: String::new(),
            wiw_outer: String::new(),
            wiw_inner: String::new(),
            mim_outer: String::new(),
            mim_inner: String::new(),

            handshake_via: String::new(),
            nat64: "auto".into(),
            exit_loc: String::new(),
            exit_loc_secs: 60,

            noize: NoizeProfile::Firewall,
            opener: OpenerMode::Auto,
            no_quic_v2: false,
            fragment: false,
            fragment_size: "8-16".into(),
            fragment_delay: "2-10".into(),
            masque_sni: "auto".into(),

            ech: String::new(),
            ech_dns: String::new(),
            ech_domain: String::new(),
            tls_verify: false,
            insecure: false,
            tls_ciphers: String::new(),
            tls13_ciphers: String::new(),
            tls_groups: String::new(),
            tls_key_shares: String::new(),
            tls_sigalgs: String::new(),
            tls_cert_compression: String::new(),
            tls_alps: String::new(),
            tls_trust_anchors: String::new(),
            tls_server_padding: None,
            disable_grease: false,
            enable_grease_sigalgs: false,
            enable_ech_grease: false,
            disable_ocsp_stapling: false,
            disable_sct: false,
            disable_session_ticket: false,
            disable_extension_permutation: false,

            tor_mode: CarrierMode::Off,
            tor_bind_port: 1821,
            tor_http_port: None,
            tor_bridges: TorBridgeMode::Auto,
            tor_custom_bridges: String::new(),
            tor_relays: "auto".into(),
            tor_relay_ports: TorRelayPorts::Web,

            psiphon_mode: CarrierMode::Off,
            psiphon_bind_port: 1822,
            psiphon_http_port: None,
            psiphon_region: String::new(),
            psiphon_transport: PsiphonTransport::Auto,
            psiphon_cdn_ips: String::new(),
            psiphon_cdn_sni: String::new(),
            psiphon_cdn_sets: String::new(),
            psiphon_config_path: String::new(),
            psiphon_server_entries_path: String::new(),

            route_block: String::new(),
            route_direct: String::new(),
            route_sniff: true,
            bypass_lan: true,
            upstream: String::new(),

            team: String::new(),
            access_email: String::new(),
            access_token: String::new(),
            access_client_id: String::new(),
            access_client_secret: String::new(),
            gateway: false,
            api_address: String::new(),
            api_host: String::new(),
            api_sni: String::new(),

            routing_mode: RoutingMode::SystemProxy,
            bind_host: "127.0.0.1".into(),
            socks_port: 1819,
            http_proxy_enabled: true,
            http_port: 1820,
            dns: "1.1.1.1,1.0.0.1".into(),
            keepalive_secs: 5,
            no_profile_retry: false,
            no_data_check: false,
            validate_secs: 10,
            startup_secs: 30,
            reconnect_secs: 2,
            perf_profile: PerfProfile::Auto,
            log_level: CoreLogLevel::Info,

            start_minimized: false,
            launch_at_login: false,
            connect_on_startup: false,
            engine_path: String::new(),
        }
    }
}

pub(crate) fn config_dir(app: &AppHandle) -> Result<PathBuf, CommandError> {
    app.path().app_config_dir().map_err(CommandError::from)
}

pub(crate) fn settings_path(app: &AppHandle) -> Result<PathBuf, CommandError> {
    Ok(config_dir(app)?.join("settings.json"))
}

pub(crate) fn repair_proxy_requested() -> bool {
    std::env::args().any(|a| a == "--repair-proxy")
}

pub(crate) fn start_minimized_requested() -> bool {
    std::env::args().any(|a| a == "--minimized")
}

pub(crate) fn proxy_recovery_path(app: &AppHandle) -> Result<PathBuf, CommandError> {
    Ok(config_dir(app)?.join("proxy-recovery.json"))
}

pub fn decode_settings_text(text: &str) -> Result<Settings, CommandError> {
    serde_json::from_str::<Settings>(text).map_err(|e| CommandError {
        code: "settings_corrupt",
        message: format!("settings.json is not readable ({e}); refusing to overwrite it"),
        field: Some("settings"),
    })
}

pub(crate) fn load_settings_file(app: &AppHandle) -> Result<Settings, CommandError> {
    let path = settings_path(app)?;
    match fs::read_to_string(&path) {
        Ok(text) => decode_settings_text(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(CommandError::new(
            "settings_unreadable",
            format!("cannot read {}: {e}", path.display()),
        )),
    }
}

pub(crate) fn load_settings_or_defaults(app: &AppHandle) -> Settings {
    load_settings_file(app).unwrap_or_else(|e| {
        eprintln!("settings unusable ({e}); continuing with defaults for this read");
        Settings::default()
    })
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?
        .to_string_lossy()
        .into_owned();
    let tmp = path.with_file_name(format!(
        "{file_name}.{}.{}.tmp",
        std::process::id(),
        rand::random::<u32>()
    ));
    let inner = || -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(())
    };
    let result = inner();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) fn save_settings_file(app: &AppHandle, settings: &Settings) -> Result<(), CommandError> {
    save_settings_at(&settings_path(app)?, settings)
}

pub fn save_settings_at(path: &Path, settings: &Settings) -> Result<(), CommandError> {
    match fs::read_to_string(path) {
        Ok(text) => {
            decode_settings_text(&text)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CommandError::new(
                "settings_unreadable",
                format!("cannot read {}: {e}", path.display()),
            ))
        }
    }
    let parent = path.parent().ok_or("invalid config path")?;
    fs::create_dir_all(parent).map_err(CommandError::from)?;
    restrict_directory_acl(parent)?;
    let json = serde_json::to_vec_pretty(settings).map_err(CommandError::from)?;
    write_atomic(path, &json).map_err(CommandError::from)
}

fn validate_socket_field(field: &'static str, label: &str, raw: &str) -> Result<(), CommandError> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.parse::<SocketAddr>().is_err() {
        return Err(CommandError::validation(
            field,
            format!("{label} must be ip:port or [ipv6]:port (got {trimmed})"),
        ));
    }
    Ok(())
}

pub fn validate_settings(settings: &Settings) -> Result<(), CommandError> {
    let bind = settings.bind_host.trim();
    if bind != "127.0.0.1" && bind != "0.0.0.0" {
        return Err(CommandError::validation(
            "bindHost",
            format!("bind host must be 127.0.0.1 or 0.0.0.0 (got {bind})"),
        ));
    }

    if settings.routing_mode == RoutingMode::SystemProxy && !settings.http_proxy_enabled {
        return Err(CommandError::validation(
            "httpProxyEnabled",
            "System Proxy mode requires the local HTTP proxy listener to be enabled",
        ));
    }

    let mut active_ports: Vec<(&'static str, &str, u16)> = vec![("socksPort", "SOCKS5", settings.socks_port)];
    if settings.http_proxy_enabled {
        active_ports.push(("httpPort", "HTTP", settings.http_port));
    }
    if settings.tor_mode != CarrierMode::Off && settings.protocol != Protocol::TorOnly {
        active_ports.push(("torBindPort", "Tor SOCKS5", settings.tor_bind_port));
        if let Some(port) = settings.tor_http_port {
            active_ports.push(("torHttpPort", "Tor HTTP", port));
        }
    }
    if settings.psiphon_mode != CarrierMode::Off && settings.protocol != Protocol::PsiphonOnly {
        active_ports.push(("psiphonBindPort", "Psiphon SOCKS5", settings.psiphon_bind_port));
        if let Some(port) = settings.psiphon_http_port {
            active_ports.push(("psiphonHttpPort", "Psiphon HTTP", port));
        }
    }

    let mut seen_ports = HashSet::new();
    for (field, label, port) in active_ports {
        if !(1024..=65535).contains(&port) {
            return Err(CommandError::validation(
                field,
                format!("{label} port must be 1024–65535 (got {port})"),
            ));
        }
        if !seen_ports.insert(port) {
            return Err(CommandError::validation(
                field,
                format!("{label} port {port} collides with another active listener port"),
            ));
        }
    }

    if settings.tor_mode == CarrierMode::Reverse && settings.psiphon_mode == CarrierMode::Reverse {
        return Err(CommandError::validation(
            "torMode",
            "Tor and Psiphon cannot both carry the tunnel (pick one reverse carrier, or put the other inside)",
        ));
    }

    if (settings.tor_mode == CarrierMode::Reverse || settings.psiphon_mode == CarrierMode::Reverse)
        && matches!(settings.protocol, Protocol::Wg | Protocol::GoolClassic)
    {
        return Err(CommandError::validation(
            "protocol",
            "Tor/Psiphon reverse carry TCP only; use MASQUE, Gool, or MASQUE-in-MASQUE",
        ));
    }

    if !settings.handshake_via.trim().is_empty() {
        if !matches!(settings.protocol, Protocol::Masque | Protocol::Gool | Protocol::Mim) {
            return Err(CommandError::validation(
                "handshakeVia",
                "Handshake-via only applies to MASQUE, Gool, or MASQUE-in-MASQUE",
            ));
        }
        if settings.transport != TransportKind::H3 {
            return Err(CommandError::validation(
                "handshakeVia",
                "Handshake-via requires HTTP/3 (QUIC), not HTTP/2",
            ));
        }
        if settings.ip_version == IpVersion::V6 {
            return Err(CommandError::validation(
                "handshakeVia",
                "Handshake-via does not support IPv6-only mode",
            ));
        }
    }

    for (field, label, val) in [
        ("peer", "Pinned endpoint", settings.peer.as_str()),
        ("h2Peer", "H2 peer", settings.h2_peer.as_str()),
        ("wgPeer", "WireGuard peer", settings.wg_peer.as_str()),
        ("goolPeer", "Gool inner peer", settings.gool_peer.as_str()),
        ("wiwOuter", "Classic Gool outer peer", settings.wiw_outer.as_str()),
        ("wiwInner", "Classic Gool inner peer", settings.wiw_inner.as_str()),
        ("mimOuter", "MiM outer peer", settings.mim_outer.as_str()),
        ("mimInner", "MiM inner peer", settings.mim_inner.as_str()),
    ] {
        validate_socket_field(field, label, val)?;
    }

    let upstream = settings.upstream.trim();
    if !upstream.is_empty()
        && !upstream.starts_with("socks5://")
        && !upstream.starts_with("socks5h://")
        && !upstream.starts_with("http://")
        && !upstream.starts_with("https://")
    {
        return Err(CommandError::validation(
            "upstream",
            "Upstream proxy must start with socks5://, socks5h://, http://, or https://",
        ));
    }

    if !settings.engine_path.trim().is_empty() && !Path::new(settings.engine_path.trim()).is_file() {
        return Err(CommandError::validation(
            "enginePath",
            format!(
                "engine path does not exist as a file: {}",
                settings.engine_path.trim()
            ),
        ));
    }
    Ok(())
}

/// Pure mapping from `Settings` to official `CluvexStudio/Aether` environment variables.
pub fn build_engine_env(settings: &Settings, config_dir: &Path) -> Vec<(String, String)> {
    let mut env = Vec::new();
    macro_rules! push {
        ($k:expr, $v:expr) => {
            env.push(($k.to_string(), $v))
        };
    }
    macro_rules! push_nonempty {
        ($k:expr, $v:expr) => {{
            let t = $v.trim();
            if !t.is_empty() {
                env.push(($k.to_string(), t.to_string()));
            }
        }};
    }

    let bind_host = settings.bind_host.trim();
    let listen_host = if bind_host.is_empty() { "127.0.0.1" } else { bind_host };

    push!("AETHER_CONFIG", config_dir.join("aether.toml").to_string_lossy().into_owned());
    push!("AETHER_SOCKS", format!("{listen_host}:{}", settings.socks_port));
    if settings.http_proxy_enabled {
        push!("AETHER_HTTP_PROXY", format!("{listen_host}:{}", settings.http_port));
    }

    // Live stats every 2s so the GUI renders throughput & uptime directly from core output.
    push!("AETHER_STATS", "1".into());
    push!("AETHER_STATS_SECS", "2".into());
    push!("AETHER_LOG_LEVEL", settings.log_level.as_str().into());
    if settings.perf_profile != PerfProfile::Auto {
        push!("AETHER_PERF_PROFILE", settings.perf_profile.as_str().into());
    }

    match settings.protocol {
        Protocol::TorOnly => {
            push!("AETHER_TOR", "only".into());
        }
        Protocol::PsiphonOnly => {
            push!("AETHER_PSIPHON", "only".into());
        }
        Protocol::GoolClassic => {
            push!("AETHER_PROTOCOL", "gool".into());
            push!("AETHER_GOOL_MODE", "classic".into());
        }
        other => {
            push!("AETHER_PROTOCOL", other.as_str().into());
        }
    }

    push!(
        "AETHER_MASQUE_HTTP2",
        if settings.transport == TransportKind::H2 { "1" } else { "0" }.into()
    );
    push!("AETHER_SCAN", settings.scan_mode.as_str().into());
    push!("AETHER_IP", settings.ip_version.as_str().into());
    push!(
        "AETHER_QUICK_RECONNECT",
        if settings.quick_reconnect { "1" } else { "0" }.into()
    );
    push!("AETHER_NOIZE", settings.noize.as_str().into());

    // Peers
    push_nonempty!("AETHER_PEER", &settings.peer);
    push_nonempty!("AETHER_MASQUE_H2_PEER", &settings.h2_peer);
    push_nonempty!("AETHER_WG_PEER", &settings.wg_peer);
    push_nonempty!("AETHER_GOOL_INNER", &settings.gool_peer);
    push_nonempty!("AETHER_WIW_OUTER_PEER", &settings.wiw_outer);
    push_nonempty!("AETHER_WIW_INNER_PEER", &settings.wiw_inner);
    push_nonempty!("AETHER_MIM_OUTER_PEER", &settings.mim_outer);
    push_nonempty!("AETHER_MIM_INNER_PEER", &settings.mim_inner);

    // Foreign exit & NAT64
    push_nonempty!("AETHER_HANDSHAKE_VIA", &settings.handshake_via);
    push_nonempty!("AETHER_NAT64", &settings.nat64);
    push_nonempty!("AETHER_EXIT_LOC", &settings.exit_loc);
    if !settings.exit_loc.trim().is_empty() && settings.exit_loc_secs > 0 {
        push!("AETHER_EXIT_LOC_SECS", settings.exit_loc_secs.to_string());
    }

    // Anti-DPI & Obfuscation
    push!("AETHER_OPENER", settings.opener.as_str().into());
    if settings.no_quic_v2 {
        push!("AETHER_QUIC_V2", "0".into());
    }
    push!(
        "AETHER_MASQUE_H2_FRAGMENT",
        if settings.fragment { "1" } else { "0" }.into()
    );
    if settings.fragment {
        push_nonempty!("AETHER_MASQUE_H2_FRAGMENT_SIZE", &settings.fragment_size);
        push_nonempty!("AETHER_MASQUE_H2_FRAGMENT_DELAY", &settings.fragment_delay);
    }
    push_nonempty!("AETHER_MASQUE_SNI", &settings.masque_sni);

    // ECH & TLS
    push_nonempty!("AETHER_ECH", &settings.ech);
    push_nonempty!("AETHER_ECH_DNS", &settings.ech_dns);
    push_nonempty!("AETHER_ECH_DOMAIN", &settings.ech_domain);
    if settings.tls_verify {
        push!("AETHER_TLS_VERIFY", "1".into());
    }
    if settings.insecure {
        push!("AETHER_INSECURE", "1".into());
    }
    push_nonempty!("AETHER_TLS_CIPHERS", &settings.tls_ciphers);
    push_nonempty!("AETHER_TLS13_CIPHERS", &settings.tls13_ciphers);
    push_nonempty!("AETHER_TLS_GROUPS", &settings.tls_groups);
    push_nonempty!("AETHER_TLS_KEY_SHARES", &settings.tls_key_shares);
    push_nonempty!("AETHER_TLS_SIGALGS", &settings.tls_sigalgs);
    push_nonempty!("AETHER_TLS_CERT_COMPRESSION", &settings.tls_cert_compression);
    push_nonempty!("AETHER_TLS_ALPS", &settings.tls_alps);
    push_nonempty!("AETHER_TLS_TRUST_ANCHORS", &settings.tls_trust_anchors);
    if let Some(pad) = settings.tls_server_padding {
        push!("AETHER_TLS_SERVER_PADDING", pad.to_string());
    }
    if settings.disable_grease {
        push!("AETHER_DISABLE_GREASE", "1".into());
    }
    if settings.enable_grease_sigalgs {
        push!("AETHER_ENABLE_GREASE_SIGALGS", "1".into());
    }
    if settings.enable_ech_grease {
        push!("AETHER_ENABLE_ECH_GREASE", "1".into());
    }
    if settings.disable_ocsp_stapling {
        push!("AETHER_DISABLE_OCSP_STAPLING", "1".into());
    }
    if settings.disable_sct {
        push!("AETHER_DISABLE_SCT", "1".into());
    }
    if settings.disable_session_ticket {
        push!("AETHER_DISABLE_SESSION_TICKET", "1".into());
    }
    if settings.disable_extension_permutation {
        push!("AETHER_DISABLE_EXTENSION_PERMUTATION", "1".into());
    }

    // Tor
    if settings.tor_mode != CarrierMode::Off && settings.protocol != Protocol::TorOnly {
        push!("AETHER_TOR", settings.tor_mode.as_str().into());
        push!("AETHER_TOR_BIND", format!("{listen_host}:{}", settings.tor_bind_port));
        if let Some(port) = settings.tor_http_port {
            push!("AETHER_TOR_HTTP", format!("{listen_host}:{port}"));
        }
    }
    if settings.tor_mode != CarrierMode::Off || settings.protocol == Protocol::TorOnly {
        push!("AETHER_TOR_DIR", config_dir.join("tor").to_string_lossy().into_owned());
        if settings.protocol == Protocol::TorOnly && settings.http_proxy_enabled {
            push!("AETHER_TOR_HTTP", format!("{listen_host}:{}", settings.http_port));
        }
        match settings.tor_bridges {
            TorBridgeMode::Force => push!("AETHER_TOR_BRIDGES", "auto".into()),
            TorBridgeMode::Off => push!("AETHER_TOR_BRIDGES", "off".into()),
            TorBridgeMode::Auto => {}
        }
        if !settings.tor_custom_bridges.trim().is_empty() {
            push!(
                "AETHER_TOR_BRIDGE_FILE",
                config_dir.join("tor-bridges.txt").to_string_lossy().into_owned()
            );
        }
        push_nonempty!("AETHER_TOR_RELAYS", &settings.tor_relays);
        push!("AETHER_TOR_RELAY_PORTS", settings.tor_relay_ports.as_str().into());
    }

    // Psiphon
    if settings.psiphon_mode != CarrierMode::Off && settings.protocol != Protocol::PsiphonOnly {
        push!("AETHER_PSIPHON", settings.psiphon_mode.as_str().into());
        push!(
            "AETHER_PSIPHON_BIND",
            format!("{listen_host}:{}", settings.psiphon_bind_port)
        );
        if let Some(port) = settings.psiphon_http_port {
            push!("AETHER_PSIPHON_HTTP", format!("{listen_host}:{port}"));
        }
    }
    if settings.psiphon_mode != CarrierMode::Off || settings.protocol == Protocol::PsiphonOnly {
        push!(
            "AETHER_PSIPHON_DIR",
            config_dir.join("psiphon").to_string_lossy().into_owned()
        );
        if settings.protocol == Protocol::PsiphonOnly && settings.http_proxy_enabled {
            push!(
                "AETHER_PSIPHON_HTTP",
                format!("{listen_host}:{}", settings.http_port)
            );
        }
        push_nonempty!("AETHER_PSIPHON_REGION", &settings.psiphon_region);
        push!("AETHER_PSIPHON_MODE", settings.psiphon_transport.as_str().into());
        push_nonempty!("AETHER_PSIPHON_CDN_IPS", &settings.psiphon_cdn_ips);
        push_nonempty!("AETHER_PSIPHON_CDN_SNI", &settings.psiphon_cdn_sni);
        push_nonempty!("AETHER_PSIPHON_CDN_SETS", &settings.psiphon_cdn_sets);
        push_nonempty!("AETHER_PSIPHON_CONFIG", &settings.psiphon_config_path);
        push_nonempty!(
            "AETHER_PSIPHON_SERVER_ENTRIES",
            &settings.psiphon_server_entries_path
        );
    }

    // Routing rules & Upstream
    if settings.bypass_lan
        || !settings.route_block.trim().is_empty()
        || !settings.route_direct.trim().is_empty()
    {
        push!(
            "AETHER_ROUTES_FILE",
            config_dir.join("routes.txt").to_string_lossy().into_owned()
        );
    }
    if !settings.route_sniff {
        push!("AETHER_ROUTE_SNIFF", "0".into());
    }
    push_nonempty!("AETHER_UPSTREAM", &settings.upstream);

    // Zero Trust & WARP API
    push_nonempty!("AETHER_TEAM", &settings.team);
    push_nonempty!("AETHER_ACCESS_EMAIL", &settings.access_email);
    push_nonempty!("AETHER_ACCESS_TOKEN", &settings.access_token);
    push_nonempty!("AETHER_ACCESS_CLIENT_ID", &settings.access_client_id);
    push_nonempty!("AETHER_ACCESS_CLIENT_SECRET", &settings.access_client_secret);
    if settings.gateway {
        push!("AETHER_GATEWAY", "1".into());
    }
    push_nonempty!("AETHER_API_ADDRESS", &settings.api_address);
    push_nonempty!("AETHER_API_HOST", &settings.api_host);
    push_nonempty!("AETHER_API_SNI", &settings.api_sni);

    // Tuning
    push_nonempty!("AETHER_DNS", &settings.dns);
    if settings.keepalive_secs > 0 {
        push!("AETHER_WG_KEEPALIVE", settings.keepalive_secs.to_string());
    }
    if settings.no_profile_retry {
        push!("AETHER_WG_NO_PROFILE_RETRY", "1".into());
    }
    if settings.no_data_check {
        push!("AETHER_MASQUE_NO_DATA_CHECK", "1".into());
        push!("AETHER_WG_NO_DATA_CHECK", "1".into());
    }
    if settings.validate_secs > 0 {
        push!("AETHER_MASQUE_VALIDATE_SECS", settings.validate_secs.to_string());
        push!("AETHER_WG_VALIDATE_SECS", settings.validate_secs.to_string());
    }
    if settings.startup_secs > 0 {
        push!("AETHER_MASQUE_STARTUP_SECS", settings.startup_secs.to_string());
    }
    if settings.reconnect_secs > 0 {
        push!("AETHER_MASQUE_RECONNECT_SECS", settings.reconnect_secs.to_string());
        push!("AETHER_WG_RECONNECT_SECS", settings.reconnect_secs.to_string());
    }

    env
}

pub(crate) fn parse_ipc_settings(raw: serde_json::Value) -> Result<Settings, CommandError> {
    type FieldCheck = (&'static str, fn(&str) -> Option<()>);
    if let Some(obj) = raw.as_object() {
        let checks: &[FieldCheck] = &[
            ("protocol", |s| Protocol::parse(s).map(|_| ())),
            ("transport", |s| TransportKind::parse(s).map(|_| ())),
            ("scanMode", |s| ScanMode::parse(s).map(|_| ())),
            ("ipVersion", |s| IpVersion::parse(s).map(|_| ())),
            ("routingMode", |s| RoutingMode::parse(s).map(|_| ())),
            ("noize", |s| NoizeProfile::parse(s).map(|_| ())),
            ("opener", |s| OpenerMode::parse(s).map(|_| ())),
            ("torMode", |s| CarrierMode::parse(s).map(|_| ())),
            ("psiphonMode", |s| CarrierMode::parse(s).map(|_| ())),
        ];
        for &(key, checker) in checks {
            if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
                if checker(val).is_none() {
                    return Err(CommandError {
                        code: "validation",
                        message: format!("{key} has unsupported value: {val:?}"),
                        field: Some(key),
                    });
                }
            }
        }
    }
    serde_json::from_value::<Settings>(raw).map_err(|e| CommandError {
        code: "validation",
        message: format!("invalid settings payload: {e}"),
        field: Some("settings"),
    })
}

pub(crate) fn reset_corrupt_settings_blocking(app: AppHandle) -> Result<Settings, CommandError> {
    let path = settings_path(&app)?;
    if path.exists() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let quarantine = path.with_file_name(format!("settings.corrupt-{stamp}.json"));
        let _ = fs::rename(&path, quarantine);
    }
    let defaults = Settings::default();
    let parent = path.parent().ok_or("invalid config path")?;
    fs::create_dir_all(parent).map_err(CommandError::from)?;
    restrict_directory_acl(parent)?;
    let json = serde_json::to_vec_pretty(&defaults).map_err(CommandError::from)?;
    write_atomic(&path, &json).map_err(CommandError::from)?;
    #[cfg(windows)]
    autostart::set(defaults.launch_at_login, defaults.start_minimized)?;
    Ok(defaults)
}

pub(crate) fn save_settings_blocking(
    app: AppHandle,
    settings: Settings,
) -> Result<(), CommandError> {
    validate_settings(&settings)?;
    save_settings_file(&app, &settings)?;
    #[cfg(windows)]
    autostart::set(settings.launch_at_login, settings.start_minimized)?;
    Ok(())
}

pub fn describe_settings(settings: &Settings) -> String {
    let peer = if settings.peer.trim().is_empty() {
        "none"
    } else {
        settings.peer.trim()
    };
    format!(
        "protocol={} transport={} scan={} ip={} routing={} socks={} http={} noize={} peer={}",
        settings.protocol,
        settings.transport,
        settings.scan_mode,
        settings.ip_version,
        settings.routing_mode,
        settings.socks_port,
        settings.http_port,
        settings.noize,
        peer,
    )
}

pub(crate) fn settings_age(app: &AppHandle) -> String {
    let Ok(path) = settings_path(app) else {
        return "at an unresolved location".into();
    };
    match fs::metadata(&path).and_then(|m| m.modified()) {
        Ok(at) => {
            let Ok(elapsed) = at.elapsed() else {
                return "with a timestamp this clock cannot age".into();
            };
            let secs = elapsed.as_secs();
            let span = if secs < 60 {
                format!("{secs} s")
            } else if secs < 3600 {
                format!("{} m", secs / 60)
            } else {
                format!("{} h", secs / 3600)
            };
            format!("{span} ago")
        }
        Err(_) => "never (no settings.json on disk yet)".into(),
    }
}

pub fn settings_differences(a: &Settings, b: &Settings) -> Vec<&'static str> {
    let mut out = Vec::new();
    macro_rules! cmp {
        ($field:literal, $left:expr, $right:expr) => {
            if $left != $right {
                out.push($field);
            }
        };
    }
    cmp!("protocol", a.protocol, b.protocol);
    cmp!("transport", a.transport, b.transport);
    cmp!("scanMode", a.scan_mode, b.scan_mode);
    cmp!("ipVersion", a.ip_version, b.ip_version);
    cmp!("noize", a.noize, b.noize);
    cmp!("routingMode", a.routing_mode, b.routing_mode);
    cmp!("bypassLan", a.bypass_lan, b.bypass_lan);
    cmp!("socksPort", a.socks_port, b.socks_port);
    cmp!("httpPort", a.http_port, b.http_port);
    cmp!("enginePath", a.engine_path.trim(), b.engine_path.trim());
    cmp!("peer", a.peer.trim(), b.peer.trim());
    out
}
