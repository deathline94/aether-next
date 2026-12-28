//! Older config compatibility, official core env translation, and atomic writes.
#[cfg(windows)]
#[link(name = "resource", kind = "static")]
extern "C" {}

use aether_desktop_lib::{
    build_engine_env, CarrierMode, IpVersion, NoizeProfile, OpenerMode, Protocol,
    PsiphonTransport, RoutingMode, ScanMode, Settings, TransportKind,
};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

#[test]
fn a_config_from_an_older_release_loads_and_migrates_legacy_tokens() {
    let older = r#"{"protocol":"wireguard","transport":"h2","scanMode":"stealth","ipVersion":"dual",
        "noize":"custom","noizeJc":5,"routingMode":"tun",
        "socksPort":1080,"httpPort":18080,"startMinimized":false,"launchAtLogin":true,
        "enginePath":""}"#;
    let settings: Settings =
        serde_json::from_str(older).expect("legacy forked config must still load");
    assert_eq!(settings.protocol, Protocol::Wg);
    assert_eq!(settings.scan_mode, ScanMode::Verified);
    assert_eq!(settings.ip_version, IpVersion::Dual);
    assert_eq!(settings.noize, NoizeProfile::Aggressive);
    assert_eq!(settings.routing_mode, RoutingMode::SystemProxy);
    assert_eq!(settings.http_port, 18080);
    assert!(settings.launch_at_login);
    assert!(!settings.connect_on_startup);
    assert!(settings.bypass_lan);
}

#[test]
fn a_field_of_the_wrong_type_is_still_an_error() {
    let bad = r#"{"protocol":"masque","httpPort":"not a port"}"#;
    serde_json::from_str::<Settings>(bad)
        .expect_err("a present-but-invalid value must not be replaced by a default");
}

#[test]
fn the_vocabulary_serialises_canonically() {
    let settings = Settings {
        protocol: Protocol::Wg,
        transport: TransportKind::H3,
        scan_mode: ScanMode::Ironclad,
        ip_version: IpVersion::Dual,
        routing_mode: RoutingMode::ProxyOnly,
        ..Settings::default()
    };
    let json: Value = serde_json::to_value(&settings).expect("serialise");
    assert_eq!(json["protocol"], "wg");
    assert_eq!(json["transport"], "h3");
    assert_eq!(json["scanMode"], "ironclad");
    assert_eq!(json["ipVersion"], "both");
    assert_eq!(json["routingMode"], "proxy-only");
}

#[test]
fn build_engine_env_maps_official_core_features() {
    let settings = Settings {
        protocol: Protocol::GoolClassic,
        handshake_via: String::new(),
        nat64: "GB".into(),
        exit_loc: "!IR,RU".into(),
        opener: OpenerMode::Stun,
        fragment: true,
        fragment_size: "10-20".into(),
        tor_mode: CarrierMode::Chain,
        tor_bind_port: 1821,
        psiphon_mode: CarrierMode::Chain,
        psiphon_region: "DE".into(),
        psiphon_transport: PsiphonTransport::Cdn,
        route_block: "ads.example.com".into(),
        team: "acme".into(),
        gateway: true,
        ..Settings::default()
    };
    let env: HashMap<String, String> =
        build_engine_env(&settings, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();

    assert_eq!(env.get("AETHER_PROTOCOL").map(String::as_str), Some("gool"));
    assert_eq!(env.get("AETHER_GOOL_MODE").map(String::as_str), Some("classic"));
    assert_eq!(env.get("AETHER_HTTP_PROXY").map(String::as_str), Some("127.0.0.1:1820"));
    assert_eq!(env.get("AETHER_STATS").map(String::as_str), Some("1"));
    assert_eq!(env.get("AETHER_STATS_SECS").map(String::as_str), Some("2"));
    assert_eq!(env.get("AETHER_NAT64").map(String::as_str), Some("GB"));
    assert_eq!(env.get("AETHER_EXIT_LOC").map(String::as_str), Some("!IR,RU"));
    assert_eq!(env.get("AETHER_OPENER").map(String::as_str), Some("stun"));
    assert_eq!(env.get("AETHER_MASQUE_H2_FRAGMENT").map(String::as_str), Some("1"));
    assert_eq!(env.get("AETHER_MASQUE_H2_FRAGMENT_SIZE").map(String::as_str), Some("10-20"));
    assert_eq!(env.get("AETHER_TOR").map(String::as_str), Some("chain"));
    assert_eq!(env.get("AETHER_TOR_BIND").map(String::as_str), Some("127.0.0.1:1821"));
    assert_eq!(env.get("AETHER_PSIPHON").map(String::as_str), Some("chain"));
    assert_eq!(env.get("AETHER_PSIPHON_REGION").map(String::as_str), Some("DE"));
    assert_eq!(env.get("AETHER_PSIPHON_MODE").map(String::as_str), Some("cdn"));
    assert_eq!(env.get("AETHER_TEAM").map(String::as_str), Some("acme"));
    assert_eq!(env.get("AETHER_GATEWAY").map(String::as_str), Some("1"));
    assert!(env.contains_key("AETHER_ROUTES_FILE"));
}

#[test]
fn a_damaged_settings_file_is_refused_rather_than_replaced_by_defaults() {
    let err =
        aether_desktop_lib::decode_settings_text(r#"{"protocol":"masque","httpPort":"18a20"}"#)
            .expect_err("a field that is not the type it claims must not decode");
    let json = serde_json::to_value(&err).expect("errors carry their code over IPC");
    assert_eq!(json["code"], "settings_corrupt");
    assert_eq!(json["field"], "settings");
}

#[test]
fn a_corrupt_settings_file_is_not_replaced_by_a_save() {
    let dir = std::env::temp_dir().join(format!("aether-no-clobber-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.json");
    let corrupt = br#"{"protocol":"masque","httpPort":"18a20"}"#;
    std::fs::write(&path, corrupt).unwrap();

    let err = aether_desktop_lib::save_settings_at(&path, &Settings::default())
        .expect_err("a damaged file must not be overwritten");
    assert_eq!(
        serde_json::to_value(&err).unwrap()["code"],
        "settings_corrupt"
    );
    assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_modes_map_http_proxy_to_carrier_http_env_and_connect_on_startup_roundtrips() {
    let tor_only = Settings {
        protocol: Protocol::TorOnly,
        http_proxy_enabled: true,
        http_port: 2820,
        ..Settings::default()
    };
    let tor_env: HashMap<String, String> =
        build_engine_env(&tor_only, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();
    assert_eq!(tor_env.get("AETHER_TOR").map(String::as_str), Some("only"));
    assert_eq!(
        tor_env.get("AETHER_TOR_HTTP").map(String::as_str),
        Some("127.0.0.1:2820")
    );

    let psiphon_only = Settings {
        protocol: Protocol::PsiphonOnly,
        http_proxy_enabled: true,
        http_port: 2821,
        ..Settings::default()
    };
    let ps_env: HashMap<String, String> =
        build_engine_env(&psiphon_only, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();
    assert_eq!(ps_env.get("AETHER_PSIPHON").map(String::as_str), Some("only"));
    assert_eq!(
        ps_env.get("AETHER_PSIPHON_HTTP").map(String::as_str),
        Some("127.0.0.1:2821")
    );

    let disabled = Settings {
        protocol: Protocol::PsiphonOnly,
        http_proxy_enabled: false,
        connect_on_startup: true,
        ..Settings::default()
    };
    let disabled_env: HashMap<String, String> =
        build_engine_env(&disabled, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();
    assert!(!disabled_env.contains_key("AETHER_PSIPHON_HTTP"));

    let json = serde_json::to_string(&disabled).expect("serialize");
    let decoded: Settings = serde_json::from_str(&json).expect("decode");
    assert!(decoded.connect_on_startup);
}

#[test]
fn bypass_lan_controls_routes_file_env_and_direct_entries() {
    let default_settings = Settings::default();
    assert!(default_settings.bypass_lan);
    let default_env: HashMap<String, String> =
        build_engine_env(&default_settings, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();
    assert!(default_env.contains_key("AETHER_ROUTES_FILE"));

    let no_lan = Settings {
        bypass_lan: false,
        route_block: String::new(),
        route_direct: String::new(),
        ..Settings::default()
    };
    let no_lan_env: HashMap<String, String> =
        build_engine_env(&no_lan, Path::new("/tmp/aether-cfg"))
            .into_iter()
            .collect();
    assert!(!no_lan_env.contains_key("AETHER_ROUTES_FILE"));

    let dir = std::env::temp_dir().join(format!(
        "aether-routes-lan-test-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let with_custom = Settings {
        bypass_lan: true,
        route_direct: "PRIVATE, local, nas.home".into(),
        ..Settings::default()
    };
    aether_desktop_lib::write_aux_config_files(&dir, &with_custom).unwrap();
    let content = std::fs::read_to_string(dir.join("routes.txt")).unwrap();
    assert_eq!(content, "[direct]\nprivate\nlocal\nnas.home\n");
    let _ = std::fs::remove_dir_all(&dir);
}
