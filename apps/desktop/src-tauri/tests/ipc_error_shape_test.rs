//! Machine-readable IPC error shape & validation tests.
#[cfg(windows)]
#[link(name = "resource", kind = "static")]
extern "C" {}

use aether_desktop_lib::{
    validate_settings, CarrierMode, CommandError, IpVersion, Protocol, RoutingMode, Settings,
    TransportKind,
};
use serde_json::Value;

fn to_json(err: &CommandError) -> Value {
    serde_json::to_value(err).expect("CommandError is serialisable")
}

fn settings_with(break_it: impl Fn(&mut Settings)) -> Settings {
    let mut settings = Settings::default();
    break_it(&mut settings);
    settings
}

type Breaker = fn(&mut Settings);

#[test]
fn a_serialised_error_carries_its_code_beside_its_message() {
    let err = CommandError::new(
        "disconnect_incomplete",
        "system proxy could not be restored",
    );
    let json = to_json(&err);
    assert_eq!(json["code"], "disconnect_incomplete", "got {json}");
    assert_eq!(json["message"], "system proxy could not be restored");
    assert!(json.get("field").is_none());
}

#[test]
fn every_validation_failure_names_a_field() {
    let cases: Vec<(&str, Breaker)> = vec![
        ("httpPort", |s| s.http_port = 80),
        ("socksPort", |s| s.socks_port = 1),
        ("httpPort", |s| s.http_port = s.socks_port),
        ("torBindPort", |s| {
            s.tor_mode = CarrierMode::Chain;
            s.tor_bind_port = s.socks_port;
        }),
        ("psiphonBindPort", |s| {
            s.psiphon_mode = CarrierMode::Chain;
            s.psiphon_bind_port = s.http_port;
        }),
        ("httpProxyEnabled", |s| {
            s.routing_mode = RoutingMode::SystemProxy;
            s.http_proxy_enabled = false;
        }),
        ("torMode", |s| {
            s.tor_mode = CarrierMode::Reverse;
            s.psiphon_mode = CarrierMode::Reverse;
        }),
        ("protocol", |s| {
            s.tor_mode = CarrierMode::Reverse;
            s.protocol = Protocol::Wg;
        }),
        ("handshakeVia", |s| {
            s.handshake_via = "DE".into();
            s.transport = TransportKind::H2;
        }),
        ("handshakeVia", |s| {
            s.handshake_via = "DE".into();
            s.ip_version = IpVersion::V6;
        }),
        ("upstream", |s| {
            s.upstream = "ftp://127.0.0.1:21".into();
        }),
        ("peer", |s| {
            s.peer = "not-an-endpoint".into();
        }),
        ("enginePath", |s| {
            s.engine_path = "C:\\definitely-not-here\\aether.exe".into()
        }),
    ];
    for (field, break_it) in cases {
        let err = match validate_settings(&settings_with(break_it)) {
            Ok(()) => panic!("{field} was accepted; the case does not test anything"),
            Err(err) => err,
        };
        assert_eq!(err.code, "validation", "for {field}: {err:?}");
        assert_eq!(err.field, Some(field), "for {field}: {err:?}");
        assert!(!err.message.is_empty());
    }
}

#[test]
fn a_custom_engine_path_must_exist_and_may_be_blank() {
    let dir = std::env::temp_dir().join(format!("aether-engine-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("aether.exe");
    std::fs::write(&file, b"MZ placeholder, not executed by this test").expect("write");

    let existing = settings_with(|s| s.engine_path = file.to_string_lossy().into_owned());
    validate_settings(&existing).expect("a path that exists is a legitimate choice");

    let blank = settings_with(|s| s.engine_path = "   ".into());
    validate_settings(&blank).expect("blank means the default location, not a bad path");

    let missing =
        settings_with(|s| s.engine_path = dir.join("nowhere.exe").to_string_lossy().into_owned());
    let err = validate_settings(&missing).expect_err("a half-typed path must not be saved");
    assert_eq!(err.code, "validation");
    assert_eq!(err.field, Some("enginePath"));

    let _ = std::fs::remove_dir_all(&dir);
}
