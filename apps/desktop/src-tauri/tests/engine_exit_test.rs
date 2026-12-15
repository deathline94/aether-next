//! Engine exit outcome mapping tests.
#[cfg(windows)]
#[link(name = "resource", kind = "static")]
extern "C" {}

use aether_desktop_lib::{engine_exit_outcome, EngineExit};

#[test]
fn a_clean_exit_is_reported_as_a_stop_not_a_failure() {
    let exit = engine_exit_outcome(Some(0), true, None);
    assert_eq!(exit.status, "disconnected");
}

#[test]
fn exit_one_surfaces_last_error_line_when_present() {
    let exit = engine_exit_outcome(Some(1), false, Some("--tor-reverse and --psiphon-reverse both want to carry the tunnel"));
    assert_eq!(
        exit,
        EngineExit {
            status: "error",
            detail: "--tor-reverse and --psiphon-reverse both want to carry the tunnel".to_string(),
        }
    );
}

#[test]
fn exit_one_without_error_line_falls_back_cleanly() {
    let exit = engine_exit_outcome(Some(1), false, None);
    assert_eq!(exit.status, "error");
    assert!(exit.detail.contains("exit 1"), "got {}", exit.detail);
}

#[test]
fn a_failure_after_a_connected_session_is_a_stop() {
    let exit = engine_exit_outcome(Some(1), true, None);
    assert_eq!(exit.status, "disconnected");
}

#[test]
fn a_status_with_no_code_says_that_instead_of_guessing() {
    let exit = engine_exit_outcome(None, false, None);
    assert_eq!(exit.status, "error");
    assert!(exit.detail.contains("without reporting an exit code"));
}
