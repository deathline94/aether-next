//! The connect watchdog's decision, in isolation.
#[cfg(windows)]
#[link(name = "resource", kind = "static")]
extern "C" {}

use aether_desktop_lib::{
    connect_watchdog_action, watchdog_timeout_for, CarrierMode, Protocol, ScanMode, Settings,
    WatchdogAction, CARRIER_WATCHDOG_TIMEOUT, CONNECT_WATCHDOG_TIMEOUT,
};
use std::time::Duration;

const TIMEOUT: Duration = CONNECT_WATCHDOG_TIMEOUT;

fn under() -> Duration {
    TIMEOUT - Duration::from_millis(1)
}

#[test]
fn nothing_fires_without_a_session_underway() {
    assert_eq!(
        connect_watchdog_action(None, 7, "connecting", TIMEOUT),
        WatchdogAction::LeaveAlone,
    );
}

#[test]
fn a_stamp_belongs_to_the_session_that_made_it() {
    assert_eq!(
        connect_watchdog_action(Some((3, TIMEOUT * 2)), 4, "connecting", TIMEOUT),
        WatchdogAction::LeaveAlone
    );
}

#[test]
fn a_session_that_already_ended_is_left_alone_even_if_its_stamp_is_overdue() {
    for status in ["connected", "error", "disconnected"] {
        assert_eq!(
            connect_watchdog_action(Some((4, TIMEOUT * 2)), 4, status, TIMEOUT),
            WatchdogAction::LeaveAlone,
        );
    }
}

#[test]
fn only_a_connect_that_outstays_the_budget_is_a_timeout() {
    assert_eq!(
        connect_watchdog_action(Some((4, under())), 4, "connecting", TIMEOUT),
        WatchdogAction::LeaveAlone
    );
    assert_eq!(
        connect_watchdog_action(Some((4, TIMEOUT)), 4, "connecting", TIMEOUT),
        WatchdogAction::TimedOut,
    );
}

#[test]
fn the_connecting_check_does_not_care_about_case() {
    assert_eq!(
        connect_watchdog_action(Some((4, TIMEOUT)), 4, "Connecting", TIMEOUT),
        WatchdogAction::TimedOut
    );
}

#[test]
fn carrier_modes_extend_the_connect_watchdog_budget() {
    assert!(CONNECT_WATCHDOG_TIMEOUT >= Duration::from_secs(150));
    assert_eq!(watchdog_timeout_for(&Settings::default()), CONNECT_WATCHDOG_TIMEOUT);
    let tor = Settings {
        tor_mode: CarrierMode::Chain,
        ..Settings::default()
    };
    assert_eq!(watchdog_timeout_for(&tor), CARRIER_WATCHDOG_TIMEOUT);
    let psiphon_only = Settings {
        protocol: Protocol::PsiphonOnly,
        ..Settings::default()
    };
    assert_eq!(watchdog_timeout_for(&psiphon_only), CARRIER_WATCHDOG_TIMEOUT);
    for scan_mode in [ScanMode::Thorough, ScanMode::Verified, ScanMode::Ironclad] {
        let deep = Settings {
            scan_mode,
            ..Settings::default()
        };
        assert_eq!(watchdog_timeout_for(&deep), CARRIER_WATCHDOG_TIMEOUT);
    }
}
