#[path = "../src/ui/decisions.rs"]
mod decisions;
use decisions::*;

#[test]
fn wifi_actions_and_rows() {
    assert_eq!(ap_action(true, false, false), ApAction::AlreadyConnected);
    assert_eq!(ap_action(false, true, false), ApAction::Connect);
    assert_eq!(ap_action(false, false, true), ApAction::Connect);
    assert_eq!(ap_action(false, false, false), ApAction::Password);
    assert_eq!(ap_metadata(82, false, true), "82%  lock  on");
    assert_eq!(ap_metadata(0, true, false), "0%");
    assert_eq!(network_count(0), "no networks found");
    assert_eq!(network_count(1), "1 network");
    assert_eq!(network_count(2), "2 networks");
}

#[test]
fn vpn_rows_and_navigation() {
    assert_eq!(vpn_count(0), "no IPsec VPNs");
    assert_eq!(vpn_count(1), "1 IPsec VPN");
    assert_eq!(vpn_count(2), "2 IPsec VPNs");
    assert_eq!(vpn_metadata("psk", true), "PSK  on");
    assert_eq!(vpn_metadata("certificate", false), "cert");
    assert_eq!(vpn_metadata("eap", false), EAP_UNSUPPORTED);
    assert_eq!(escape_destination("pass", "wifi"), Some("wifi"));
    assert_eq!(escape_destination("pass", "vpn-psk"), Some("vpn"));
    assert_eq!(escape_destination("vpncfg", ""), Some("vpn"));
    assert_eq!(escape_destination("vpn", ""), Some("home"));
    assert_eq!(escape_destination("home", ""), None);
}

#[test]
fn authentication_controls_and_saved_marker() {
    assert_eq!(ap_metadata_saved(37, false, false, true), "37%  lock  saved");
    assert_eq!(ap_metadata_saved(37, true, true, false), "37%  on");
    assert_eq!(config_visibility("psk"), (true, false, false));
    assert_eq!(config_visibility("certificate"), (false, true, false));
    assert_eq!(config_visibility("eap"), (false, false, false));
    assert_eq!(vpn_action("psk"), VpnAction::Password);
    assert_eq!(vpn_action("certificate"), VpnAction::Connect);
    assert_eq!(vpn_action("eap"), VpnAction::UnsupportedEap);
    assert_eq!(vpn_action("unknown"), VpnAction::UnsupportedKind);
    assert_eq!(escape_destination("pass", "vpn-eap"), Some("vpn"));
    assert_eq!(escape_destination("wifi", ""), Some("home"));
}

#[test]
fn bluetooth_shows_policy_notice() {
    assert_eq!(BLUETOOTH_POLICY, "Bluetooth is disabled by policy");
}

#[test]
fn desktop_window_rule_and_vpn_layout() {
    let config = include_str!("../../../overlay/etc/niri/config.kdl");
    let marker = "app-id=\"^AvalonOS-net$\"";
    assert_eq!(config.matches(marker).count(), 1);
    let start = config.find(marker).expect("network rule");
    let prefix = &config[..start];
    let rule_start = prefix.rfind("window-rule {").expect("rule start");
    let body = &config[rule_start..];
    let mut depth = 0_i32;
    let end = body.char_indices().find_map(|(index, ch)| {
        if ch == '{' { depth += 1; }
        if ch == '}' {
            depth -= 1;
            if depth == 0 { return Some(index + 1); }
        }
        None
    }).expect("closed rule");
    let rule = &body[..end];
    assert!(rule.contains("default-column-width { fixed 420; }"));
    assert!(rule.contains("default-window-height { fixed 520; }"));
    for forbidden in ["min-width", "min-height", "max-width", "max-height"] {
        assert!(!rule.contains(forbidden));
    }
    let window = include_str!("../src/ui/mod.rs");
    assert!(window.contains(".resizable(true)"));
    assert!(window.contains("const VPN_SIZE: (i32,i32) = (420,520)"));
    assert!(window.contains("scroll(&cfg,gtk4::PolicyType::Automatic)"));
}
