//! Presentation decisions independent of GTK and NetworkManager.

#[derive(Debug, PartialEq, Eq)]
pub enum ApAction {
    AlreadyConnected,
    Connect,
    Password,
}

pub fn ap_action(in_use: bool, open: bool, saved: bool) -> ApAction {
    if in_use {
        ApAction::AlreadyConnected
    } else if open || saved {
        ApAction::Connect
    } else {
        ApAction::Password
    }
}

pub fn ap_metadata(signal: i64, open: bool, in_use: bool) -> String {
    let mut bits = vec![format!("{signal}%")];
    if !open { bits.push("lock".into()); }
    if in_use { bits.push("on".into()); }
    bits.join("  ")
}

pub fn ap_metadata_saved(signal: i64, open: bool, in_use: bool, saved: bool) -> String {
    let mut text = ap_metadata(signal, open, in_use);
    if saved { text.push_str("  saved"); }
    text
}

pub fn network_count(n: usize) -> String {
    match n {
        0 => "no networks found".into(),
        1 => "1 network".into(),
        _ => format!("{n} networks"),
    }
}

pub fn vpn_count(n: usize) -> String {
    match n {
        0 => "no IPsec VPNs".into(),
        1 => "1 IPsec VPN".into(),
        _ => format!("{n} IPsec VPNs"),
    }
}

pub const BLUETOOTH_POLICY: &str = "Bluetooth is disabled by policy";
pub const EAP_UNSUPPORTED: &str = "EAP username/password (unsupported)";

pub fn vpn_metadata(kind: &str, active: bool) -> String {
    let label = match kind {
        "psk" => "PSK",
        "certificate" => "cert",
        "eap" => EAP_UNSUPPORTED,
        other => other,
    };
    if active { format!("{label}  on") } else { label.into() }
}

pub fn escape_destination(page: &str, password_mode: &str) -> Option<&'static str> {
    match page {
        "pass" if password_mode == "vpn-psk" || password_mode == "vpn-eap" => Some("vpn"),
        "pass" => Some("wifi"),
        "vpncfg" => Some("vpn"),
        "wifi" | "vpn" => Some("home"),
        _ => None,
    }
}

pub fn config_visibility(kind: &str) -> (bool, bool, bool) {
    (kind == "psk", kind == "certificate", false)
}

#[derive(Debug, PartialEq, Eq)]
pub enum VpnAction {
    Password,
    Connect,
    UnsupportedEap,
    UnsupportedKind,
}

pub fn vpn_action(kind: &str) -> VpnAction {
    match kind {
        "psk" => VpnAction::Password,
        "certificate" => VpnAction::Connect,
        "eap" => VpnAction::UnsupportedEap,
        _ => VpnAction::UnsupportedKind,
    }
}
