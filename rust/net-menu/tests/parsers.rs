use net_menu_core::*;
use std::collections::BTreeMap;

#[test]
fn nmcli_escaping_and_ssid_names() {
    assert_eq!(nmcli_fields(r"one\:two:three\\four:"), vec!["one:two", "three\\four", ""]);
    assert_eq!(iwd_ssid_config_stem("hello world"), "hello world");
    assert_eq!(iwd_ssid_config_stem("a:b"), "=613a62");
    assert_eq!(split_iwd_qualified_name("a.b.psk"), Some(("a.b".into(), "psk".into())));
}
#[test]
fn wifi_and_vpn_validation() {
    assert!(psk_acceptable(&"a".repeat(8)));
    assert!(psk_acceptable(&"ab".repeat(32)));
    assert!(!psk_acceptable("short"));
    assert!(!psk_acceptable("1234567\n"));
    assert!(!_vpn_data_ok("x,y"));
    assert!(!_vpn_gateway_ok("gateway/example"));
    assert!(!_vpn_secret_ok("bad\0value"));
    assert_eq!(vpn_psk_strength_warning("short"), "pre-shared key is under 20 characters");
}
#[test]
fn vpn_classification() {
    let data = parse_vpn_data("right=host, leftcert=nick, note=a,b");
    assert_eq!(data["note"], "a,b");
    assert_eq!(vpn_auth_kind(&data), "certificate");
    assert_eq!(vpn_auth_kind(&BTreeMap::new()), "unknown");
    assert_eq!(vpn_auth_kind(&parse_vpn_data("XAUTHUSER=someone")), "eap");
}
#[test]
fn iwd_requires_complete_table() {
    assert_eq!(iwctl_list_status("garbage", "test.psk"), "unparseable");
    let table = "Known networks\n--------\nName  Security\n--------\n  test                              psk\n";
    assert_eq!(iwctl_list_status(table, "test.psk"), "present");
    assert_eq!(iwctl_list_status(table, "other.psk"), "absent");
    assert_eq!(iwctl_list_status(&format!("{table}Invalid utf-8 string!\n"), "other.psk"), "unparseable");
}

#[test]
fn original_psk_boundaries_and_invalid_bytes() {
    let public_value = format!("public-test-{}: with spaces!", "psk");
    for value in [public_value, "ab".repeat(32), "12345678".into()] {
        assert!(psk_acceptable(&value));
    }
    for value in ["1234567".into(), "x".repeat(64), "a".repeat(65), "pass\nword!!".into(), "pass\rword!!".into(), "password\0xx".into()] {
        assert!(!psk_acceptable(&value));
    }
}

#[test]
fn original_iwd_name_table_cases() {
    fn table(rows: &[(&str, &str)], invalid: bool) -> String {
        let mut value = String::from("Known Networks\n--------------------------------\nName                              Security     Hidden     Last connected\n--------------------------------\n");
        for (name, kind) in rows {
            value.push_str(&format!("  {name:<32}  {kind:<11}  {:<9}  {:<19}\n", "no", "never"));
        }
        if invalid { value.push_str("Invalid utf-8 string!\n"); }
        value
    }
    let data = table(&[("HomeNet", "psk"), ("\\ColonSSID", "open")], false);
    for name in ["HomeNet.psk", "\\ColonSSID.open"] { assert!(known_network_in_iwctl_list(&data, name)); }
    for name in ["HomeNet.open", "Home.psk", "HomeNetX.psk", "missing.psk"] { assert!(!known_network_in_iwctl_list(&data, name)); }
    let ansi = "\x1b[1mHomeNet\x1b[0m                           psk        no        yesterday\n";
    assert_eq!(iwctl_list_status(ansi, "HomeNet.psk"), "unparseable");
    let heading = table(&[("  leading", "psk"), ("two  spaces", "psk"), ("Known Networks", "psk"), ("Name  Security", "psk")], false);
    for name in ["  leading.psk", "two  spaces.psk", "Known Networks.psk", "Name  Security.psk"] { assert!(known_network_in_iwctl_list(&heading, name)); }
    assert!(!known_network_in_iwctl_list(&heading, "leading.psk"));
    let trailing = table(&[("trail  ", "psk")], false);
    assert!(!known_network_in_iwctl_list(&trailing, "trail  .psk"));
    assert!(known_network_in_iwctl_list(&trailing, "trail.psk"));
    assert_eq!(iwctl_list_status(&table(&[], false), "HomeNet.psk"), "absent");
    assert_eq!(iwctl_list_status(&table(&[], true), "bad.psk"), "unparseable");
    assert!(known_network_in_iwctl_list(&table(&[("HomeNet", "psk")], true), "HomeNet.psk"));
}

#[test]
fn original_vpn_classification_and_data_rules() {
    for (key, expected) in [("leftcert", "certificate"), ("LEFTCERT", "certificate"), ("leftusername", "eap"), ("LEFTUSERNAME", "eap"), ("leftxauthusername", "eap"), ("leftxauthuser", "eap"), ("xauthpassword-flags", "eap"), ("RightUserName", "eap")] {
        assert_eq!(vpn_auth_kind(&[(key.into(), "value".into())].into_iter().collect()), expected);
    }
    let data = parse_vpn_data("right=203.0.113.10, leftid=CN=foo, bar, authby=secret");
    assert_eq!(data.get("right").unwrap(), "203.0.113.10");
    assert_eq!(data.get("leftid").unwrap(), "CN=foo, bar");
    assert_eq!(data.get("authby").unwrap(), "secret");
    assert_eq!(vpn_auth_kind(&data), "psk");
    assert!(_vpn_data_ok("ok-name"));
    for invalid in ["bad,name", "a=b", "a\\b", "a\"b", "a\tb"] { assert!(!_vpn_data_ok(invalid)); }
    assert!(!_vpn_gateway_ok("bad host"));
    for valid in ["203.0.113.10", "vpn.example.com"] { assert!(_vpn_gateway_ok(valid)); }
    assert_eq!(vpn_psk_strength_warning("shortpsk"), "pre-shared key is under 20 characters");
    assert_eq!(vpn_psk_strength_warning(&"x".repeat(20)), "");
    for (ssid, expected) in [("AvalonQA-WPA2", "AvalonQA-WPA2"), ("nice_ssid", "nice_ssid"), ("Cafe Name", "Cafe Name"), ("a/b", "=612f62"), ("ssid.with.dots", "=737369642e776974682e646f7473")] { assert_eq!(iwd_ssid_config_stem(ssid), expected); }
}

#[test]
fn unicode_alphanumeric_matches_python_categories() {
    for value in ["²", "Ⅷ", "四", "é", "١", "𝟡"] {
        assert_eq!(iwd_ssid_config_stem(value), value);
        assert!(_vpn_gateway_ok(value));
    }
    for value in ["\u{0345}", "\u{05b0}", "Cafe\u{0301}"] {
        assert!(iwd_ssid_config_stem(value).starts_with('='));
        assert!(!_vpn_gateway_ok(value));
    }
}
