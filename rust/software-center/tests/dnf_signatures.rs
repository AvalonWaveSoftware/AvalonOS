//! The D-Bus messages used by the client must encode the daemon's wire types.
use std::collections::HashMap;
use zbus::message::Message;
use zvariant::{OwnedObjectPath, OwnedValue};

// The header SIGNATURE field is written without the outer struct parens (wire form).
fn signature<B: serde::Serialize + zvariant::DynamicType>(method: &str, body: &B) -> String {
    Message::method_call("/org/rpm/dnf/v0", method).unwrap()
        .build(body).unwrap().header().signature().to_string_no_parens()
}

#[test]
fn every_dnf_and_systemd_method_body_signature() {
    let options: HashMap<String, OwnedValue> = HashMap::new();
    let path = OwnedObjectPath::try_from("/org/rpm/dnf/v0/s1").unwrap();
    let keys = vec!["openssl-libs.x86_64".to_string()];
    assert_eq!(signature("open_session", &(&options,)), "a{sv}");
    assert_eq!(signature("close_session", &(&path,)), "o");
    assert_eq!(signature("clean_with_options", &("expire-cache", &options)), "sa{sv}");
    assert_eq!(signature("read_all_repos", &()), "");
    assert_eq!(signature("list", &(&options,)), "a{sv}");
    assert_eq!(signature("upgrade", &(&keys, &options)), "asa{sv}");
    assert_eq!(signature("resolve", &(&options,)), "a{sv}");
    assert_eq!(signature("get_transaction_problems_string", &()), "");
    assert_eq!(signature("reset", &()), "");
    assert_eq!(signature("do_transaction", &(&options,)), "a{sv}");
    assert_eq!(signature("confirm_key", &("ABCD1234", false)), "sb");
    assert_eq!(signature("GetNameOwner", &("org.rpm.dnf.v0",)), "s");
    assert_eq!(signature("GetUnit", &("dnf5daemon-server.service",)), "s");
    assert_eq!(signature("Get", &("org.freedesktop.systemd1.Unit", "ActiveState")), "ss");
    assert_eq!(signature("StopUnit", &("dnf5daemon-server.service", "replace")), "ss");
}

#[cfg(feature = "test-hooks")]
#[test]
fn option_values_keep_the_reference_variant_types() {
    use software_center::dnf5daemon::{opts, OptionValue};
    let values = opts(vec![
        ("interactive".into(), OptionValue::Bool(true)),
        ("latest_limit".into(), OptionValue::Int(1)),
        ("scope".into(), OptionValue::String("upgrades".into())),
        ("package_attrs".into(), OptionValue::Strings(vec!["name".into(), "arch".into()])),
    ]).unwrap();
    assert_eq!(values["interactive"].value_signature().to_string(), "b");
    assert_eq!(values["latest-limit"].value_signature().to_string(), "i");
    assert_eq!(values["scope"].value_signature().to_string(), "s");
    assert_eq!(values["package_attrs"].value_signature().to_string(), "as");
}
