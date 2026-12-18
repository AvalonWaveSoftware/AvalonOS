#![cfg(feature = "test-hooks")]
use software_center::{backend::BackendError, dnf5daemon::*};
use zvariant::Type;
#[test]
fn options_are_allowlisted_and_correctly_typed() {
    let o = opts(vec![("load_system_repo".into(), OptionValue::Bool(true)), ("latest_limit".into(), OptionValue::Int(1)), ("scope".into(), OptionValue::String("upgrades".into())), ("package_attrs".into(), OptionValue::Strings(vec!["name".into(), "arch".into()]))]).unwrap();
    assert_eq!(<&std::collections::HashMap<String, zvariant::OwnedValue> as Type>::SIGNATURE.to_string(), "a{sv}");
    assert_eq!(<Vec<String> as Type>::SIGNATURE.to_string(), "as");
    assert!(o.contains_key("latest-limit"));
    assert!(opts(vec![("config".into(), OptionValue::String("x".into()))]).is_err());
    assert!(ALLOWED_OPTION_KEYS.iter().all(|key| !key.contains("gpg")));
}
#[test]
fn rejects_bad_keys_and_maps_bus_errors() {
    for key in ["../x.rpm", "http://evil/x.rpm", "/tmp/x.rpm", "*", "-x.y", "noarchsep", "a?.b"] { assert!(validate_keys(&[key.into()]).is_err()); }
    assert_eq!(validate_keys(&["vim.noarch".into(), "openssl.x86_64".into()]).unwrap(), ["openssl.x86_64", "vim.noarch"]);
    assert!(matches!(map_error("AccessDenied: Not authorized"), BackendError::AuthorizationDenied(_)));
    assert!(matches!(map_error("ServiceUnknown"), BackendError::Unavailable(_)));
    assert!(!map_error("bad\x1bmessage").to_string().contains('\x1b'));
}
