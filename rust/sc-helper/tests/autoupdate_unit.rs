#[test]
fn automatic_updates_allow_selinux_scriptlet_transitions() {
    let unit = include_str!("../data/systemd/avalonos-autoupdate.service");
    let mut nnp = Vec::new();
    let mut clock = Vec::new();
    let forbidden = [
        "SystemCallFilter", "SystemCallArchitectures", "RestrictAddressFamilies",
        "RestrictNamespaces", "PrivateDevices", "ProtectKernelTunables",
        "ProtectKernelLogs", "MemoryDenyWriteExecute", "RestrictRealtime",
        "LockPersonality", "DynamicUser", "ProtectHostname",
    ];
    for line in unit.lines().map(str::trim) {
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let (key, value) = (key.trim(), value.trim());
            assert!(!forbidden.contains(&key), "unexpected directive {key}");
            if key == "NoNewPrivileges" { nnp.push(value); }
            if key == "ProtectClock" { clock.push(value); }
        }
    }
    assert_eq!(nnp, ["no"]);
    assert_eq!(clock, ["no"]);
}
