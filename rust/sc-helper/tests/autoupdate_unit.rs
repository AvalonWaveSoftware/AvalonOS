use std::collections::HashMap;

const REQUIRED_SERVICE_DIRECTIVES: &[(&str, &str)] = &[
    ("NoNewPrivileges", "no"),
    ("ProtectClock", "no"),
    ("ProtectKernelModules", "no"),
    ("RestrictSUIDSGID", "no"),
    ("PrivateTmp", "yes"),
    ("ProtectHome", "yes"),
    (
        "RestrictAddressFamilies",
        "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    ),
    ("LockPersonality", "yes"),
    ("RestrictRealtime", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectHostname", "yes"),
    ("ProtectControlGroups", "yes"),
    ("SystemCallArchitectures", "native"),
    ("KeyringMode", "private"),
    (
        "CapabilityBoundingSet",
        "~CAP_SYS_TIME CAP_WAKE_ALARM CAP_SYS_BOOT",
    ),
];

const FORBIDDEN_DIRECTIVES: &[&str] = &[
    "MemoryDenyWriteExecute",
    "SystemCallFilter",
    "SystemCallLog",
    "DynamicUser",
    "PrivateUsers",
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "RestrictNamespaces",
    "PrivateDevices",
    "ProtectKernelTunables",
];

fn unfold_systemd_lines(unit: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;

    for raw in unit.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with('#') || trimmed_start.starts_with(';') {
            // Per systemd.syntax(5), comment lines are ignored even inside
            // backslash line continuations.
            continue;
        }
        if let Some(mut buf) = current.take() {
            if let Some(prefix) = line.strip_suffix('\\') {
                buf.push(' ');
                buf.push_str(prefix);
                current = Some(buf);
            } else {
                buf.push(' ');
                buf.push_str(line);
                out.push(buf);
            }
        } else {
            if trimmed_start.is_empty() {
                continue;
            }
            if let Some(prefix) = line.strip_suffix('\\') {
                current = Some(prefix.to_owned());
            } else {
                out.push(line.to_owned());
            }
        }
    }
    if let Some(buf) = current {
        out.push(buf);
    }
    out
}

fn normalize_ws(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_unit_entries(unit: &str) -> Result<Vec<(String, String, String)>, String> {
    let mut section: Option<String> = None;
    let mut entries = Vec::new();

    for line in unfold_systemd_lines(unit) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']') || trimmed.len() < 3 {
                return Err(format!("malformed section header: {trimmed}"));
            }
            let name = trimmed[1..trimmed.len() - 1].trim();
            if name.is_empty() || name.contains('[') || name.contains(']') {
                return Err(format!("malformed section header: {trimmed}"));
            }
            section = Some(name.to_owned());
            continue;
        }
        let Some(ref active) = section else {
            return Err(format!("directive outside any section: {trimmed}"));
        };
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!("malformed directive line: {trimmed}"));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(format!("empty directive key in [{active}]"));
        }
        entries.push((active.clone(), key.to_owned(), value.to_owned()));
    }
    Ok(entries)
}

fn check_unit(unit: &str) -> Result<(), String> {
    let entries = parse_unit_entries(unit)?;
    let mut seen_required: HashMap<&str, Vec<String>> = HashMap::new();
    let mut protect_system_count = 0usize;

    for (section, key, value) in &entries {
        if FORBIDDEN_DIRECTIVES.contains(&key.as_str()) {
            return Err(format!("forbidden directive {key} in [{section}]"));
        }
        if key == "ProtectSystem" {
            if section != "Service" {
                return Err(format!("ProtectSystem misplaced in [{section}]"));
            }
            if value != "no" {
                return Err(format!("forbidden ProtectSystem value: {value}"));
            }
            protect_system_count += 1;
            if protect_system_count > 1 {
                return Err("duplicate ProtectSystem directive in [Service]".into());
            }
        }
        if let Some((req_key, _)) = REQUIRED_SERVICE_DIRECTIVES
            .iter()
            .find(|(k, _)| *k == key.as_str())
        {
            if section != "Service" {
                return Err(format!(
                    "directive {req_key} must appear in [Service], found in [{section}]"
                ));
            }
            seen_required
                .entry(*req_key)
                .or_default()
                .push(normalize_ws(value));
        }
    }

    for (req_key, expected) in REQUIRED_SERVICE_DIRECTIVES {
        let Some(values) = seen_required.get(req_key) else {
            return Err(format!("missing required [Service] directive {req_key}"));
        };
        if values.len() != 1 {
            return Err(format!(
                "directive {req_key} must appear exactly once in [Service], found {}",
                values.len()
            ));
        }
        if values[0] != *expected {
            return Err(format!(
                "directive {req_key} expected {expected:?}, found {:?}",
                values[0]
            ));
        }
    }

    Ok(())
}

fn check_stock_dropin(dropin: &str) -> Result<(), String> {
    let entries = parse_unit_entries(dropin)?;
    let mut exec_starts = Vec::new();
    let mut timeouts = Vec::new();
    let mut private_tmp = Vec::new();
    let mut protect_home = Vec::new();

    for (section, key, value) in &entries {
        if section != "Service" {
            return Err(format!(
                "stock drop-in directive {key} misplaced in [{section}]"
            ));
        }
        if FORBIDDEN_DIRECTIVES.contains(&key.as_str()) {
            return Err(format!("forbidden directive {key} in stock drop-in"));
        }
        match key.as_str() {
            "ExecStart" => exec_starts.push(value.as_str()),
            "TimeoutStartSec" => timeouts.push(value.as_str()),
            "PrivateTmp" => private_tmp.push(value.as_str()),
            "ProtectHome" => protect_home.push(value.as_str()),
            "ProtectSystem" | "NoNewPrivileges" | "ProtectClock" | "ProtectKernelModules"
            | "RestrictSUIDSGID" => {
                if value != "no" {
                    return Err(format!(
                        "incompatible directive {key}={value} in stock drop-in"
                    ));
                }
            }
            _ => {
                return Err(format!("unexpected directive {key} in stock drop-in"));
            }
        }
    }

    if exec_starts != ["", "/usr/libexec/avalonos/autoupdate-run --stock-unit"] {
        return Err(format!("unexpected ExecStart entries: {exec_starts:?}"));
    }
    if timeouts != ["7800"] {
        return Err(format!("unexpected TimeoutStartSec entries: {timeouts:?}"));
    }
    if private_tmp != ["yes"] {
        return Err(format!("expected PrivateTmp=yes once, found {private_tmp:?}"));
    }
    if protect_home != ["yes"] {
        return Err(format!(
            "expected ProtectHome=yes once, found {protect_home:?}"
        ));
    }
    Ok(())
}

#[test]
fn automatic_updates_allow_selinux_scriptlet_transitions() {
    let unit = include_str!("../data/systemd/avalonos-autoupdate.service");
    if let Err(err) = check_unit(unit) {
        panic!("avalonos-autoupdate.service failed check: {err}");
    }
}

#[test]
fn stock_automatic_dropins_enable_private_tmp_and_protect_home() {
    let dropins = [
        (
            "dnf5-automatic.service.d/50-avalonos.conf",
            include_str!("../data/systemd/dnf5-automatic.service.d/50-avalonos.conf"),
        ),
        (
            "dnf-automatic.service.d/50-avalonos.conf",
            include_str!("../data/systemd/dnf-automatic.service.d/50-avalonos.conf"),
        ),
    ];
    for (name, content) in dropins {
        if let Err(err) = check_stock_dropin(content) {
            panic!("{name} failed check: {err}");
        }
    }
}

#[test]
fn unit_parser_rejects_bad_values_duplicates_sections_and_continuations() {
    let base = include_str!("../data/systemd/avalonos-autoupdate.service");
    assert!(check_unit(base).is_ok());

    // Flipping any required =no directive to =yes must fail (B16 / M-1).
    for key in [
        "NoNewPrivileges",
        "ProtectClock",
        "ProtectKernelModules",
        "RestrictSUIDSGID",
    ] {
        let bad = base.replace(&format!("{key}=no"), &format!("{key}=yes"));
        assert!(check_unit(&bad).is_err(), "expected failure for {key}=yes");
        let dup = format!("{base}\n{key}=yes\n");
        assert!(
            check_unit(&dup).is_err(),
            "expected failure for duplicate {key}=yes"
        );
        let dup_same = format!("{base}\n{key}=no\n");
        assert!(
            check_unit(&dup_same).is_err(),
            "expected failure for duplicate {key}=no"
        );
    }

    // ProtectSystem other than "no" must fail.
    for val in ["yes", "full", "strict"] {
        let bad = base.replace("ProtectSystem=no", &format!("ProtectSystem={val}"));
        assert!(
            check_unit(&bad).is_err(),
            "expected failure for ProtectSystem={val}"
        );
    }

    // Removing or altering any required hardening key must fail.
    for (key, expected) in REQUIRED_SERVICE_DIRECTIVES {
        let line = format!("{key}={expected}");
        let missing = base.replace(&line, "");
        assert!(
            check_unit(&missing).is_err(),
            "expected failure when {key} is missing"
        );
        let altered = base.replace(&line, &format!("{key}=bogus"));
        assert!(
            check_unit(&altered).is_err(),
            "expected failure when {key} has wrong value"
        );
        let duplicated = format!("{base}\n{line}\n");
        assert!(
            check_unit(&duplicated).is_err(),
            "expected failure when {key} is duplicated"
        );
    }

    // CapabilityBoundingSet dropping CAP_SYS_ADMIN must fail (B19 / L-3).
    let drop_admin = base.replace(
        "CapabilityBoundingSet=~CAP_SYS_TIME CAP_WAKE_ALARM CAP_SYS_BOOT",
        "CapabilityBoundingSet=~CAP_SYS_ADMIN",
    );
    assert!(check_unit(&drop_admin).is_err());

    // Section tracking: placing a required directive in [Unit] must fail (B17 / L-1).
    for key in ["NoNewPrivileges=no", "ProtectKernelModules=no", "LockPersonality=yes"] {
        let moved = format!(
            "[Unit]\n{key}\n{}",
            base.replace(&format!("{key}\n"), "")
                .replace(key, "")
                .trim_start_matches("[Unit]\n")
        );
        assert!(
            check_unit(&moved).is_err(),
            "expected failure when {key} is under [Unit]"
        );
    }

    // Directive before any section header must fail.
    assert!(check_unit(&format!("NoNewPrivileges=no\n{base}")).is_err());

    // Every forbidden directive must be rejected in [Service] and [Unit].
    for forbidden in FORBIDDEN_DIRECTIVES {
        let in_service = format!("{base}\n{forbidden}=yes\n");
        assert!(
            check_unit(&in_service).is_err(),
            "expected failure for {forbidden} in [Service]"
        );
        let in_unit = base.replace("[Unit]\n", &format!("[Unit]\n{forbidden}=yes\n"));
        assert!(
            check_unit(&in_unit).is_err(),
            "expected failure for {forbidden} in [Unit]"
        );
    }

    // Backslash line continuations per systemd.syntax(5) (B19 / L-3).
    let continued_ok = base.replace(
        "CapabilityBoundingSet=~CAP_SYS_TIME CAP_WAKE_ALARM CAP_SYS_BOOT",
        "CapabilityBoundingSet=~CAP_SYS_TIME \\\n# comment inside continuation\n  CAP_WAKE_ALARM CAP_SYS_BOOT",
    );
    assert!(
        check_unit(&continued_ok).is_ok(),
        "valid backslash continuation failed: {:?}",
        check_unit(&continued_ok)
    );
    let continued_bad = base.replace("ProtectSystem=no", "ProtectSystem=\\\nstrict");
    assert!(
        check_unit(&continued_bad).is_err(),
        "expected failure for continued ProtectSystem=strict"
    );
    let continued_forbidden = format!("{base}\nSystemCallFilter=\\\n@system-service\n");
    assert!(
        check_unit(&continued_forbidden).is_err(),
        "expected failure for continued SystemCallFilter"
    );
}

#[test]
fn stock_dropin_parser_rejects_missing_or_invalid_isolation() {
    let good = include_str!("../data/systemd/dnf5-automatic.service.d/50-avalonos.conf");
    assert!(check_stock_dropin(good).is_ok());

    for bad in [
        good.replace("PrivateTmp=yes\n", "").replace("PrivateTmp=yes", ""),
        good.replace("ProtectHome=yes\n", "").replace("ProtectHome=yes", ""),
        good.replace("PrivateTmp=yes", "PrivateTmp=no"),
        good.replace("ProtectHome=yes", "ProtectHome=no"),
        format!("{good}\nPrivateTmp=yes\n"),
        format!("[Unit]\nPrivateTmp=yes\n{}", good.replace("PrivateTmp=yes", "")),
        good.replace("ExecStart=\n", ""),
        good.replace("TimeoutStartSec=7800", "TimeoutStartSec=90"),
        format!("{good}\nMemoryDenyWriteExecute=yes\n"),
        format!("{good}\nNoNewPrivileges=yes\n"),
    ] {
        assert!(
            check_stock_dropin(&bad).is_err(),
            "expected stock drop-in rejection for:\n{bad}"
        );
    }
}
