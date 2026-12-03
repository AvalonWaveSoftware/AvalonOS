use net_menu_core as core;
use serde_json::{Value, json};
use std::io::{self, Read};
use std::time::Duration;

struct FakeRunner { script: Vec<Value>, position: usize, log: Vec<Vec<String>>, fault: bool, expected: Option<(String, core::Secret)> }
impl core::Runner for FakeRunner {
    fn run(&mut self, argv: &[String], _timeout: Duration) -> io::Result<core::CommandResult> {
        let mut normalized = argv.to_vec();
        for i in 1..normalized.len() { if normalized[i-1] == "passwd-file" {
            use std::os::unix::fs::PermissionsExt;
            let path = std::path::Path::new(&normalized[i]);
            let runtime = core::runtime_dir().map_err(io::Error::other)?;
            let valid = path.parent() == Some(runtime.as_path()) && path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("avalonos-nm-")) && std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o777 == 0o600);
            if !valid { return Err(io::Error::other("invalid passwd file")); }
            if let Some((key, secret)) = &self.expected {
                let contents = core::Secret::from_bytes(std::fs::read(path)?);
                let value = contents.as_bytes().strip_prefix(key.as_bytes()).and_then(|v| v.strip_suffix(b"\n"));
                if value != Some(secret.as_bytes()) { return Err(io::Error::other("incorrect passwd file content")); }
            }
            normalized[i] = "<PASSWD_FILE>".into();
        } }
        self.log.push(normalized);
        let Some(entry) = self.script.get(self.position) else { self.fault = true; return Err(io::Error::other("unexpected command")); };
        self.position += 1;
        let prefix = entry.get("argv_prefix").and_then(Value::as_array).ok_or_else(|| io::Error::other("missing prefix"))?;
        if prefix.len() > argv.len() || !prefix.iter().zip(argv).all(|(a,b)| a.as_str() == Some(b)) { self.fault = true; return Err(io::Error::other("unexpected argv")); }
        if entry.get("error").and_then(Value::as_bool) == Some(true) { return Err(io::Error::other("scripted error")); }
        Ok(core::CommandResult { rc: entry.get("rc").and_then(Value::as_i64).unwrap_or(0) as i32, stdout: entry.get("stdout").and_then(Value::as_str).unwrap_or("").into(), stderr: entry.get("stderr").and_then(Value::as_str).unwrap_or("").into() })
    }
}


fn dispatch(request: &Value, runner: &mut FakeRunner) -> Result<Value, String> {
    let name = request.get("fn").and_then(Value::as_str).ok_or("missing fn")?;
    let args = request.get("args").and_then(Value::as_array).ok_or("missing args")?;
    let arg = |i: usize| args.get(i).and_then(Value::as_str).ok_or_else(|| format!("missing string argument {i}"));
    Ok(match name {
        "thread_completion_probe" => {
            let mode = arg(0)?.to_owned();
            let context = gtk4::glib::MainContext::default();
            let _guard = context.acquire().map_err(|e| e.to_string())?;
            let (send, receive) = std::sync::mpsc::channel();
            core::in_thread(
                move || -> Result<String, String> {
                    if mode == "success" { Ok("value".into()) } else { Err("synthetic failure".into()) }
                },
                move |value, error| { let _ = send.send((value, error)); },
            );
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let result = loop {
                if let Ok(value) = receive.try_recv() { break value; }
                if std::time::Instant::now() >= deadline { return Err("thread timeout".into()); }
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(1));
            };
            json!(result)
        },
        "spawn_session_probe" => {
            use nix::sys::signal::{kill, Signal};
            use nix::unistd::{getsid, Pid};
            let runtime = core::runtime_dir().map_err(str::to_owned)?;
            let path = runtime.join("session-probe.pid");
            let _ = std::fs::remove_file(&path);
            let text = path.to_str().ok_or("non-UTF-8 runtime")?;
            core::spawn(&["/bin/sh", "-c", "echo $$ > \"$1\"; exec sleep 5", "session-test", text]).map_err(|e| e.to_string())?;
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let pid = loop {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if let Ok(pid) = content.trim().parse::<i32>() { break Pid::from_raw(pid); }
                }
                if std::time::Instant::now() >= deadline { return Err("spawn timeout".into()); }
                std::thread::sleep(Duration::from_millis(10));
            };
            let session = getsid(Some(pid));
            let _ = kill(pid, Signal::SIGTERM);
            let _ = std::fs::remove_file(path);
            json!(session.ok() == Some(pid))
        },
        "system_runner_invalid_utf8" => {
            use core::Runner;
            let command = vec!["/bin/sh".to_owned(), "-c".to_owned(), "printf '\\377'".to_owned()];
            let result = core::SystemRunner.run(&command, Duration::from_secs(5));
            json!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData))
        },
        "nmcli_fields" => json!(core::nmcli_fields(arg(0)?)),
        "_valid_uuid" => json!(core::_valid_uuid(arg(0)?)),
        "iwd_ssid_config_stem" => json!(core::iwd_ssid_config_stem(arg(0)?)),
        "split_iwd_qualified_name" => json!(core::split_iwd_qualified_name(arg(0)?)),
        "_iwd_list_plain" => json!(core::_iwd_list_plain(arg(0)?)),
        "_iwd_list_has_header" => json!(core::_iwd_list_has_header(arg(0)?)),
        "_iwd_list_data_rows" => json!(core::_iwd_list_data_rows(arg(0)?)),
        "iwctl_list_status" => json!(core::iwctl_list_status(arg(0)?, arg(1)?)),
        "known_network_in_iwctl_list" => json!(core::known_network_in_iwctl_list(arg(0)?, arg(1)?)),
        "psk_acceptable" => json!(core::psk_acceptable(arg(0)?)),
        "_added_uuid" => json!(core::_added_uuid(arg(0)?)),
        "is_open" => json!(core::is_open(arg(0)?)),
        "needs_secrets" => json!(core::needs_secrets(arg(0)?)),
        "_vpn_data_ok" => json!(core::_vpn_data_ok(arg(0)?)),
        "_vpn_gateway_ok" => json!(core::_vpn_gateway_ok(arg(0)?)),
        "vpn_psk_strength_warning" => json!(core::vpn_psk_strength_warning(arg(0)?)),
        "_vpn_secret_ok" => json!(core::_vpn_secret_ok(arg(0)?)),
        "parse_vpn_data" => json!(core::parse_vpn_data(arg(0)?)),
        "vpn_auth_kind" => {
            let data = args.first().ok_or("missing data")?;
            let map = if data.is_null() { Default::default() } else { serde_json::from_value(data.clone()).map_err(|_| "invalid data")? };
            json!(core::vpn_auth_kind(&map))
        },
        "runtime_dir" => json!(core::runtime_dir().map_err(str::to_owned)?.to_string_lossy()),
        "_state_dir" => json!(core::_state_dir().map(|p| p.to_string_lossy().into_owned())),
        "_registry_path" => json!(core::_registry_path().map(|p| p.to_string_lossy().into_owned())),
        "_read_registry_lines" => json!(core::_read_registry_lines(std::path::Path::new(arg(0)?))),
        "_write_registry" => {
            let values = args.get(1).and_then(Value::as_array).ok_or("invalid UUID list")?;
            let uuids = values.iter().map(|v| v.as_str().map(str::to_owned).ok_or("invalid UUID")).collect::<Result<std::collections::BTreeSet<_>,_>>()?;
            core::_write_registry(std::path::Path::new(arg(0)?), &uuids).map_err(|e| e.to_string())?;
            Value::Null
        },
        "menu_profile_uuids" => json!(core::menu_profile_uuids()),
        "remember_menu_profile" => { core::remember_menu_profile(arg(0)?); Value::Null },
        "forget_menu_profile" => { core::forget_menu_profile(arg(0)?); Value::Null },
        "already_running" => json!(core::already_running().map_err(str::to_owned)?),
        "_clear_stale_nm_tempfiles" => { core::_clear_stale_nm_tempfiles().map_err(str::to_owned)?; Value::Null },
        "run" => {
            let argv = args.iter().map(|v| v.as_str().ok_or("invalid argument")).collect::<Result<Vec<_>,_>>()?;
            let kwargs = request.get("kwargs");
            match core::run(runner, &argv, kwargs.and_then(|kwargs| kwargs.get("capture")).and_then(Value::as_bool).unwrap_or(false), kwargs.and_then(|kwargs| kwargs.get("timeout")).and_then(Value::as_u64).unwrap_or(30)) { Ok(s) => json!(s), Err(n) => json!(n) }
        },
        "_nmcli_up_passwd_file" => {
            let lines = args.get(1).and_then(Value::as_array).ok_or("invalid secret lines")?;
            let secrets = lines.iter().map(|v| v.as_str().map(core::Secret::new).ok_or("invalid secret line")).collect::<Result<Vec<_>,_>>()?;
            let lines = secrets.iter().map(|v| ("", v)).collect::<Vec<_>>();
            json!(core::_nmcli_up_passwd_file(runner, arg(0)?, &lines).map_err(|e| e.to_string())?)
        },
        "wifi_on" => json!(core::wifi_on(runner)),
        "wifi_device" => json!(core::wifi_device(runner)),
        "ipv4" => json!(core::ipv4(runner)),
        "saved_wifi" => json!(core::saved_wifi(runner)),
        "wifi_profile_ssid" => json!(core::wifi_profile_ssid(runner, arg(0)?)),
        "wifi_uuids_for_ssid" => json!(core::wifi_uuids_for_ssid(runner, arg(0)?)),
        "iwd_service_is_active" => json!(core::iwd_service_is_active(runner)),
        "known_network_show_present" => json!(core::known_network_show_present(runner, arg(0)?)),
        "forget_iwd_known_network" => json!(core::forget_iwd_known_network(runner, arg(0)?)),
        "delete_connection" => { core::delete_connection(runner, arg(0)?); Value::Null },
        "delete_older_menu_profiles" => { core::delete_older_menu_profiles(runner, arg(0)?, arg(1)?); Value::Null },
        "list_aps" => json!(core::list_aps(runner)),
        "_nmcli_vpn_data_raw" => json!(core::_nmcli_vpn_data_raw(runner, arg(0)?)),
        "vpn_auth_kind_for_uuid" => json!(core::vpn_auth_kind_for_uuid(runner, arg(0)?)),
        "list_libreswan_profiles" => json!(core::list_libreswan_profiles(runner)),
        "active_vpn_uuids" => json!(core::active_vpn_uuids(runner)),
        "connect_wifi" => {
            let secret = args.get(1).and_then(Value::as_str).map(core::Secret::new);
            json!(core::connect_wifi(runner, arg(0)?, secret.as_ref()).map_err(|e| e.to_string())?)
        },
        "connect_libreswan" => {
            let kwargs = request.get("kwargs");
            let psk = kwargs.and_then(|kwargs| kwargs.get("psk")).and_then(Value::as_str).map(core::Secret::new);
            let password = kwargs.and_then(|kwargs| kwargs.get("password")).and_then(Value::as_str).map(core::Secret::new);
            json!(core::connect_libreswan(runner, arg(0)?, psk.as_ref(), password.as_ref()).map_err(|e| e.to_string())?)
        },
        "disconnect_libreswan" => json!(core::disconnect_libreswan(runner, arg(0)?).map_err(|e| e.to_string())?),
        "add_libreswan_connection" => {
            let kwargs = request.get("kwargs");
            json!(core::add_libreswan_connection(runner, arg(0)?, arg(1)?, arg(2)?, kwargs.and_then(|kwargs| kwargs.get("username")).and_then(Value::as_str).unwrap_or(""), kwargs.and_then(|kwargs| kwargs.get("cert")).and_then(Value::as_str).unwrap_or("")).map_err(|e| e.to_string())?)
        },
        "configure_and_connect_libreswan" => {
            let kwargs = request.get("kwargs");
            let psk = kwargs.and_then(|kwargs| kwargs.get("psk")).and_then(Value::as_str).map(core::Secret::new);
            let password = kwargs.and_then(|kwargs| kwargs.get("password")).and_then(Value::as_str).map(core::Secret::new);
            json!(core::configure_and_connect_libreswan(runner, arg(0)?, arg(1)?, arg(2)?, kwargs.and_then(|kwargs| kwargs.get("username")).and_then(Value::as_str).unwrap_or(""), kwargs.and_then(|kwargs| kwargs.get("cert")).and_then(Value::as_str).unwrap_or(""), psk.as_ref(), password.as_ref()).map_err(|e| e.to_string())?)
        },
        _ => return Err(format!("unsupported function: {name}")),
    })
}
fn scrub(value: &mut Value) {
    match value {
        Value::String(text) => {
            let mut bytes = std::mem::take(text).into_bytes();
            bytes.fill(0);
            std::hint::black_box(&mut bytes);
        },
        Value::Array(values) => values.iter_mut().for_each(scrub),
        Value::Object(values) => values.values_mut().for_each(scrub),
        _ => (),
    }
}
fn main() {
    let mut input = String::new();
    let parsed = io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())
        .and_then(|_| serde_json::from_str::<Value>(&input).map_err(|e| e.to_string()));
    let mut input_bytes = input.into_bytes();
    input_bytes.fill(0);
    std::hint::black_box(&mut input_bytes);
    match parsed {
        Ok(mut request) => {
            let function = request.get("fn").and_then(Value::as_str).unwrap_or("");
            let expected = match function {
                "connect_wifi" => request.get("args").and_then(Value::as_array).and_then(|a| a.get(1)).and_then(Value::as_str).map(|s| ("802-11-wireless-security.psk:".to_owned(), core::Secret::new(s))),
                "connect_libreswan" | "configure_and_connect_libreswan" => request.get("kwargs").and_then(|v| v.get("psk")).and_then(Value::as_str).map(|s| ("vpn.secrets.pskvalue:".to_owned(), core::Secret::new(s))),
                "_nmcli_up_passwd_file" => request.get("args").and_then(Value::as_array).and_then(|a| a.get(1)).and_then(Value::as_array).and_then(|v| v.first()).and_then(Value::as_str).map(|s| (String::new(), core::Secret::new(s))),
                _ => None,
            };
            let mut runner = FakeRunner { expected, script: request.get("fake_runner").and_then(Value::as_array).cloned().unwrap_or_default(), position: 0, log: Vec::new(), fault: false };
            let result = dispatch(&request, &mut runner);
            scrub(&mut request);
            for entry in &mut runner.script { scrub(entry); }
            match result {
                Ok(_) if runner.fault || runner.position != runner.script.len() => println!("{}", json!({"err": "fake runner script mismatch"})),
                Ok(value) => println!("{}", json!({"ok": value, "argv_log": runner.log})),
                Err(error) => println!("{}", json!({"err": error})),
            }
        },
        Err(error) => println!("{}", json!({"err": error})),
    }
}
