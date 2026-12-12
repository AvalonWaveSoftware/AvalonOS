use monitor_layout::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
fn outputs() -> Vec<Output> { parse_outputs(&json!({"DP-1":{"name":"DP-1","make":"Acme","model":"Panel","serial":"42","modes":[{"width":1920,"height":1080,"refresh_rate":59940,"is_preferred":true}],"current_mode":0,"logical":{"x":-1920,"y":0,"width":1920,"height":1080,"scale":1.25,"transform":"Flipped90"}},"HDMI-A-1":{"modes":[],"logical":null}})).unwrap() }
#[test] fn json_fields_and_disabled() { let o=outputs(); assert_eq!(o[0].transform.as_deref(),Some("flipped-90")); assert!(!o[1].enabled); assert_eq!(format_mode(o[0].current_mode.as_ref().unwrap(),true),"1920x1080@59.940Hz"); assert!(parse_outputs(&json!("bad")).is_err()); }
#[test] fn argv_and_safety() { assert_eq!(&apply_argv("DP-1","position",&["-1".into(),"0".into()]).unwrap()[4..], &["position","set","-1","0"]); assert!(apply_argv("-x","on",&[]).is_err()); assert!(!can_turn_off("DP-1",&outputs())); }
#[test] fn config_merge_and_permissions() { let d=tempfile::tempdir().unwrap(); let path=d.path().join("config"); std::fs::write(&path,"# keep\nprofile other {\n}\n").unwrap(); write_kanshi_profile("test",&outputs(),Some(&path)).unwrap(); let s=std::fs::read_to_string(&path).unwrap(); assert!(s.contains("# keep")); assert!(s.contains("position -1920,0")); assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777,0o600); assert!(validate_kanshi_config("profile x {\n").is_err()); }
struct Fake(i32, &'static str, &'static str);
impl Runner for Fake { fn run(&self,_:&[String],_:u64)->Result<(i32,String,String),LayoutError>{Ok((self.0,self.1.into(),self.2.into()))} }
#[test] fn runner_failures() { assert_eq!(query_outputs_with(&Fake(127,"","/usr/bin/niri not found")).unwrap_err().0,"/usr/bin/niri not found"); assert_eq!(reload_kanshi_with(Some(std::path::Path::new("/nonexistent")),&Fake(127,"","/usr/bin/kanshictl not found")).unwrap_err().0,"/usr/bin/kanshictl not found"); }

fn sample() -> Vec<Output> { let v:serde_json::Value=serde_json::from_str(include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/sample.json")).unwrap(); parse_outputs(&v).unwrap() }
fn disabled() -> Output { let v:serde_json::Value=serde_json::from_str(include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/disabled.json")).unwrap(); parse_outputs(&json!({"DP-1":v})).unwrap().remove(0) }
#[test] fn parse_reference_cases() { let o=sample(); assert_eq!(o.iter().map(|x|x.name.as_str()).collect::<Vec<_>>(),vec!["HDMI-A-1","eDP-1"]); assert_eq!((o[1].enabled,o[1].x,o[1].scale,o[1].transform.as_deref()),(true,Some(0),Some(1.25),Some("flipped-90"))); assert_eq!(o[1].current_mode.as_ref().unwrap().0["width"].as_i64().unwrap(),1920); assert_eq!(o[0].serial.as_deref(),Some("ABC123")); assert_eq!(o[0].scale,Some(2.0)); let d=disabled(); assert!(!d.enabled); assert!(d.current_mode.is_none() && d.x.is_none()); for input in [json!("[]"),json!("{"),json!({"eDP-1":"nope"}),json!({"eDP-1":[]}),json!({"eDP-1":{"logical":"nope"}}),json!({"eDP-1":{"logical":{"x":0,"y":0,"width":1,"height":1}}})] { assert!(parse_outputs(&input).is_err()); } assert!(parse_outputs(&json!(format!("{{{}","x".repeat(1_000_001)))).is_err()); assert!(parse_outputs_text(&format!("Output {}","x".repeat(1_000_001))).is_err()); }
#[test] fn all_argv_cases() { let cases:Vec<(&str,Vec<&str>,Vec<&str>)>=vec![("off",vec![],vec!["off"]),("on",vec![],vec!["on"]),("mode",vec!["auto"],vec!["mode","auto"]),("mode",vec!["1920x1080@59.994"],vec!["mode","1920x1080@59.994"]),("scale",vec!["1.5"],vec!["scale","1.5"]),("scale",vec!["auto"],vec!["scale","auto"]),("transform",vec!["90"],vec!["transform","90"]),("position",vec!["1920","0"],vec!["position","set","1920","0"]),("position",vec!["auto"],vec!["position","auto"]),("position",vec!["-1920","-100"],vec!["position","set","-1920","-100"])]; for (action,args,want) in cases { let args:Vec<_>=args.iter().map(|s|s.to_string()).collect(); assert_eq!(&apply_argv("eDP-1",action,&args).unwrap()[4..],want); } for (action,args) in [("mode",vec![]),("off",vec!["extra"]),("transform",vec!["sideways"]),("position",vec!["left"]),("position",vec!["1.5","0"]),("zoom",vec!["2"])] {assert!(apply_argv("eDP-1",action,&args.iter().map(|s|s.to_string()).collect::<Vec<_>>()).is_err());} }
#[test] fn transforms_and_text() { let pairs=[("Normal","normal"),("90","90"),("180","180"),("270","270"),("Flipped","flipped"),("Flipped90","flipped-90"),("Flipped180","flipped-180"),("Flipped270","flipped-270"),("90° counter-clockwise","90"),("180°","180"),("270° counter-clockwise","270"),("flipped horizontally","flipped"),("90° counter-clockwise, flipped horizontally","flipped-90"),("flipped vertically","flipped-180"),("270° counter-clockwise, flipped horizontally","flipped-270")]; for (raw,want) in pairs {assert_eq!(kanshi_transform(raw).unwrap(),want); assert_eq!(kanshi_transform(want).unwrap(),want);} assert!(kanshi_transform("sideways").is_err()); let old=parse_outputs_text(include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-old.txt")).unwrap(); assert_eq!((&*old[0].name,&*old[0].make,&*old[0].model,old[0].serial.as_deref(),old[0].transform.as_deref()),("DP-1","Dell Inc.","DELL U2720Q",Some("ABC123"),Some("flipped-90"))); let d=parse_outputs_text(include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-disabled.txt")).unwrap(); assert_eq!(d[0].name,"DP-2"); assert!(!d[0].enabled && d[0].transform.is_none()); }
#[test] fn profile_body_reference_cases() { let mut o=sample(); assert_eq!(default_profile_name(&o),"avalonos-HDMI-A-1-eDP-1"); assert_eq!(output_criteria(&o[0]),"Dell Inc. DELL U2720Q ABC123"); assert_eq!(output_criteria(&o[1]),"AU Optronics 0x5A2D Unknown"); assert_eq!(output_criteria(&disabled()),"DP-1"); o.push(disabled()); let body=kanshi_profile_body("docked",&o).unwrap(); for expected in ["profile docked {", "output \"Dell Inc. DELL U2720Q ABC123\" {", "mode 3840x2160@60.000Hz", "position 1920,0", "scale 2", "transform normal", "output \"AU Optronics 0x5A2D Unknown\" {", "mode 1920x1080@60.000Hz", "position 0,0", "scale 1.25", "transform flipped-90", "output DP-1 disable"] {assert!(body.contains(expected),"{expected}");} for bad in ["has space","../etc",""] {assert!(kanshi_profile_body(bad,&o).is_err());} assert!(kanshi_profile_body("empty",&[]).is_err()); for needle in ["psk","password","secret","BEGIN ","KEY"] {assert!(!body.contains(needle));} o[0].x=Some(-1920); o[0].y=Some(-100); assert!(kanshi_profile_body("docked",&o).unwrap().contains("position -1920,-100")); }
#[test] fn merge_reference_cases() { let first="profile docked {\n\toutput first enable\n}\n"; let middle="# between\nprofile laptop {\n\toutput eDP-1 enable\n}\n"; let last="profile docked {\n\toutput second {\n\t\tenable\n\t}\n}\n"; let tail="# after\n"; let body="profile docked {\n\toutput replacement enable\n}\n"; assert_eq!(merge_kanshi_config(&format!("{first}{middle}{last}{tail}"),"docked",body).unwrap(),format!("{first}{middle}{body}{tail}")); for criterion in ["Make } Model","Make { Model",r#"Make \" } Model"#] {let old=format!("profile docked {{\n output \"{criterion}\" enable # comment with }}\n}}\n"); let later="profile laptop {\n output eDP-1 enable\n}\n"; let replacement="profile docked {\n output new enable\n}\n"; assert_eq!(merge_kanshi_config(&format!("{old}{later}"),"docked",replacement).unwrap(),format!("{replacement}{later}")); let dup="profile docked {\n output last enable\n}\n"; assert_eq!(merge_kanshi_config(&format!("{old}{later}{dup}"),"docked",replacement).unwrap(),format!("{old}{later}{replacement}"));} assert!(merge_kanshi_config("profile docked {\n\toutput eDP-1 enable\n","docked",body).is_err()); }
struct Recording { calls: std::sync::Mutex<Vec<(Vec<String>,u64)>>, rc:i32, stdout:String, stderr:String }
impl Recording { fn new(rc:i32,stdout:&str,stderr:&str)->Self {Self{calls:std::sync::Mutex::new(vec![]),rc,stdout:stdout.into(),stderr:stderr.into()}} }
impl Runner for Recording { fn run(&self,args:&[String],timeout:u64)->Result<(i32,String,String),LayoutError> { self.calls.lock().unwrap().push((args.to_vec(),timeout)); Ok((self.rc,self.stdout.clone(),self.stderr.clone())) } }
#[test] fn query_apply_and_save_runner_cases() { let json=include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/sample.json"); let r=Recording::new(0,json,""); assert_eq!(query_outputs_with(&r).unwrap().len(),2); assert_eq!(&r.calls.lock().unwrap()[0].0[1..], &["msg","--json","outputs"]); assert_eq!(r.calls.lock().unwrap()[0].1,10); let r=Recording::new(0,"",""); let o=sample(); assert!(apply_output_with("eDP-1","off",&[],Some(&o[1..]),&r).unwrap_err().0.contains("last enabled")); assert!(r.calls.lock().unwrap().is_empty()); apply_output_with("eDP-1","off",&[],Some(&o),&r).unwrap(); assert_eq!(&r.calls.lock().unwrap()[0].0[1..], &["msg","output","eDP-1","off"]); assert_eq!(r.calls.lock().unwrap()[0].1,15); assert_eq!(apply_output_with("eDP-1","on",&[],Some(&o),&Fake(1,"","Compositor is not running\n")).unwrap_err().0,"Compositor is not running"); assert!(query_outputs_with(&Fake(0," \n","")).unwrap_err().0.contains("returned no data")); let only=json!({"eDP-1":serde_json::from_str::<serde_json::Value>(json).unwrap()["eDP-1"].clone()}).to_string(); let r=Recording::new(0,&only,""); assert!(apply_output_with("eDP-1","off",&[],None,&r).unwrap_err().0.contains("last enabled")); assert_eq!(r.calls.lock().unwrap().len(),1); let d=tempfile::tempdir().unwrap(); let path=d.path().join("config"); let r=Recording::new(0,"",""); save_current_profile_with("docked",Some(&o),Some(&path),true,&r).unwrap(); assert_eq!(&r.calls.lock().unwrap()[0].0[1..], &["reload"]); assert!(path.is_file()); let r=Recording::new(1,"","not running"); assert!(save_current_profile_with("docked",Some(&o),Some(&path),true,&r).unwrap_err().0.contains("kanshi reload failed")); assert!(std::fs::read_to_string(&path).unwrap().contains("profile docked {")); let r=Recording::new(0,"{}",""); assert!(save_current_profile_with("empty",None,Some(&d.path().join("empty")),false,&r).unwrap_err().0.contains("no outputs to save")); assert_eq!(r.calls.lock().unwrap().len(),1); }
#[test] fn reload_empty_and_error_cases() { let d=tempfile::tempdir().unwrap(); let p=d.path().join("config"); let msg="Profile does not match the current output configuration\n"; std::fs::write(&p,"# comment-only starter\n# no profiles yet\n").unwrap(); reload_kanshi_with(Some(&p),&Fake(1,"",msg)).unwrap(); std::fs::write(&p,"profile docked {\n output eDP-1 enable\n}\n").unwrap(); assert!(reload_kanshi_with(Some(&p),&Fake(1,"",msg)).unwrap_err().0.contains("Profile does not match")); std::fs::write(&p,"# comment-only starter\n").unwrap(); assert!(reload_kanshi_with(Some(&p),&Fake(1,"","not running")).unwrap_err().0.contains("not running")); }
#[test] fn symlink_lock_and_replace() { use std::os::unix::fs::symlink; use std::sync::mpsc; let d=tempfile::tempdir().unwrap(); let path=d.path().join("config"); let target=d.path().join("real-config"); std::fs::write(&target,"# existing\n").unwrap(); symlink(&target,&path).unwrap(); let o=sample(); write_kanshi_profile("docked",&o,Some(&path)).unwrap(); assert!(path.is_symlink()); assert!(std::fs::read_to_string(&target).unwrap().contains("profile docked {")); std::fs::remove_file(&target).unwrap(); assert!(write_kanshi_profile("docked",&o,Some(&path)).is_err()); assert!(path.is_symlink()); std::fs::remove_file(&path).unwrap(); let lock=std::fs::OpenOptions::new().create(true).append(true).open(d.path().join("config.lock")).unwrap(); let lock=nix::fcntl::Flock::lock(lock,nix::fcntl::FlockArg::LockExclusive).unwrap(); let (tx,rx)=mpsc::channel(); let p=path.clone(); let t=std::thread::spawn(move || {let result=write_kanshi_profile("second",&o,Some(&p));tx.send(result).unwrap();}); assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err()); std::fs::write(&path,"profile first {\n output eDP-1 enable\n}\n").unwrap(); drop(lock); rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap().unwrap(); t.join().unwrap(); let text=std::fs::read_to_string(path).unwrap(); assert!(text.contains("profile first {") && text.contains("profile second {")); }
#[test] fn edid_controls_and_validation() { for c in ['\n','\t','\r','\u{85}','\0'] { let mut o=sample(); o[0].model=format!("Panel{c}injected"); assert_eq!(output_criteria(&o[0]),"HDMI-A-1"); let body=kanshi_profile_body("docked",&o).unwrap(); assert!(!body.contains("injected")); assert!(body.contains("output HDMI-A-1")); let d=tempfile::tempdir().unwrap(); let p=d.path().join("config"); std::fs::write(&p,"# previous\n").unwrap(); write_kanshi_profile("docked",&o,Some(&p)).unwrap(); let text=std::fs::read_to_string(p).unwrap(); assert!(text.contains("# previous") && !text.contains("injected")); } assert!(validate_kanshi_config("profile x {\n output \"foo\n").unwrap_err().0.contains("unterminated")); }
#[test] fn binary_override_gate() { use std::process::{Command,Stdio}; use std::io::Write; let run=|test:Option<&str>| { let mut cmd=Command::new(env!("CARGO_BIN_EXE_monitor-layout-parity")); cmd.env_remove("AVALONOS_TEST").env("AVALONOS_NIRI","/tmp/fake-niri").stdin(Stdio::piped()).stdout(Stdio::piped()); if let Some(v)=test {cmd.env("AVALONOS_TEST",v);} let mut child=cmd.spawn().unwrap(); child.stdin.take().unwrap().write_all(br#"{"fn":"apply_argv","args":["eDP-1","on"]}"#).unwrap(); let out=child.wait_with_output().unwrap(); serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["ok"][0].as_str().unwrap().to_string() }; assert_eq!(run(Some("1")),"/tmp/fake-niri"); assert_eq!(run(None),"/usr/bin/niri"); }
#[test] fn all_niri_text_samples() { let samples=[include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-00.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-01.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-02.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-03.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-04.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-05.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-06.txt"),include_str!("../../../testing/offline/fixtures/rust-parity/monitor-layout/niri-text-07.txt")]; for (s,want) in samples.iter().zip(TRANSFORMS) {let out=parse_outputs_text(s).unwrap(); assert_eq!(out[0].name,"HDMI-A-1"); assert!(out[0].enabled); assert_eq!(out[0].transform.as_deref(),Some(want)); assert_eq!(out[0].current_mode.as_ref().unwrap().0["width"].as_i64().unwrap(),1920); assert!(kanshi_profile_body("docked",&out).unwrap().contains(&format!("transform {want}")));} }
#[test] fn write_replace_and_mode() { let d=tempfile::tempdir().unwrap(); let p=d.path().join("kanshi/config"); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(&p,"# comment-only starter\n# no profiles yet\n").unwrap(); std::fs::set_permissions(&p,std::fs::Permissions::from_mode(0o644)).unwrap(); let mut o=sample(); write_kanshi_profile("docked",&o,Some(&p)).unwrap(); assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,0o600); let text=std::fs::read_to_string(&p).unwrap(); assert!(text.starts_with("# comment-only starter") && text.contains("profile docked {")); std::fs::write(&p,format!("{text}\nprofile laptop {{\n\toutput eDP-1 enable\n}}\n")).unwrap(); o[0].x=Some(0); write_kanshi_profile("docked",&o,Some(&p)).unwrap(); let text=std::fs::read_to_string(&p).unwrap(); assert!(text.contains("profile laptop {") && text.contains("# comment-only starter")); assert_eq!(text.matches("profile docked {").count(),1); assert!(text.contains("position 0,0") && !text.contains("position 1920,0")); assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,0o600); }
#[test] fn json_transforms_reference() { for (raw,want) in [("Normal","normal"),("90","90"),("180","180"),("270","270"),("Flipped","flipped"),("Flipped90","flipped-90"),("Flipped180","flipped-180"),("Flipped270","flipped-270")] { let blob=json!({"DP-1":{"name":"DP-1","modes":[{"width":1920,"height":1080,"refresh_rate":60000,"is_preferred":true}],"current_mode":0,"logical":{"x":0,"y":0,"width":1920,"height":1080,"scale":1,"transform":raw}}}); let o=parse_outputs(&blob).unwrap(); assert_eq!(o[0].transform.as_deref(),Some(want)); assert!(kanshi_profile_body("docked",&o).unwrap().contains(&format!("transform {want}"))); assert_eq!(&apply_argv("DP-1","transform",&[raw.into()]).unwrap()[4..],&["transform",want]); } }
#[test] fn system_runner_missing_timeout_and_capture_bound() { let runner=SystemRunner; let (rc,_,err)=runner.run(&["/definitely-not-a-real-avalonos-command".into()],1).unwrap(); assert_eq!(rc,127); assert!(err.ends_with("not found")); let (rc,_,err)=runner.run(&["/usr/bin/sleep".into(),"2".into()],0).unwrap(); assert_eq!((rc,err.as_str()),(124,"timed out")); let (rc,out,_)=runner.run(&["/usr/bin/head".into(),"-c".into(),"1100000".into(),"/dev/zero".into()],10).unwrap(); assert_eq!(rc,0); assert_eq!(out.len(),1_000_001); }
#[test] fn byte_inputs_and_mode_roundtrip() { assert!(parse_outputs_bytes(b"\xff").unwrap_err().0.contains("malformed niri outputs")); assert!(parse_outputs_bytes(&vec![b'x';1_000_001]).unwrap_err().0.contains("too large")); let input=json!({"x":{"modes":["unused",{"width":5}],"current_mode":true}}); let out=parse_outputs(&input).unwrap(); assert_eq!(serde_json::to_value(&out[0].modes).unwrap(),json!(["unused",{"width":5}])); assert_eq!(out[0].current_mode_index,Some(json!(true))); }
#[test] fn python_unicode_and_integer_conversions() {
    assert_eq!(kanshi_transform("\u{1c}ﬂipped\u{1f}").unwrap(), "flipped");
    assert_eq!(kanshi_transform("90° counter-clockwiſe").unwrap(), "90");
    let huge = "9".repeat(100);
    assert!(apply_argv("eDP-1", "position", &[huge, "٤٢".into()]).is_ok());
    assert!(apply_argv("eDP-1", "position", &["1__2".into(), "0".into()]).is_err());
    let blob = json!({"DP-1":{"logical":{"x":"١٢٣","y":"1_000","width":1920,"height":1080,"scale":1}}});
    let out = parse_outputs(&blob).unwrap();
    assert_eq!((out[0].x, out[0].y), (Some(123), Some(1000)));
}
#[test] fn config_environment_and_binary_overrides() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let run = |function: &str, test: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_monitor-layout-parity"))
            .env("AVALONOS_TEST", test)
            .env("AVALONOS_KANSHI_CONFIG", "/tmp/fake-kanshi")
            .env("AVALONOS_KANSHICTL", "/tmp/fake-kanshictl")
            .env("XDG_CONFIG_HOME", "/tmp/fake-config-home")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn().unwrap();
        write!(child.stdin.take().unwrap(), "{{\"fn\":\"{function}\",\"args\":[]}}").unwrap();
        let output = child.wait_with_output().unwrap();
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["ok"].as_str().unwrap().to_string()
    };
    assert_eq!(run("kanshi_config_path", "1"), "/tmp/fake-kanshi");
    assert_eq!(run("kanshi_config_path", "0"), "/tmp/fake-config-home/kanshi/config");
    assert_eq!(run("kanshictl_bin", "1"), "/tmp/fake-kanshictl");
    assert_eq!(run("kanshictl_bin", "0"), "/usr/bin/kanshictl");
}
#[test] fn system_runner_rejects_non_utf8_output() {
    let result = SystemRunner.run(&["/usr/bin/printf".into(), "\\377".into()], 5);
    assert!(result.is_err());
}
#[test] fn checked_mode_conversion_errors() {
    assert_eq!(try_format_mode(&Mode(json!({"width":1920})), false).unwrap_err().0, "'height'");
    assert_eq!(try_format_mode(&Mode(json!({"width":"bad", "height":1080, "refresh_rate":60000})), false).unwrap_err().0, "invalid literal for int() with base 10: 'bad'");
    assert!(try_format_mode(&Mode(json!({"width":null, "height":1080, "refresh_rate":60000})), false).is_err());
}
#[test] fn non_string_edid_values_follow_python_stringification() {
    let out = parse_outputs(&json!({"DP-1":{"make":["Maker",42],"model":true,"serial":{"id":1}}})).unwrap();
    assert_eq!(out[0].make, "['Maker', 42]");
    assert_eq!(out[0].model, "True");
    assert_eq!(out[0].serial.as_deref(), Some("{'id': 1}"));
}
#[test] fn python_unicode_float_conversion() {
    let blob = json!({"DP-1":{"logical":{"x":0,"y":0,"width":10,"height":10,"scale":"١.٢٥"}}});
    assert_eq!(parse_outputs(&blob).unwrap()[0].scale, Some(1.25));
}
#[test]
fn save_empty_explicit_and_queried_outputs() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config");
    let runner = Recording::new(0, "{}", "");
    let err = save_current_profile_with("empty", Some(&[]), Some(&path), false, &runner).unwrap_err();
    assert!(err.0.contains("no outputs to save"));
    assert!(!path.exists());
    assert!(runner.calls.lock().unwrap().is_empty());
    let err = save_current_profile_with("empty", None, Some(&path), false, &runner).unwrap_err();
    assert!(err.0.contains("no outputs to save"));
    assert!(!path.exists());
    assert_eq!(runner.calls.lock().unwrap().len(), 1);
}

#[test]
fn scale_rounding_boundaries() {
    let cases = [
        (9.9995, "9.999"),
        (9.9994, "9.999"),
        (0.000099995, "9.999e-05"),
        (9999.5, "1e+04"),
        (999.95, "1000"),
        (1.2345, "1.234"),
        (-0.0, "-0"),
        (10000.0, "1e+04"),
    ];
    for (scale, expected) in cases {
        let mut outputs = sample();
        outputs[0].scale = Some(scale);
        let body = kanshi_profile_body("test", &outputs).unwrap();
        assert!(body.lines().any(|line| line == format!("\t\tscale {expected}")));
    }
}

#[test]
fn additional_original_layout_assertions() {
    let m = Mode(json!({"width": 1920, "height": 1080, "refresh_rate": 59994}));
    assert_eq!(format_mode(&m, false), "1920x1080@59.994");
    assert_eq!(format_mode(&m, true), "1920x1080@59.994Hz");
    let m = Mode(json!({"width": 3840, "height": 2160, "refresh_rate": 60000}));
    assert_eq!(format_mode(&m, false), "3840x2160@60.000");

    let mut outputs = sample();
    outputs[0].model = "Panel\ninjected profile/exec".into();
    outputs[0].serial = Some("AB\tC\rD".into());
    let body = kanshi_profile_body("docked", &outputs).unwrap();
    assert!(!body.contains("injected"));
    assert!(!body.contains("profile/exec"));
    assert!(!output_criteria(&outputs[0]).contains('\n'));
    assert!(!body.replace("@60.000Hz", "").contains("@60.000\n"));

    let mut out = Output::default();
    out.name = " / ".into();
    assert_eq!(default_profile_name(&[out.clone()]), "avalonos-output");
    out.name = "a".repeat(100);
    assert_eq!(default_profile_name(&[out]).len(), 80);
}

#[test]
fn unicode_nonprintable_transform_errors_match_python_repr() {
    for (input, expected) in [
        ("x\u{200b}y", "unsupported output transform 'x\\u200by'"),
        ("x\u{00a0}y", "unsupported output transform 'x\\xa0y'"),
        ("x\u{e000}y", "unsupported output transform 'x\\ue000y'"),
        ("x\u{e0001}y", "unsupported output transform 'x\\U000e0001y'"),
    ] {
        assert_eq!(kanshi_transform(input).unwrap_err().0, expected);
    }
}

#[test]
fn write_refuses_a_symlink_created_while_waiting_for_lock() {
    use nix::fcntl::{Flock, FlockArg};
    use std::{os::unix::fs::symlink, sync::mpsc, thread, time::Duration};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");
    let target = dir.path().join("target");
    std::fs::write(&target, "# target untouched\n").unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.path().join("config.lock"))
        .unwrap();
    let lock = Flock::lock(lock, FlockArg::LockExclusive).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let worker_path = path.clone();
    let outputs = sample();
    let worker = thread::spawn(move || {
        started_tx.send(()).unwrap();
        result_tx.send(write_kanshi_profile("docked", &outputs, Some(&worker_path))).unwrap();
    });
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(result_rx.recv_timeout(Duration::from_millis(200)).is_err());
    symlink(&target, &path).unwrap();
    drop(lock);
    let error = result_rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err();
    worker.join().unwrap();
    assert!(error.0.contains("kanshi config: refusing symlink"), "{error}");
    assert!(path.is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "# target untouched\n");
}

#[test]
fn nested_config_parent_and_file_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new").join("kanshi").join("config");
    let written = write_kanshi_profile("docked", &sample(), Some(&path)).unwrap();
    assert_eq!(written, path);
    assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn write_accepts_a_relative_config_path() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let dir = tempfile::tempdir().unwrap();
    let request = json!({"fn":"write_kanshi_profile", "args":["docked", sample()], "kwargs":{"path":"config"}});
    let mut child = Command::new(env!("CARGO_BIN_EXE_monitor-layout-parity"))
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap();
    write!(child.stdin.take().unwrap(), "{request}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"]["mode"], "600");
    assert!(dir.path().join("config").is_file());
}
