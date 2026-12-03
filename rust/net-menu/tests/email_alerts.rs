use net_menu_core::{email_alerts::*, Secret};
use std::os::unix::fs::PermissionsExt;
// Writing a helper script and executing it while another test thread forks can fail with ETXTBSY (the fork briefly holds the write fd). Every test that runs a helper script takes this lock first.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> { SERIAL.lock().unwrap_or_else(|e| e.into_inner()) }
fn settings() -> Settings { Settings { address: "alerts@example.test".into(), relay: "smtp.example.test".into(), port: "587".into(), user: "test".into(), tls_mode: TlsMode::Public, tls_pin: String::new() } }
#[test] fn validation() {
    for s in ["alerts@example.test", "a+b@example.test"] { assert!(validate_address(s).is_ok()); }
    for s in ["a@b", "a@b.c", "a@-b.test", "a b@example.test"] { assert!(validate_address(s).is_err()); }
    for s in ["", "smtp.example.test", "127.0.0.1"] { assert!(validate_relay(s).is_ok()); }
    for s in ["smtp.example.test:587", "-bad.test", "256.0.0.1"] { assert!(validate_relay(s).is_err()); }
    for s in ["1", "465", "587", "65535", "0465"] { assert!(validate_port(s).is_ok()); }
    for s in ["", "0", "65536", "000465", "abcd", "58a"] { assert!(validate_port(s).is_err()); }
    for s in ["", "test", "a+b@example.test"] { assert!(validate_user(s).is_ok()); }
    for s in ["a:b", " a", "a\n"] { assert!(validate_user(s).is_err()); }
    for s in ["not-a-real-password", "a=b"] { assert!(validate_password(s).is_ok()); }
    for s in ["", " a", "a ", "a\r", "a\n", "a\0"] { assert!(validate_password(s).is_err()); }
}
#[test] fn protocol() {
    let base="address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\n";
    for (choice, suffix) in [(PasswordChoice::None,""), (PasswordChoice::Keep,"keep_password=yes\n"), (PasswordChoice::New(Secret::new("not-a-real-password")),"password=not-a-real-password\n")] { assert_eq!(build_set_payload(&settings(),choice,CaChoice::None).as_bytes(),format!("{base}{suffix}tls_mode=public\n").as_bytes()); }
    assert!(!format!("{:?}",settings()).contains("not-a-real-password"));
    let status=parse_status("password=set\nunknown=x\nuser=test\naddress=alerts@example.test\nrelay=smtp.example.test\nport=587\n"); assert_eq!(status.settings,settings()); assert!(status.password_set);
    assert_eq!(outcome(0,"ok\n"),Outcome::Ok); assert_eq!(outcome(2,"invalid: address\n"),Outcome::Invalid(Field::Address)); assert_eq!(outcome(126,""),Outcome::NotAuthorized); assert_eq!(outcome(127,""),Outcome::NotAuthorized); assert_eq!(outcome(1,"failed"),Outcome::Failed);
}
fn script(body: &str) -> (tempfile::TempDir, String) { let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("helper"); std::fs::write(&path,format!("#!/bin/sh\n{body}\n")).unwrap(); std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o700)).unwrap(); (dir,path.to_str().unwrap().to_owned()) }
#[test] fn runner_and_save() {
    let _guard=serial();
    let (dir,path)=script("cat > \"$(dirname \"$0\")/stdin\"; printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"; env > \"$(dirname \"$0\")/env\"; echo ok");
    assert_eq!(save(&path,&settings(),PasswordChoice::New(Secret::new("not-a-real-password")),CaChoice::None),Outcome::Ok);
    assert!(std::fs::read_to_string(dir.path().join("stdin")).unwrap().contains("not-a-real-password"));
    for name in ["argv","env"] { assert!(!std::fs::read_to_string(dir.path().join(name)).unwrap().contains("not-a-real-password")); }
    let (_dir,path)=script("exit 126"); assert_eq!(run_helper(&path,&[],None,2).0,126);
    let (_dir,path)=script("sleep 3"); assert_eq!(run_helper(&path,&[],None,1).0,RC_TIMEOUT);
    let (_dir,path)=script("head -c 10000 /dev/zero | tr '\\0' x"); assert_eq!(run_helper(&path,&[],None,2).1.len(),4096);
}

#[test] fn outcome_contract() {
    for (rc, text, expected) in [(0,"ok",Outcome::Ok),(1,"failed: policy",Outcome::PolicyBlocked),(0,"failed: policy",Outcome::Failed),(1,"failed: tls",Outcome::TlsFailed),(1,"failed: auth",Outcome::AuthFailed),(2,"invalid: address",Outcome::Invalid(Field::Address)),(126,"",Outcome::NotAuthorized),(127,"",Outcome::NotAuthorized),(RC_TIMEOUT,"",Outcome::Unknown),(1,"ok",Outcome::Failed),(0,"",Outcome::Failed),(0,"failed: tls",Outcome::Failed),(2,"invalid: other",Outcome::Failed),(1,"failed",Outcome::Failed)] { assert_eq!(outcome(rc,text),expected); }
    for (name,field) in [("address",Field::Address),("relay",Field::Relay),("port",Field::Port),("user",Field::User),("password",Field::Password),("input",Field::Input)] { assert_eq!(outcome(2,&format!("invalid: {name}")),Outcome::Invalid(field)); }
}
#[test] fn messages_cover_actions_and_outcomes() {
    for (action, ok, failed, unknown) in [(Action::Save,"Saved","Could not save","Result unknown: no answer in time. Reopen this page to see what was saved."),(Action::Test,"Test email sent","Test email failed","Result unknown: no answer in time. Send the test again."),(Action::Clear,"Cleared: alerts go to local root mail","Could not clear","Result unknown: no answer in time. Reopen this page to see the current settings.")] {
        assert_eq!(message(action,&Outcome::Ok),ok); assert_eq!(message(action,&Outcome::Failed),failed); assert_eq!(message(action,&Outcome::Unknown),unknown);
        assert!(unknown.contains("unknown")); for claim in ["Test email sent","Saved","Cleared"] { assert!(!unknown.contains(claim)); }
        assert_eq!(message(action,&Outcome::NotAuthorized),"Not authorized");
        for field in [Field::Address,Field::Relay,Field::Port,Field::User,Field::Password,Field::Input] { assert_eq!(message(action,&Outcome::Invalid(field)),format!("Check the {}",field.name())); }
        let tls=message(action,&Outcome::TlsFailed); let auth=message(action,&Outcome::AuthFailed);
        if matches!(action,Action::Test) { assert_eq!(tls,"Test failed: the relay did not provide TLS encryption. Relays without TLS are not supported."); assert_eq!(auth,"Test failed: the relay refused the login"); } else { assert_eq!(tls,failed); assert_eq!(auth,failed); }
        for outcome in [Outcome::Ok,Outcome::Failed,Outcome::Unknown,Outcome::NotAuthorized,Outcome::Invalid(Field::Input),Outcome::TlsFailed,Outcome::AuthFailed] { let text=message(action,&outcome).to_lowercase(); for forbidden in ["unencrypted","plaintext","may"] { assert!(!text.contains(forbidden)); } }
    }
}
#[test] fn action_helpers_and_timeout() {
    let _guard=serial();
    for (output,code,expected) in [("ok",0,Outcome::Ok),("failed: tls",1,Outcome::TlsFailed),("failed: auth",1,Outcome::AuthFailed),("failed",1,Outcome::Failed),("invalid: port",2,Outcome::Invalid(Field::Port)),("",126,Outcome::NotAuthorized)] {
        let (_dir,path)=script(&format!("printf '%s\n' '{output}'; exit {code}"));
        assert_eq!(test(&path),expected); assert_eq!(clear(&path),expected);
    }
    let (_dir,path)=script("sleep 3"); let (rc,out)=run_helper(&path,&[],None,1); assert_eq!(rc,RC_TIMEOUT); assert_eq!(outcome(rc,&out),Outcome::Unknown);
    for (action,call) in [("test",test as fn(&str)->Outcome),("clear",clear as fn(&str)->Outcome)] { let (dir,path)=script("printf '%s' \"$1\" > \"$(dirname \"$0\")/arg\"; echo ok"); assert_eq!(call(&path),Outcome::Ok); assert_eq!(std::fs::read_to_string(dir.path().join("arg")).unwrap(),action); }
}

#[test] fn policy_and_relay_messages() {
    let suffix="this machine has a Postfix TLS override (smtp_tls_policy_maps, smtp_tls_per_site or a master.cf -o setting) that could allow unencrypted mail. Remove it first.";
    let save=message(Action::Save,&Outcome::PolicyBlocked);
    let test_message=message(Action::Test,&Outcome::PolicyBlocked);
    let clear=message(Action::Clear,&Outcome::PolicyBlocked);
    assert_eq!(save,format!("Not saved: {suffix}"));
    assert_eq!(test_message,format!("Test not run: {suffix}"));
    assert_eq!(clear,message(Action::Clear,&Outcome::Failed));
    let relay=save_message(&Outcome::Invalid(Field::Relay),true);
    assert_eq!(relay,"A relay host is required to send alerts to another address. Leave it empty only for an address on this machine.");
    for outcome in [Outcome::Ok,Outcome::Failed,Outcome::PolicyBlocked,Outcome::Invalid(Field::Relay),Outcome::Invalid(Field::Address)] {
        assert_eq!(save_message(&outcome,false),message(Action::Save,&outcome));
        if outcome != Outcome::Invalid(Field::Relay) { assert_eq!(save_message(&outcome,true),message(Action::Save,&outcome)); }
    }
    for text in [save,test_message,clear,relay,"Needed unless the alert address is on this machine. Mail is never sent without encryption.".to_owned()] {
        let text=text.to_lowercase();
        for forbidden in ["unencrypted mail is", "plaintext", "may"] { assert!(!text.contains(forbidden)); }
    }
}
#[test] fn policy_from_fake_helper() {
    let _guard=serial();
    let (_dir,path)=script("echo 'failed: policy'; exit 1");
    assert_eq!(save(&path,&settings(),PasswordChoice::None,CaChoice::None),Outcome::PolicyBlocked);
    assert_eq!(test(&path),Outcome::PolicyBlocked);
}

#[test] fn tls_validation_and_encoding() {
    let raw="11".repeat(32); let pairs=vec!["aa";32].join(":");
    for pin in [raw.clone(), "aa".repeat(32), "AA".repeat(32), pairs.clone(), pairs.to_uppercase()] { assert_eq!(validate_pin(&pin),Ok(())); }
    for pin in [String::new(), "a".repeat(63), "a".repeat(65), vec!["11";31].join(":"), vec!["11";33].join(":"), format!("{}:",pairs), format!(" {raw}"), format!("sha256:{raw}"), format!("{}-{}", &raw[..32], &raw[32..]), "gg".repeat(32)] { assert_eq!(validate_pin(&pin),Err(Field::TlsPin)); }
    assert_eq!(normalize_pin(&"aa".repeat(32)),vec!["AA";32].join(":"));
    for (input, expected) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] { assert_eq!(b64_encode(input.as_bytes()),expected); }
}
#[test] fn ca_files() {
    let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("ca.pem");
    let good="-----BEGIN CERTIFICATE-----\nTUlJZmFrZQ==\n-----END CERTIFICATE-----\n";
    std::fs::write(&path,good).unwrap(); assert_eq!(read_ca_file(&path),Ok(b64_encode(good.as_bytes())));
    for bad in [format!("{good}{good}"), "TUlJZmFrZQ==\n".into(), "-----END CERTIFICATE-----\nTUlJ\n-----BEGIN CERTIFICATE-----\n".into(), "-----BEGIN CERTIFICATE-----\njunk!\n-----END CERTIFICATE-----\n".into(), "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".into(), "x".repeat(6001), "-----BEGIN CERTIFICATE-----\nTUlJ...fake...\n-----END CERTIFICATE-----".into()] { std::fs::write(&path,bad).unwrap(); assert_eq!(read_ca_file(&path),Err(Field::TlsCa)); }
    std::fs::write(&path,[0xff]).unwrap(); assert_eq!(read_ca_file(&path),Err(Field::TlsCa)); assert_eq!(read_ca_file(dir.path()),Err(Field::TlsCa)); assert_eq!(read_ca_file(dir.path().join("missing")),Err(Field::TlsCa));
}
#[test] fn tls_status_payloads_and_results() {
    let _guard=serial();
    let old=parse_status("address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=set\n"); assert_eq!(old.settings.tls_mode,TlsMode::Public); assert!(old.settings.tls_pin.is_empty()); assert!(!old.ca_set);
    let pin=vec!["11";32].join(":"); let status=parse_status(&format!("address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=set\ntls_mode=ca\ntls_pin={pin}\ntls_ca=set\n")); assert_eq!(status.settings.tls_mode,TlsMode::Ca); assert_eq!(status.settings.tls_pin,pin); assert!(status.ca_set);
    let (dir,path)=script("cat > \"$(dirname \"$0\")/stdin\"; printf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv\"; env > \"$(dirname \"$0\")/env\"; echo ok");
    let base="address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\n"; let mut s=settings();
    for (mode,ca,suffix) in [(TlsMode::Public,CaChoice::None,"tls_mode=public\n".to_owned()),(TlsMode::Pin,CaChoice::None,format!("tls_mode=pin\ntls_pin={pin}\n")),(TlsMode::Ca,CaChoice::New("TUlJZmFrZQ==".into()),"tls_mode=ca\ntls_ca=TUlJZmFrZQ==\n".into()),(TlsMode::Ca,CaChoice::Keep,"tls_mode=ca\nkeep_ca=yes\n".into())] { s.tls_mode=mode; s.tls_pin=pin.clone(); assert_eq!(save(&path,&s,PasswordChoice::None,ca),Outcome::Ok); assert_eq!(std::fs::read_to_string(dir.path().join("stdin")).unwrap(),format!("{base}{suffix}")); }
    for name in ["argv","env"] { let text=std::fs::read_to_string(dir.path().join(name)).unwrap(); assert!(!text.contains("TUlJZmFrZQ==")); assert!(!text.contains(&pin)); }
    s.relay.clear(); assert_eq!(save(&path,&s,PasswordChoice::None,CaChoice::Keep),Outcome::Ok); assert_eq!(std::fs::read_to_string(dir.path().join("stdin")).unwrap(),"address=alerts@example.test\nrelay=\nport=587\nuser=test\n");
    s.relay="smtp.example.test".into(); s.tls_mode=TlsMode::Ca; assert_eq!(save("/missing",&s,PasswordChoice::None,CaChoice::None),Outcome::Invalid(Field::TlsCa)); s.tls_mode=TlsMode::Pin; s.tls_pin.clear(); assert_eq!(save("/missing",&s,PasswordChoice::None,CaChoice::None),Outcome::Invalid(Field::TlsPin));
    assert_eq!(outcome(1,"failed: cert"),Outcome::CertFailed); assert_eq!(outcome(0,"failed: cert"),Outcome::Failed);
    assert_eq!(message(Action::Test,&Outcome::CertFailed),"Test failed: the relay's certificate could not be verified. For a self-signed relay choose Pin fingerprint or Custom CA file. The connection is never made without verification.");
    assert_eq!(message(Action::Save,&Outcome::CertFailed),"Could not save"); assert_eq!(message(Action::Clear,&Outcome::CertFailed),"Could not clear");
    for (name,field) in [("tls_mode",Field::TlsMode),("tls_pin",Field::TlsPin),("tls_ca",Field::TlsCa)] { assert_eq!(outcome(2,&format!("invalid: {name}")),Outcome::Invalid(field)); }
}
