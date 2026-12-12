mod decisions;
use decisions::*;
use gtk4::{gdk, gio, glib, pango, prelude::*};
use net_menu_core::{self as core, AccessPoint, Secret};
use core::email_alerts as email;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

// Core operations run through a private self-exec trampoline, which restores
// the default signal mask before replacing itself with each external helper.
struct UiRunner;

impl core::Runner for UiRunner {
    fn run(&mut self, argv: &[String], timeout: Duration) -> std::io::Result<core::CommandResult> {
        let executable = std::env::current_exe()?;
        let executable = executable.into_os_string().into_string().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 executable path")
        })?;
        let mut command = vec![executable, "--avalonos-exec-child".to_owned()];
        command.extend_from_slice(argv);
        core::Runner::run(&mut core::SystemRunner, &command, timeout)
    }
}

fn spawn_helper(argv: &[&str]) -> std::io::Result<()> {
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command.arg("--avalonos-exec-child").args(argv);
    use std::os::unix::process::CommandExt;
    command.process_group(0).spawn().map(|_| ())
}

const CSS: &str = r#"
window { background: #0A1628; }
button { background: #102445; color: #D4FFD4; border: 1px solid #39FF14; border-radius: 8px; padding: 8px 12px; font-family: "JetBrains Mono"; font-size: 12px; }
button:hover { background: #C2185B; color: #D4FFD4; }
button.ap { padding: 6px 10px; }
button.ap:hover { background: #C2185B; }
label.title { color: #39FF14; font-weight: bold; font-family: "JetBrains Mono"; }
label.dim { color: #7AA88A; font-family: "JetBrains Mono"; font-size: 11px; }
label.err { color: #C2185B; font-family: "JetBrains Mono"; font-size: 11px; }
label.ssid { color: #D4FFD4; font-family: "JetBrains Mono"; font-size: 12px; }
label.ssid.on { color: #39FF14; }
entry { background: #102445; color: #D4FFD4; border: 1px solid #39FF14; border-radius: 8px; padding: 8px 10px; font-family: "JetBrains Mono"; caret-color: #39FF14; }
scrolledwindow { background: #0A1628; }
"#;
const VPN_SIZE: (i32,i32) = (420,520);
fn work<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(std::thread::Result<T>) + 'static) {
    let task = gio::spawn_blocking(f);
    glib::MainContext::default().spawn_local(async move {
        done(task.await);
    });
}
fn page() -> gtk4::Box {
    let b = gtk4::Box::new(gtk4::Orientation::Vertical,8);
    b.set_margin_top(12);
    b.set_margin_bottom(12);
    b.set_margin_start(12);
    b.set_margin_end(12);
    b
}
fn label(text: &str, class: &str) -> gtk4::Label {
    let l = gtk4::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_wrap(true);
    if !class.is_empty() {
        l.add_css_class(class);
    }
    l
}
fn status(l: &gtk4::Label, text: &str, error: bool) {
    l.remove_css_class("dim");
    l.remove_css_class("err");
    l.add_css_class(if error {
        "err"
    } else {
        "dim"
    });
    l.set_text(text);
}
fn entry(placeholder: &str, secret: bool) -> gtk4::Entry {
    let e=gtk4::Entry::new();
    e.set_placeholder_text(Some(placeholder));
    e.set_visibility(!secret);
    e
}
fn clear(b: &gtk4::Box) {
    while let Some(child) = b.first_child() {
        b.remove(&child);
    }
}
fn scroll(child: &impl IsA<gtk4::Widget>, horizontal: gtk4::PolicyType) -> gtk4::ScrolledWindow {
    let s=gtk4::ScrolledWindow::new();
    s.set_policy(horizontal,gtk4::PolicyType::Automatic);
    s.set_vexpand(true);
    s.set_hexpand(true);
    s.set_child(Some(child));
    s
}
fn button(parent: &gtk4::Box, text: &str, f: impl Fn() + 'static) {
    let b=gtk4::Button::with_label(text);
    b.connect_clicked(move |_| f());
    parent.append(&b);
}
fn row(name: &str, meta: &str, on: bool) -> gtk4::Button {
    let b=gtk4::Button::new();
    b.add_css_class("ap");
    let h=gtk4::Box::new(gtk4::Orientation::Horizontal,8);
    let n=label(name,"ssid");
    n.set_wrap(false);
    n.set_hexpand(true);
    n.set_ellipsize(pango::EllipsizeMode::End);
    if on {
        n.add_css_class("on");
    }
    let m=label(meta,"dim");
    m.set_xalign(1.0);
    h.append(&n);
    h.append(&m);
    b.set_child(Some(&h));
    b
}
struct NetWin {
    window: gtk4::Window,
    stack: gtk4::Stack,
    busy: Cell<bool>,
    home_status: gtk4::Label,
    wifi_status: gtk4::Label,
    wifi_toggle: gtk4::Button,
    ap_box: gtk4::Box,
    pass_title: gtk4::Label,
    pw: gtk4::Entry,
    pass_status: gtk4::Label,
    pass_mode: RefCell<String>,
    pass_ssid: RefCell<String>,
    pass_uuid: RefCell<String>,
    vpn_status: gtk4::Label,
    vpn_box: gtk4::Box,
    selected: RefCell<Option<String>>,
    vpn_name: gtk4::Entry,
    vpn_gateway: gtk4::Entry,
    vpn_auth: gtk4::ComboBoxText,
    vpn_psk: gtk4::Entry,
    vpn_cert: gtk4::Entry,
    vpn_user: gtk4::Entry,
    cfg_status: gtk4::Label,
    email_address: gtk4::Entry, email_relay: gtk4::Entry, email_port: gtk4::Entry, email_user: gtk4::Entry,
    email_tls: gtk4::ComboBoxText, email_tls_box: gtk4::Box, email_pin_box: gtk4::Box, email_ca_box: gtk4::Box, email_pin: gtk4::Entry, email_ca: gtk4::Entry, email_ca_installed: gtk4::Label,
    email_password: gtk4::PasswordEntry, email_status: gtk4::Label,
    email_buttons: Vec<gtk4::Button>, email_saved: RefCell<email::Status>,
}

impl NetWin {
    fn new() -> Rc<Self> {
        let window=gtk4::Window::builder().title("AvalonOS network").default_width(320).default_height(380).decorated(false).resizable(true).build();
        let stack=gtk4::Stack::new();
        stack.set_transition_type(gtk4::StackTransitionType::None);
        window.set_child(Some(&stack));
        let auth=gtk4::ComboBoxText::new();
        auth.append(Some("psk"),"Pre-shared key");
        auth.append(Some("certificate"),"Certificate (NSS nickname)");
        auth.append(Some("eap"),EAP_UNSUPPORTED);
        auth.set_active_id(Some("psk"));
        let tls=gtk4::ComboBoxText::new();
        for text in ["Public CA (default)", "Pin fingerprint (self-signed relay)", "Custom CA file (private CA)"] { tls.append_text(text); }
        tls.set_active(Some(0));
        let s = Rc::new(Self {
            window,
            stack,
            busy: Cell::new(false),
            home_status: label("", ""),
            wifi_status: label("", "dim"),
            wifi_toggle: gtk4::Button::with_label("Turn Wi-Fi off"),
            ap_box: gtk4::Box::new(gtk4::Orientation::Vertical, 6),
            pass_title: label("password", "title"),
            pw: entry("password", true),
            pass_status: label("", "dim"),
            pass_mode: RefCell::new("wifi".into()),
            pass_ssid: RefCell::new(String::new()),
            pass_uuid: RefCell::new(String::new()),
            vpn_status: label("", "dim"),
            vpn_box: gtk4::Box::new(gtk4::Orientation::Vertical, 6),
            selected: RefCell::new(None),
            vpn_name: entry("name", false),
            vpn_gateway: entry("gateway", false),
            vpn_auth: auth,
            vpn_psk: entry("pre-shared key", true),
            vpn_cert: entry("NSS certificate nickname", false),
            vpn_user: entry("username", false),
            cfg_status: label("", "dim"),
            email_address: entry("Alert address", false), email_relay: entry("optional, e.g. smtp.example.test", false),
            email_port: entry("Port", false), email_user: entry("Username (optional)", false),
            email_tls: tls, email_tls_box: gtk4::Box::new(gtk4::Orientation::Vertical, 6), email_pin_box: gtk4::Box::new(gtk4::Orientation::Vertical, 6), email_ca_box: gtk4::Box::new(gtk4::Orientation::Vertical, 6), email_pin: entry("AA:BB:CC:... (32 pairs) or 64 hex characters", false), email_ca: entry("", false), email_ca_installed: label("A custom CA file is installed; leave the path empty to keep it.", "dim"),
            email_password: gtk4::PasswordEntry::new(), email_status: label("", "dim"),
            email_buttons: ["Save", "Send test email", "Clear"].iter().map(|v| gtk4::Button::with_label(v)).collect(),
            email_saved: RefCell::new(email::Status::default()),
        });
        s.build();
        let password = s.email_password.clone();
        s.window.connect_hide(move |_| password.set_text(""));
        s
    }
    fn header(self: &Rc<Self>, parent: &gtk4::Box, text: &str, target: &'static str) {
        let h=gtk4::Box::new(gtk4::Orientation::Horizontal,8);
        let weak=Rc::downgrade(self);
        button(&h,"←",move || if let Some(s)=weak.upgrade() {
            match target {
                "pass"=>s.pass_back(),"vpn"=>s.open_vpn(),_=>s.go_home()
            }
        });
        let t=label(text,"title");
        t.set_hexpand(true);
        h.append(&t);
        parent.append(&h);
    }
    fn build(self: &Rc<Self>) {
        let home=page();
        home.append(&label("network","title"));
        for (text, action) in [("Edit connections",0),("Bluetooth",1),("Wifi",2),("VPN",3),("Email Alerts",7),("Copy IPv4",4),("nmtui",5),("Disconnect",6)] {
            let weak=Rc::downgrade(self);
            button(&home,text,move || if let Some(s)=weak.upgrade() {
                s.home_action(action)
            });
        }
        home.append(&self.home_status);
        self.stack.add_named(&home,Some("home"));
        let email_page=page();
        self.header(&email_page,"email alerts","home");
        for (name, field) in [("Alert address", &self.email_address), ("Relay host", &self.email_relay), ("Port", &self.email_port), ("Username", &self.email_user)] {
            email_page.append(&label(name, "dim")); email_page.append(field);
            if name == "Relay host" { email_page.append(&label("Needed unless the alert address is on this machine. Mail is never sent without encryption.", "dim")); }
            if name == "Port" {
                email_page.append(&label("Encrypted connection (TLS) is always required. Relays without TLS are not supported. Port 465 uses TLS from the start; 587 and 25 use STARTTLS.", "dim"));
                self.email_tls_box.append(&label("Certificate check", "dim")); self.email_tls_box.append(&self.email_tls);
                self.email_tls_box.append(&label("The relay's certificate is always checked. A failed check stops the connection; mail waits instead of going out unverified.", "dim"));
                self.email_pin_box.append(&label("SHA-256 fingerprint, from the relay's administrator", "dim")); self.email_pin_box.append(&self.email_pin);
                self.email_ca_box.append(&label("Path to the CA certificate (PEM file with one certificate)", "dim")); self.email_ca_box.append(&self.email_ca);
                let choose=gtk4::Button::with_label("Choose file…"); self.email_ca_box.append(&choose); self.email_ca_box.append(&self.email_ca_installed);
                let w=Rc::downgrade(self); choose.connect_clicked(move |_| if let Some(s)=w.upgrade() {
                    let dialog=gtk4::FileChooserNative::new(Some("Choose CA certificate"), Some(&s.window), gtk4::FileChooserAction::Open, Some("Open"), Some("Cancel"));
                    let entry=s.email_ca.clone(); dialog.connect_response(move |d, response| { if response == gtk4::ResponseType::Accept { if let Some(path)=d.file().and_then(|f| f.path()) { entry.set_text(&path.to_string_lossy()); } } d.destroy(); }); dialog.show();
                });
                email_page.append(&self.email_tls_box); email_page.append(&self.email_pin_box); email_page.append(&self.email_ca_box);
                let w=Rc::downgrade(self); self.email_relay.connect_changed(move |_| if let Some(s)=w.upgrade() { s.email_tls_visibility(); });
                let w=Rc::downgrade(self); self.email_tls.connect_changed(move |_| if let Some(s)=w.upgrade() { s.email_tls_visibility(); }); self.email_tls_visibility();
            }
        }
        self.email_port.set_text("587");
        self.email_password.set_show_peek_icon(false);
        self.email_password.set_placeholder_text(Some("optional"));
        email_page.append(&label("Password", "dim")); email_page.append(&self.email_password); email_page.append(&self.email_status);
        for (i, b) in self.email_buttons.iter().enumerate() {
            let w=Rc::downgrade(self);
            b.connect_clicked(move |_| if let Some(s)=w.upgrade() { s.email_action(i); });
            email_page.append(b);
        }
        self.stack.add_named(&scroll(&email_page,gtk4::PolicyType::Never),Some("email"));
        let wifi=page();
        self.header(&wifi,"wifi","home");
        wifi.append(&self.wifi_status);
        let w=Rc::downgrade(self);
        self.wifi_toggle.connect_clicked(move |_| if let Some(s)=w.upgrade() {
            s.toggle_wifi()
        });
        wifi.append(&self.wifi_toggle);
        wifi.append(&scroll(&self.ap_box,gtk4::PolicyType::Never));
        let w=Rc::downgrade(self);
        button(&wifi,"Refresh",move || if let Some(s)=w.upgrade() {
            s.scan_wifi()
        });
        self.stack.add_named(&wifi,Some("wifi"));
        let pass=page();
        let h=gtk4::Box::new(gtk4::Orientation::Horizontal,8);
        let w=Rc::downgrade(self);
        button(&h,"←",move || if let Some(s)=w.upgrade() {
            s.pass_back()
        });
        self.pass_title.set_ellipsize(pango::EllipsizeMode::End);
        self.pass_title.set_hexpand(true);
        h.append(&self.pass_title);
        pass.append(&h);
        pass.append(&self.pw);
        pass.append(&self.pass_status);
        let w=Rc::downgrade(self);
        button(&pass,"Connect",move || if let Some(s)=w.upgrade() {
            s.submit_password()
        });
        let w=Rc::downgrade(self);
        self.pw.connect_activate(move |_| if let Some(s)=w.upgrade() {
            s.submit_password()
        });
        self.stack.add_named(&pass,Some("pass"));
        let vpn=page();
        self.header(&vpn,"vpn","home");
        vpn.append(&self.vpn_status);
        vpn.append(&scroll(&self.vpn_box,gtk4::PolicyType::Automatic));
        for (text,op) in [("Configure",0),("Connect",1),("Disconnect",2),("Refresh",3)] {
            let w=Rc::downgrade(self);
            button(&vpn,text,move || if let Some(s)=w.upgrade() {
                match op {
                    0=>s.open_vpn_cfg(),1=>s.connect_selected_vpn(),2=>s.disconnect_selected_vpn(),_=>s.refresh_vpn()
                }
            });
        }
        self.stack.add_named(&vpn,Some("vpn"));
        let cfg=page();
        self.header(&cfg,"configure vpn","vpn");
        for e in [&self.vpn_name,&self.vpn_gateway] {
            cfg.append(e);
        }
        cfg.append(&self.vpn_auth);
        for e in [&self.vpn_psk,&self.vpn_cert,&self.vpn_user] {
            cfg.append(e);
        }
        cfg.append(&self.cfg_status);
        let w=Rc::downgrade(self);
        button(&cfg,"Save and connect",move || if let Some(s)=w.upgrade() {
            s.submit_vpn_cfg()
        });
        self.stack.add_named(&scroll(&cfg,gtk4::PolicyType::Automatic),Some("vpncfg"));
        let w=Rc::downgrade(self);
        self.vpn_auth.connect_changed(move |_| if let Some(s)=w.upgrade() {
            s.vpn_cfg_toggle()
        });
        self.vpn_cfg_toggle();
        let keys=gtk4::EventControllerKey::new();
        let w=Rc::downgrade(self);
        keys.connect_key_pressed(move |_, key, _, _| {
            if key != gdk::Key::Escape {
                return glib::Propagation::Proceed;
            }
            if let Some(s)=w.upgrade() {
                s.on_escape()
            }
            glib::Propagation::Stop
        });
        self.window.add_controller(keys);
    }
    fn resize(&self,(w,h):(i32,i32)) {
        self.window.set_default_size(w,h);
    }
    fn go_home(&self) {
        self.email_password.set_text("");
        self.resize((320,380));
        self.stack.set_visible_child_name("home");
    }
    fn on_escape(&self) {
        let page=self.stack.visible_child_name().unwrap_or_default();
        if page.as_str() == "email" { self.go_home(); return; }
        match escape_destination(page.as_str(), &self.pass_mode.borrow()) {
            Some("home")=>self.go_home(),Some("vpn")=> {
                self.resize(VPN_SIZE);
                self.stack.set_visible_child_name("vpn");
            },Some("wifi")=>self.pass_back(),_=>self.window.close()
        }
    }
    fn open_wifi(self:&Rc<Self>) {
        self.resize((320,420));
        self.stack.set_visible_child_name("wifi");
        self.scan_wifi();
    }
    fn toggle_wifi(self:&Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        status(&self.wifi_status,"updating…",false);
        let w=Rc::downgrade(self);
        work(|| {
            let mut runner = UiRunner;
            let enabled = core::wifi_on(&mut runner);
            let state = if enabled { "off" } else { "on" };
            let ok = matches!(core::run(&mut runner, &["nmcli", "radio", "wifi", state], false, 30), Err(0));
            (enabled, ok)
        },move |r| if let Some(s)=w.upgrade() {
            s.busy.set(false);match r {
                Ok((was_on,true))=> {
                    if was_on {
                        s.wifi_toggle.set_label("Turn Wi-Fi on");clear(&s.ap_box);status(&s.wifi_status,"wifi off",false)
                    } else {
                        s.wifi_toggle.set_label("Turn Wi-Fi off");s.scan_wifi();
                    }
                },_=>status(&s.wifi_status,"could not change wifi state",true)
            }
        });
    }
    fn scan_wifi(self:&Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        status(&self.wifi_status,"scanning…",false);
        clear(&self.ap_box);
        let w=Rc::downgrade(self);
        work(|| {
            if core::wifi_device(&mut UiRunner).is_empty() {
                return None;
            }
            if !core::wifi_on(&mut UiRunner) {
                let _ = core::run(&mut UiRunner, &["nmcli", "radio", "wifi", "on"], false, 30);
            }
            let mut aps=core::list_aps(&mut UiRunner); if aps.is_empty() {
                aps=core::list_aps(&mut UiRunner);
            }
            Some((aps, core::saved_wifi(&mut UiRunner)))
        },move |result| if let Some(s)=w.upgrade() {
            s.busy.set(false);match result {
                Ok(Some((aps,saved)))=> {
                    s.wifi_toggle.set_label("Turn Wi-Fi off");status(&s.wifi_status,&network_count(aps.len()),false);s.fill_aps(aps,saved);
                },Ok(None)=>status(&s.wifi_status,"no wifi adapter",true),Err(_)=>status(&s.wifi_status,"could not scan",true)
            }
        });
    }
    fn fill_aps(self:&Rc<Self>, aps:Vec<AccessPoint>, saved:BTreeSet<String>) {
        clear(&self.ap_box);
        for ap in aps {
            let is_saved=saved.contains(&ap.ssid);
            let meta=ap_metadata_saved(ap.signal,ap.open,ap.in_use,is_saved);
            let b=row(&ap.ssid,&meta,ap.in_use);
            let w=Rc::downgrade(self);
            let ssid=ap.ssid.clone();
            b.connect_clicked(move |_| if let Some(s)=w.upgrade() {
                s.pick_ap(ap.clone())
            });
            let line=gtk4::Box::new(gtk4::Orientation::Horizontal,6);
            b.set_hexpand(true);
            line.append(&b);
            if is_saved {
                let w=Rc::downgrade(self);
                button(&line,"Forget",move || if let Some(s)=w.upgrade() {
                    s.forget_wifi(ssid.clone())
                });
            }
            self.ap_box.append(&line);
        }
    }
    fn forget_wifi(self:&Rc<Self>,ssid:String) {
        if self.busy.replace(true) {
            return;
        }
        status(&self.wifi_status,"forgetting…",false);
        let w=Rc::downgrade(self);
        work(move || {
            if !core::forget_iwd_known_network(&mut UiRunner,&ssid) {
                return false;
            }
            let mut runner = UiRunner;
            let mut deleted = true;
            for id in core::wifi_uuids_for_ssid(&mut runner, &ssid) {
                if matches!(core::run(&mut runner, &["nmcli", "connection", "delete", "uuid", &id], false, 30), Err(0)) {
                    core::forget_menu_profile(&id);
                } else {
                    deleted = false;
                }
            }
            deleted
        },move |r|if let Some(s)=w.upgrade() {
            s.busy.set(false);if r.unwrap_or(false) {
                s.scan_wifi()
            }else {
                status(&s.wifi_status,"could not clear saved Wi-Fi credentials for this network",true)
            }
        });
    }
    fn pick_ap(self:&Rc<Self>, ap:AccessPoint) {
        if self.busy.get() {
            return;
        }
        match ap_action(ap.in_use,ap.open,false) {
            ApAction::AlreadyConnected=> {
                status(&self.wifi_status,&format!("already on {}",ap.ssid),false);
                return;
            },ApAction::Connect=> {
                self.connect_wifi(ap.ssid,None);
                return;
            },ApAction::Password=> {
            }
        }
        self.busy.set(true);
        let w=Rc::downgrade(self);
        work(|| core::saved_wifi(&mut UiRunner),move |result| if let Some(s)=w.upgrade() {
            s.busy.set(false); match ap_action(false,false,result.map(|set|set.contains(&ap.ssid)).unwrap_or(false)) {
                ApAction::Connect=>s.connect_wifi(ap.ssid,None),_=>s.show_password(&ap.ssid,"")
            }
        });
    }
    fn show_password(&self, ssid:&str, error:&str) {
        *self.pass_mode.borrow_mut()="wifi".into();
        *self.pass_ssid.borrow_mut()=ssid.into();
        self.pass_title.set_text(ssid);
        self.pw.set_text("");
        status(&self.pass_status,if error.is_empty() {
            "password required"
        }else {
            error
        },!error.is_empty());
        self.stack.set_visible_child_name("pass");
        self.pw.grab_focus();
    }
    fn pass_back(&self) {
        if self.pass_mode.borrow().starts_with("vpn-") {
            self.resize(VPN_SIZE);
            self.stack.set_visible_child_name("vpn");
        }else {
            self.stack.set_visible_child_name("wifi");
        }
    }
    fn submit_password(self:&Rc<Self>) {
        let pw=self.pw.text().to_string();
        if pw.is_empty() {
            status(&self.pass_status,"password required",true);
            return;
        }
        let mode=self.pass_mode.borrow().clone();
        if mode=="vpn-psk" {
            let uuid=self.pass_uuid.borrow().clone();
            self.connect_existing_vpn(uuid,Some(pw));
        } else if mode=="vpn-eap" {
            status(&self.pass_status,EAP_UNSUPPORTED,true);
        } else {
            let ssid=self.pass_ssid.borrow().clone();
            if !ssid.is_empty() {
                self.connect_wifi(ssid,Some(pw));
            }
        }
    }
    fn connect_wifi(self:&Rc<Self>, ssid:String, password:Option<String>) {
        if self.busy.replace(true) {
            return;
        }
        let pass_page=self.stack.visible_child_name().as_deref()==Some("pass");
        let message = if pass_page {
            "connecting…".to_owned()
        } else {
            format!("connecting to {ssid}…")
        };
        let target = if pass_page { &self.pass_status } else { &self.wifi_status };
        status(target, &message, false);
        let name=ssid.clone();
        let had_password=password.is_some();
        let w=Rc::downgrade(self);
        work(move || {
            let secret=password.as_deref().map(Secret::new); core::connect_wifi(&mut UiRunner,&name,secret.as_ref()).unwrap_or_else(|e| (false,e.to_string()))
        },move |r| if let Some(s)=w.upgrade() {
            s.busy.set(false);let (ok,msg)=r.unwrap_or((false,"could not connect".into()));if ok {
                s.window.close();
            }else if !had_password && core::needs_secrets(&msg) {
                s.show_password(&ssid,"password required");
            }else {
                let p=s.stack.visible_child_name();status(if p.as_deref()==Some("pass") {
                    &s.pass_status
                }else {
                    &s.wifi_status
                },&msg,true);
            }
        });
    }
    fn open_vpn(self:&Rc<Self>) {
        self.resize(VPN_SIZE);
        self.stack.set_visible_child_name("vpn");
        self.refresh_vpn();
    }
    fn vpn_cfg_toggle(&self) {
        let kind=self.vpn_auth.active_id().unwrap_or_else(||"psk".into());
        let (psk,cert,user)=config_visibility(kind.as_str());
        self.vpn_psk.set_visible(psk);
        self.vpn_cert.set_visible(cert);
        self.vpn_user.set_visible(user);
        if kind=="eap" {
            status(&self.cfg_status,EAP_UNSUPPORTED,true);
        }else if self.cfg_status.text()==EAP_UNSUPPORTED {
            status(&self.cfg_status,"",false);
        }
    }
    fn open_vpn_cfg(&self) {
        self.resize(VPN_SIZE);
        for e in [&self.vpn_name,&self.vpn_gateway,&self.vpn_psk,&self.vpn_cert,&self.vpn_user] {
            e.set_text("");
        }
        self.vpn_auth.set_active_id(Some("psk"));
        self.vpn_cfg_toggle();
        status(&self.cfg_status,"IPsec via NetworkManager-libreswan",false);
        self.stack.set_visible_child_name("vpncfg");
    }
    fn refresh_vpn(self:&Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        status(&self.vpn_status,"loading…",false);
        let w=Rc::downgrade(self);
        work(||(core::list_libreswan_profiles(&mut UiRunner),core::active_vpn_uuids(&mut UiRunner)),move |r| if let Some(s)=w.upgrade() {
            s.busy.set(false);match r {
                Ok((rows,active))=>s.fill_vpns(rows,active),Err(_)=>status(&s.vpn_status,"could not list VPNs",true)
            }
        });
    }
    fn fill_vpns(self:&Rc<Self>,rows:Vec<core::VpnProfile>,active:BTreeSet<String>) {
        clear(&self.vpn_box);
        let selection_missing = self.selected.borrow().as_ref().is_some_and(|id| !rows.iter().any(|r| &r.uuid == id));
        if selection_missing {
            *self.selected.borrow_mut() = None;
        }
        status(&self.vpn_status,&vpn_count(rows.len()),false);
        for r in rows {
            let on=active.contains(&r.uuid);
            let selected=self.selected.borrow().as_ref()==Some(&r.uuid);
            let b=row(&r.name,&vpn_metadata(&r.kind,on),on||selected);
            let id=r.uuid;
            let w=Rc::downgrade(self);
            b.connect_clicked(move |_|if let Some(s)=w.upgrade() {
                *s.selected.borrow_mut()=Some(id.clone());s.refresh_vpn();
            });
            self.vpn_box.append(&b);
        }
    }
    fn connect_selected_vpn(self:&Rc<Self>) {
        if self.busy.get() {
            return;
        }
        let Some(id)=self.selected.borrow().clone() else {
            status(&self.vpn_status,"select a VPN first",true);
            return;
        };
        self.busy.set(true);
        let lookup=id.clone();
        let w=Rc::downgrade(self);
        work(move ||core::list_libreswan_profiles(&mut UiRunner).into_iter().find(|r|r.uuid==lookup),move |r|if let Some(s)=w.upgrade() {
            s.busy.set(false);match r {
                Ok(Some(profile))=>match vpn_action(&profile.kind) {
                    VpnAction::UnsupportedEap=>status(&s.vpn_status,EAP_UNSUPPORTED,true),VpnAction::Connect=>s.connect_existing_vpn(id,None),VpnAction::Password=> {
                        *s.pass_mode.borrow_mut()="vpn-psk".into();*s.pass_uuid.borrow_mut()=id;*s.pass_ssid.borrow_mut()=String::new();s.pass_title.set_text(&profile.name);s.pw.set_text("");status(&s.pass_status,"pre-shared key required",false);s.stack.set_visible_child_name("pass");s.pw.grab_focus();
                    },_=>status(&s.vpn_status,"unsupported or unreadable VPN authentication type",true)
                },_=>status(&s.vpn_status,"select a VPN first",true)
            }
        });
    }
    fn connect_existing_vpn(self:&Rc<Self>,id:String,psk:Option<String>) {
        if id.is_empty()||self.busy.replace(true) {
            return;
        }
        let p=self.stack.visible_child_name();
        status(if p.as_deref()==Some("pass") {
            &self.pass_status
        }else {
            &self.vpn_status
        },"connecting…",false);
        let w=Rc::downgrade(self);
        work(move || {
            let secret=psk.as_deref().map(Secret::new);core::connect_libreswan(&mut UiRunner,&id,secret.as_ref(),None).unwrap_or_else(|_| (false,"could not connect".into()))
        },move |r|if let Some(s)=w.upgrade() {
            s.busy.set(false);let(ok,msg)=r.unwrap_or((false,"could not connect".into()));if ok {
                s.window.close()
            }else {
                s.fail_vpn(&msg)
            }
        });
    }
    fn fail_vpn(&self,msg:&str) {
        let p=self.stack.visible_child_name();
        status(match p.as_deref() {
            Some("pass")=>&self.pass_status,Some("vpncfg")=>&self.cfg_status,_=>&self.vpn_status
        },msg,true);
    }
    fn disconnect_selected_vpn(self:&Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        let selected=self.selected.borrow().clone();
        status(&self.vpn_status,"disconnecting…",false);
        let w=Rc::downgrade(self);
        work(move || {
            let target=selected.or_else(|| {
                let active=core::active_vpn_uuids(&mut UiRunner);core::list_libreswan_profiles(&mut UiRunner).into_iter().find(|r|active.contains(&r.uuid)).map(|r|r.uuid)
            });match target {
                Some(id)=>core::disconnect_libreswan(&mut UiRunner,&id).unwrap_or_else(|_| (false,"could not disconnect".into())),None=>(false,"no VPN selected".into())
            }
        },move |r|if let Some(s)=w.upgrade() {
            s.busy.set(false);let(ok,msg)=r.unwrap_or((false,"could not disconnect".into()));if ok {
                s.refresh_vpn()
            }else {
                status(&s.vpn_status,&msg,true)
            }
        });
    }
    fn submit_vpn_cfg(self:&Rc<Self>) {
        if self.busy.get() {
            return;
        }
        let kind=self.vpn_auth.active_id().unwrap_or_else(||"psk".into()).to_string();
        if kind=="eap" {
            status(&self.cfg_status,EAP_UNSUPPORTED,true);
            return;
        }
        let name=self.vpn_name.text().trim().to_owned();
        let gateway=self.vpn_gateway.text().trim().to_owned();
        let cert=self.vpn_cert.text().trim().to_owned();
        let psk=if kind=="psk" {
            Some(self.vpn_psk.text().to_string())
        }else {
            None
        };
        let warning=psk.as_ref().filter(|p|!p.is_empty()).map(|p|core::vpn_psk_strength_warning(p)).unwrap_or_default();
        let message=if warning.is_empty() {
            "connecting…".into()
        }else {
            format!("connecting… ({warning})")
        };
        self.busy.set(true);
        status(&self.cfg_status,&message,false);
        let w=Rc::downgrade(self);
        work(move || {
            let secret=psk.as_deref().map(Secret::new);core::configure_and_connect_libreswan(&mut UiRunner,&name,&gateway,&kind,"",&cert,secret.as_ref(),None).unwrap_or_else(|_| (false,"could not connect".into()))
        },move |r|if let Some(s)=w.upgrade() {
            s.busy.set(false);let(ok,msg)=r.unwrap_or((false,"could not connect".into()));if ok {
                s.window.close()
            }else {
                status(&s.cfg_status,&msg,true)
            }
        });
    }
    fn home_action(self:&Rc<Self>,action:u8) {
        match action {
            0=> {
                let _ = spawn_helper(&["nm-connection-editor"]);
                self.window.close();
            },1=>self.home_status.set_text(BLUETOOTH_POLICY),2=>self.open_wifi(),3=>self.open_vpn(),4=> {
                let w=Rc::downgrade(self);
                work(|| {
                    let ip=core::ipv4(&mut UiRunner);if !ip.is_empty() {
                        if let Ok(mut child)=Command::new(std::env::current_exe().unwrap_or_default()).args(["--avalonos-exec-child", "wl-copy"]).stdin(Stdio::piped()).spawn() {
                            if let Some(mut stdin)=child.stdin.take() {
                                let _=stdin.write_all(ip.as_bytes());
                            }
                            let _=child.wait();
                        }
                    }
                },move |_|if let Some(s)=w.upgrade() {
                    s.window.close()
                });
            },5=> {
                let _ = spawn_helper(&["avalonos-alacritty", "--class", "AvalonOS-nmtui", "-e", "nmtui"]);
                self.window.close();
            },7=>self.open_email(),6=> {
                let w=Rc::downgrade(self);
                work(|| {
                    let mut runner = UiRunner;
                    let out = core::run(&mut runner, &["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"], true, 30).unwrap_or_default();
                    for line in out.lines() {
                        let f = core::nmcli_fields(line);
                        if f.len() >= 3 && f[2] == "connected" && (f[1] == "wifi" || f[1] == "ethernet") {
                            let _ = core::run(&mut runner, &["nmcli", "device", "disconnect", &f[0]], false, 30);
                            break;
                        }
                    }
                },move |_|if let Some(s)=w.upgrade() {
                    s.window.close()
                });
            },_=>()
        }
    }
    fn email_tls_visibility(&self) {
        let relay=!self.email_relay.text().is_empty(); let mode=self.email_tls.active().unwrap_or(0);
        self.email_tls_box.set_visible(relay); self.email_pin_box.set_visible(relay && mode == 1); self.email_ca_box.set_visible(relay && mode == 2);
        let saved=self.email_saved.borrow(); self.email_ca_installed.set_visible(relay && mode == 2 && saved.ca_set && saved.settings.tls_mode == email::TlsMode::Ca);
    }
    fn email_fill_tls(&self, saved: &email::Status) {
        self.email_tls.set_active(Some(match saved.settings.tls_mode { email::TlsMode::Public => 0, email::TlsMode::Pin => 1, email::TlsMode::Ca => 2 }));
        self.email_pin.set_text(&saved.settings.tls_pin); self.email_ca.set_text("");
    }
    fn email_busy(&self, busy: bool) {
        self.busy.set(busy); for b in &self.email_buttons { b.set_sensitive(!busy); }
    }
    fn open_email(self: &Rc<Self>) {
        self.resize((420,600)); self.stack.set_visible_child_name("email");
        if self.busy.get() { return; } self.email_busy(true);
        let w=Rc::downgrade(self);
        work(|| email::run_helper(email::HELPER, &["status"], None, 30), move |r| if let Some(s)=w.upgrade() {
            s.email_busy(false);
            if let Ok((0,text))=r {
                let saved=email::parse_status(&text);
                s.email_address.set_text(&saved.settings.address); s.email_relay.set_text(&saved.settings.relay);
                s.email_port.set_text(if saved.settings.port.is_empty() { "587" } else { &saved.settings.port });
                s.email_user.set_text(&saved.settings.user); s.email_password.set_text("");
                s.email_password.set_placeholder_text(Some(if saved.password_set { "saved, leave empty to keep" } else { "optional" }));
                s.email_fill_tls(&saved); *s.email_saved.borrow_mut()=saved; s.email_tls_visibility(); status(&s.email_status,"",false);
            } else { status(&s.email_status,"Could not load settings",true); }
        });
    }
    fn email_action(self: &Rc<Self>, action: usize) {
        if self.busy.get() { return; }
        let settings=email::Settings { address:self.email_address.text().to_string(), relay:self.email_relay.text().to_string(), port:self.email_port.text().to_string(), user:self.email_user.text().to_string(), tls_mode:match self.email_tls.active().unwrap_or(0) { 1 => email::TlsMode::Pin, 2 => email::TlsMode::Ca, _ => email::TlsMode::Public }, tls_pin:self.email_pin.text().to_string() };
        let choice = if action == 0 {
            let password=Secret::new(self.email_password.text().to_string());
            self.email_password.set_text("");
            let password_text=std::str::from_utf8(password.as_bytes()).expect("GTK text is UTF-8");
            let saved=self.email_saved.borrow();
            let validation=email::validate_address(&settings.address).and_then(|_| email::validate_relay(&settings.relay))
                .and_then(|_| if settings.relay.is_empty() { Ok(()) } else { email::validate_port(&settings.port) })
                .and_then(|_| email::validate_user(&settings.user))
                .and_then(|_| if settings.relay.is_empty() && !settings.user.is_empty() { Err(email::Field::User) } else { Ok(()) })
                .and_then(|_| if !password_text.is_empty() { email::validate_password(password_text) } else { Ok(()) })
                .and_then(|_| if settings.user.is_empty() && !password_text.is_empty() { Err(email::Field::Password) } else { Ok(()) });
            if let Err(field)=validation { status(&self.email_status,&email::message(email::Action::Save, &email::Outcome::Invalid(field)),true); return; }
            if settings.user.is_empty() { email::PasswordChoice::None }
            else if !password_text.is_empty() { email::PasswordChoice::New(password) }
            else if saved.password_set && settings.relay == saved.settings.relay && settings.port == saved.settings.port && settings.user == saved.settings.user { email::PasswordChoice::Keep }
            else { status(&self.email_status,&email::message(email::Action::Save, &email::Outcome::Invalid(email::Field::Password)),true); return; }
        } else { email::PasswordChoice::None };
        let ca = if action == 0 && !settings.relay.is_empty() {
            match settings.tls_mode {
                email::TlsMode::Pin => { if email::validate_pin(&settings.tls_pin).is_err() { status(&self.email_status,"Check the certificate fingerprint",true); self.email_pin.grab_focus(); return; } email::CaChoice::None },
                email::TlsMode::Ca => {
                    let path=self.email_ca.text(); let saved=self.email_saved.borrow();
                    if path.is_empty() && saved.ca_set && saved.settings.tls_mode == email::TlsMode::Ca { email::CaChoice::Keep }
                    else { match email::read_ca_file(path.as_str()) { Ok(data) => email::CaChoice::New(data), Err(_) => { status(&self.email_status,"Check the CA file",true); self.email_ca.grab_focus(); return; } } }
                }, _ => email::CaChoice::None
            }
        } else { email::CaChoice::None };
        let relay_empty=settings.relay.is_empty();
        self.email_busy(true); let w=Rc::downgrade(self);
        work(move || match action { 0 => email::save(email::PKEXEC,&settings,choice,ca), 1 => email::test(email::PKEXEC), _ => email::clear(email::PKEXEC) }, move |r| if let Some(s)=w.upgrade() {
            s.email_busy(false); s.email_password.set_text(""); let result=r.unwrap_or(email::Outcome::Unknown);
            let message=if action == 0 { email::save_message(&result, relay_empty) } else { email::message(if action == 1 { email::Action::Test } else { email::Action::Clear }, &result) };
            if result == email::Outcome::Ok && action != 1 {
                *s.email_saved.borrow_mut()=email::Status::default();
                let w=Rc::downgrade(&s); s.email_busy(true);
                work(|| email::run_helper(email::HELPER,&["status"],None,30),move |r| if let Some(s)=w.upgrade() {
                    s.email_busy(false); if let Ok((0,text))=r { let saved=email::parse_status(&text); s.email_password.set_placeholder_text(Some(if saved.password_set { "saved, leave empty to keep" } else { "optional" })); s.email_fill_tls(&saved); *s.email_saved.borrow_mut()=saved; s.email_tls_visibility(); }
                });
                if action == 2 { s.email_address.set_text(""); s.email_relay.set_text(""); s.email_port.set_text("587"); s.email_user.set_text(""); s.email_password.set_text(""); }
            }
            status(&s.email_status,&message,result != email::Outcome::Ok);
        });
    }
}
// A disposable-session smoke probe, enabled only by both explicit test hooks.
fn install_smoke_probe(window: &Rc<NetWin>) {
    if std::env::var("AVALONOS_TEST_HOOKS").ok().as_deref() != Some("1") {
        return;
    }
    let Ok(mode) = std::env::var("AVALONOS_NET_MENU_UI_PROBE") else { return; };
    let home_button = match mode.as_str() {
        "home-edit" => Some("Edit connections"),
        "home-copy" => Some("Copy IPv4"),
        "home-nmtui" => Some("nmtui"),
        "home-disconnect" => Some("Disconnect"),
        _ => None,
    };
    if let Some(label) = home_button {
        let weak = Rc::downgrade(window);
        glib::timeout_add_local_once(Duration::from_millis(100), move || {
            if let Some(ui) = weak.upgrade() {
                let mut next = ui.stack.child_by_name("home").and_then(|page| page.first_child());
                while let Some(widget) = next {
                    next = widget.next_sibling();
                    if let Ok(button) = widget.downcast::<gtk4::Button>() {
                        if button.label().as_deref() == Some(label) {
                            button.emit_clicked();
                            break;
                        }
                    }
                }
            }
        });
        return;
    }
    if mode == "vpn-success" {
        let Ok(runtime) = core::runtime_dir() else { return; };
        let report = runtime.join("avalonos-net-ui-probe");
        let on_close_runtime = runtime.clone();
        window.window.connect_close_request(move |_| {
            let ok = on_close_runtime.join("vpn-created").exists()
                && on_close_runtime.join("connection-activated").exists()
                && on_close_runtime.join("vpn-weak-warning").exists();
            if !report.exists() {
                let _ = std::fs::write(&report, if ok { "PASS" } else { "FAIL: VPN success did not activate" });
            }
            glib::Propagation::Proceed
        });
        let weak = Rc::downgrade(window);
        glib::timeout_add_local_once(Duration::from_millis(100), move || {
            if let Some(ui) = weak.upgrade() {
                ui.open_vpn_cfg();
                ui.vpn_name.set_text("public-test-vpn");
                ui.vpn_gateway.set_text("192.0.2.1");
                ui.vpn_psk.set_text(&format!("synthetic-{}", std::process::id()));
                ui.submit_vpn_cfg();
                if ui.cfg_status.text().contains("pre-shared key is under 20 characters") {
                    if let Ok(runtime) = core::runtime_dir() { let _ = std::fs::write(runtime.join("vpn-weak-warning"), "seen"); }
                }
            }
        });
        return;
    }
    if mode == "vpn-profile" || mode == "vpn-certificate" {
        let Ok(runtime) = core::runtime_dir() else { return; };
        let report = runtime.join("avalonos-net-ui-probe");
        let weak = Rc::downgrade(window);
        let phase = Cell::new(0_u8);
        glib::timeout_add_local(Duration::from_millis(100), move || {
            let Some(ui) = weak.upgrade() else { return glib::ControlFlow::Break; };
            let finish = |ok: bool, message: &str| {
                let text = if ok { "PASS".to_owned() } else { format!("FAIL: {message}") };
                let _ = std::fs::write(&report, text);
                ui.window.close();
                glib::ControlFlow::Break
            };
            match phase.get() {
                0 => { ui.open_vpn(); phase.set(1); }
                1 if !ui.busy.get() => {
                    if ui.vpn_status.text() != "1 IPsec VPN" {
                        return finish(false, "VPN list status");
                    }
                    if let Some(button) = ui.vpn_box.first_child().and_then(|w| w.downcast::<gtk4::Button>().ok()) {
                        button.emit_clicked();
                        phase.set(2);
                    } else { return finish(false, "missing VPN row"); }
                }
                2 if !ui.busy.get() => { ui.connect_selected_vpn(); phase.set(3); }
                3 if !ui.busy.get() => {
                    if mode == "vpn-certificate" {
                        return finish(ui.stack.visible_child_name().as_deref() == Some("vpn")
                            && ui.vpn_status.text() == "synthetic certificate failure"
                            && ui.vpn_status.has_css_class("err"), "certificate connection error");
                    }
                    if ui.stack.visible_child_name().as_deref() != Some("pass")
                        || ui.pass_title.text() != "public-test-vpn"
                        || ui.pass_status.text() != "pre-shared key required"
                        || gtk4::prelude::EntryExt::is_visible(&ui.pw) {
                        return finish(false, "VPN password prompt");
                    }
                    let test_secret = format!("synthetic-{}", std::process::id());
                    ui.pw.set_text(&test_secret);
                    ui.submit_password();
                    phase.set(4);
                }
                4 if !ui.busy.get() => {
                    if ui.pass_status.text() != "synthetic VPN failure" || !ui.pass_status.has_css_class("err") {
                        return finish(false, "VPN connection error");
                    }
                    ui.pass_back();
                    ui.disconnect_selected_vpn();
                    phase.set(5);
                }
                5 if !ui.busy.get() => {
                    if !runtime.join("vpn-disconnected").exists() || ui.vpn_status.text() != "1 IPsec VPN" {
                        return finish(false, "VPN disconnect and refresh");
                    }
                    ui.open_vpn_cfg();
                    ui.vpn_name.set_text("");
                    ui.vpn_gateway.set_text("");
                    ui.vpn_psk.set_text(&format!("synthetic-{}", std::process::id()));
                    ui.submit_vpn_cfg();
                    phase.set(6);
                }
                6 if !ui.busy.get() => {
                    if ui.cfg_status.text() != "invalid name or gateway" || !ui.cfg_status.has_css_class("err") {
                        return finish(false, "VPN configuration validation");
                    }
                    ui.vpn_auth.set_active_id(Some("certificate"));
                    let cert_visible = gtk4::prelude::WidgetExt::is_visible(&ui.vpn_cert);
                    let psk_hidden = !gtk4::prelude::WidgetExt::is_visible(&ui.vpn_psk);
                    if !cert_visible || !psk_hidden { return finish(false, "certificate field visibility"); }
                    ui.vpn_name.set_text("public-test-vpn");
                    ui.vpn_gateway.set_text("192.0.2.1");
                    ui.vpn_cert.set_text("");
                    ui.submit_vpn_cfg();
                    phase.set(7);
                }
                7 if !ui.busy.get() => {
                    return finish(ui.cfg_status.text() == "invalid certificate nickname"
                        && ui.cfg_status.has_css_class("err"), "certificate validation");
                }
                _ => (),
            }
            glib::ControlFlow::Continue
        });
        return;
    }
    if mode == "wifi-toggle" || mode == "wifi-forget" || mode == "wifi-connect" || mode == "wifi-success" {
        let Ok(runtime) = core::runtime_dir() else { return; };
        let report = runtime.join("avalonos-net-ui-probe");
        if mode == "wifi-success" {
            let on_close_runtime = runtime.clone();
            let on_close_report = report.clone();
            window.window.connect_close_request(move |_| {
                let ok = on_close_runtime.join("wifi-created").exists()
                    && on_close_runtime.join("connection-activated").exists();
                if !on_close_report.exists() {
                    let _ = std::fs::write(&on_close_report, if ok { "PASS" } else { "FAIL: Wi-Fi success did not activate" });
                }
                glib::Propagation::Proceed
            });
        }
        let weak = Rc::downgrade(window);
        let phase = Cell::new(0_u8);
        glib::timeout_add_local(Duration::from_millis(100), move || {
            let Some(ui) = weak.upgrade() else { return glib::ControlFlow::Break; };
            let finish = |ok: bool, message: &str| {
                let text = if ok { "PASS".to_owned() } else { format!("FAIL: {message}") };
                let _ = std::fs::write(&report, text);
                ui.window.close();
                glib::ControlFlow::Break
            };
            match phase.get() {
                0 => { ui.open_wifi(); phase.set(1); }
                1 if !ui.busy.get() => {
                    if mode == "wifi-toggle" {
                        ui.wifi_toggle.emit_clicked();
                        phase.set(2);
                    } else if mode == "wifi-connect" || mode == "wifi-success" {
                        let button = ui.ap_box.first_child()
                            .and_then(|w| w.downcast::<gtk4::Box>().ok())
                            .and_then(|row| row.first_child())
                            .and_then(|w| w.downcast::<gtk4::Button>().ok());
                        if let Some(button) = button { button.emit_clicked(); phase.set(5); }
                        else { return finish(false, "missing Wi-Fi row"); }
                    } else {
                        let forget = ui.ap_box.first_child()
                            .and_then(|w| w.downcast::<gtk4::Box>().ok())
                            .and_then(|row| row.last_child())
                            .and_then(|w| w.downcast::<gtk4::Button>().ok())
                            .filter(|button| button.label().as_deref() == Some("Forget"));
                        if let Some(button) = forget {
                            button.emit_clicked();
                            phase.set(4);
                        } else { return finish(false, "saved network has no Forget button"); }
                    }
                }
                2 if !ui.busy.get() => {
                    if ui.wifi_toggle.label().as_deref() != Some("Turn Wi-Fi on")
                        || ui.wifi_status.text() != "wifi off" {
                        return finish(false, "radio off status");
                    }
                    ui.wifi_toggle.emit_clicked();
                    phase.set(3);
                }
                3 if !ui.busy.get() => {
                    return finish(ui.wifi_toggle.label().as_deref() == Some("Turn Wi-Fi off")
                        && ui.wifi_status.text() == "1 network" && ui.ap_box.first_child().is_some(),
                        "radio on and rescan");
                }
                5 if !ui.busy.get() => {
                    if ui.stack.visible_child_name().as_deref() != Some("pass") {
                        return finish(false, "Wi-Fi password page");
                    }
                    ui.pw.set_text(&format!("synthetic-{}", std::process::id()));
                    ui.submit_password();
                    phase.set(6);
                }
                6 if !ui.busy.get() => {
                    if mode == "wifi-success" { return finish(false, "Wi-Fi connection did not close"); }
                    return finish(ui.pass_status.text() == "synthetic Wi-Fi failure"
                        && ui.pass_status.has_css_class("err")
                        && runtime.join("wifi-created").exists()
                        && runtime.join("wifi-deleted").exists(), "Wi-Fi connect error and cleanup");
                }
                4 if !ui.busy.get() => {
                    let row = ui.ap_box.first_child().and_then(|w| w.downcast::<gtk4::Box>().ok());
                    let forgotten = runtime.join("forgotten").exists();
                    let no_forget = row.and_then(|r| r.last_child())
                        .and_then(|w| w.downcast::<gtk4::Button>().ok())
                        .is_some_and(|button| button.label().as_deref() != Some("Forget"));
                    return finish(forgotten && no_forget && ui.wifi_status.text() == "1 network",
                        "forget and refresh");
                }
                _ => (),
            }
            glib::ControlFlow::Continue
        });
        return;
    }
    if mode != "1" { return; }
    let Ok(runtime) = core::runtime_dir() else { return; };
    let report = runtime.join("avalonos-net-ui-probe");
    let weak = Rc::downgrade(window);
    let phase = Cell::new(0_u8);
    let controls_passed = Cell::new(false);
    let control_details = RefCell::new(String::new());
    glib::timeout_add_local(Duration::from_millis(100), move || {
        let Some(ui) = weak.upgrade() else { return glib::ControlFlow::Break; };
        match phase.get() {
            0 => {
                ui.open_wifi();
                phase.set(1);
            }
            1 if !ui.busy.get() => {
                let button = ui.ap_box.first_child()
                    .and_then(|w| w.downcast::<gtk4::Box>().ok())
                    .and_then(|row| row.first_child())
                    .and_then(|w| w.downcast::<gtk4::Button>().ok());
                if let Some(button) = button {
                    button.emit_clicked();
                    phase.set(2);
                } else {
                    let _ = std::fs::write(&report, "FAIL: missing access point");
                    return glib::ControlFlow::Break;
                }
            }
            2 if !ui.busy.get() => {
                let on_password_page = ui.stack.visible_child_name().as_deref() == Some("pass");
                let masked = !gtk4::prelude::EntryExt::is_visible(&ui.pw);
                let required = ui.pass_status.text() == "password required";
                let entry_widget: gtk4::Widget = ui.pw.clone().upcast();
                let focused = gtk4::prelude::RootExt::focus(&ui.window)
                    .is_some_and(|widget| widget == entry_widget || widget.is_ancestor(&ui.pw));
                gtk4::prelude::RootExt::set_focus(&ui.window, None::<&gtk4::Widget>);
                let focus_loss_stays_open = ui.window.is_visible()
                    && ui.stack.visible_child_name().as_deref() == Some("pass");
                ui.pw.grab_focus();
                ui.submit_password();
                let empty_rejected = ui.pass_status.text() == "password required"
                    && ui.pass_status.has_css_class("err");
                ui.on_escape();
                let returned = ui.stack.visible_child_name().as_deref() == Some("wifi");
                ui.open_vpn_cfg();
                let config = ui.stack.visible_child_name().as_deref() == Some("vpncfg");
                ui.vpn_auth.set_active_id(Some("eap"));
                let eap_refused = ui.cfg_status.text() == EAP_UNSUPPORTED
                    && ui.cfg_status.has_css_class("err");
                ui.submit_vpn_cfg();
                let eap_not_submitted = !ui.busy.get() && ui.cfg_status.text() == EAP_UNSUPPORTED;
                ui.on_escape();
                let vpn = ui.stack.visible_child_name().as_deref() == Some("vpn");
                ui.connect_selected_vpn();
                let selection_required = ui.vpn_status.text() == "select a VPN first"
                    && ui.vpn_status.has_css_class("err");
                controls_passed.set(on_password_page && masked && required && focused && focus_loss_stays_open
                    && empty_rejected && returned && config && eap_refused
                    && eap_not_submitted && vpn && selection_required);
                *control_details.borrow_mut() = format!(
                    "password_page={on_password_page} masked={masked} required={required} focus={focused} focus_loss={focus_loss_stays_open} empty_rejected={empty_rejected} wifi_back={returned} vpn_config={config} eap={eap_refused} eap_submit={eap_not_submitted} vpn_back={vpn} selection={selection_required}"
                );
                ui.disconnect_selected_vpn();
                phase.set(3);
            }
            3 if !ui.busy.get() => {
                let no_vpn = ui.vpn_status.text() == "no VPN selected";
                ui.go_home();
                ui.home_action(1);
                let bluetooth = ui.home_status.text() == BLUETOOTH_POLICY
                    && ui.stack.visible_child_name().as_deref() == Some("home")
                    && ui.window.is_visible();
                let text = if controls_passed.get() && no_vpn && bluetooth {
                    "PASS".to_owned()
                } else {
                    format!("FAIL: {} no_vpn={no_vpn} bluetooth={bluetooth}", control_details.borrow())
                };
                let _ = std::fs::write(&report, text);
                return glib::ControlFlow::Break;
            }
            _ => (),
        }
        glib::ControlFlow::Continue
    });
}

pub fn run(stopped:Arc<AtomicBool>) -> Result<(),glib::BoolError> {
    glib::set_prgname(Some("AvalonOS-net"));
    gtk4::init()?;
    if let Some(display)=gdk::Display::default() {
        let css=gtk4::CssProvider::new();
        css.load_from_data(CSS);
        gtk4::style_context_add_provider_for_display(&display,&css,gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    let s=NetWin::new();
    let main_loop=glib::MainLoop::new(None,false);
    let q=main_loop.clone();
    s.window.connect_close_request(move |_| {
        q.quit();glib::Propagation::Proceed
    });
    let w=s.window.clone();
    glib::timeout_add_local(Duration::from_millis(100),move || {
        if stopped.load(Ordering::SeqCst) {
            w.close();glib::ControlFlow::Break
        }else {
            glib::ControlFlow::Continue
        }
    });
    s.window.present();
    install_smoke_probe(&s);
    main_loop.run();
    Ok(())
}
