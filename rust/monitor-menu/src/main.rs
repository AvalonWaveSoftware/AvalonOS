//! GTK4 monitor controls, singleton lifecycle, and offline test hooks.
use gtk::{gdk, gio, glib, pango, prelude::*};
use gtk4 as gtk;
use monitor_layout::{self as layout, Output};
use nix::{
    sys::signal::{self, SigSet, SigmaskHow, Signal},
    unistd::Pid,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

const APP_ID: &str = "AvalonOS-mon";
const OFF_REVERT_SECONDS: u32 = 10;

mod core;
use core::pid_matches;
/// Check the pidfile identity before toggling an existing instance.
fn already_running(path: &Path) -> bool {
    let pid = fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|p| *p > 0);
    let ours = pid.is_some_and(|p| {
        signal::kill(Pid::from_raw(p), None::<Signal>).is_ok()
            && fs::read(format!("/proc/{p}/cmdline")).is_ok_and(|raw| pid_matches(&raw))
    });
    let signalled = ours
        && signal::kill(Pid::from_raw(pid.unwrap_or_default()), Signal::SIGTERM).is_ok();
    let _ = fs::remove_file(path);
    signalled
}

/// Read palette values without executing shell syntax.
fn palette() -> Result<HashMap<String, String>, String> {
    let shipped = Path::new("/usr/share/AvalonOS/palette.env");
    let nearby = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../overlay/usr/share/AvalonOS/palette.env");
    let path = palette_path(
        std::env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1"),
        std::env::var_os("AVALONOS_PALETTE_ENV"),
        shipped,
        &nearby,
    );
    let data = fs::read_to_string(&path)
        .map_err(|e| format!("avalonos-monitor-menu: palette {}: {e}", path.display()))?;
    parse_palette(&data, &path)
}

/// Select the installed palette, source fallback, or explicitly gated test path.
fn palette_path(
    test_hooks: bool,
    override_path: Option<std::ffi::OsString>,
    shipped: &Path,
    nearby: &Path,
) -> PathBuf {
    if test_hooks {
        if let Some(path) = override_path.filter(|value| !value.is_empty()) {
            return path.into();
        }
    }
    if shipped.is_file() {
        shipped.to_path_buf()
    } else {
        nearby.to_path_buf()
    }
}
/// Validate all required color tokens before constructing CSS.
fn parse_palette(data: &str, path: &Path) -> Result<HashMap<String, String>, String> {
    let mut result = HashMap::new();
    for line in data.lines().map(str::trim) {
        if let Some((key, value)) = line.split_once('=') {
            if key.starts_with("AVALONOS_") && key.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            && value.len() == 7 && value.starts_with('#') && value[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
                result.insert(key.to_owned(), value.to_ascii_uppercase());
            }
        }
    }
    let required = [
        "AVALONOS_BG", "AVALONOS_BG_ALT", "AVALONOS_BORDER_IDLE",
        "AVALONOS_FG", "AVALONOS_NEON", "AVALONOS_ACCENT",
    ];
    let missing: Vec<_> = required.iter().copied()
        .filter(|key| !result.contains_key(*key)).collect();
    if !missing.is_empty() {
        return Err(format!(
            "avalonos-monitor-menu: palette {} lacks {}",
            path.display(), missing.join(", ")
        ));
    }
    Ok(result)
}
/// Translate the GTK3 palette rules to GTK4 CSS nodes.
fn css(p: &HashMap<String, String>) -> String {
    let bg = &p["AVALONOS_BG"];
    let fg = &p["AVALONOS_FG"];
    let neon = &p["AVALONOS_NEON"];
    let accent = &p["AVALONOS_ACCENT"];
    let alt = &p["AVALONOS_BG_ALT"];
    let blend = |i| {
        let a = u8::from_str_radix(&fg[i..i+2], 16).unwrap() as f64;
        let b = u8::from_str_radix(&bg[i..i+2], 16).unwrap() as f64;
        (a * 0.55 + b * 0.45).round_ties_even() as u8
    };
    let idle = format!("#{:02X}{:02X}{:02X}", blend(1), blend(3), blend(5));
    format!(r#"window {{ background: {bg}; border: 2px solid {accent}; }}
button {{ background: {alt}; color: {fg}; border: 1px solid {accent}; border-radius: 8px; padding: 8px 12px; font-family: "JetBrains Mono"; font-size: 12px; }}
button:hover {{ background: {accent}; color: {fg}; }}
label.title {{ color: {neon}; font-weight: bold; font-family: "JetBrains Mono"; }}
label.dim {{ color: {idle}; font-family: "JetBrains Mono"; font-size: 11px; }}
label.err {{ color: {accent}; font-family: "JetBrains Mono"; font-size: 11px; }}
label.out {{ color: {fg}; font-family: "JetBrains Mono"; font-size: 12px; }}
label.out.on {{ color: {neon}; }}
entry {{ background: {alt}; color: {fg}; border: 1px solid {accent}; border-radius: 8px; padding: 6px 8px; font-family: "JetBrains Mono"; caret-color: {neon}; }}
dropdown, dropdown * {{ font-family: "JetBrains Mono"; font-size: 12px; color: {fg}; background: {alt}; }}
scrolledwindow {{ background: {bg}; }}"#)
}

struct Menu {
    body: gtk::Box,
    err: gtk::Label,
    outputs: Vec<Output>,
    pending: Option<String>,
    timer: Option<glib::SourceId>,
    off_bar: Option<gtk::Box>,
}
type State = Rc<RefCell<Menu>>;
fn closes_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}
fn label(text: &str, class: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.add_css_class(class);
    l.set_xalign(0.0);
    l
}
fn row(name: &str, widget: &impl IsA<gtk::Widget>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let l = label(name, "dim");
    l.set_width_chars(9);
    row.append(&l);
    widget.set_hexpand(true);
    row.append(widget);
    row
}
/// Cancel the confirmation timer and remove its controls.
fn cancel(state: &State) -> Option<String> {
    let mut s = state.borrow_mut();
    if let Some(id) = s.timer.take() {
        id.remove();
    }
    if let Some(bar) = s.off_bar.take() {
        if bar.parent().is_some() {
            s.body.remove(&bar);
        }
    }
    s.pending.take()
}
/// Restore an unconfirmed output before closing or after timeout.
fn revert(state: &State) {
    if let Some(name) = cancel(state) {
        match layout::apply_output(&name, "on", &[], None) {
            Ok(()) => state.borrow().err.set_text(&format!("Restored {name} (off was not confirmed)")),
            Err(e) => state.borrow().err.set_text(&e.to_string()),
        }
        refresh(state);
    }
}
/// Apply an action and refresh only after a successful command.
fn apply(state: &State, name: &str, action: &str, args: &[String]) {
    match layout::apply_output(name, action, args, None) {
        Ok(()) => refresh(state),
        Err(e) => state.borrow().err.set_text(&e.to_string()),
    }
}
/// Create a selector whose initial value does not trigger an action.
fn dropdown(state: &State, name: &str, action: &str, values: Vec<String>, current: String) -> gtk::DropDown {
    let refs: Vec<_> = values.iter().map(String::as_str).collect();
    let d = gtk::DropDown::from_strings(&refs);
    d.set_selected(values.iter().position(|v| *v == current).unwrap_or(0) as u32);
    let state = state.clone();
    let name = name.to_owned();
    let action = action.to_owned();
    d.connect_selected_notify(move |d| {
        if let Some(v) = values.get(d.selected() as usize) {
            if *v != current {
                apply(&state, &name, &action, std::slice::from_ref(v));
            }
        }
    });
    d
}
/// Query the current layout and rebuild the displayed controls.
fn refresh(state: &State) {
    let result = layout::query_outputs();
    {
        let mut s = state.borrow_mut();
        match result {
            Ok(outputs) => {
                s.outputs = outputs;
                s.err.set_text("");
            },
            Err(e) => {
                s.outputs.clear();
                s.err.set_text(&e.to_string());
            }
        }
    }
    rebuild(state);
}
/// Render current outputs and the profile save controls.
fn rebuild(state: &State) {
    let s = state.borrow();
    while let Some(child) = s.body.first_child() {
        s.body.remove(&child);
    }
    if s.outputs.is_empty() {
        s.body.append(&label("No outputs reported.", "dim"));
    }
    for out in &s.outputs {
        let block = gtk::Box::new(gtk::Orientation::Vertical, 4);
        let head = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let title = label(&out.name, "out");
        if out.enabled {
            title.add_css_class("on");
        }
        title.set_hexpand(true);
        head.append(&title);
        let power = gtk::Button::with_label(if out.enabled {
            "Off"
        } else {
            "On"
        });
        let name = out.name.clone();
        let enabled = out.enabled;
        let st = state.clone();
        power.connect_clicked(move |_| {
            if !enabled {
                cancel(&st);
                apply(&st, &name, "on", &[]);
                return;
            }
            cancel(&st);
            if let Err(e) = layout::apply_output(&name, "off", &[], None) {
                st.borrow().err.set_text(&e.to_string());
                return;
            }
            st.borrow_mut().pending = Some(name.clone());
            refresh(&st);
            st.borrow().err.set_text(&format!("{name} off — confirm within {OFF_REVERT_SECONDS}s or it will be restored"));
            let bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let keep = gtk::Button::with_label("Keep off");
            let undo = gtk::Button::with_label("Undo");
            let st2 = st.clone();
            keep.connect_clicked(move |_| {
                cancel(&st2);
                refresh(&st2);
            });
            let st2 = st.clone();
            undo.connect_clicked(move |_| {
                revert(&st2);
            });
            bar.append(&keep);
            bar.append(&undo);
            st.borrow().body.append(&bar);
            st.borrow_mut().off_bar = Some(bar);
            let st2 = st.clone();
            let id = glib::timeout_add_seconds_local_once(OFF_REVERT_SECONDS, move || {
                st2.borrow_mut().timer.take();
                revert(&st2);
            });
            st.borrow_mut().timer = Some(id);
        });
        head.append(&power);
        block.append(&head);
        let desc = core::description(&out.make, &out.model, out.serial.as_deref(), out.enabled);
        let sub = label(&desc, "dim");
        sub.set_ellipsize(pango::EllipsizeMode::End);
        block.append(&sub);
        if out.enabled {
            let current = out.current_mode.as_ref().map(|m| layout::format_mode(m, false)).unwrap_or_default();
            let modes = core::unique(out.modes.iter().map(|m| layout::format_mode(m, false)));
            block.append(&row("Mode", &dropdown(state, &out.name, "mode", modes, current)));
            let scale = core::scale_text(out.scale);
            let scales = core::choices(&scale, &layout::SCALE_PRESETS);
            block.append(&row("Scale", &dropdown(state, &out.name, "scale", scales, scale)));
            block.append(&row("Rotation", &dropdown(state, &out.name, "transform", layout::TRANSFORMS.iter().map(ToString::to_string).collect(), out.transform.clone().unwrap_or_else(|| "normal".into()))));
            let pos = gtk::Box::new(gtk::Orientation::Horizontal, 4);
            let x = gtk::Entry::new();
            let y = gtk::Entry::new();
            x.set_width_chars(6);
            y.set_width_chars(6);
            x.set_text(&out.x.map(|v| v.to_string()).unwrap_or_else(|| "None".into()));
            y.set_text(&out.y.map(|v| v.to_string()).unwrap_or_else(|| "None".into()));
            let set = gtk::Button::with_label("Set");
            let auto = gtk::Button::with_label("Auto");
            let st = state.clone();
            let name = out.name.clone();
            let xx = x.clone();
            let yy = y.clone();
            set.connect_clicked(move |_| apply(&st, &name, "position", &[xx.text().trim().into(), yy.text().trim().into()]));
            let st = state.clone();
            let name = out.name.clone();
            auto.connect_clicked(move |_| apply(&st, &name, "position", &["auto".into()]));
            pos.append(&x);
            pos.append(&gtk::Label::new(Some(",")));
            pos.append(&y);
            pos.append(&set);
            pos.append(&auto);
            block.append(&row("Position", &pos));
        }
        s.body.append(&block);
    }
    let savebox = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let entry = gtk::Entry::new();
    let profile_name = if s.outputs.is_empty() {
        "avalonos".to_owned()
    } else {
        layout::default_profile_name(&s.outputs)
    };
    entry.set_text(&profile_name);
    entry.set_placeholder_text(Some("profile name"));
    let save = gtk::Button::with_label("Save as kanshi profile");
    let st = state.clone();
    let e = entry.clone();
    save.connect_clicked(move |_| {
        let profile = e.text();
        let profile = profile.trim();
        match layout::save_current_profile(profile, None, None, true) {
            Ok(path) => st.borrow().err.set_text(&format!("Saved {profile} to {}", path.display())),
            Err(e) => st.borrow().err.set_text(&e.to_string()),
        }
    });
    savebox.append(&entry);
    savebox.append(&save);
    s.body.append(&savebox);
}
/// Find a widget in the small test-only control traversal.
fn nth_child(parent: &gtk::Widget, index: usize) -> Option<gtk::Widget> {
    let mut child = parent.first_child();
    for _ in 0..index {
        child = child?.next_sibling();
    }
    child
}

// Exercise real controls only when explicitly enabled by the offline harness.
/// Activate a real widget for the isolated compositor smoke test.
fn test_control(body: &gtk::Box, action: &str) {
    let parent: gtk::Widget = body.clone().upcast();
    if action == "save" {
        if let Some(button) = parent.last_child().and_then(|w| w.last_child()).and_downcast::<gtk::Button>() {
            button.emit_clicked();
        }
        return;
    }
    let Some(block) = parent.first_child() else {
        return
    };
    if matches!(action, "power" | "power-keep" | "power-undo") {
        if let Some(button) = block.first_child().and_then(|w| w.last_child()).and_downcast::<gtk::Button>() {
            button.emit_clicked();
        }
        if action != "power" {
            if let Some(bar) = parent.last_child() {
                let control = if action == "power-keep" {
                    bar.first_child()
                } else {
                    bar.last_child()
                };
                if let Some(button) = control.and_downcast::<gtk::Button>() {
                    button.emit_clicked();
                }
            }
        }
        return;
    }
    let row = match action {
        "mode" => 2, "scale" => 3, "rotation" => 4, "position" | "auto" => 5, _ => return
    };
    let Some(control) = nth_child(&block, row).and_then(|w| w.last_child()) else {
        return
    };
    match action {
        "mode" | "scale" | "rotation" => {
            if let Ok(dropdown) = control.downcast::<gtk::DropDown>() {
                let target = if action == "scale" {
                    0
                } else {
                    1
                };
                dropdown.set_selected(target);
            }
        }
        "position" => {
            if let Some(x) = nth_child(&control, 0).and_downcast::<gtk::Entry>() {
                x.set_text("-1920");
            }
            if let Some(y) = nth_child(&control, 2).and_downcast::<gtk::Entry>() {
                y.set_text("-100");
            }
            if let Some(button) = nth_child(&control, 3).and_downcast::<gtk::Button>() {
                button.emit_clicked();
            }
        }
        "auto" => if let Some(button) = nth_child(&control, 4).and_downcast::<gtk::Button>() {
            button.emit_clicked();
        },
        _ => (),
    }
}
// A gated, headless projection of the same data used to construct the controls.
// It lets the offline parity driver compare the GTK3 widgets with the Rust model.
/// Project presentation decisions for the fixture parity gate.
fn snapshot(text_mode: bool) -> Result<(), String> {
    let result = if text_mode {
        let path = std::env::var_os("MONITOR_FIXTURE").ok_or("MONITOR_FIXTURE is not set")?;
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        layout::parse_outputs_text(&text)
    } else {
        layout::query_outputs()
    };
    let (outputs, error) = match result {
        Ok(outputs) => (outputs, String::new()),
        Err(error) => (Vec::new(), error.to_string()),
    };
    let mut blocks = Vec::new();
    for out in &outputs {
        let mut item = serde_json::json!({
            "name": out.name, "description": core::description(&out.make, &out.model, out.serial.as_deref(), out.enabled),
            "power": if out.enabled {
                "Off"
            } else {
                "On"
            },
            "enabled": out.enabled,
            "title_classes": if out.enabled {
                vec!["out", "on"]
            } else {
                vec!["out"]
            },
        });
        if out.enabled {
            let modes = core::unique(out.modes.iter().map(|m| layout::format_mode(m, false)));
            let mode = out.current_mode.as_ref().map(|m| layout::format_mode(m, false)).unwrap_or_default();
            let scale = core::scale_text(out.scale);
            let scales = core::choices(&scale, &layout::SCALE_PRESETS);
            let rotation = out.transform.clone().unwrap_or_else(|| "normal".into());
            let transforms: Vec<String> = layout::TRANSFORMS.iter().map(ToString::to_string).collect();
            item["mode_index"] = serde_json::json!(modes.iter().position(|s| s == &mode).unwrap_or(0));
            item["scale_index"] = serde_json::json!(scales.iter().position(|s| s == &scale).unwrap_or(0));
            item["rotation_index"] = serde_json::json!(transforms.iter().position(|s| s == &rotation).unwrap_or(0));
            item["modes"] = serde_json::json!(modes);
            item["scales"] = serde_json::json!(scales);
            item["rotations"] = serde_json::json!(transforms);
            item["sections"] = serde_json::json!(["Mode", "Scale", "Rotation", "Position"]);
            item["position_buttons"] = serde_json::json!(["Set", "Auto"]);
            item["x"] = serde_json::json!(out.x.map(|v| v.to_string()).unwrap_or_else(|| "None".into()));
            item["y"] = serde_json::json!(out.y.map(|v| v.to_string()).unwrap_or_else(|| "None".into()));
        }
        blocks.push(item);
    }
    let profile = if outputs.is_empty() {
        "avalonos".to_owned()
    } else {
        layout::default_profile_name(&outputs)
    };
    println!("{}", serde_json::json!({
        "blocks": blocks, "empty": outputs.is_empty(), "profile": profile, "save_label": "Save as kanshi profile", "error": error
    }));
    Ok(())
}
fn main() {
    let arg = std::env::args().nth(1);
    if std::env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1") && matches!(arg.as_deref(), Some("--snapshot" | "--snapshot-text")) {
        if let Err(e) = snapshot(arg.as_deref() == Some("--snapshot-text")) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) else {
        eprintln!("avalonos-monitor-menu: XDG_RUNTIME_DIR is not set");
        std::process::exit(1)
    };
    let pal = match palette() {
        Ok(p) => p, Err(e) => {
            eprintln!("{e}");
            std::process::exit(1)
        }
    };
    let pidfile = PathBuf::from(runtime).join("avalonos-mon.pid");
    if already_running(&pidfile) {
        return;
    }
    glib::set_prgname(Some(APP_ID));
    glib::set_application_name(APP_ID);
    let mut signals = SigSet::empty();
    for sig in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        signals.add(sig);
    }
    if let Err(e) = signal::pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&signals), None) {
        eprintln!("avalonos-monitor-menu: {e}");
        std::process::exit(1);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if signals.wait().is_ok() {
            let _ = tx.send(());
        }
    });
    if let Err(e) = fs::write(&pidfile, std::process::id().to_string()) {
        eprintln!("avalonos-monitor-menu: {e}");
        std::process::exit(1);
    }
    let app = gtk::Application::new(None::<&str>, gio::ApplicationFlags::NON_UNIQUE);
    let rx = Rc::new(RefCell::new(rx));
    app.connect_activate(move |app| {
        let provider = gtk::CssProvider::new();
        provider.load_from_data(&css(&pal));
        if let Some(display) = gdk::Display::default() {
            gtk::style_context_add_provider_for_display(&display, &provider, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
        }
        let win = gtk::ApplicationWindow::builder().application(app).title("Monitors").decorated(false).default_width(420).default_height(520).resizable(false).build();
        let frame = gtk::Box::new(gtk::Orientation::Vertical, 8);
        frame.set_margin_top(12);
        frame.set_margin_bottom(12);
        frame.set_margin_start(12);
        frame.set_margin_end(12);
        frame.append(&label("Monitors", "title"));
        let body = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
        scroll.set_vexpand(true);
        scroll.set_child(Some(&body));
        frame.append(&scroll);
        let err = label("", "err");
        err.set_wrap(true);
        frame.append(&err);
        win.set_child(Some(&frame));
        let state = Rc::new(RefCell::new(Menu {
            body,
            err,
            outputs: Vec::new(),
            pending: None,
            timer: None,
            off_bar: None,
        }));
        refresh(&state);
        let st = state.clone();
        win.connect_close_request(move |_| {
            revert(&st);
            glib::Propagation::Proceed
        });
        let key = gtk::EventControllerKey::new();
        let w = win.clone();
        key.connect_key_pressed(move |_, k, _, _| {
            if closes_on_key(k) {
                w.close();
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(key.clone());
        if std::env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1") {
            if let Some(path) = std::env::var_os("AVALONOS_MONITOR_READY_FILE") {
                let state = state.clone();
                win.connect_map(move |_| {
                    if let Some(status) = std::env::var_os("AVALONOS_MONITOR_STATUS_FILE") {
                        let _ = fs::write(status, state.borrow().err.text().as_bytes());
                    }
                    let _ = fs::write(&path, "mapped\n");
                });
            }
            if std::env::var("AVALONOS_MONITOR_TEST_ACTION").as_deref() == Ok("escape") {
                win.connect_map(move |_| {
                    let key = key.clone();
                    glib::idle_add_local_once(move || {
                        let _: bool = key.emit_by_name(
                            "key-pressed",
                            &[&65307_u32, &0_u32, &gdk::ModifierType::empty()],
                        );
                        if let Some(path) = std::env::var_os("AVALONOS_MONITOR_ACTION_FILE") {
                            let _ = fs::write(path, "done\n");
                        }
                    });
                });
            } else if let Ok(action) = std::env::var("AVALONOS_MONITOR_TEST_ACTION") {
                let body = state.borrow().body.clone();
                let state = state.clone();
                glib::idle_add_local_once(move || {
                    test_control(&body, &action);
                    if let Some(status) = std::env::var_os("AVALONOS_MONITOR_STATUS_FILE") {
                        let _ = fs::write(status, state.borrow().err.text().as_bytes());
                    }
                    if let Some(path) = std::env::var_os("AVALONOS_MONITOR_STATE_FILE") {
                        let current = state.borrow();
                        let value = format!("pending={} timer={} bar={}", current.pending.is_some(), current.timer.is_some(), current.off_bar.is_some());
                        let _ = fs::write(path, value);
                    }
                    if let Some(path) = std::env::var_os("AVALONOS_MONITOR_ACTION_FILE") {
                        let _ = fs::write(path, "done\n");
                    }
                });
            }
        }
        win.present();
        let w = win.clone();
        let rx = rx.clone();
        glib::timeout_add_local(Duration::from_millis(100), move || {
            if rx.borrow().try_recv().is_ok() {
                w.close();
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        });
    });
    let status = app.run_with_args::<&str>(&[]);
    let _ = fs::remove_file(pidfile);
    std::process::exit(i32::from(status.get()));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn menu_chrome_and_niri_rule_match_reference() {
        let source = include_str!("main.rs");
        assert!(!source.contains(["Changes are temporary until ", "saved as a kanshi profile"].concat().as_str()));
        assert!(!source.contains(["Writes ~/.config/kanshi/config ", "(0600) and reloads kanshi."].concat().as_str()));
        assert!(!source.contains(["set_app_", "paintable"].concat().as_str()));
        assert!(source.contains("Save as kanshi profile"));
        let config = include_str!("../../../overlay/etc/niri/config.kdl");
        let rule = config.split("match app-id=\"^AvalonOS-mon$\"").nth(1).unwrap();
        let rule = rule.split("window-rule").next().unwrap();
        assert!(rule.contains("focus-ring { off; }") || rule.contains("focus-ring { off }"));
    }
    #[test]
    fn pid_identity_rejects_unrelated_processes() {
        assert!(!pid_matches(b"python3\0monitor-menu-test.py\0"));
        assert!(!pid_matches(b"/usr/bin/editor\0/tmp/monitor-menu-backup\x00"));
    }
    #[test]
    fn pid_identity_accepts_old_and_new_menu() {
        assert!(pid_matches(b"python3\0/usr/share/AvalonOS/monitor-menu\0"));
        assert!(pid_matches(b"/usr/libexec/avalonos/avalonos-monitor-menu\0"));
        assert!(pid_matches(b"AvalonOS-mon\0"));
    }
    #[test]
    fn escape_closes_and_other_keys_propagate() {
        assert!(closes_on_key(gdk::Key::Escape));
        assert!(!closes_on_key(gdk::Key::Return));
    }
    #[test]
    fn off_timeout_is_ten_seconds() {
        assert_eq!(OFF_REVERT_SECONDS, 10);
    }
    #[test]
    fn palette_override_is_only_used_with_test_hooks() {
        let shipped = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../overlay/usr/share/AvalonOS/palette.env"));
        let fallback = Path::new("/nonexistent/nearby-palette");
        let override_path = Some(std::ffi::OsString::from("/fake/palette"));
        assert_eq!(palette_path(false, override_path.clone(), shipped, fallback), shipped);
        assert_eq!(palette_path(true, override_path, shipped, fallback), Path::new("/fake/palette"));
        assert_eq!(palette_path(false, None, Path::new("/nonexistent/shipped"), fallback), fallback);
    }
    #[test]
    fn palette_parser_uses_required_tokens_and_ignores_invalid_lines() {
        let data = include_str!("../../../overlay/usr/share/AvalonOS/palette.env");
        let palette = parse_palette(data, Path::new("palette.env")).unwrap();
        assert_eq!(palette["AVALONOS_ACCENT"], "#C2185B");
        assert_eq!(palette["AVALONOS_BG"], "#0A1628");
        assert_eq!(palette["AVALONOS_NEON"], "#39FF14");
        let bad = parse_palette("AVALONOS_BG=evil\n", Path::new("missing"));
        assert!(bad.unwrap_err().contains("lacks AVALONOS_BG"));
    }
    #[test]
    fn palette_css_uses_accent_and_paints_backgrounds() {
        let p = [("AVALONOS_BG", "#0A1628"), ("AVALONOS_FG", "#FFFFFF"), ("AVALONOS_BG_ALT", "#111111"), ("AVALONOS_NEON", "#39FF14"), ("AVALONOS_ACCENT", "#C2185B")].into_iter().map(|(k,v)| (k.to_string(),v.to_string())).collect();
        let css = css(&p);
        assert!(css.contains("window { background: #0A1628; border: 2px solid #C2185B;"));
        assert!(css.contains("scrolledwindow { background: #0A1628; }"));
        assert!(css.contains("label.title { color: #39FF14"));
        let borders: Vec<_> = css.split("border: ").skip(1)
            .map(|part| part.split(';').next().unwrap())
            .collect();
        assert_eq!(borders.len(), 3);
        for border in borders {
            assert!(border == "1px solid #C2185B" || border == "2px solid #C2185B");
        }
        assert!(!css.contains("solid #39FF14"));
    }
}
