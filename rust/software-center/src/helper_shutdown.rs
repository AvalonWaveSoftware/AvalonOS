//! Best-effort shutdown of the two Update Center helpers after closing the session.
use std::{sync::{Arc, Mutex, OnceLock, mpsc}, time::{Duration, Instant}};
use zbus::blocking::{connection::Builder, Connection, Proxy};

pub const UNITS: [&str; 2] = ["dnf5daemon-server.service", "flatpak-system-helper.service"];
/// A fakeable systemd interface. Calls must honor the supplied deadline.
pub trait SystemdBus {
    fn active(&mut self, unit: &str, deadline: Instant) -> std::result::Result<bool, String>;
    fn stop(&mut self, unit: &str, deadline: Instant) -> std::result::Result<(), String>;
}
/// Called only after close_session. Transaction state is rechecked before each stop.
pub fn stop_with_bus<B: SystemdBus>(bus: &mut B, transaction_running: &Mutex<bool>, deadline: Instant) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(running) = transaction_running.lock() else { return vec!["transaction state unavailable".into()]; };
    if *running { return errors; }
    for unit in UNITS {
        if Instant::now() >= deadline { break; }
        match bus.active(unit, deadline) {
            Ok(true) if Instant::now() < deadline => {
                if let Err(e) = bus.stop(unit, deadline) { errors.push(format!("{unit}: {e}")); }
            }
            Ok(_) => (),
            Err(e) => errors.push(format!("{unit}: {e}")),
        }
    }
    errors
}
struct Systemd { conn: Connection }
impl SystemdBus for Systemd {
    fn active(&mut self, unit: &str, _deadline: Instant) -> std::result::Result<bool, String> {
        let manager = Proxy::new(&self.conn, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager").map_err(|e| e.to_string())?;
        let path: zvariant::OwnedObjectPath = manager.call("GetUnit", &(unit,)).map_err(|e| e.to_string())?;
        let props = Proxy::new(&self.conn, "org.freedesktop.systemd1", path.as_str(), "org.freedesktop.DBus.Properties").map_err(|e| e.to_string())?;
        let state: zvariant::OwnedValue = props.call("Get", &("org.freedesktop.systemd1.Unit", "ActiveState")).map_err(|e| e.to_string())?;
        let state = String::try_from(state).map_err(|e| e.to_string())?;
        Ok(state == "active" || state == "activating" || state == "reloading")
    }
    fn stop(&mut self, unit: &str, _deadline: Instant) -> std::result::Result<(), String> {
        let manager = Proxy::new(&self.conn, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager").map_err(|e| e.to_string())?;
        let _: zvariant::OwnedObjectPath = manager.call("StopUnit", &(unit, "replace")).map_err(|e| e.to_string())?;
        Ok(())
    }
}
/// Best effort, at most three seconds; all failures are logged. The caller must
/// close its dnf session first and share the transaction mutex with its backend. The backend must hold this mutex throughout each transaction.
/// A dedicated connection bounds each systemd call independently.
pub fn stop_helper_daemons(_conn: &Connection, transaction_running: Arc<Mutex<bool>>) -> std::result::Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = Builder::system().and_then(|b| b.method_timeout(Duration::from_millis(400)).build()).map_err(|e| e.to_string()).map(|conn| stop_with_bus(&mut Systemd { conn }, &transaction_running, deadline));
        let _ = tx.send(result);
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(errors)) => for e in errors { eprintln!("avalonos-update-center: {e}"); },
        Ok(Err(e)) => eprintln!("avalonos-update-center: helper shutdown: {e}"),
        Err(_) => eprintln!("avalonos-update-center: helper shutdown timed out"),
    }
    Ok(())
}

/// State shared by transaction execution and helper shutdown.
pub fn transaction_state() -> Arc<Mutex<bool>> {
    static STATE: OnceLock<Arc<Mutex<bool>>> = OnceLock::new();
    Arc::clone(STATE.get_or_init(|| Arc::new(Mutex::new(false))))
}

/// Connect to systemd in a worker so even connecting is covered by the deadline.
pub fn stop_system_helpers() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let state = transaction_state();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = Builder::system()
            .and_then(|b| b.method_timeout(Duration::from_millis(400)).build())
            .map_err(|e| e.to_string())
            .map(|conn| stop_with_bus(&mut Systemd { conn }, &state, deadline));
        let _ = tx.send(result);
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(errors)) => for error in errors { eprintln!("avalonos-update-center: {error}"); },
        Ok(Err(error)) => eprintln!("avalonos-update-center: helper shutdown: {error}"),
        Err(_) => eprintln!("avalonos-update-center: helper shutdown timed out"),
    }
}
