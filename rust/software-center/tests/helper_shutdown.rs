use std::{sync::Mutex, time::{Duration, Instant}};
use software_center::helper_shutdown::{stop_with_bus, SystemdBus};
#[derive(Default)]
struct Bus { calls: Vec<String>, active: bool, fail: bool }
impl SystemdBus for Bus {
    fn active(&mut self, unit: &str, _: Instant) -> Result<bool, String> { self.calls.push(format!("get {unit}")); if self.fail { Err("denied".into()) } else { Ok(self.active) } }
    fn stop(&mut self, unit: &str, _: Instant) -> Result<(), String> { self.calls.push(format!("stop {unit} replace")); Ok(()) }
}
#[test]
fn stops_only_two_active_units_and_skips_inactive_or_transaction() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut b = Bus { active: true, ..Default::default() };
    assert!(stop_with_bus(&mut b, &Mutex::new(false), deadline).is_empty());
    assert_eq!(b.calls, ["get dnf5daemon-server.service", "stop dnf5daemon-server.service replace", "get flatpak-system-helper.service", "stop flatpak-system-helper.service replace"]);
    let mut b = Bus::default(); stop_with_bus(&mut b, &Mutex::new(false), deadline);
    assert_eq!(b.calls.len(), 2);
    let mut b = Bus::default(); stop_with_bus(&mut b, &Mutex::new(true), deadline);
    assert!(b.calls.is_empty());
    let mut b = Bus { fail: true, ..Default::default() };
    assert_eq!(stop_with_bus(&mut b, &Mutex::new(false), deadline).len(), 2);
}

#[test]
fn expired_deadline_skips_every_unit() {
    let mut bus = Bus { active: true, ..Default::default() };
    let result = stop_with_bus(&mut bus, &Mutex::new(false), Instant::now() - Duration::from_millis(1));
    assert!(result.is_empty());
    assert!(bus.calls.is_empty());
}
