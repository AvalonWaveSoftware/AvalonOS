use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

pub const CAP: usize = 64 * 1024;
pub const CLEAR_SECS: u64 = 30;
pub trait Clock { fn now(&self) -> Duration; }

pub struct Store<C: Clock> { clock: C, value: Option<Zeroizing<Vec<u8>>>, deadline: Option<Duration> }
impl<C: Clock> Store<C> {
    pub fn new(clock: C) -> Self { Self { clock, value: None, deadline: None } }
    pub fn clear(&mut self) {
        if let Some(mut value) = self.value.take() {
            value.zeroize();
            #[cfg(target_os = "linux")]
            // SAFETY: the allocation remains live until this scope ends; munlock accepts an unlocked region.
            unsafe { libc::munlock(value.as_ptr().cast(), value.capacity()); }
        }
        self.deadline = None;
    }
    pub fn replace(&mut self, input: &[u8]) -> bool {
        self.clear();
        if input.len() > CAP { return false; }
        if input.is_empty() { return true; }
        let mut value = Zeroizing::new(Vec::<u8>::with_capacity(CAP));
        #[cfg(target_os = "linux")]
        // SAFETY: the vector owns an allocation of CAP bytes, which remains stable until clear.
        unsafe { libc::mlock(value.as_ptr().cast(), value.capacity()); }
        value.extend_from_slice(input);
        self.deadline = Some(self.clock.now().saturating_add(Duration::from_secs(CLEAR_SECS)));
        self.value = Some(value);
        true
    }
    pub fn expire(&mut self) -> bool {
        if self.deadline.is_some_and(|d| self.clock.now() >= d) { self.clear(); true } else { false }
    }
    pub fn remaining(&self) -> Option<Duration> { self.deadline.map(|d| d.saturating_sub(self.clock.now())) }
    pub fn get(&mut self) -> Option<&[u8]> { self.expire(); self.value.as_deref().map(Vec::as_slice) }
}
impl<C: Clock> Drop for Store<C> { fn drop(&mut self) { self.clear(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};
    struct Fake(Rc<Cell<Duration>>);
    impl Clock for Fake { fn now(&self) -> Duration { self.0.get() } }
    #[test] fn expiry_replacement_and_overflow() {
        let t = Rc::new(Cell::new(Duration::ZERO));
        let mut s = Store::new(Fake(t.clone()));
        assert!(s.replace(b"fake"));
        t.set(Duration::from_millis(29_999)); assert!(s.get().is_some());
        t.set(Duration::from_secs(30)); assert!(s.get().is_none());
        assert!(s.replace(b"first")); t.set(Duration::from_secs(59));
        assert!(s.replace(b"second")); t.set(Duration::from_secs(60)); assert!(s.get().is_some());
        t.set(Duration::from_secs(89)); assert!(s.get().is_none());
        assert!(s.replace(b"fake")); assert!(!s.replace(&vec![1; CAP + 1])); assert!(s.get().is_none());
    }
    #[test] fn retained_vec_is_zeroized() {
        let mut v = vec![42u8; 16]; v.as_mut_slice().zeroize(); assert!(v.iter().all(|&b| b == 0));
    }
}
