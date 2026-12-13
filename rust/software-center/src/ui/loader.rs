//! Background acquisition for the data-backed tabs.
use std::{panic::{catch_unwind, AssertUnwindSafe}, sync::mpsc::{self, Receiver, Sender, TryRecvError}, thread};
use crate::{catalog::{self, CatalogResult}, inventory::{self, InstalledResult, SourcesResult}, sanitize::sanitize_text};

pub enum LoadReply { Catalog(CatalogResult), Installed(InstalledResult), Sources(SourcesResult) }

fn failure(kind: usize) -> LoadReply {
    let message = sanitize_text("Loading failed: background worker unavailable", false);
    match kind {
        0 => LoadReply::Catalog(CatalogResult { apps: Vec::new(), failed_sources: vec![message] }),
        1 => LoadReply::Installed(InstalledResult { items: Vec::new(), failed_sources: vec![message] }),
        _ => LoadReply::Sources(SourcesResult { sources: Vec::new(), failed: vec![message] }),
    }
}

pub struct Loader { demo: bool, tx: Sender<LoadReply>, rx: Receiver<LoadReply>, pending: [bool; 3] }
impl Loader {
    pub fn new(demo: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        Self { demo, tx, rx, pending: [false; 3] }
    }
    fn request(&mut self, kind: usize) {
        if self.pending[kind] { return; }
        self.pending[kind] = true;
        let tx = self.tx.clone();
        let demo = self.demo;
        // Dropping the handle detaches the worker; it owns no UI state.
        if thread::Builder::new().spawn(move || {
            let reply = catch_unwind(AssertUnwindSafe(|| match kind {
                0 => LoadReply::Catalog(catalog::load_catalog(demo)),
                1 => LoadReply::Installed(inventory::load_installed(demo)),
                _ => LoadReply::Sources(inventory::load_sources(demo)),
            })).unwrap_or_else(|_| failure(kind));
            let _ = tx.send(reply);
        }).is_err() {
            // The receiver remains live; deliver spawn failures through the same path.
            if self.tx.send(failure(kind)).is_err() { self.pending[kind] = false; }
        }
    }
    pub fn request_catalog(&mut self) { self.request(0); }
    pub fn request_installed(&mut self) { self.request(1); }
    pub fn request_sources(&mut self) { self.request(2); }
    pub fn is_pending(&self, kind: usize) -> bool { self.pending.get(kind).copied().unwrap_or(false) }
    pub fn poll(&mut self) -> Vec<LoadReply> {
        let mut replies = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(reply) => {
                    let kind = match &reply { LoadReply::Catalog(_) => 0, LoadReply::Installed(_) => 1, LoadReply::Sources(_) => 2 };
                    self.pending[kind] = false;
                    replies.push(reply);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    for kind in 0..self.pending.len() {
                        if self.pending[kind] { self.pending[kind] = false; replies.push(failure(kind)); }
                    }
                    break;
                }
            }
        }
        replies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disconnected_pending_worker_reports_failure_once() {
        let mut loader = Loader::new(true);
        let (tx, rx) = mpsc::channel();
        drop(tx);
        loader.rx = rx;
        loader.pending[0] = true;
        let replies = loader.poll();
        assert!(matches!(&replies[..], [LoadReply::Catalog(result)] if !result.failed_sources.is_empty()));
        assert!(loader.poll().is_empty());
    }
    #[test]
    fn duplicate_request_is_coalesced() {
        let mut loader = Loader::new(true);
        loader.request_catalog();
        loader.request_catalog();
        let reply = loader.rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert!(matches!(reply, LoadReply::Catalog(_)));
        assert!(matches!(loader.rx.try_recv(), Err(TryRecvError::Empty)));
    }
}
