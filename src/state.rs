#![allow(dead_code, unused_imports)]

//! État RAM + checkpoint JSON atomique

use crate::dedup::{DedupSet, Hash};
use crate::errors::StateError;
use crate::types::{Host, UrlId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use parking_lot::RwLock as PLRwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub rng_seed: u64,
    pub url_counter: u64,
    pub secret_counter: u64,
    pub incomplete_hosts: Vec<(String, u8)>,
    pub counters: Counters,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Counters {
    pub urls_seen: u64,
    pub urls_processed: u64,
    pub requests_sent: u64,
    pub responses_ok: u64,
    pub responses_failed: u64,
    pub secrets_found: u64,
    pub secrets_validated: u64,
    pub findings_crit: u64,
    pub findings_high: u64,
    pub findings_med: u64,
    pub findings_low: u64,
    pub submit_failed: u64,
}

pub struct State {
    pub url_dedup: DedupSet,
    pub body_dedup: DedupSet,
    pub secret_dedup: DedupSet,
    pub url_counter: AtomicU64,
    pub secret_counter: AtomicU64,
    pub counters: Arc<PLRwLock<Counters>>,
    checkpoint_path: PathBuf,
}

impl State {
    pub fn new(run_dir: &Path) -> Self {
        Self {
            url_dedup: DedupSet::with_capacity(1_000_000),
            body_dedup: DedupSet::with_capacity(100_000),
            secret_dedup: DedupSet::with_capacity(10_000),
            url_counter: AtomicU64::new(1),
            secret_counter: AtomicU64::new(1),
            counters: Arc::new(PLRwLock::new(Counters::default())),
            checkpoint_path: run_dir.join("checkpoint.json"),
        }
    }

    pub fn next_url_id(&self) -> UrlId {
        UrlId(self.url_counter.fetch_add(1, Ordering::Relaxed))
    }

    pub fn insert_url(&self, hash: Hash) -> bool {
        self.url_dedup.insert(hash)
    }

    pub fn contains_url(&self, hash: &Hash) -> bool {
        self.url_dedup.contains(hash)
    }

    pub fn insert_body(&self, hash: Hash) -> bool {
        self.body_dedup.insert(hash)
    }

    pub fn insert_secret(&self, hash: Hash) -> bool {
        self.secret_dedup.insert(hash)
    }

    pub fn inc_urls_seen(&self) {
        self.counters.write().urls_seen += 1;
    }

    pub fn inc_urls_processed(&self) {
        self.counters.write().urls_processed += 1;
    }

    pub fn inc_requests_sent(&self) {
        self.counters.write().requests_sent += 1;
    }

    pub fn inc_responses_ok(&self) {
        self.counters.write().responses_ok += 1;
    }

    pub fn inc_responses_failed(&self) {
        self.counters.write().responses_failed += 1;
    }

    pub fn inc_secrets_found(&self) {
        self.counters.write().secrets_found += 1;
    }

    pub fn inc_secrets_validated(&self) {
        self.counters.write().secrets_validated += 1;
    }

    pub fn inc_finding(&self, severity: crate::types::Severity) {
        let mut c = self.counters.write();
        match severity {
            crate::types::Severity::Crit => c.findings_crit += 1,
            crate::types::Severity::High => c.findings_high += 1,
            crate::types::Severity::Med => c.findings_med += 1,
            crate::types::Severity::Low => c.findings_low += 1,
        }
    }

    pub fn inc_submit_failed(&self) {
        self.counters.write().submit_failed += 1;
    }

    pub fn snapshot_counters(&self) -> Counters {
        self.counters.read().clone()
    }

    pub fn save_checkpoint(&self, rng_seed: u64, incomplete_hosts: Vec<(String, u8)>) -> Result<(), StateError> {
        let checkpoint = Checkpoint {
            rng_seed,
            url_counter: self.url_counter.load(Ordering::Relaxed),
            secret_counter: self.secret_counter.load(Ordering::Relaxed),
            incomplete_hosts,
            counters: self.snapshot_counters(),
        };

        let json = serde_json::to_string_pretty(&checkpoint)
            .map_err(|e| StateError::Io(std::io::Error::new(std::io::ErrorKind::Other, e)))?;

        let tmp_path = self.checkpoint_path.with_extension("tmp");
        let mut file = File::create(&tmp_path)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &self.checkpoint_path)?;
        Ok(())
    }

    pub fn load_checkpoint(&self) -> Result<Option<Checkpoint>, StateError> {
        if !self.checkpoint_path.exists() {
            return Ok(None);
        }

        match fs::read_to_string(&self.checkpoint_path) {
            Ok(content) => {
                match serde_json::from_str::<Checkpoint>(&content) {
                    Ok(cp) => {
                        self.url_counter.store(cp.url_counter, Ordering::Relaxed);
                        self.secret_counter.store(cp.secret_counter, Ordering::Relaxed);
                        *self.counters.write() = cp.counters.clone();
                        Ok(Some(cp))
                    }
                    Err(_) => Err(StateError::CorruptedCheckpoint),
                }
            }
            Err(e) => Err(StateError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_state_url_dedup() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());
        
        let hash = crate::dedup::hash_string("http://example.com");
        assert!(state.insert_url(hash));
        assert!(!state.insert_url(hash));
        assert!(state.contains_url(&hash));
    }

    #[test]
    fn test_checkpoint_save_load() {
        let dir = tempdir().unwrap();
        let state = State::new(dir.path());
        
        state.inc_urls_seen();
        state.inc_urls_seen();
        state.inc_responses_ok();
        
        state.save_checkpoint(12345, vec![("example.com".into(), 2)]).unwrap();
        
        let loaded = state.load_checkpoint().unwrap().unwrap();
        assert_eq!(loaded.rng_seed, 12345);
        assert_eq!(loaded.counters.urls_seen, 2);
        assert_eq!(loaded.incomplete_hosts.len(), 1);
    }
}
