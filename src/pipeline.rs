#![allow(dead_code, unused_imports, unused_variables)]

//! Pipeline orchestrator — seed → normalize → scheduler → fetch → analyze → report

use crate::analyze::{analyze, ContentType};
use crate::brute::BruteForcer;
use crate::config::*;
use crate::dedup::hash_url;
use crate::errors::{ErrorKind, FetchError};
use crate::fetch::FetchClient;
use crate::journal::{JournalEvent, JournalWriter};
use crate::normalize::{extract_host, normalize_url};
use crate::probe;
use crate::report::Reporter;
use crate::scheduler::Scheduler;
use crate::score::{calculate_final_score, determine_severity};
use crate::secrets::extract_secrets;
use crate::state::State;
use crate::types::{Finding, Host, Provenance, WorkItem};
use dashmap::DashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub struct Pipeline {
    state: Arc<State>,
    journal: JournalWriter,
    reporter: Reporter,
    fetch_client: FetchClient,
    scheduler: Scheduler,
    internal_rx: Option<mpsc::Receiver<WorkItem>>,
    cancel_token: tokio_util::sync::CancellationToken,
    max_depth: u8,
    hosts_probed: Arc<DashSet<String>>,
}

impl Pipeline {
    pub fn new(
        run_dir: PathBuf,
        concurrency: usize,
        max_depth: u8,
        cancel_token: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let state = Arc::new(State::new(&run_dir));
        
        let journal_path = run_dir.join("events.jsonl");
        let journal = JournalWriter::spawn(journal_path)?;
        
        let findings_path = run_dir.join("findings.jsonl");
        let summary_path = run_dir.join("summary.json");
        let reporter = Reporter::spawn(findings_path, summary_path)?;
        
        let fetch_client = FetchClient::new(concurrency)?;
        
        let (scheduler, internal_rx) = Scheduler::new();
        
        Ok(Self {
            state,
            journal,
            reporter,
            fetch_client,
            scheduler,
            internal_rx: Some(internal_rx),
            cancel_token,
            max_depth,
            hosts_probed: Arc::new(DashSet::new()),
        })
    }

    pub async fn seed_url(&self, url: String) -> anyhow::Result<()> {
        let normalized = normalize_url(&url)?;
        let host = extract_host(&normalized)?;
        
        let item = WorkItem::seed(normalized, Host::new(host));
        self.scheduler.submit(item).await?;
        
        self.journal.log(JournalEvent::Seed { url });
        
        Ok(())
    }

    pub async fn seed_file(&self, path: PathBuf) -> anyhow::Result<()> {
        let content = tokio::fs::read_to_string(&path).await?;
        
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            
            if let Err(e) = self.seed_url(trimmed.to_string()).await {
                eprintln!("Failed to seed {}: {}", trimmed, e);
            }
        }
        
        Ok(())
    }

    pub async fn run(mut self) -> anyhow::Result<()> {
        let start = Instant::now();
        
        let (scheduler_tx, mut scheduler_rx) = mpsc::channel::<WorkItem>(SCHEDULER_QUEUE_CAP);
        
        let internal_rx = self.internal_rx.take()
            .ok_or_else(|| anyhow::anyhow!("internal_rx already consumed"))?;
        let sched_for_tasks = self.scheduler.clone();
        
        tokio::spawn(async move {
            Scheduler::run(internal_rx, scheduler_tx).await;
        });
        
        drop(self.scheduler);
        
        let pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let idle = Arc::new(tokio::sync::Notify::new());
        
        let mut tasks = JoinSet::new();
        
        loop {
            tokio::select! {
                item = scheduler_rx.recv() => {
                    match item {
                        Some(item) => {
                            let state = Arc::clone(&self.state);
                            let journal = self.journal.clone();
                            let reporter = self.reporter.clone();
                            let fetch_client = self.fetch_client.clone();
                            let scheduler = sched_for_tasks.clone();
                            let max_depth = self.max_depth;
                            let pending_clone = Arc::clone(&pending);
                            let idle_clone = Arc::clone(&idle);
                            let cancel = self.cancel_token.clone();
                            let hosts_probed = Arc::clone(&self.hosts_probed);
                            
                            pending.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            
                            tasks.spawn(async move {
                                let _guard = PendingGuard {
                                    pending: pending_clone,
                                    idle: idle_clone,
                                };
                                process_item(item, state, journal, reporter, fetch_client, scheduler, max_depth, cancel, hosts_probed).await;
                            });
                            
                            if tasks.len() >= CONCURRENCY_MAX {
                                tasks.join_next().await;
                            }
                        }
                        None => break,
                    }
                }
                _ = idle.notified(), if pending.load(std::sync::atomic::Ordering::Acquire) == 0 => break,
                _ = self.cancel_token.cancelled() => {
                    eprintln!("Cancellation requested, draining...");
                    break;
                }
            }
        }
        
        drop(sched_for_tasks);
        
        while tasks.join_next().await.is_some() {}
        
        let duration = start.elapsed();
        let counters = self.state.snapshot_counters();
        
        let summary = crate::report::Summary {
            total_urls: counters.urls_processed,
            total_requests: counters.requests_sent,
            success: counters.responses_ok,
            failed: counters.responses_failed,
            secrets_found: counters.secrets_found,
            secrets_validated: counters.secrets_validated,
            findings_crit: counters.findings_crit,
            findings_high: counters.findings_high,
            findings_med: counters.findings_med,
            findings_low: counters.findings_low,
            duration_s: duration.as_secs(),
        };
        
        self.reporter.write_summary(summary.clone());
        
        self.journal.log(JournalEvent::RunEnd {
            total_urls: counters.urls_processed,
            findings: counters.secrets_found,
            duration_s: duration.as_secs(),
        });
        
        println!("Scan complete: {} URLs, {} secrets, {} findings", 
            counters.urls_processed, counters.secrets_found,
            counters.findings_crit + counters.findings_high + counters.findings_med + counters.findings_low);
        
        Ok(())
    }
}

async fn process_item(
    item: WorkItem,
    state: Arc<State>,
    journal: JournalWriter,
    reporter: Reporter,
    fetch_client: FetchClient,
    scheduler: Scheduler,
    max_depth: u8,
    cancel_token: tokio_util::sync::CancellationToken,
    hosts_probed: Arc<DashSet<String>>,
) {
    let _url_processed_guard = UrlProcessedGuard {
        state: Arc::clone(&state),
    };
    
    let url_hash = hash_url(item.host.as_str(), &item.url, "");
    
    if state.contains_url(&url_hash) {
        return;
    }
    
    state.insert_url(url_hash);
    state.inc_urls_seen();
    
    if hosts_probed.insert(item.host.as_str().to_string()) {
        let origin = format!("{}://{}", 
            if item.url.starts_with("https") { "https" } else { "http" },
            item.host.as_str()
        );
        
        for brute_item in BruteForcer::generate_items(&origin, item.host.as_str(), 0) {
            if scheduler.submit(brute_item).await.is_err() {
                state.inc_submit_failed();
            }
        }
        
        for probe_item in probe::generate_probe_items(&origin, item.host.as_str()) {
            if scheduler.submit(probe_item).await.is_err() {
                state.inc_submit_failed();
            }
        }
    }
    
    let url_hash = hash_url(item.host.as_str(), &item.url, "");
    
    if state.contains_url(&url_hash) {
        return;
    }
    
    state.insert_url(url_hash);
    state.inc_urls_seen();
    
    journal.log(JournalEvent::UrlSeen {
        url: item.url.clone(),
        host: item.host.as_str().to_string(),
        depth: item.depth,
    });
    
    let fetch_start = Instant::now();
    
    let mut attempt = 0u8;
    let response = loop {
        if cancel_token.is_cancelled() {
            return;
        }
        
        state.inc_requests_sent();
        
        match fetch_client.fetch(&item.url).await {
            Ok(r) => break r,
            Err(e) if e.kind() == crate::errors::ErrorCategory::Retryable
                && attempt < crate::config::BACKOFF_MAX_RETRIES => {
                let base = crate::config::BACKOFF_BASE_MS.saturating_mul(1u64 << attempt);
                let jitter = rand::random::<u64>() % base.max(1);
                
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(base.saturating_add(jitter).min(crate::config::BACKOFF_MAX_MS))) => {}
                    _ = cancel_token.cancelled() => return,
                }
                
                attempt = attempt.saturating_add(1);
            }
            Err(_) => {
                state.inc_responses_failed();
                return;
            }
        }
    };
    
    let duration_ms = fetch_start.elapsed().as_millis() as u64;
    
    if response.is_success() {
        state.inc_responses_ok();
    } else {
        state.inc_responses_failed();
    }
    
    journal.log(JournalEvent::Response {
        url: item.url.clone(),
        status: response.status,
        size: response.body.len() as u64,
        duration_ms,
    });
    
    let analyzed = match analyze(&response, &item.url) {
        Ok(a) => a,
        Err(_) => return,
    };
    
    if analyzed.is_soft_404 {
        return;
    }
    
    for secret in analyzed.secrets {
        let secret_hash = crate::dedup::hash_string(&secret.value);
        if state.insert_secret(secret_hash) {
            state.inc_secrets_found();
            
            journal.log(JournalEvent::Secret {
                url: item.url.clone(),
                family: secret.family.clone(),
                value_hash: hex::encode(secret_hash),
            });
            
            let final_score = calculate_final_score(&secret, false);
            let severity = determine_severity(&secret, false, false);
            
            let finding = Finding {
                severity,
                secret,
                validation: None,
            };
            
            state.inc_finding(severity);
            reporter.report_finding(finding.clone());
            crate::report::print_finding_summary(&finding);
        }
    }
    
    if item.depth < max_depth {
        for link in analyzed.links {
            if let Ok(normalized) = normalize_url(&link) {
                if let Ok(link_host) = extract_host(&normalized) {
                    let new_item = WorkItem {
                        url_id: state.next_url_id(),
                        url: normalized,
                        host: Host::new(link_host),
                        depth: item.depth + 1,
                        provenance: Provenance::Crawl,
                        priority: item.priority - 10,
                        deadline_ms: None,
                    };
                    
                    if scheduler.submit(new_item).await.is_err() {
                        state.inc_submit_failed();
                    }
                }
            }
        }
    }
}

struct UrlProcessedGuard {
    state: Arc<State>,
}

impl Drop for UrlProcessedGuard {
    fn drop(&mut self) {
        self.state.inc_urls_processed();
    }
}

struct PendingGuard {
    pending: Arc<std::sync::atomic::AtomicUsize>,
    idle: Arc<tokio::sync::Notify>,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
            self.idle.notify_waiters();
        }
    }
}
