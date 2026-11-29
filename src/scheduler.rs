#![allow(dead_code, unused_variables, unused_mut)]

//! Scheduler — BinaryHeap par priorité, backpressure, anti-cycle

use crate::config::SCHEDULER_QUEUE_CAP;
use crate::dedup::DedupSet;
use crate::types::WorkItem;
use std::collections::BinaryHeap;
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct Scheduler {
    tx: mpsc::Sender<WorkItem>,
    seen: DedupSet,
}

impl Scheduler {
    pub fn new() -> (Self, mpsc::Receiver<WorkItem>) {
        let (tx, internal_rx) = mpsc::channel(SCHEDULER_QUEUE_CAP);
        let scheduler = Self {
            tx,
            seen: DedupSet::with_capacity(1_000_000),
        };
        
        (scheduler, internal_rx)
    }

    pub async fn submit(&self, item: WorkItem) -> Result<(), mpsc::error::SendError<WorkItem>> {
        let hash = crate::dedup::hash_string(&item.url);
        
        if !self.seen.insert(hash) {
            return Ok(());
        }
        
        self.tx.send(item).await
    }

    pub async fn run(mut internal_rx: mpsc::Receiver<WorkItem>, mut out_tx: mpsc::Sender<WorkItem>) {
        let mut heap = BinaryHeap::with_capacity(SCHEDULER_QUEUE_CAP);
        
        loop {
            if heap.is_empty() {
                match internal_rx.recv().await {
                    Some(item) => {
                        heap.push(item);
                    }
                    None => break,
                }
            }
            
            while let Ok(item) = internal_rx.try_recv() {
                heap.push(item);
                if heap.len() >= SCHEDULER_QUEUE_CAP {
                    break;
                }
            }
            
            if let Some(item) = heap.pop() {
                if out_tx.send(item).await.is_err() {
                    break;
                }
            }
        }
    }
}

impl Clone for Scheduler {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            seen: self.seen.clone(),
        }
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new().0
    }
}
