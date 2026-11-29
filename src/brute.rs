#![allow(dead_code, unused_imports)]

//! Bruteforce paths — wordlist + extensions + ordonnancement

use crate::config::BRUTE_EXTENSIONS;
use crate::normalize::join_url;
use crate::types::{Host, Provenance, WorkItem};
use std::collections::BinaryHeap;

pub struct BruteForcer {
    wordlist: Vec<&'static str>,
}

impl BruteForcer {
    pub fn new() -> Self {
        Self {
            wordlist: crate::paths::PATHS.to_vec(),
        }
    }

    pub fn generate_items(base_url: &str, host: &str, depth: u8) -> Vec<WorkItem> {
        let wordlist = crate::paths::PATHS;
        let mut items = Vec::with_capacity(wordlist.len() * (1 + BRUTE_EXTENSIONS.len()));
        
        for &path in wordlist {
            let full_path = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{}", path)
            };
            
            if let Ok(full_url) = join_url(base_url, &full_path) {
                items.push(WorkItem {
                    url_id: crate::types::UrlId(0),
                    url: full_url,
                    host: Host::new(host.to_string()),
                    depth,
                    provenance: Provenance::Brute,
                    priority: calculate_priority(path),
                    deadline_ms: None,
                });
            }
            
            if !path.contains('.') {
                for &ext in BRUTE_EXTENSIONS {
                    let path_with_ext = format!("{}{}", full_path, ext);
                    if let Ok(full_url) = join_url(base_url, &path_with_ext) {
                        items.push(WorkItem {
                            url_id: crate::types::UrlId(0),
                            url: full_url,
                            host: Host::new(host.to_string()),
                            depth,
                            provenance: Provenance::Brute,
                            priority: calculate_priority(&path_with_ext),
                            deadline_ms: None,
                        });
                    }
                }
            }
        }
        
        items.sort_by(|a, b| b.priority.cmp(&a.priority));
        items
    }
}

impl Default for BruteForcer {
    fn default() -> Self {
        Self::new()
    }
}

fn calculate_priority(path: &str) -> i32 {
    let lower = path.to_lowercase();
    
    let high_value = [
        ".env", "config", "secret", "credential", "aws", "api", "key",
        "token", "password", "smtp", "database", "backup",
    ];
    
    for keyword in &high_value {
        if lower.contains(keyword) {
            return 90;
        }
    }
    
    if lower.ends_with(".bak") || lower.ends_with(".old") || lower.contains("backup") {
        return 80;
    }
    
    if lower.ends_with(".json") || lower.ends_with(".yml") || lower.ends_with(".yaml") {
        return 70;
    }
    
    if lower.ends_with(".log") || lower.ends_with(".sql") {
        return 60;
    }
    
    50
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_priority() {
        assert_eq!(calculate_priority(".env"), 90);
        assert_eq!(calculate_priority("config.bak"), 90);
        assert_eq!(calculate_priority("backup.sql"), 90);
        assert_eq!(calculate_priority("random.txt"), 50);
    }

    #[test]
    fn test_generate_items() {
        let brute = BruteForcer::new();
        let items = brute.generate_items("http://example.com", Host::new("example.com"), 1);
        assert!(!items.is_empty());
        assert!(items[0].priority >= items[items.len() - 1].priority);
    }
}
