#![allow(dead_code)]

//! Sondes faible coût — K8S, Docker, metadata, panels, frameworks

use crate::types::{Host, Provenance, WorkItem};

const PROBE_PORTS: &[(u16, bool)] = &[
    (10250, true),
    (10255, false),
    (6443, true),
    (2379, false),
    (2375, false),
    (8001, false),
    (8443, true),
    (9200, false),
    (6379, false),
    (27017, false),
    (11211, false),
];

pub fn generate_probe_items(origin: &str, host: &str) -> Vec<WorkItem> {
    let mut items = Vec::new();
    
    for &(port, is_https) in PROBE_PORTS {
        let scheme = if is_https { "https" } else { "http" };
        let base = format!("{}://{}:{}", scheme, host, port);
        
        let paths = match port {
            10250 | 10255 => &["/pods", "/metrics", "/stats", "/healthz"][..],
            6443 => &["/api", "/api/v1", "/version", "/healthz"][..],
            2379 => &["/version", "/health", "/v2/keys"][..],
            2375 => &["/version", "/containers/json", "/images/json"][..],
            8001 => &["/api", "/api/v1"][..],
            8443 => &["/api", "/healthz"][..],
            9200 => &["/_cluster/health", "/_cat/indices"][..],
            6379 => &["/"][..],
            27017 => &["/"][..],
            11211 => &["/"][..],
            _ => &[][..],
        };
        
        for &path in paths {
            let url = format!("{}{}", base, path);
            items.push(WorkItem {
                url_id: crate::types::UrlId(0),
                url,
                host: Host::new(host.to_string()),
                depth: 0,
                provenance: Provenance::Probe,
                priority: 80,
                deadline_ms: None,
            });
        }
    }
    
    items
}

pub const K8S_PATHS: &[&str] = &[
    "/api",
    "/api/v1",
    "/api/v1/namespaces",
    "/api/v1/pods",
    "/api/v1/secrets",
    "/api/v1/configmaps",
    "/apis",
    "/version",
    "/healthz",
    "/metrics",
];

pub const DOCKER_PATHS: &[&str] = &[
    "/version",
    "/containers/json",
    "/images/json",
    "/info",
];

pub const METADATA_PATHS: &[&str] = &[
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    "http://169.254.169.254/metadata/identity/oauth2/token",
];

pub const PANEL_PATHS: &[&str] = &[
    "/script",
    "/api/json",
    "/jenkins/script",
    "/api/health",
    "/grafana/api/health",
    "/-/healthy",
    "/api/v1/targets",
];

pub const FRAMEWORK_PATHS: &[&str] = &[
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/actuator/metrics",
    "/actuator/heapdump",
    "/actuator/mappings",
    "/_ignition/execute-solution",
    "/_profiler",
    "/_fragment",
];

pub const BACKUP_PATHS: &[&str] = &[
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/site.tar.gz",
    "/www.zip",
    "/.env.bak",
    "/docker-compose.yml",
    "/terraform.tfstate",
    "/.DS_Store",
];

pub const API_DOC_PATHS: &[&str] = &[
    "/swagger.json",
    "/swagger-ui.html",
    "/openapi.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/docs",
    "/redoc",
];

pub fn generate_probe_items(base_url: &str, host: crate::types::Host) -> Vec<WorkItem> {
    let mut items = Vec::new();
    let mut id = 1u64;
    
    let all_paths = [
        K8S_PATHS,
        DOCKER_PATHS,
        PANEL_PATHS,
        FRAMEWORK_PATHS,
        BACKUP_PATHS,
        API_DOC_PATHS,
    ].concat();
    
    for path in all_paths {
        if let Ok(full_url) = crate::normalize::join_url(base_url, path) {
            items.push(WorkItem {
                url_id: crate::types::UrlId(id),
                url: full_url,
                host: host.clone(),
                depth: 0,
                provenance: crate::types::Provenance::Probe,
                priority: 85,
                deadline_ms: None,
            });
            id += 1;
        }
    }
    
    for metadata_url in METADATA_PATHS {
        items.push(WorkItem {
            url_id: crate::types::UrlId(id),
            url: metadata_url.to_string(),
            host: host.clone(),
            depth: 0,
            provenance: crate::types::Provenance::Probe,
            priority: 95,
            deadline_ms: None,
        });
        id += 1;
    }
    
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_probe_items() {
        let items = generate_probe_items("http://example.com", crate::types::Host::new("example.com"));
        assert!(!items.is_empty());
        assert!(items.iter().any(|i| i.url.contains("/actuator")));
    }
}
