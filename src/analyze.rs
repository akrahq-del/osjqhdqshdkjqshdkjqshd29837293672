#![allow(dead_code, unused_imports)]

//! Analyse de réponse — détection type, extraction liens, secrets inline

use crate::errors::ParseError;
use crate::fetch::FetchResponse;
use crate::normalize::join_url;
use crate::secrets::extract_secrets;
use crate::types::Secret;
use once_cell::sync::OnceCell;
use regex::Regex;

static HTML_LINK_RE: OnceCell<Regex> = OnceCell::new();
static SCRIPT_SRC_RE: OnceCell<Regex> = OnceCell::new();
static JSON_URL_RE: OnceCell<Regex> = OnceCell::new();
static JSON_PATH_RE: OnceCell<Regex> = OnceCell::new();

pub struct AnalyzeResult {
    pub content_type: ContentType,
    pub links: Vec<String>,
    pub secrets: Vec<Secret>,
    pub is_soft_404: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Html,
    Json,
    Js,
    Xml,
    Text,
    Binary,
}

pub fn analyze(response: &FetchResponse, base_url: &str) -> Result<AnalyzeResult, ParseError> {
    let content_type = detect_content_type(response);
    
    let text = response.text_lossy();
    
    let links = match content_type {
        ContentType::Html => extract_html_links(&text, base_url),
        ContentType::Json => extract_json_links(&text, base_url),
        _ => Vec::new(),
    };
    
    let secrets = match content_type {
        ContentType::Html | ContentType::Json | ContentType::Js | ContentType::Text => {
            extract_secrets(&text, base_url, None)
        }
        _ => Vec::new(),
    };
    
    let is_soft_404 = detect_soft_404(&text, response.status);
    
    Ok(AnalyzeResult {
        content_type,
        links,
        secrets,
        is_soft_404,
    })
}

#[allow(clippy::indexing_slicing)]
fn detect_content_type(response: &FetchResponse) -> ContentType {
    if let Some(ct) = response.headers.get("content-type") {
        if let Ok(ct_str) = ct.to_str() {
            let lower = ct_str.to_lowercase();
            if lower.contains("text/html") {
                return ContentType::Html;
            } else if lower.contains("application/json") {
                return ContentType::Json;
            } else if lower.contains("javascript") || lower.contains("ecmascript") {
                return ContentType::Js;
            } else if lower.contains("xml") {
                return ContentType::Xml;
            } else if lower.contains("text/") {
                return ContentType::Text;
            }
        }
    }
    
    if response.body.len() > 8 {
        let head = &response.body[..8.min(response.body.len())];
        if head.contains(&0) {
            return ContentType::Binary;
        }
    }
    
    ContentType::Text
}

fn extract_html_links(html: &str, base_url: &str) -> Vec<String> {
    let mut links = Vec::new();
    
    let link_re = HTML_LINK_RE.get_or_init(|| {
        Regex::new(r#"(?i)<a[^>]+href\s*=\s*["']([^"']+)["']"#).expect("HTML_LINK_RE compile")
    });
    
    for cap in link_re.captures_iter(html) {
        if let Some(href) = cap.get(1) {
            if let Ok(full) = join_url(base_url, href.as_str()) {
                links.push(full);
            }
        }
    }
    
    let script_re = SCRIPT_SRC_RE.get_or_init(|| {
        Regex::new(r#"(?i)<script[^>]+src\s*=\s*["']([^"']+)["']"#).expect("SCRIPT_SRC_RE compile")
    });
    
    for cap in script_re.captures_iter(html) {
        if let Some(src) = cap.get(1) {
            if let Ok(full) = join_url(base_url, src.as_str()) {
                links.push(full);
            }
        }
    }
    
    links
}

fn extract_json_links(json: &str, base_url: &str) -> Vec<String> {
    let mut links = Vec::new();
    
    let url_re = JSON_URL_RE.get_or_init(|| {
        Regex::new(r#""(https?://[^"]+)""#).expect("JSON_URL_RE compile")
    });
    
    for cap in url_re.captures_iter(json) {
        if let Some(url) = cap.get(1) {
            links.push(url.as_str().to_string());
        }
    }
    
    let path_re = JSON_PATH_RE.get_or_init(|| {
        Regex::new(r#""(/[^"]*?)""#).expect("JSON_PATH_RE compile")
    });
    
    for cap in path_re.captures_iter(json) {
        if let Some(path_match) = cap.get(1) {
            let path = path_match.as_str();
            if path.len() > 1 && !path.contains(' ') {
                if let Ok(full) = join_url(base_url, path) {
                    links.push(full);
                }
            }
        }
    }
    
    links
}

fn detect_soft_404(text: &str, status: u16) -> bool {
    if status == 404 {
        return false;
    }
    
    let lower = text.to_lowercase();
    let markers = [
        "404", "not found", "page not found", "file not found",
        "no such file", "doesn't exist", "does not exist",
    ];
    
    let count = markers.iter().filter(|&m| lower.contains(m)).count();
    count >= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use reqwest::header::HeaderMap;

    fn mock_response(status: u16, body: &str) -> FetchResponse {
        FetchResponse {
            status,
            headers: HeaderMap::new(),
            body: Bytes::from(body.to_string()),
            content_length: Some(body.len() as u64),
        }
    }

    #[test]
    fn test_detect_soft_404() {
        assert!(detect_soft_404("404 - Page Not Found on this server", 200));
        assert!(!detect_soft_404("Welcome to our site", 200));
        assert!(!detect_soft_404("404 error", 404));
    }

    #[test]
    fn test_extract_html_links() {
        let html = r#"<a href="/path">Link</a><a href="https://other.com">External</a>"#;
        let links = extract_html_links(html, "http://example.com");
        assert_eq!(links.len(), 2);
    }
}
