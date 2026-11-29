#![allow(dead_code, unused_imports)]

//! Moteur secrets — Aho-Corasick sur préfixes + regex + scoring

use aho_corasick::AhoCorasick;
use once_cell::sync::OnceCell;
use regex::Regex;
use crate::config::{SECRET_MIN_ENTROPY, SECRET_MIN_LENGTH, SECRET_SCORE_THRESHOLD_IGNORE};
use crate::types::{Score, Secret, SecretId};
use std::sync::atomic::{AtomicU64, Ordering};

static SECRET_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

static AWS_PATTERN: OnceCell<Regex> = OnceCell::new();
static AWS_SECRET_PATTERN: OnceCell<Regex> = OnceCell::new();
static STRIPE_PATTERN: OnceCell<Regex> = OnceCell::new();
static OPENAI_PATTERN: OnceCell<Regex> = OnceCell::new();
static GITHUB_PATTERN: OnceCell<Regex> = OnceCell::new();
static SENDGRID_PATTERN: OnceCell<Regex> = OnceCell::new();
static JWT_PATTERN: OnceCell<Regex> = OnceCell::new();
static GENERIC_KEY_PATTERN: OnceCell<Regex> = OnceCell::new();

static PREFIX_MATCHER: OnceCell<AhoCorasick> = OnceCell::new();

const PREFIXES: &[&str] = &[
    "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ABIA", "ACCA",
    "sk_live_", "rk_live_", "sk_test_",
    "sk-", "sk-ant-",
    "SG.",
    "key-",
    "xkeysib-",
    "re_",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "glpat-",
    "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
    "eyJ",
    "AIza",
    "-----BEGIN",
];

const PLACEHOLDERS: &[&str] = &[
    "xxxx", "XXXX", "changeme", "your_", "example", "dummy", "sample",
    "<", "${", "{{", "***", "...",
];

fn init_patterns() {
    AWS_PATTERN.get_or_init(|| {
        Regex::new(r"(?i)(A[SK]IA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}").expect("AWS pattern compile")
    });
    
    AWS_SECRET_PATTERN.get_or_init(|| {
        Regex::new(r"(?i)aws_secret_access_key\s*[:=]\s*([A-Za-z0-9+/]{40})").expect("AWS secret pattern compile")
    });
    
    STRIPE_PATTERN.get_or_init(|| {
        Regex::new(r"(sk_live_|rk_live_|sk_test_)[0-9a-zA-Z]{24,}").expect("Stripe pattern compile")
    });
    
    OPENAI_PATTERN.get_or_init(|| {
        Regex::new(r"sk-[A-Za-z0-9]{20,}").expect("OpenAI pattern compile")
    });
    
    GITHUB_PATTERN.get_or_init(|| {
        Regex::new(r"(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{20,}").expect("GitHub pattern compile")
    });
    
    SENDGRID_PATTERN.get_or_init(|| {
        Regex::new(r"SG\.[A-Za-z0-9_-]{20,}").expect("SendGrid pattern compile")
    });
    
    JWT_PATTERN.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").expect("JWT pattern compile")
    });
    
    GENERIC_KEY_PATTERN.get_or_init(|| {
        Regex::new(r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{16,})['"]?"#).expect("Generic key pattern compile")
    });
    
    PREFIX_MATCHER.get_or_init(|| {
        AhoCorasick::new(PREFIXES).expect("prefix matcher init")
    });
}

pub fn extract_secrets(content: &str, url: &str, file_path: Option<String>) -> Vec<Secret> {
    init_patterns();
    
    let mut secrets = Vec::new();
    
    let matcher = PREFIX_MATCHER.get().expect("PREFIX_MATCHER initialized");
    
    let mut line_num = 1u64;
    let mut last_newline = 0usize;
    
    for mat in matcher.find_iter(content) {
        let start = mat.start();
        
        for byte_pos in last_newline..start {
            if content.as_bytes().get(byte_pos) == Some(&b'\n') {
                line_num += 1;
                last_newline = byte_pos + 1;
            }
        }
        
        let line_start = content.get(..start).and_then(|s| s.rfind('\n')).map_or(0, |p| p + 1);
        let line_end = content.get(start..).and_then(|s| s.find('\n')).map_or(content.len(), |p| start + p);
        let line_content = content.get(line_start..line_end).unwrap_or("");
        
        let context_start = start.saturating_sub(50);
        let context_end = (start + 100).min(content.len());
        let context = content.get(context_start..context_end).unwrap_or("");
        
        if let Some(secret) = try_extract_at(mat.pattern().as_u32() as usize, context, line_content, url, file_path.as_deref(), line_num) {
            if !is_placeholder(&secret.value) && secret.score.get() >= SECRET_SCORE_THRESHOLD_IGNORE {
                secrets.push(secret);
            }
        }
    }
    
    secrets
}

fn try_extract_at(pattern_idx: usize, context: &str, line: &str, url: &str, file_path: Option<&str>, line_num: u64) -> Option<Secret> {
    init_patterns();
    
    let (family, pattern) = match pattern_idx {
        0..=9 => ("AWS", AWS_PATTERN.get()?),
        10..=12 => ("Stripe", STRIPE_PATTERN.get()?),
        13..=14 => ("OpenAI", OPENAI_PATTERN.get()?),
        15 => ("SendGrid", SENDGRID_PATTERN.get()?),
        16..=24 => ("GitHub", GITHUB_PATTERN.get()?),
        25..=26 => ("JWT", JWT_PATTERN.get()?),
        _ => ("Generic", GENERIC_KEY_PATTERN.get()?),
    };
    
    let caps = pattern.captures(context)?;
    let value = if caps.len() > 1 {
        caps.get(caps.len().saturating_sub(1))?.as_str()
    } else {
        caps.get(0)?.as_str()
    };
    
    if value.len() < SECRET_MIN_LENGTH {
        return None;
    }
    
    let entropy = calculate_entropy(value);
    let score = score_secret(value, line, file_path, entropy);
    
    Some(Secret {
        id: SecretId(SECRET_ID_COUNTER.fetch_add(1, Ordering::Relaxed)),
        family: family.to_string(),
        field: family.to_lowercase(),
        value: value.to_string(),
        url: url.to_string(),
        file_path: file_path.map(String::from),
        line: line_num,
        context: line.to_string(),
        score,
        entropy,
    })
}

fn is_placeholder(value: &str) -> bool {
    if value.len() < SECRET_MIN_LENGTH {
        return true;
    }
    
    let lower = value.to_lowercase();
    for ph in PLACEHOLDERS {
        if lower.starts_with(ph) || lower.ends_with(ph) {
            return true;
        }
    }
    
    false
}

fn calculate_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    
    let mut freq = [0u32; 256];
    for &b in s.as_bytes() {
        freq[b as usize] += 1;
    }
    
    let len = s.len() as f64;
    let mut entropy = 0.0;
    
    for &count in &freq {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    
    entropy
}

fn score_secret(value: &str, context: &str, file_path: Option<&str>, entropy: f64) -> Score {
    let mut score = 0u8;
    
    if value.starts_with("AKIA") || value.starts_with("ASIA") 
        || value.starts_with("SG.") || value.starts_with("sk_live_")
        || value.starts_with("ghp_") || value.starts_with("glpat-")
        || value.starts_with("xkeysib-") || value.starts_with("dop_v1_") {
        score += 25;
    }
    
    if entropy >= SECRET_MIN_ENTROPY {
        score += 30;
    }
    
    if value.len() >= 32 {
        score += 20;
    } else if value.len() >= 16 {
        score += 10;
    }
    
    let lower_context = context.to_lowercase();
    if lower_context.contains("key") || lower_context.contains("secret") 
        || lower_context.contains("token") || lower_context.contains("password") 
        || lower_context.contains("auth") {
        score += 15;
    }
    
    if let Some(path) = file_path {
        let lower_path = path.to_lowercase();
        if lower_path.contains(".env") || lower_path.contains("config") 
            || lower_path.contains("secret") || lower_path.contains("credential") {
            score += 15;
        }
    }
    
    Score::new(score)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy() {
        assert!(calculate_entropy("aaaa") < 1.0);
        assert!(calculate_entropy("abcd1234") > 2.0);
        assert!(calculate_entropy("aB3$xK9#mQ2&nP5") > 3.5);
    }

    #[test]
    fn test_placeholder_detection() {
        assert!(is_placeholder("xxxx"));
        assert!(is_placeholder("changeme"));
        assert!(is_placeholder("your_key_here"));
        assert!(is_placeholder("<your-key>"));
        assert!(!is_placeholder("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn test_aws_extraction() {
        let content = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET=abcd1234";
        let secrets = extract_secrets(content, "http://example.com/.env", Some(".env".into()));
        assert!(!secrets.is_empty());
        assert_eq!(secrets[0].family, "AWS");
    }

    #[test]
    fn test_stripe_extraction() {
        let content = r#"{"stripe_key": "sk_live_51HqT9zKZa1b2c3d4e5f6g7h8i9j0k"}"#;
        let secrets = extract_secrets(content, "http://example.com/config.json", None);
        assert!(!secrets.is_empty());
        assert_eq!(secrets[0].family, "Stripe");
    }
}
