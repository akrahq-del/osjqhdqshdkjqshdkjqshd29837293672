//! Secret patterns table - §8.2 compliant

use once_cell::sync::OnceCell;
use regex::Regex;

pub struct PatternEntry {
    pub family: &'static str,
    pub pattern: OnceCell<Regex>,
    pub regex_str: &'static str,
    pub base_score: u8,
}

pub static PATTERNS: &[PatternEntry] = &[
    PatternEntry {
        family: "AWS",
        pattern: OnceCell::new(),
        regex_str: r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Stripe",
        pattern: OnceCell::new(),
        regex_str: r"\b((?:sk_live_|rk_live_|sk_test_|rk_test_)[0-9a-zA-Z]{24,})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "SendGrid",
        pattern: OnceCell::new(),
        regex_str: r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Mailgun",
        pattern: OnceCell::new(),
        regex_str: r"\b(key-[0-9a-f]{32})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Brevo",
        pattern: OnceCell::new(),
        regex_str: r"\b(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Resend",
        pattern: OnceCell::new(),
        regex_str: r"\b(re_[A-Za-z0-9]{24,})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "GitHub",
        pattern: OnceCell::new(),
        regex_str: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "GitLab",
        pattern: OnceCell::new(),
        regex_str: r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Slack",
        pattern: OnceCell::new(),
        regex_str: r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Telegram",
        pattern: OnceCell::new(),
        regex_str: r"\b(\d{9,10}:[A-Za-z0-9_-]{35})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Google",
        pattern: OnceCell::new(),
        regex_str: r"\b(AIza[0-9A-Za-z_-]{35})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "DigitalOcean",
        pattern: OnceCell::new(),
        regex_str: r"\b(dop_v1_[a-f0-9]{64})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Cloudflare",
        pattern: OnceCell::new(),
        regex_str: r"\b(v1\.0-[A-Za-z0-9_-]{40,})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "Shopify",
        pattern: OnceCell::new(),
        regex_str: r"\b(shpat_[a-f0-9]{32})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "npm",
        pattern: OnceCell::new(),
        regex_str: r"\b(npm_[A-Za-z0-9]{36})\b",
        base_score: 25,
    },
    PatternEntry {
        family: "PEM",
        pattern: OnceCell::new(),
        regex_str: r"(-----BEGIN [A-Z ]+ PRIVATE KEY-----)",
        base_score: 25,
    },
];

pub fn init_all_patterns() {
    for entry in PATTERNS {
        entry.pattern.get_or_init(|| {
            Regex::new(entry.regex_str).expect("pattern compile")
        });
    }
}
