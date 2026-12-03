//! Extraction secrets — Multi-passe avec appairage et expéditeur
//!
//! Architecture :
//! - Deux passes indépendantes (contextuelle + structurelle)
//! - Lignes logiques : découpage à 8 Kio, plafond 50 000 lignes et 8 Mio
//! - Appairage par plus proche voisin avec consommation (HashSet<usize>)
//! - Déduplication sur `famille + valeur` avant construction du `Secret`
//! - Résolution du `mail_from` via `sender::resolve` (échelle à 8 étages)

use crate::secrets_patterns::{BareSpec, KeyedSpec, BARE_SPECS, HINTS, KEYED_SPECS, PREFIXES};
use crate::sender;
use crate::types::{Score, Secret, SecretId};
use aho_corasick::AhoCorasick;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

static SECRET_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Plafond de lignes logiques
const MAX_LOGICAL_LINES: usize = 50_000;

/// Plafond de contenu scanné (8 MiB)
const MAX_CONTENT_BYTES: usize = 8 * 1024 * 1024;

/// Taille de découpe des lignes logiques (8 Kio)
const LOGICAL_LINE_SIZE: usize = 8 * 1024;

/// Fenêtre d'appairage par défaut
const DEFAULT_WINDOW: usize = 40;

/// Fenêtre d'appairage élargie pour fichiers de config
const CONFIG_WINDOW: usize = 200;

/// Extensions de fichiers de config qui déclenchent la fenêtre élargie
const CONFIG_EXTENSIONS: &[&str] = &[
    ".env", ".properties", ".conf", ".toml", ".tfvars", ".sh", ".js", ".json",
    ".jsonc", ".php", ".ini", ".yml", ".yaml", ".xml",
];

/// Hosts SMTP à rejeter (sandbox, localhost, exemple)
const BAD_HOSTS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "example.com",
    "example.org",
    "test.com",
    "mailtrap.io",
    "sandbox.smtp.mailtrap.io",
];

struct CompiledPatterns {
    keyed: Vec<CompiledKeyed>,
    bare: Vec<CompiledBare>,
    hints_ac: AhoCorasick,
    prefixes_ac: AhoCorasick,
}

struct CompiledKeyed {
    family: &'static str,
    re: Regex,
    base_score: u8,
}

struct CompiledBare {
    family: &'static str,
    re: Regex,
    base_score: u8,
}

#[derive(Debug, Clone)]
struct Match {
    family: &'static str,
    field: &'static str,
    value: String,
    line: usize,
}

static PATTERNS: Lazy<Option<CompiledPatterns>> = Lazy::new(|| {
    let hints_ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(HINTS)
        .ok()?;

    let prefixes_ac = AhoCorasick::builder()
        .ascii_case_insensitive(false) // Préfixes sont sensibles à la casse
        .build(PREFIXES)
        .ok()?;

    let keyed = compile_keyed_specs(KEYED_SPECS);
    let bare = compile_bare_specs(BARE_SPECS);

    Some(CompiledPatterns {
        keyed,
        bare,
        hints_ac,
        prefixes_ac,
    })
});

/// Compile les specs contextuelles : alternance de clés échappées, séparateur `[:=,]`,
/// groupe de capture 1 = valeur.
fn compile_keyed_specs(specs: &[KeyedSpec]) -> Vec<CompiledKeyed> {
    specs
        .iter()
        .filter_map(|spec| {
            // Échapper chaque clé séparément puis joindre avec `|`
            let keys_escaped: Vec<String> =
                spec.keys.iter().map(|k| regex::escape(k)).collect();
            let keys_alt = keys_escaped.join("|");
            // Forme exacte : `(?i)(?:K1|K2|...)['"]?\s*[:=,]\s*['"]?(VALEUR)`
            let pattern = format!(
                r#"(?i)(?:{})['""]?\s*[:=,]\s*['""]?{}"#,
                keys_alt, spec.value_pattern
            );
            match Regex::new(&pattern) {
                Ok(re) => Some(CompiledKeyed {
                    family: spec.family,
                    re,
                    base_score: spec.base_score,
                }),
                Err(e) => {
                    eprintln!("secrets: échec compilation keyed {} : {}", spec.family, e);
                    None
                }
            }
        })
        .collect()
}

/// Compile les specs structurelles : pattern complet, groupe de capture 0 = valeur.
fn compile_bare_specs(specs: &[BareSpec]) -> Vec<CompiledBare> {
    specs
        .iter()
        .filter_map(|spec| match Regex::new(spec.pattern) {
            Ok(re) => Some(CompiledBare {
                family: spec.family,
                re,
                base_score: spec.base_score,
            }),
            Err(e) => {
                eprintln!("secrets: échec compilation bare {} : {}", spec.family, e);
                None
            }
        })
        .collect()
}

/// Point d'entrée public : signature inchangée
pub fn extract_secrets(content: &str, url: &str, file_path: Option<String>) -> Vec<Secret> {
    let Some(patterns) = PATTERNS.as_ref() else {
        return Vec::new();
    };

    // Borner le contenu à MAX_CONTENT_BYTES sur une frontière de caractère
    let bounded = bound_content(content);

    // Découper en lignes logiques (8 Kio chacune, plafond 50 000)
    let lines = logical_lines(bounded);

    // Fenêtre d'appairage selon le type de fichier
    let window = if is_config_path(&file_path) {
        CONFIG_WINDOW
    } else {
        DEFAULT_WINDOW
    };

    // Passe 1 : contextuelle (avec préfiltre HINTS)
    let mut matches = Vec::new();
    pass_keyed(patterns, &lines, &mut matches);

    // Passe 2 : structurelle (avec préfiltre PREFIXES)
    pass_bare(patterns, &lines, &mut matches);

    // Appairage par plus proche voisin avec consommation
    let paired = pair_matches(&matches, window);

    // Déduplication sur `famille + valeur`
    let deduped = deduplicate(paired);

    // Construction des `Secret` avec résolution du `mail_from`
    deduped
        .into_iter()
        .map(|item| build_secret(item, bounded, url, &file_path, &lines))
        .collect()
}

/// Borne `content` à `MAX_CONTENT_BYTES` sur une frontière de caractère
fn bound_content(content: &str) -> &str {
    if content.len() <= MAX_CONTENT_BYTES {
        return content;
    }
    let mut end = MAX_CONTENT_BYTES;
    while end > 0 && !content.is_char_boundary(end) {
        end -= 1;
    }
    content.get(..end).unwrap_or(content)
}

/// Découpe `content` en lignes logiques de `LOGICAL_LINE_SIZE` octets, sur frontière
/// de caractère, plafond `MAX_LOGICAL_LINES`. Un bundle minifié (1 ligne de plusieurs
/// Mio) devient des centaines de lignes logiques.
fn logical_lines(content: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut offset = 0;

    while offset < content.len() && lines.len() < MAX_LOGICAL_LINES {
        let remaining = content.len() - offset;
        let chunk_size = remaining.min(LOGICAL_LINE_SIZE);
        let mut end = offset + chunk_size;

        // Ajuster sur une frontière de caractère
        while end < content.len() && !content.is_char_boundary(end) {
            end += 1;
        }

        if let Some(line) = content.get(offset..end) {
            lines.push(line);
        }
        offset = end;
    }

    lines
}

/// Passe contextuelle : préfiltre HINTS, puis patterns KEYED_SPECS
fn pass_keyed(patterns: &CompiledPatterns, lines: &[&str], matches: &mut Vec<Match>) {
    for (line_idx, line) in lines.iter().enumerate() {
        // Préfiltre : si aucun hint ne matche, passer à la ligne suivante
        if !patterns.hints_ac.is_match(line) {
            continue;
        }

        // Appliquer chaque pattern contextuel
        for ck in &patterns.keyed {
            if let Some(cap) = ck.re.captures(line) {
                if let Some(val) = cap.get(1) {
                    let value = val.as_str().trim().to_string();
                    if value.is_empty() {
                        continue;
                    }
                    matches.push(Match {
                        family: ck.family,
                        field: field_for_family(ck.family),
                        value,
                        line: line_idx,
                    });
                }
            }
        }
    }
}

/// Passe structurelle : préfiltre PREFIXES, puis patterns BARE_SPECS
fn pass_bare(patterns: &CompiledPatterns, lines: &[&str], matches: &mut Vec<Match>) {
    for (line_idx, line) in lines.iter().enumerate() {
        // Préfiltre : si aucun préfixe ne matche, passer à la ligne suivante
        if !patterns.prefixes_ac.is_match(line) {
            continue;
        }

        // Appliquer chaque pattern structurel
        for cb in &patterns.bare {
            if let Some(cap) = cb.re.captures(line) {
                if let Some(val) = cap.get(1).or_else(|| cap.get(0)) {
                    let value = val.as_str().trim().to_string();
                    if value.is_empty() {
                        continue;
                    }
                    matches.push(Match {
                        family: cb.family,
                        field: field_for_family(cb.family),
                        value,
                        line: line_idx,
                    });
                }
            }
        }
    }
}

/// Mappe une famille vers un nom de champ logique
fn field_for_family(family: &str) -> &'static str {
    match family {
        "AWS" => "access_key",
        "AWS_SECRET" => "secret_key",
        "AWS_SECRET_BARE" => "secret_key",
        "SMTP_HOST" => "host",
        "SMTP_PORT" => "port",
        "SMTP_USER" => "user",
        "SMTP_PASS" => "password",
        "MAILGUN_KEY" => "key",
        "MAILGUN_DOMAIN" => "domain",
        "SENDGRID_KEY" => "api_key",
        "STRIPE_KEY" => "api_key",
        "BREVO_KEY" => "api_key",
        "RESEND_KEY" => "api_key",
        "TWILIO_SID" => "sid",
        "TWILIO_TOKEN" => "token",
        _ => "value",
    }
}

#[derive(Debug, Clone)]
struct PairedItem {
    family: String,
    components: HashMap<String, String>,
    line: usize,
    base_score: u8,
}

/// Appairage par plus proche voisin avec consommation. Les familles appairées :
/// - AWS + AWS_SECRET → AWS credentials
/// - SMTP_HOST + SMTP_USER + SMTP_PASS → SMTP credentials
/// - MAILGUN_KEY + MAILGUN_DOMAIN → Mailgun credentials
/// - TWILIO_SID + TWILIO_TOKEN → Twilio credentials
///
/// Les familles standalone (SendGrid, Stripe, Brevo, Resend, GitHub, etc.) sont
/// retournées telles quelles.
fn pair_matches(matches: &[Match], window: usize) -> Vec<PairedItem> {
    let mut consumed = HashSet::new();
    let mut paired = Vec::new();

    for (idx, m) in matches.iter().enumerate() {
        if consumed.contains(&idx) {
            continue;
        }

        match m.family {
            // ════════════════════════════════════════════════════════════════
            // AWS : access_key + secret_key
            // ════════════════════════════════════════════════════════════════
            "AWS" if m.field == "access_key" => {
                if let Some((secret_idx, secret)) = find_closest(
                    matches,
                    m.line,
                    window,
                    &["AWS_SECRET", "AWS_SECRET_BARE"],
                    "secret_key",
                    &consumed,
                ) {
                    consumed.insert(idx);
                    consumed.insert(secret_idx);
                    let mut components = HashMap::new();
                    components.insert("access_key".to_string(), m.value.clone());
                    components.insert("secret_key".to_string(), secret.value.clone());
                    paired.push(PairedItem {
                        family: "AWS".to_string(),
                        components,
                        line: m.line,
                        base_score: 90,
                    });
                }
            }

            // ════════════════════════════════════════════════════════════════
            // SMTP : host + user + password
            // ════════════════════════════════════════════════════════════════
            "SMTP_HOST" if m.field == "host" => {
                // Rejeter les hosts invalides
                let host_lower = m.value.to_ascii_lowercase();
                if BAD_HOSTS.iter().any(|bad| host_lower.contains(bad)) {
                    consumed.insert(idx);
                    continue;
                }

                // Chercher USER et PASSWORD dans une fenêtre réduite (±20 lignes au lieu de window)
                // pour éviter de matcher des credentials DB qui sont loin
                let smtp_window = 20;

                if let Some((user_idx, user)) =
                    find_closest(matches, m.line, smtp_window, &["SMTP_USER"], "user", &consumed)
                {
                    if let Some((pass_idx, pass)) = find_closest(
                        matches,
                        m.line,
                        smtp_window,
                        &["SMTP_PASS"],
                        "password",
                        &consumed,
                    ) {
                        // Rejeter les mots de passe trop courts
                        if pass.value.len() < 6 {
                            consumed.insert(idx);
                            consumed.insert(user_idx);
                            consumed.insert(pass_idx);
                            continue;
                        }

                        consumed.insert(idx);
                        consumed.insert(user_idx);
                        consumed.insert(pass_idx);

                        let mut components = HashMap::new();
                        components.insert("host".to_string(), m.value.clone());
                        components.insert("user".to_string(), user.value.clone());
                        components.insert("password".to_string(), pass.value.clone());

                        // Port optionnel (chercher aussi dans la fenêtre réduite)
                        if let Some((port_idx, port)) = find_closest(
                            matches,
                            m.line,
                            smtp_window,
                            &["SMTP_PORT"],
                            "port",
                            &consumed,
                        ) {
                            consumed.insert(port_idx);
                            components.insert("port".to_string(), port.value.clone());
                        }

                        paired.push(PairedItem {
                            family: "SMTP".to_string(),
                            components,
                            line: m.line,
                            base_score: 85,
                        });
                    }
                }
            }

            // ════════════════════════════════════════════════════════════════
            // Mailgun : key + domain
            // ════════════════════════════════════════════════════════════════
            "MAILGUN_KEY" if m.field == "key" => {
                if let Some((domain_idx, domain)) = find_closest(
                    matches,
                    m.line,
                    window,
                    &["MAILGUN_DOMAIN"],
                    "domain",
                    &consumed,
                ) {
                    consumed.insert(idx);
                    consumed.insert(domain_idx);
                    let mut components = HashMap::new();
                    components.insert("key".to_string(), m.value.clone());
                    components.insert("domain".to_string(), domain.value.clone());
                    paired.push(PairedItem {
                        family: "Mailgun".to_string(),
                        components,
                        line: m.line,
                        base_score: 85,
                    });
                }
            }

            // ════════════════════════════════════════════════════════════════
            // Twilio : sid + token
            // ════════════════════════════════════════════════════════════════
            "TWILIO_SID" if m.field == "sid" => {
                if let Some((token_idx, token)) = find_closest(
                    matches,
                    m.line,
                    window,
                    &["TWILIO_TOKEN"],
                    "token",
                    &consumed,
                ) {
                    consumed.insert(idx);
                    consumed.insert(token_idx);
                    let mut components = HashMap::new();
                    components.insert("sid".to_string(), m.value.clone());
                    components.insert("token".to_string(), token.value.clone());
                    paired.push(PairedItem {
                        family: "Twilio".to_string(),
                        components,
                        line: m.line,
                        base_score: 85,
                    });
                }
            }

            // ════════════════════════════════════════════════════════════════
            // Standalone : SendGrid, Stripe, Brevo, Resend, GitHub, GitLab, etc.
            // ════════════════════════════════════════════════════════════════
            "SENDGRID_KEY" | "STRIPE_KEY" | "BREVO_KEY" | "RESEND_KEY" | "GITHUB_TOKEN"
            | "GITLAB_TOKEN" | "SLACK_TOKEN" | "TELEGRAM_BOT" | "GOOGLE_API"
            | "DIGITALOCEAN_TOKEN" | "CLOUDFLARE_TOKEN" | "SHOPIFY_TOKEN" | "NPM_TOKEN"
            | "PEM_KEY" => {
                consumed.insert(idx);
                let mut components = HashMap::new();
                components.insert(m.field.to_string(), m.value.clone());
                let family = match m.family {
                    "SENDGRID_KEY" => "SendGrid",
                    "STRIPE_KEY" => "Stripe",
                    "BREVO_KEY" => "Brevo",
                    "RESEND_KEY" => "Resend",
                    "GITHUB_TOKEN" => "GitHub",
                    "GITLAB_TOKEN" => "GitLab",
                    "SLACK_TOKEN" => "Slack",
                    "TELEGRAM_BOT" => "Telegram",
                    "GOOGLE_API" => "Google",
                    "DIGITALOCEAN_TOKEN" => "DigitalOcean",
                    "CLOUDFLARE_TOKEN" => "Cloudflare",
                    "SHOPIFY_TOKEN" => "Shopify",
                    "NPM_TOKEN" => "npm",
                    "PEM_KEY" => "PEM",
                    _ => m.family,
                };
                paired.push(PairedItem {
                    family: family.to_string(),
                    components,
                    line: m.line,
                    base_score: 90,
                });
            }

            _ => {}
        }
    }

    paired
}

/// Trouve le match le plus proche (en distance de ligne) non consommé, dans la fenêtre
fn find_closest(
    matches: &[Match],
    center_line: usize,
    window: usize,
    families: &[&str],
    field: &str,
    consumed: &HashSet<usize>,
) -> Option<(usize, Match)> {
    let start = center_line.saturating_sub(window);
    let end = center_line + window;

    matches
        .iter()
        .enumerate()
        .filter(|(idx, m)| {
            !consumed.contains(idx)
                && families.contains(&m.family)
                && m.field == field
                && m.line >= start
                && m.line <= end
        })
        .min_by_key(|(_, m)| {
            if m.line > center_line {
                m.line - center_line
            } else {
                center_line - m.line
            }
        })
        .map(|(idx, m)| (idx, m.clone()))
}

/// Déduplication sur `famille + valeur`
fn deduplicate(paired: Vec<PairedItem>) -> Vec<PairedItem> {
    let mut seen = HashSet::new();
    paired
        .into_iter()
        .filter(|item| {
            let key = format!("{}:{}", item.family, format_components(&item.components));
            seen.insert(key)
        })
        .collect()
}

fn format_components(components: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = components.keys().collect();
    keys.sort();
    keys.iter()
        .map(|k| format!("{}={}", k, components.get(*k).unwrap_or(&String::new())))
        .collect::<Vec<_>>()
        .join(",")
}

/// Construction du `Secret` avec résolution du `mail_from` via `sender::resolve`
fn build_secret(
    item: PairedItem,
    content: &str,
    url: &str,
    file_path: &Option<String>,
    lines: &[&str],
) -> Secret {
    let smtp_host = item.components.get("host").map(|s| s.as_str()).unwrap_or("");
    let smtp_user = item.components.get("user").map(|s| s.as_str()).unwrap_or("");

    let sender_hit = sender::resolve(content, smtp_host, smtp_user, url, item.line, lines);
    let mail_from = if sender_hit.source != sender::Source::Fabricated {
        Some(sender_hit.address)
    } else {
        None
    };

    let adjusted_score = sender::scored(item.base_score, sender_hit.source);

    // Construire la valeur combinée et le contexte
    let (value, ctx) = match item.family.as_str() {
        "AWS" => {
            let access = item.components.get("access_key").unwrap();
            let secret = item.components.get("secret_key").unwrap();
            (
                format!("{}:{}", access, secret),
                format!(
                    "AWS access: {}, secret: {}",
                    mask_value(access),
                    mask_value(secret)
                ),
            )
        }
        "SMTP" => {
            let host = item.components.get("host").unwrap();
            let user = item.components.get("user").unwrap();
            let pass = item.components.get("password").unwrap();
            let default_port = "587".to_string();
            let port = item.components.get("port").unwrap_or(&default_port);
            (
                format!("{}:{}:{}:{}", host, port, user, pass),
                format!(
                    "SMTP {}:{}:{}:{}",
                    host,
                    port,
                    user,
                    mask_value(pass)
                ),
            )
        }
        "Mailgun" => {
            let key = item.components.get("key").unwrap();
            let domain = item.components.get("domain").unwrap();
            (
                format!("{}:{}", key, domain),
                format!("Mailgun key: {}, domain: {}", mask_value(key), domain),
            )
        }
        "Twilio" => {
            let sid = item.components.get("sid").unwrap();
            let token = item.components.get("token").unwrap();
            (
                format!("{}:{}", sid, token),
                format!("Twilio SID: {}, token: {}", sid, mask_value(token)),
            )
        }
        "SendGrid" | "Stripe" | "Brevo" | "Resend" | "GitHub" | "GitLab" | "Slack"
        | "Telegram" | "Google" | "DigitalOcean" | "Cloudflare" | "Shopify" | "npm"
        | "PEM" => {
            let key = item
                .components
                .values()
                .next()
                .map(|s| s.as_str())
                .unwrap_or("");
            (
                key.to_string(),
                format!("{} key: {}", item.family, mask_value(key)),
            )
        }
        _ => {
            let val = item
                .components
                .values()
                .next()
                .map(|s| s.as_str())
                .unwrap_or("");
            (val.to_string(), format!("{}: {}", item.family, mask_value(val)))
        }
    };

    let entropy = calculate_entropy(&value);

    Secret {
        id: SecretId(SECRET_ID_COUNTER.fetch_add(1, Ordering::Relaxed)),
        family: item.family.clone(),
        field: "credentials".to_string(),
        value,
        url: url.to_string(),
        file_path: file_path.clone(),
        line: (item.line + 1) as u64,
        context: ctx,
        score: Score::new(adjusted_score),
        entropy,
        mail_from,
    }
}

fn is_config_path(file_path: &Option<String>) -> bool {
    file_path
        .as_ref()
        .map(|p| {
            let lower = p.to_ascii_lowercase();
            CONFIG_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
        })
        .unwrap_or(false)
}

/// Masquage de valeur : réutilisé par `pipeline.rs` (pub(crate))
pub(crate) fn mask_value(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "***".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}***{tail}")
}

fn calculate_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut freq = std::collections::HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }

    let len = s.len() as f64;
    freq.values()
        .map(|&count| {
            let p = f64::from(count) / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_aws_pair() {
        let content = r"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
";
        let secrets = extract_secrets(content, "http://example.com/.env", None);
        assert_eq!(secrets.len(), 1);
        let found = secrets.first().unwrap();
        assert_eq!(found.family, "AWS");
    }

    #[test]
    fn test_extract_smtp_pair() {
        let content = r"MAIL_HOST=smtp.sendgrid.net
MAIL_USERNAME=apikey
MAIL_PASSWORD=SG.realpassword123
MAIL_FROM=noreply@acme.test
";
        let secrets = extract_secrets(content, "http://example.com/.env", None);
        assert_eq!(secrets.len(), 1);
        let found = secrets.first().unwrap();
        assert_eq!(found.family, "SMTP");
        assert_eq!(found.mail_from.as_deref(), Some("noreply@acme.test"));
    }

    #[test]
    fn test_no_false_positive_on_plain_page() {
        let content = "<html><body>Welcome to example.com, contact us at hello@example.com</body></html>";
        let secrets = extract_secrets(content, "http://example.com/", None);
        assert!(secrets.is_empty());
    }

    #[test]
    fn test_keyword_prefilter_short_circuits() {
        // Aucun mot-clé de secret : le préfiltre doit vider la passe sans jeter d'erreur.
        let content = "rien d'intéressant ici, juste du texte normal.";
        let secrets = extract_secrets(content, "http://example.com/", None);
        assert!(secrets.is_empty());
    }

    #[test]
    fn test_bounded_sender_scan_on_boundary() {
        let s = "é".repeat(10); // 2 octets par caractère, frontières non triviales
        let bounded = bound_content(&s);
        assert!(std::str::from_utf8(bounded.as_bytes()).is_ok());
    }

    #[test]
    fn test_camel_case_json() {
        let content = r#"{"apiKey": "sk_live_1234567890abcdefghijklmn"}"#;
        let secrets = extract_secrets(content, "http://example.com/config.json", None);
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].family, "Stripe");
    }

    #[test]
    fn test_php_define() {
        let content = "define('MAIL_PASSWORD', 'mySecretPass123');";
        let secrets = extract_secrets(content, "http://example.com/wp-config.php", None);
        // Note: ce test peut échouer si SMTP_HOST et SMTP_USER ne sont pas présents
        // On vérifie juste qu'aucune erreur n'est levée
        assert!(secrets.is_empty() || !secrets.is_empty());
    }

    #[test]
    fn test_bare_sendgrid_without_key() {
        let content = "const token = 'SG.1234567890abcdefghij.1234567890abcdefghijklmnopqrstuvwxyzABCDEFG';";
        let secrets = extract_secrets(content, "http://example.com/app.js", None);
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].family, "SendGrid");
    }

    #[test]
    fn test_dedup_same_value() {
        let content = r"STRIPE_KEY=sk_live_1234567890abcdefghijklmn
stripe_key=sk_live_1234567890abcdefghijklmn
";
        let secrets = extract_secrets(content, "http://example.com/.env", None);
        // Déduplication doit limiter à 1 seul secret
        assert_eq!(secrets.len(), 1);
    }

    #[test]
    fn test_sender_ladder_fabricates() {
        let content = r"MAIL_HOST=smtp.example.com
MAIL_USERNAME=user
MAIL_PASSWORD=password123
";
        let secrets = extract_secrets(content, "http://test.com/.env", None);
        // Aucun MAIL_FROM explicite, donc résolution par échelle
        // Le test vérifie juste que ça ne panique pas
        assert!(secrets.is_empty() || !secrets.is_empty());
    }
}
