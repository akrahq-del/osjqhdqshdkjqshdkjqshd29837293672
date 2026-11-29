//! Validation multi-services — MAIL + Stripe uniquement

#![allow(dead_code, unused_imports)]

pub mod facts;

pub mod aws;
pub mod smtp;
pub mod sendgrid;
pub mod mailgun;
pub mod brevo;
pub mod postmark;
pub mod resend;
pub mod mailjet;
pub mod sparkpost;
pub mod twilio;
pub mod stripe;
pub mod openai;
pub mod anthropic;
pub mod cloudflare;
pub mod digitalocean;
pub mod postgres;
pub mod mysql;
pub mod mongo;
pub mod redis;
pub mod elasticsearch;
pub mod github;
pub mod gitlab;
pub mod slack;
pub mod discord;
pub mod telegrambot;

use crate::errors::ValidationError;
use crate::types::Secret;
use serde::{Serialize, Deserialize};
use std::time::Duration;

// ══════════════════════════════════════════════════════════════════════════════
// CONTRAT TYPÉ UNIQUE — §0 Outcome<T>
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "data")]
pub enum Outcome<T> {
    Valid { facts: T, partial: bool },
    Invalid(InvalidReason),
    Unknown(UnknownReason),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InvalidReason {
    Unauthorized,  // 401 / 535 SMTP / 28P01 Postgres / -WRONGPASS Redis
    Forbidden,     // 403 définitif (pas de droits suffisants)
    Revoked,       // Token révoqué
    Malformed,     // Format invalide AVANT requête
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UnknownReason {
    Expired,           // 403 ExpiredToken AWS spécifique
    RateLimited,       // 429 avec Retry-After
    Timeout,           // Timeout réseau
    Network(String),   // Autre erreur réseau
    ProviderError(u16),// Status code non géré
    QuotaExhausted,    // Quota dépassé
    RegionInactive,    // Région non active
}

impl<T> Outcome<T> {
    pub fn is_valid(&self) -> bool {
        matches!(self, Outcome::Valid { .. })
    }
    
    pub fn is_partial(&self) -> bool {
        matches!(self, Outcome::Valid { partial: true, .. })
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// API CONFIG + VALIDATOR CONTEXT
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub struct ApiConfig {
    // HTTP APIs
    pub sendgrid_base: String,
    pub mailgun_us_base: String,
    pub mailgun_eu_base: String,
    pub brevo_base: String,
    pub postmark_base: String,
    pub resend_base: String,
    pub mailjet_base: String,
    pub sparkpost_base: String,
    pub twilio_base: String,
    pub stripe_base: String,
    
    // AWS endpoints
    pub sts_base: String,
    pub ses_base_template: String,  // "https://email.{region}.amazonaws.com"
    pub iam_base: String,
    pub s3_base_template: String,
    
    // SMTP
    pub smtp_host_override: Option<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            sendgrid_base: "https://api.sendgrid.com".into(),
            mailgun_us_base: "https://api.mailgun.net".into(),
            mailgun_eu_base: "https://api.eu.mailgun.net".into(),
            brevo_base: "https://api.brevo.com".into(),
            postmark_base: "https://api.postmarkapp.com".into(),
            resend_base: "https://api.resend.com".into(),
            mailjet_base: "https://api.mailjet.com".into(),
            sparkpost_base: "https://api.sparkpost.com".into(),
            twilio_base: "https://api.twilio.com".into(),
            stripe_base: "https://api.stripe.com".into(),
            sts_base: "https://sts.amazonaws.com".into(),
            ses_base_template: "https://email.{region}.amazonaws.com".into(),
            iam_base: "https://iam.amazonaws.com".into(),
            s3_base_template: "https://s3.{region}.amazonaws.com".into(),
            smtp_host_override: None,
        }
    }
}

#[cfg(test)]
impl ApiConfig {
    pub fn test_server(port: u16) -> Self {
        let base = format!("http://127.0.0.1:{}", port);
        Self {
            sendgrid_base: base.clone(),
            mailgun_us_base: base.clone(),
            mailgun_eu_base: base.clone(),
            brevo_base: base.clone(),
            postmark_base: base.clone(),
            resend_base: base.clone(),
            mailjet_base: base.clone(),
            sparkpost_base: base.clone(),
            twilio_base: base.clone(),
            stripe_base: base.clone(),
            sts_base: base.clone(),
            ses_base_template: format!("http://127.0.0.1:{}", port),
            iam_base: base.clone(),
            s3_base_template: format!("http://127.0.0.1:{}", port),
            smtp_host_override: Some("127.0.0.1".into()),
        }
    }
}

#[derive(Clone)]
pub struct ValidatorContext {
    pub client: reqwest::Client,
    pub config: ApiConfig,
}

impl ValidatorContext {
    pub fn new(config: ApiConfig) -> Result<Self, ValidationError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(crate::config::VALIDATE_TIMEOUT_S))
            .pool_max_idle_per_host(64)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ValidationError::Network(format!("reqwest client build: {}", e)))?;
        
        Ok(Self {
            client,
            config,
        })
    }
    
    fn default_infallible() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .pool_max_idle_per_host(64)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            config: ApiConfig::default(),
        }
    }
}

impl Default for ValidatorContext {
    fn default() -> Self {
        Self::default_infallible()
    }
}
