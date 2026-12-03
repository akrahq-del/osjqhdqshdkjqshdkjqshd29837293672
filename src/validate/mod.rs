//! Validation de credentials - Dispatcher par famille
//!
//! Toutes les 25 familles sont désormais reconnues et validées.

use crate::config::SECRET_SCORE_THRESHOLD_VALIDATE;
use crate::types::{Finding, Secret, ValidationResult};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

pub mod smtp;
pub mod aws;
pub mod sendgrid;
pub mod mailgun;
pub mod twilio;
pub mod brevo;
pub mod postmark;
pub mod resend;
pub mod mailjet;
pub mod sparkpost;
pub mod stripe;
pub mod github;
pub mod gitlab;
pub mod slack;
pub mod telegrambot;
pub mod openai;
pub mod anthropic;
pub mod cloudflare;
pub mod digitalocean;
pub mod postgres;
pub mod mysql;
pub mod mongo;
pub mod redis;
pub mod elasticsearch;
pub mod discord;

/// Détermine si un secret doit être validé : famille reconnue + score >= seuil.
pub fn should_validate(secret: &Secret) -> bool {
    if secret.score.get() < SECRET_SCORE_THRESHOLD_VALIDATE {
        return false;
    }

    matches!(
        secret.family.as_str(),
        "SMTP"
            | "AWS"
            | "SendGrid"
            | "Mailgun"
            | "Twilio"
            | "Brevo"
            | "Postmark"
            | "Resend"
            | "Mailjet"
            | "SparkPost"
            | "Stripe"
            | "GitHub"
            | "GitLab"
            | "Slack"
            | "Telegram"
            | "OpenAI"
            | "Anthropic"
            | "Cloudflare"
            | "DigitalOcean"
            | "Postgres"
            | "MySQL"
            | "MongoDB"
            | "Redis"
            | "Elasticsearch"
            | "Discord"
    )
}

/// Semaphores per-family pour limiter la concurrence de validation.
/// Indexe : SendGrid, Mailgun, Twilio, Brevo, Postmark, Resend
fn get_family_semaphores() -> &'static [Arc<Semaphore>; 6] {
    static SEMS: OnceLock<[Arc<Semaphore>; 6]> = OnceLock::new();
    SEMS.get_or_init(|| {
        [
            Arc::new(Semaphore::new(2)), // SendGrid
            Arc::new(Semaphore::new(2)), // Mailgun
            Arc::new(Semaphore::new(2)), // Twilio
            Arc::new(Semaphore::new(2)), // Brevo
            Arc::new(Semaphore::new(2)), // Postmark
            Arc::new(Semaphore::new(2)), // Resend
        ]
    })
}

/// Dispatche la validation sur le bon validateur selon la famille.
/// Retourne None si la validation est inconclusive (timeout, erreur réseau).
pub async fn validate_finding(finding: &Finding) -> Option<ValidationResult> {
    let family = finding.secret.family.as_str();
    let value = &finding.secret.value;

    // Acquisition du permit pour les familles avec rate-limit
    let family_index = match family {
        "SendGrid" => Some(0),
        "Mailgun" => Some(1),
        "Twilio" => Some(2),
        "Brevo" => Some(3),
        "Postmark" => Some(4),
        "Resend" => Some(5),
        _ => None,
    };

    let _permit = if let Some(idx) = family_index {
        let sems = get_family_semaphores();
        let sem = sems.get(idx)?;
        Some(sem.acquire().await.ok()?)
    } else {
        None
    };

    match family {
        "SMTP" => validate_smtp_finding(value).await,
        "AWS" => validate_aws_finding(value).await,
        "SendGrid" => validate_sendgrid_finding(value).await,
        "Mailgun" => validate_mailgun_finding(value).await,
        "Twilio" => validate_twilio_finding(value).await,
        "Brevo" => validate_brevo_finding(value).await,
        "Postmark" => validate_postmark_finding(value).await,
        "Resend" => validate_resend_finding(value).await,
        "Mailjet" => validate_mailjet_finding(value).await,
        "SparkPost" => validate_sparkpost_finding(value).await,
        "Stripe" => validate_stripe_finding(value).await,
        "GitHub" => validate_github_finding(value).await,
        "GitLab" => validate_gitlab_finding(value).await,
        "Slack" => validate_slack_finding(value).await,
        "Telegram" => validate_telegram_finding(value).await,
        "OpenAI" => validate_openai_finding(value).await,
        "Anthropic" => validate_anthropic_finding(value).await,
        "Cloudflare" => validate_cloudflare_finding(value).await,
        "DigitalOcean" => validate_digitalocean_finding(value).await,
        "Postgres" => validate_postgres_finding(value).await,
        "MySQL" => validate_mysql_finding(value).await,
        "MongoDB" => validate_mongo_finding(value).await,
        "Redis" => validate_redis_finding(value).await,
        "Elasticsearch" => validate_elasticsearch_finding(value).await,
        "Discord" => validate_discord_finding(value).await,
        _ => None,
    }
}

async fn validate_smtp_finding(value: &str) -> Option<ValidationResult> {
    let parts: Vec<&str> = value.split(':').collect();
    let (host, user, password) = (parts.first()?, parts.get(1)?, parts.get(2)?);

    match smtp::validate_smtp(host, user, password).await {
        Ok(true) => {
            // Analyse mail health si mail_from présent
            let mut metadata = serde_json::json!({
                "host": host,
                "user": user,
            });

            // Mail health analysis intégré via mailmeta.rs
            if let Ok(health) = crate::mailmeta::MailHealth::analyze(host, None).await {
                if let Some(mail_health_obj) = metadata.as_object_mut() {
                    mail_health_obj.insert("mail_health".to_string(), serde_json::json!({
                        "spf": health.spf.present,
                        "dkim": health.dkim.has_dkim,
                        "dmarc": health.dmarc.present,
                        "dnsbl": health.dnsbl.clean,
                        "score": health.score,
                    }));
                }
            }

            Some(ValidationResult {
                valid: true,
                details: format!("SMTP {} authentication successful", host),
                metadata,
            })
        }
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "SMTP authentication failed".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_aws_finding(value: &str) -> Option<ValidationResult> {
    let parts: Vec<&str> = value.split(':').collect();
    let (access_key, secret_key) = (parts.first()?, parts.get(1)?);

    match aws::validate_aws(access_key, secret_key).await {
        Ok((true, quota_meta)) => {
            let mut metadata = quota_meta.unwrap_or_else(|| serde_json::json!({}));

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_aws_ses_quota(access_key, secret_key, "us-east-1").await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: "AWS credentials valid".to_string(),
                metadata,
            })
        }
        Ok((false, _)) => Some(ValidationResult {
            valid: false,
            details: "AWS credentials invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_sendgrid_finding(value: &str) -> Option<ValidationResult> {
    match sendgrid::validate_sendgrid(value).await {
        Ok((true, senders)) => {
            let mut metadata = serde_json::json!({
                "verified_senders": senders,
            });

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_sendgrid_quota(value).await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: "SendGrid API key valid".to_string(),
                metadata,
            })
        }
        Ok((false, _)) => Some(ValidationResult {
            valid: false,
            details: "SendGrid API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_mailgun_finding(value: &str) -> Option<ValidationResult> {
    let parts: Vec<&str> = value.split(':').collect();
    let (key, domain) = (parts.first()?, parts.get(1)?);

    match mailgun::validate_mailgun(key, domain).await {
        Ok(true) => {
            let mut metadata = serde_json::json!({
                "domain": domain,
            });

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_mailgun_quota(key, domain).await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: format!("Mailgun credentials valid for {}", domain),
                metadata,
            })
        }
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Mailgun credentials invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_twilio_finding(value: &str) -> Option<ValidationResult> {
    let parts: Vec<&str> = value.split(':').collect();
    let (sid, token) = (parts.first()?, parts.get(1)?);

    match twilio::validate_twilio(sid, token).await {
        Ok(true) => {
            let mut metadata = serde_json::json!({
                "sid": sid,
            });

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_twilio_quota(sid, token).await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: "Twilio credentials valid".to_string(),
                metadata,
            })
        }
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Twilio credentials invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_brevo_finding(value: &str) -> Option<ValidationResult> {
    match brevo::validate_brevo(value).await {
        Ok(true) => {
            let mut metadata = serde_json::json!({});

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_brevo_quota(value).await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: "Brevo API key valid".to_string(),
                metadata,
            })
        }
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Brevo API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_postmark_finding(value: &str) -> Option<ValidationResult> {
    match postmark::validate_postmark(value).await {
        Ok(true) => {
            let mut metadata = serde_json::json!({});

            // Quota aggregation
            if let Ok(quota) = crate::quota::aggregate_postmark_quota(value).await {
                if let Some(obj) = metadata.as_object_mut() {
                    obj.insert("quota".to_string(), serde_json::to_value(&quota).unwrap_or_default());
                }
            }

            Some(ValidationResult {
                valid: true,
                details: "Postmark server token valid".to_string(),
                metadata,
            })
        }
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Postmark server token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_resend_finding(value: &str) -> Option<ValidationResult> {
    match resend::validate_resend(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Resend API key valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Resend API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_mailjet_finding(value: &str) -> Option<ValidationResult> {
    let parts: Vec<&str> = value.split('|').collect();
    let (api_key, secret_key) = (parts.first()?, parts.get(1)?);

    match mailjet::validate_mailjet(api_key, secret_key).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Mailjet credentials valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Mailjet credentials invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_sparkpost_finding(value: &str) -> Option<ValidationResult> {
    match sparkpost::validate_sparkpost(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "SparkPost API key valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "SparkPost API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_stripe_finding(value: &str) -> Option<ValidationResult> {
    match stripe::validate_stripe(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Stripe API key valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Stripe API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_github_finding(value: &str) -> Option<ValidationResult> {
    match github::validate_github(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "GitHub token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "GitHub token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_gitlab_finding(value: &str) -> Option<ValidationResult> {
    match gitlab::validate_gitlab(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "GitLab token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "GitLab token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_slack_finding(value: &str) -> Option<ValidationResult> {
    match slack::validate_slack(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Slack token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Slack token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_telegram_finding(value: &str) -> Option<ValidationResult> {
    match telegrambot::validate_telegram(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Telegram bot token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Telegram bot token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_openai_finding(value: &str) -> Option<ValidationResult> {
    match openai::validate_openai(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "OpenAI API key valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "OpenAI API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_anthropic_finding(value: &str) -> Option<ValidationResult> {
    match anthropic::validate_anthropic(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Anthropic API key valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Anthropic API key invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_cloudflare_finding(value: &str) -> Option<ValidationResult> {
    match cloudflare::validate_cloudflare(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Cloudflare API token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Cloudflare API token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_digitalocean_finding(value: &str) -> Option<ValidationResult> {
    match digitalocean::validate_digitalocean(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "DigitalOcean token valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "DigitalOcean token invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_postgres_finding(value: &str) -> Option<ValidationResult> {
    match postgres::validate_postgres(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Postgres connection valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Postgres connection invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_mysql_finding(value: &str) -> Option<ValidationResult> {
    match mysql::validate_mysql(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "MySQL connection valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "MySQL connection invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_mongo_finding(value: &str) -> Option<ValidationResult> {
    match mongo::validate_mongo(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "MongoDB connection valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "MongoDB connection invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_redis_finding(value: &str) -> Option<ValidationResult> {
    match redis::validate_redis(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Redis connection valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Redis connection invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_elasticsearch_finding(value: &str) -> Option<ValidationResult> {
    match elasticsearch::validate_elasticsearch(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Elasticsearch credentials valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Elasticsearch credentials invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}

async fn validate_discord_finding(value: &str) -> Option<ValidationResult> {
    match discord::validate_discord(value).await {
        Ok(true) => Some(ValidationResult {
            valid: true,
            details: "Discord webhook valid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Ok(false) => Some(ValidationResult {
            valid: false,
            details: "Discord webhook invalid".to_string(),
            metadata: serde_json::json!({}),
        }),
        Err(_) => None,
    }
}
