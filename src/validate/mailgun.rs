//! Mailgun validator with US→EU fallback

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{MailgunFacts, MailgunRegion, MailgunDomain};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static MAILGUN_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(100u32)))
    });

// ══════════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ══════════════════════════════════════════════════════════════════════════════

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<MailgunFacts>, ValidationError> {
    MAILGUN_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    
    // Try US first
    match try_region(ctx, api_key, MailgunRegion::Us).await {
        Ok(facts) => Ok(Outcome::Valid { facts, partial: false }),
        Err(MailgunError::Unauthorized) => {
            // Try EU
            match try_region(ctx, api_key, MailgunRegion::Eu).await {
                Ok(facts) => Ok(Outcome::Valid { facts, partial: false }),
                Err(MailgunError::Unauthorized) => {
                    Ok(Outcome::Invalid(InvalidReason::Unauthorized))
                }
                Err(e) => Ok(e.to_outcome()),
            }
        }
        Err(e) => Ok(e.to_outcome()),
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// REGION TEST
// ══════════════════════════════════════════════════════════════════════════════

async fn try_region(
    ctx: &ValidatorContext,
    api_key: &str,
    region: MailgunRegion,
) -> Result<MailgunFacts, MailgunError> {
    let base = match region {
        MailgunRegion::Us => &ctx.config.mailgun_us_base,
        MailgunRegion::Eu => &ctx.config.mailgun_eu_base,
    };
    
    let url = format!("{}/v3/domains", base);
    let resp = ctx.client
        .get(&url)
        .basic_auth("api", Some(api_key))
        .send()
        .await
        .map_err(|e| MailgunError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| MailgunError::Parse(e.to_string()))?;
            
            let domains = parse_mailgun_response(&json, region.clone());
            let sendable_domains = domains.iter()
                .filter(|d| d.state == "active")
                .map(|d| d.name.clone())
                .collect();
            
            Ok(MailgunFacts {
                region,
                domains,
                sendable_domains,
                accepted_30d: None,
            })
        }
        401 => Err(MailgunError::Unauthorized),
        403 => Err(MailgunError::Forbidden),
        429 => Err(MailgunError::RateLimited),
        code => Err(MailgunError::ProviderError(code)),
    }
}

fn parse_mailgun_response(json: &Value, _region: MailgunRegion) -> Vec<MailgunDomain> {
    json["items"].as_array()
        .map(|items| {
            items.iter().filter_map(|item| {
                Some(MailgunDomain {
                    name: item["name"].as_str()?.to_string(),
                    state: item["state"].as_str().unwrap_or("unknown").to_string(),
                    kind: item["type"].as_str().unwrap_or("unknown").to_string(),
                    spf_ok: item["spf_valid"].as_bool().unwrap_or(false),
                    dkim_ok: item["dkim_valid"].as_bool().unwrap_or(false),
                })
            }).collect()
        })
        .unwrap_or_default()
}

// ══════════════════════════════════════════════════════════════════════════════
// ERROR
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug)]
enum MailgunError {
    Unauthorized,
    Forbidden,
    RateLimited,
    Network(String),
    Parse(String),
    ProviderError(u16),
}

impl MailgunError {
    fn to_outcome<T>(self) -> Outcome<T> {
        match self {
            Self::Unauthorized => Outcome::Invalid(InvalidReason::Unauthorized),
            Self::Forbidden => Outcome::Invalid(InvalidReason::Forbidden),
            Self::RateLimited => Outcome::Unknown(UnknownReason::RateLimited),
            Self::Network(msg) => Outcome::Unknown(UnknownReason::Network(msg)),
            Self::Parse(msg) => Outcome::Unknown(UnknownReason::Network(msg)),
            Self::ProviderError(code) => Outcome::Unknown(UnknownReason::ProviderError(code)),
        }
    }
}
