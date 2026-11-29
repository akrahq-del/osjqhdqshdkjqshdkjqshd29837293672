//! Resend validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{ResendFacts, ResendDomain};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static RESEND_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(10u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<ResendFacts>, ValidationError> {
    RESEND_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    let url = format!("{}/domains", ctx.config.resend_base);
    
    let resp = ctx.client
        .get(&url)
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let domains: Vec<ResendDomain> = json["data"].as_array()
                .map(|arr| {
                    arr.iter().filter_map(|item| {
                        Some(ResendDomain {
                            name: item["name"].as_str()?.to_string(),
                            status: item["status"].as_str().unwrap_or("unknown").to_string(),
                            region: item["region"].as_str().map(|s| s.to_string()),
                        })
                    }).collect()
                })
                .unwrap_or_default();
            
            let sendable = domains.iter()
                .filter(|d| d.status == "verified")
                .map(|d| d.name.clone())
                .collect();
            
            Ok(Outcome::Valid {
                facts: ResendFacts {
                    domains,
                    sendable,
                    api_keys: Vec::new(),
                },
                partial: false,
            })
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        429 => Ok(Outcome::Unknown(UnknownReason::RateLimited)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
