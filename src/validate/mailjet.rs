//! Mailjet validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{MailjetFacts, MailjetSender};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static MAILJET_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_minute(nonzero!(1000u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<MailjetFacts>, ValidationError> {
    MAILJET_LIMITER.until_ready().await;
    
    let parts: Vec<&str> = secret.value.split(':').collect();
    if parts.len() != 2 {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    let (api_key, api_secret) = (parts[0], parts[1]);
    let url = format!("{}/v3/REST/apikey", ctx.config.mailjet_base);
    
    let resp = ctx.client
        .get(&url)
        .basic_auth(api_key, Some(api_secret))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let api_key_id = json["Data"][0]["ID"].as_u64();
            let is_active = json["Data"][0]["IsActive"].as_bool().unwrap_or(false);
            let acl = json["Data"][0]["ACL"].as_array()
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            
            Ok(Outcome::Valid {
                facts: MailjetFacts {
                    api_key_id,
                    is_active,
                    acl,
                    senders: Vec::new(),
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
