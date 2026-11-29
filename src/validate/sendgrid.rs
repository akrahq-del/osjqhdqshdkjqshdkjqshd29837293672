//! SendGrid validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{SendGridFacts, SendGridSender, SendGridDomain};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;
use std::num::NonZeroU32;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static SENDGRID_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_minute(nonzero!(600u32)))
    });

// ══════════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ══════════════════════════════════════════════════════════════════════════════

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<SendGridFacts>, ValidationError> {
    SENDGRID_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    
    // GET /v3/user/account
    let account_url = format!("{}/v3/user/account", ctx.config.sendgrid_base);
    let account_resp = ctx.client
        .get(&account_url)
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match account_resp.status().as_u16() {
        200 => {
            let account_json: Value = account_resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let email = account_json["email"].as_str().map(|s| s.to_string());
            let username = account_json["username"].as_str().map(|s| s.to_string());
            let company = account_json["company"].as_str().map(|s| s.to_string());
            
            // GET /v3/scopes
            let scopes_url = format!("{}/v3/scopes", ctx.config.sendgrid_base);
            let scopes_resp = ctx.client
                .get(&scopes_url)
                .header("Authorization", format!("Bearer {}", api_key))
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let scopes = if scopes_resp.status().as_u16() == 200 {
                let scopes_json: Value = scopes_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                scopes_json["scopes"].as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: SendGridFacts {
                    email,
                    username,
                    company,
                    scopes,
                    credits_remaining: None,
                    credits_total: None,
                    senders: Vec::new(),
                    authenticated_domains: Vec::new(),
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
