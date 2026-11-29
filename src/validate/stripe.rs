//! Stripe validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::StripeFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use std::collections::HashMap;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static STRIPE_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(100u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<StripeFacts>, ValidationError> {
    STRIPE_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    
    // GET /v1/balance
    let balance_url = format!("{}/v1/balance", ctx.config.stripe_base);
    let balance_resp = ctx.client
        .get(&balance_url)
        .basic_auth(api_key, Some(""))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match balance_resp.status().as_u16() {
        200 => {
            let balance_json: Value = balance_resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let available = parse_balance_map(&balance_json["available"]);
            let pending = parse_balance_map(&balance_json["pending"]);
            
            // GET /v1/account
            let account_url = format!("{}/v1/account", ctx.config.stripe_base);
            let account_resp = ctx.client
                .get(&account_url)
                .basic_auth(api_key, Some(""))
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            if account_resp.status().as_u16() == 200 {
                let account_json: Value = account_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                Ok(Outcome::Valid {
                    facts: StripeFacts {
                        available,
                        pending,
                        email: account_json["email"].as_str().map(|s| s.to_string()),
                        country: account_json["country"].as_str().map(|s| s.to_string()),
                        business_type: account_json["business_type"].as_str().map(|s| s.to_string()),
                        charges_enabled: account_json["charges_enabled"].as_bool().unwrap_or(false),
                        payouts_enabled: account_json["payouts_enabled"].as_bool().unwrap_or(false),
                    },
                    partial: false,
                })
            } else {
                Ok(Outcome::Valid {
                    facts: StripeFacts {
                        available,
                        pending,
                        email: None,
                        country: None,
                        business_type: None,
                        charges_enabled: false,
                        payouts_enabled: false,
                    },
                    partial: true,
                })
            }
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        429 => Ok(Outcome::Unknown(UnknownReason::RateLimited)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}

fn parse_balance_map(value: &Value) -> HashMap<String, i64> {
    value.as_array()
        .map(|arr| {
            arr.iter().filter_map(|item| {
                let currency = item["currency"].as_str()?.to_string();
                let amount = item["amount"].as_i64()?;
                Some((currency, amount))
            }).collect()
        })
        .unwrap_or_default()
}
