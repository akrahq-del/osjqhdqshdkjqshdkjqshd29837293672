//! SparkPost validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{SparkPostFacts, SparkPostDomain};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static SPARKPOST_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(20u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<SparkPostFacts>, ValidationError> {
    SPARKPOST_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    let url = format!("{}/api/v1/account", ctx.config.sparkpost_base);
    
    let resp = ctx.client
        .get(&url)
        .header("Authorization", api_key)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let company_name = json["results"]["company_name"].as_str().map(|s| s.to_string());
            let account_status = json["results"]["status"].as_str().unwrap_or("unknown").to_string();
            
            Ok(Outcome::Valid {
                facts: SparkPostFacts {
                    company_name,
                    account_status,
                    sending_domains: Vec::new(),
                    plan_volume: None,
                    plan_used: None,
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
