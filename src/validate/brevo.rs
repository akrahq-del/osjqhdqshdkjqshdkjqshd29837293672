//! Brevo (ex-Sendinblue) validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{BrevoFacts, BrevoPlan, BrevoSender};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static BREVO_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(200u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<BrevoFacts>, ValidationError> {
    BREVO_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    let url = format!("{}/v3/account", ctx.config.brevo_base);
    
    let resp = ctx.client
        .get(&url)
        .header("api-key", api_key)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let email = json["email"].as_str().map(|s| s.to_string());
            let company = json["companyName"].as_str().map(|s| s.to_string());
            
            Ok(Outcome::Valid {
                facts: BrevoFacts {
                    email,
                    company,
                    plan: Vec::new(),
                    senders: Vec::new(),
                    sent_30d: None,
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
