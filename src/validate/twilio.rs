//! Twilio validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::TwilioFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static TWILIO_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(100u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<TwilioFacts>, ValidationError> {
    TWILIO_LIMITER.until_ready().await;
    
    let parts: Vec<&str> = secret.value.split(':').collect();
    if parts.len() != 2 {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    let (sid, auth_token) = (parts[0], parts[1]);
    let url = format!("{}/2010-04-01/Accounts/{}.json", ctx.config.twilio_base, sid);
    
    let resp = ctx.client
        .get(&url)
        .basic_auth(sid, Some(auth_token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            Ok(Outcome::Valid {
                facts: TwilioFacts {
                    sid: json["sid"].as_str().unwrap_or(sid).to_string(),
                    friendly_name: json["friendly_name"].as_str().map(|s| s.to_string()),
                    account_status: json["status"].as_str().unwrap_or("unknown").to_string(),
                    account_type: json["type"].as_str().map(|s| s.to_string()),
                    balance: None,
                    currency: None,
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
