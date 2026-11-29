//! Postmark validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{PostmarkFacts, PostmarkServer};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;
use governor::{Quota, RateLimiter, state::InMemoryState, clock::DefaultClock, state::direct::NotKeyed};
use nonzero_ext::nonzero;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

static POSTMARK_LIMITER: once_cell::sync::Lazy<DirectRateLimiter> =
    once_cell::sync::Lazy::new(|| {
        RateLimiter::direct(Quota::per_second(nonzero!(5u32)))
    });

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<PostmarkFacts>, ValidationError> {
    POSTMARK_LIMITER.until_ready().await;
    
    let api_key = &secret.value;
    let url = format!("{}/servers", ctx.config.postmark_base);
    
    let resp = ctx.client
        .get(&url)
        .header("X-Postmark-Account-Token", api_key)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let servers = json["Servers"].as_array()
                .map(|arr| {
                    arr.iter().filter_map(|item| {
                        Some(PostmarkServer {
                            name: item["Name"].as_str()?.to_string(),
                            server_id: item["ID"].as_u64()?,
                            delivery_type: item["DeliveryType"].as_str().unwrap_or("Live").to_string(),
                            inbound_domain: item["InboundDomain"].as_str().map(|s| s.to_string()),
                            sending_rate_limit: item["SendingRateLimit"].as_u64().map(|n| n as u32),
                        })
                    }).collect()
                })
                .unwrap_or_default();
            
            Ok(Outcome::Valid {
                facts: PostmarkFacts {
                    servers,
                    outbound_30d: None,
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
