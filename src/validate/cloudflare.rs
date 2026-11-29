//! Cloudflare validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{CloudflareFacts, CloudflareZone};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<CloudflareFacts>, ValidationError> {
    let api_key = &secret.value;
    let url = "https://api.cloudflare.com/client/v4/user";
    
    let resp = ctx.client
        .get(url)
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let email = json["result"]["email"].as_str()
                .ok_or_else(|| ValidationError::Parse("missing email".into()))?
                .to_string();
            
            // GET zones
            let zones_url = "https://api.cloudflare.com/client/v4/zones";
            let zones_resp = ctx.client
                .get(zones_url)
                .header("Authorization", format!("Bearer {}", api_key))
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let zones = if zones_resp.status().as_u16() == 200 {
                let zones_json: Value = zones_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                zones_json["result"].as_array()
                    .map(|arr| {
                        arr.iter().filter_map(|item| {
                            Some(CloudflareZone {
                                id: item["id"].as_str()?.to_string(),
                                name: item["name"].as_str()?.to_string(),
                                status: item["status"].as_str().unwrap_or("unknown").to_string(),
                            })
                        }).collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: CloudflareFacts {
                    email,
                    zones,
                    account_name: None,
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
