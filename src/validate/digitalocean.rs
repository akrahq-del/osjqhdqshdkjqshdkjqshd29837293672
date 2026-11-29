//! DigitalOcean validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{DigitalOceanFacts, DigitalOceanDroplet};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<DigitalOceanFacts>, ValidationError> {
    let api_key = &secret.value;
    let url = "https://api.digitalocean.com/v2/account";
    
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
            
            let email = json["account"]["email"].as_str()
                .ok_or_else(|| ValidationError::Parse("missing email".into()))?
                .to_string();
            let uuid = json["account"]["uuid"].as_str().unwrap_or("unknown").to_string();
            let email_verified = json["account"]["email_verified"].as_bool().unwrap_or(false);
            
            // GET droplets
            let droplets_url = "https://api.digitalocean.com/v2/droplets";
            let droplets_resp = ctx.client
                .get(droplets_url)
                .header("Authorization", format!("Bearer {}", api_key))
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let droplets = if droplets_resp.status().as_u16() == 200 {
                let droplets_json: Value = droplets_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                droplets_json["droplets"].as_array()
                    .map(|arr| {
                        arr.iter().filter_map(|item| {
                            Some(DigitalOceanDroplet {
                                id: item["id"].as_u64()?,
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
                facts: DigitalOceanFacts {
                    email,
                    droplets,
                    uuid,
                    email_verified,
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
