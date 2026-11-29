//! Discord validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{DiscordFacts, DiscordGuild};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<DiscordFacts>, ValidationError> {
    let token = &secret.value;
    let url = "https://discord.com/api/v10/users/@me";
    
    let resp = ctx.client
        .get(url)
        .header("Authorization", format!("Bot {}", token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let username = json["username"].as_str().unwrap_or("unknown").to_string();
            let discriminator = json["discriminator"].as_str().unwrap_or("0000").to_string();
            let id = json["id"].as_str().unwrap_or("unknown").to_string();
            let is_bot = json["bot"].as_bool().unwrap_or(false);
            
            // GET guilds
            let guilds_url = "https://discord.com/api/v10/users/@me/guilds";
            let guilds_resp = ctx.client
                .get(guilds_url)
                .header("Authorization", format!("Bot {}", token))
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let guilds = if guilds_resp.status().as_u16() == 200 {
                let guilds_json: Value = guilds_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                guilds_json.as_array()
                    .map(|arr| {
                        arr.iter().filter_map(|item| {
                            Some(DiscordGuild {
                                id: item["id"].as_str()?.to_string(),
                                name: item["name"].as_str()?.to_string(),
                            })
                        }).collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: DiscordFacts {
                    username,
                    discriminator,
                    id,
                    guilds,
                    is_bot,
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
