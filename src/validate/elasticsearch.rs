//! Elasticsearch validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::ElasticsearchFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<ElasticsearchFacts>, ValidationError> {
    // Parse: http://user:pass@host:port or https://...
    let url = secret.value.trim();
    
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    // GET /
    let resp = ctx.client
        .get(url)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let cluster_name = json["cluster_name"].as_str().unwrap_or("unknown").to_string();
            let version = json["version"]["number"].as_str().unwrap_or("unknown").to_string();
            
            // GET /_cat/indices
            let indices_url = format!("{}/_cat/indices?format=json", url.trim_end_matches('/'));
            let indices_resp = ctx.client
                .get(&indices_url)
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let indices = if indices_resp.status().as_u16() == 200 {
                let indices_json: Value = indices_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                indices_json.as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item["index"].as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: ElasticsearchFacts {
                    cluster_name,
                    version,
                    indices,
                    cluster_health: "unknown".to_string(),
                },
                partial: false,
            })
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
