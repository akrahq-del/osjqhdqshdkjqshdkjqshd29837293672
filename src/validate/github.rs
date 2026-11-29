//! GitHub validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{GitHubFacts, GitHubRepo};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<GitHubFacts>, ValidationError> {
    let token = &secret.value;
    let url = "https://api.github.com/user";
    
    let resp = ctx.client
        .get(url)
        .header("Authorization", format!("token {}", token))
        .header("User-Agent", "leakd-scanner")
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let login = json["login"].as_str().unwrap_or("unknown").to_string();
            let email = json["email"].as_str().map(|s| s.to_string());
            
            // Parse scopes from X-OAuth-Scopes header
            let scopes = Vec::new(); // Would parse from response headers
            
            // GET repos
            let repos_url = "https://api.github.com/user/repos";
            let repos_resp = ctx.client
                .get(repos_url)
                .header("Authorization", format!("token {}", token))
                .header("User-Agent", "leakd-scanner")
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let repos = if repos_resp.status().as_u16() == 200 {
                let repos_json: Value = repos_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                repos_json.as_array()
                    .map(|arr| {
                        arr.iter().filter_map(|item| {
                            Some(GitHubRepo {
                                name: item["name"].as_str()?.to_string(),
                                full_name: item["full_name"].as_str()?.to_string(),
                                private: item["private"].as_bool().unwrap_or(false),
                            })
                        }).collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: GitHubFacts {
                    login,
                    scopes,
                    repos,
                    email,
                },
                partial: false,
            })
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
