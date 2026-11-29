//! GitLab validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{GitLabFacts, GitLabProject};
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<GitLabFacts>, ValidationError> {
    let token = &secret.value;
    let url = "https://gitlab.com/api/v4/user";
    
    let resp = ctx.client
        .get(url)
        .header("PRIVATE-TOKEN", token)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let username = json["username"].as_str().unwrap_or("unknown").to_string();
            let email = json["email"].as_str().map(|s| s.to_string());
            
            // GET projects
            let projects_url = "https://gitlab.com/api/v4/projects?membership=true";
            let projects_resp = ctx.client
                .get(projects_url)
                .header("PRIVATE-TOKEN", token)
                .send()
                .await
                .map_err(|e| ValidationError::Network(e.to_string()))?;
            
            let projects = if projects_resp.status().as_u16() == 200 {
                let projects_json: Value = projects_resp.json().await
                    .map_err(|e| ValidationError::Parse(e.to_string()))?;
                
                projects_json.as_array()
                    .map(|arr| {
                        arr.iter().filter_map(|item| {
                            Some(GitLabProject {
                                id: item["id"].as_u64()?,
                                name: item["name"].as_str()?.to_string(),
                                visibility: item["visibility"].as_str().unwrap_or("private").to_string(),
                            })
                        }).collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            
            Ok(Outcome::Valid {
                facts: GitLabFacts {
                    username,
                    projects,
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
