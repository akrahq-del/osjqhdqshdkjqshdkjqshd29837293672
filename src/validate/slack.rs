//! Slack validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_slack(token: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_slack_inner(token)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_slack_inner(token: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let response = client
        .post("https://slack.com/api/auth.test")
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    if !response.status().is_success() {
        return Ok(false);
    }
    
    let json: serde_json::Value = response.json().await
        .map_err(|e| ValidationError::Parse(e.to_string()))?;
    
    Ok(json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
}
