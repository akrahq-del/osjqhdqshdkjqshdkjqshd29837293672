//! Anthropic validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_anthropic(api_key: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_anthropic_inner(api_key)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_anthropic_inner(api_key: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let response = client
        .get("https://api.anthropic.com/v1/messages")
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    // Anthropic returns 400 for GET on messages endpoint, 401 for bad key
    if status == 400 {
        Ok(true)
    } else if status == 401 || status == 403 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("Anthropic API error: {}", status)))
    }
}
