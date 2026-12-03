//! Discord webhook validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_discord(webhook_url: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_discord_inner(webhook_url)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_discord_inner(webhook_url: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    // GET on webhook URL returns webhook info if valid
    let response = client
        .get(webhook_url)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        Ok(true)
    } else if status == 404 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("Discord API error: {}", status)))
    }
}
