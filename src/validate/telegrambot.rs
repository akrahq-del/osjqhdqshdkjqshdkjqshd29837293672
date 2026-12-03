//! Telegram Bot API validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_telegram(bot_token: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_telegram_inner(bot_token)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_telegram_inner(bot_token: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let url = format!("https://api.telegram.org/bot{}/getMe", bot_token);
    
    let response = client
        .get(&url)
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
