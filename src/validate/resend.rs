//! Resend validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_resend(api_key: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_resend_inner(api_key)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_resend_inner(api_key: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let response = client
        .get("https://api.resend.com/emails")
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        Ok(true)
    } else if status == 401 || status == 403 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("Resend API error: {}", status)))
    }
}
