//! DigitalOcean validator

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_digitalocean(api_token: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_digitalocean_inner(api_token)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_digitalocean_inner(api_token: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let response = client
        .get("https://api.digitalocean.com/v2/account")
        .header("Authorization", format!("Bearer {}", api_token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        Ok(true)
    } else if status == 401 || status == 403 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("DigitalOcean API error: {}", status)))
    }
}
