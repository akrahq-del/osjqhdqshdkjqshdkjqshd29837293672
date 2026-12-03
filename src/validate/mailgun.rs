//! Mailgun validator - stub fonctionnel

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_mailgun(api_key: &str, domain: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_mailgun_inner(api_key, domain)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_mailgun_inner(api_key: &str, domain: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let region_url = if domain.contains(".eu") {
        "https://api.eu.mailgun.net/v3"
    } else {
        "https://api.mailgun.net/v3"
    };
    
    let url = format!("{}/domains/{}", region_url, domain);
    
    let response = client
        .get(&url)
        .basic_auth("api", Some(api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        Ok(true)
    } else if status == 401 || status == 403 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("Mailgun API error: {}", status)))
    }
}
