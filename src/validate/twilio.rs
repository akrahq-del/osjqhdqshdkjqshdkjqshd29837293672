//! Twilio validator - stub fonctionnel

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_twilio(sid: &str, auth_token: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_twilio_inner(sid, auth_token)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_twilio_inner(sid: &str, auth_token: &str) -> Result<bool, ValidationError> {
    let client = reqwest::Client::new();
    
    let url = format!("https://api.twilio.com/2010-04-01/Accounts/{}.json", sid);
    
    let response = client
        .get(&url)
        .basic_auth(sid, Some(auth_token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        Ok(true)
    } else if status == 401 || status == 403 {
        Ok(false)
    } else {
        Err(ValidationError::Unknown(format!("Twilio API error: {}", status)))
    }
}
