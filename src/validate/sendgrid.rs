//! Validation SendGrid via GET /v3/verified_senders
//!
//! Jamais appelé : voir `validate/mod.rs` pour le détail (chaîne de validation non
//! branchée sur le pipeline).
#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_sendgrid(api_key: &str) -> Result<(bool, Option<Vec<String>>), ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_sendgrid_inner(api_key)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_sendgrid_inner(api_key: &str) -> Result<(bool, Option<Vec<String>>), ValidationError> {
    let client = reqwest::Client::new();
    
    // Test clé avec GET /v3/verified_senders
    let response = client
        .get("https://api.sendgrid.com/v3/verified_senders")
        .header("Authorization", format!("Bearer {}", api_key))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    
    if status.is_success() {
        // Parser la réponse
        if let Ok(json) = response.json::<serde_json::Value>().await {
            if let Some(results) = json.get("results").and_then(|r| r.as_array()) {
                let senders: Vec<String> = results
                    .iter()
                    .filter_map(|s| s.get("from_email").and_then(|e| e.as_str()).map(String::from))
                    .collect();
                return Ok((true, Some(senders)));
            }
        }
        Ok((true, None))
    } else if status == 401 || status == 403 {
        Ok((false, None))
    } else {
        Err(ValidationError::Unknown(format!("SendGrid API error: {}", status)))
    }
}
