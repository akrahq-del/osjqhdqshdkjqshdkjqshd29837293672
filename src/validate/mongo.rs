//! MongoDB validator - stub only (requires mongodb crate)

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_mongo(connection_string: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_mongo_inner(connection_string)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_mongo_inner(_connection_string: &str) -> Result<bool, ValidationError> {
    // Requires mongodb crate - out of scope without adding dependency
    Err(ValidationError::Unknown("MongoDB validation requires additional dependencies".into()))
}
