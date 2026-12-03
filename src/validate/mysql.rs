//! MySQL validator - stub only (requires mysql_async crate)

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_mysql(connection_string: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_mysql_inner(connection_string)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_mysql_inner(_connection_string: &str) -> Result<bool, ValidationError> {
    // Requires mysql_async crate - out of scope without adding dependency
    Err(ValidationError::Unknown("MySQL validation requires additional dependencies".into()))
}
