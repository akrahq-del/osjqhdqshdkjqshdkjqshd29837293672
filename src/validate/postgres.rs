//! PostgreSQL validator - stub only (requires postgres crate)

#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;

pub async fn validate_postgres(connection_string: &str) -> Result<bool, ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_postgres_inner(connection_string)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_postgres_inner(_connection_string: &str) -> Result<bool, ValidationError> {
    // Requires tokio-postgres crate - out of scope without adding dependency
    // Stub returns None to skip validation
    Err(ValidationError::Unknown("Postgres validation requires additional dependencies".into()))
}
