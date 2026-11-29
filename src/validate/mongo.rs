//! MongoDB validator

use super::{Outcome, InvalidReason, UnknownReason};
use crate::validate::facts::MongoFacts;
use crate::types::Secret;
use crate::errors::ValidationError;

pub async fn validate(
    secret: &Secret,
) -> Result<Outcome<MongoFacts>, ValidationError> {
    // Parse connection string: mongodb://user:pass@host:port/db
    let url = secret.value.trim();
    
    if !url.starts_with("mongodb://") && !url.starts_with("mongodb+srv://") {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    let after_proto = url.split("://").nth(1).ok_or_else(|| ValidationError::Parse("invalid URL".into()))?;
    let parts: Vec<&str> = after_proto.split('@').collect();
    
    if parts.is_empty() {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    let creds: Vec<&str> = parts[0].split(':').collect();
    let _username = creds.first().unwrap_or(&"").to_string();
    
    // Simulate connection test
    Ok(Outcome::Unknown(UnknownReason::Network("mongo connection not implemented".into())))
}
