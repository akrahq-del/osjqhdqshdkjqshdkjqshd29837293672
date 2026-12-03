//! Validation SMTP réelle via EHLO + AUTH LOGIN
//!
//! Jamais appelé : voir `validate/mod.rs` pour le détail (chaîne de validation non
//! branchée sur le pipeline).
#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use base64::Engine;

pub async fn validate_smtp(host: &str, user: &str, password: &str) -> Result<bool, ValidationError> {
    let port = if host.contains(':') {
        host.split(':').nth(1).and_then(|p| p.parse().ok()).unwrap_or(587)
    } else {
        587
    };
    
    let addr = if host.contains(':') {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };
    
    // Timeout global
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_smtp_inner(&addr, user, password)
    ).await;
    
    match result {
        Ok(Ok(valid)) => Ok(valid),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_smtp_inner(addr: &str, user: &str, password: &str) -> Result<bool, ValidationError> {
    // Connecter
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    
    // Lire banner
    let mut line = String::new();
    reader.read_line(&mut line).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    if !line.starts_with("220") {
        return Ok(false);
    }
    
    // EHLO
    writer.write_all(b"EHLO leakd.local\r\n").await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    // Lire réponses EHLO (multi-lignes)
    let mut has_auth = false;
    loop {
        line.clear();
        reader.read_line(&mut line).await.map_err(|e| ValidationError::Network(e.to_string()))?;
        
        if line.contains("AUTH") {
            has_auth = true;
        }
        
        // 250- = continue, 250  = last line
        if line.starts_with("250 ") {
            break;
        }
        if !line.starts_with("250") {
            return Ok(false);
        }
    }
    
    if !has_auth {
        return Ok(false);
    }
    
    // AUTH LOGIN
    writer.write_all(b"AUTH LOGIN\r\n").await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    line.clear();
    reader.read_line(&mut line).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    if !line.starts_with("334") {
        return Ok(false);
    }
    
    // Envoyer user (base64)
    let user_b64 = base64::engine::general_purpose::STANDARD.encode(user);
    writer.write_all(user_b64.as_bytes()).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    writer.write_all(b"\r\n").await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    line.clear();
    reader.read_line(&mut line).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    if !line.starts_with("334") {
        return Ok(false);
    }
    
    // Envoyer pass (base64)
    let pass_b64 = base64::engine::general_purpose::STANDARD.encode(password);
    writer.write_all(pass_b64.as_bytes()).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    writer.write_all(b"\r\n").await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    line.clear();
    reader.read_line(&mut line).await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    // 235 = success
    if line.starts_with("235") {
        // QUIT proprement
        let _ = writer.write_all(b"QUIT\r\n").await;
        return Ok(true);
    }
    
    // 535 = auth failed
    Ok(false)
}
