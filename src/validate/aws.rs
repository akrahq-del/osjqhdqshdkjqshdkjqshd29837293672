//! Validation AWS via GetCallerIdentity + quota SES
//!
//! Jamais appelé : voir `validate/mod.rs` pour le détail (chaîne de validation non
//! branchée sur le pipeline).
#![allow(dead_code)]

use crate::config::VALIDATE_TIMEOUT_S;
use crate::errors::ValidationError;
use std::time::Duration;
use tokio::time::timeout;
use sha2::Digest;

pub async fn validate_aws(access_key: &str, secret_key: &str) -> Result<(bool, Option<serde_json::Value>), ValidationError> {
    let result = timeout(
        Duration::from_secs(VALIDATE_TIMEOUT_S),
        validate_aws_inner(access_key, secret_key)
    ).await;
    
    match result {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ValidationError::Timeout),
    }
}

async fn validate_aws_inner(access_key: &str, secret_key: &str) -> Result<(bool, Option<serde_json::Value>), ValidationError> {
    // Construire requête GetCallerIdentity
    let region = "us-east-1";
    let service = "sts";
    let host = "sts.amazonaws.com";
    let endpoint = "https://sts.amazonaws.com/";
    
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    
    let method = "POST";
    let canonical_uri = "/";
    let canonical_querystring = "";
    let payload = "Action=GetCallerIdentity&Version=2011-06-15";
    
    let canonical_headers = format!(
        "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{}\nx-amz-date:{}\n",
        host, amz_date
    );
    let signed_headers = "content-type;host;x-amz-date";
    
    let payload_hash = format!("{:x}", sha2::Sha256::digest(payload.as_bytes()));
    
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_querystring, canonical_headers, signed_headers, payload_hash
    );
    
    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{:x}",
        amz_date,
        credential_scope,
        sha2::Sha256::digest(canonical_request.as_bytes())
    );
    
    // Signing key
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    
    let k_secret = format!("AWS4{}", secret_key);
    let mut mac = HmacSha256::new_from_slice(k_secret.as_bytes()).map_err(|_| ValidationError::Unknown("HMAC error".into()))?;
    mac.update(date_stamp.as_bytes());
    let k_date = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_date).map_err(|_| ValidationError::Unknown("HMAC error".into()))?;
    mac.update(region.as_bytes());
    let k_region = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_region).map_err(|_| ValidationError::Unknown("HMAC error".into()))?;
    mac.update(service.as_bytes());
    let k_service = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_service).map_err(|_| ValidationError::Unknown("HMAC error".into()))?;
    mac.update(b"aws4_request");
    let signing_key = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&signing_key).map_err(|_| ValidationError::Unknown("HMAC error".into()))?;
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    
    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );
    
    // Faire la requête
    let client = reqwest::Client::new();
    let response = client
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
        .header("X-Amz-Date", amz_date)
        .header("Authorization", authorization_header)
        .body(payload)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let status = response.status();
    let text = response.text().await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    if status.is_success() {
        // Essayer de récupérer quota SES
        let quota = get_ses_quota(access_key, secret_key, region).await.ok();
        Ok((true, quota))
    } else if text.contains("InvalidClientTokenId") || text.contains("SignatureDoesNotMatch") {
        Ok((false, None))
    } else {
        Err(ValidationError::Unknown(format!("AWS API error: {}", text)))
    }
}

async fn get_ses_quota(access_key: &str, secret_key: &str, region: &str) -> Result<serde_json::Value, ValidationError> {
    let service = "ses";
    let host = format!("email.{}.amazonaws.com", region);
    let endpoint = format!("https://{}/", host);
    
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    
    let method = "POST";
    let canonical_uri = "/";
    let canonical_querystring = "";
    let payload = "Action=GetSendQuota&Version=2010-12-01";
    
    let canonical_headers = format!(
        "content-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-date:{}\n",
        host, amz_date
    );
    let signed_headers = "content-type;host;x-amz-date";
    
    let payload_hash = format!("{:x}", sha2::Sha256::digest(payload.as_bytes()));
    
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_querystring, canonical_headers, signed_headers, payload_hash
    );
    
    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{:x}",
        amz_date,
        credential_scope,
        sha2::Sha256::digest(canonical_request.as_bytes())
    );
    
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    
    let k_secret = format!("AWS4{}", secret_key);
    let mut mac = HmacSha256::new_from_slice(k_secret.as_bytes()).map_err(|_| ValidationError::Unknown("HMAC".into()))?;
    mac.update(date_stamp.as_bytes());
    let k_date = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_date).map_err(|_| ValidationError::Unknown("HMAC".into()))?;
    mac.update(region.as_bytes());
    let k_region = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_region).map_err(|_| ValidationError::Unknown("HMAC".into()))?;
    mac.update(service.as_bytes());
    let k_service = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&k_service).map_err(|_| ValidationError::Unknown("HMAC".into()))?;
    mac.update(b"aws4_request");
    let signing_key = mac.finalize().into_bytes();
    
    let mut mac = HmacSha256::new_from_slice(&signing_key).map_err(|_| ValidationError::Unknown("HMAC".into()))?;
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    
    let authorization_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );
    
    let client = reqwest::Client::new();
    let response = client
        .post(&endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Amz-Date", amz_date)
        .header("Authorization", authorization_header)
        .body(payload)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    let text = response.text().await.map_err(|e| ValidationError::Network(e.to_string()))?;
    
    // Parser XML simple
    let max24h = extract_xml_tag(&text, "Max24HourSend").unwrap_or_else(|| "unknown".to_string());
    let sent24h = extract_xml_tag(&text, "SentLast24Hours").unwrap_or_else(|| "unknown".to_string());
    
    Ok(serde_json::json!({
        "max_24h": max24h,
        "sent_24h": sent24h,
    }))
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let start_tag = format!("<{tag}>");
    let end_tag = format!("</{tag}>");

    let start = xml.find(&start_tag)?;
    let rest = xml.get(start..)?;
    let end = rest.find(&end_tag)?;
    xml.get(start + start_tag.len()..start + end)
        .map(ToString::to_string)
}
