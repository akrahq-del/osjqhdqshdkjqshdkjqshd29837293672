//! AWS IAM validator — GetCallerIdentity + SES enumerate

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{
    AwsFacts, PrincipalKind, SesQuota, SesStats, SesIdentity, IdentityType, Capability
};
use crate::types::Secret;
use crate::errors::ValidationError;
use std::collections::BTreeSet;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Digest};
use chrono::Utc;

type HmacSha256 = Hmac<Sha256>;

// ══════════════════════════════════════════════════════════════════════════════
// AWS ERROR ENUM
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub enum AwsError {
    InvalidToken,
    SignatureMismatch,
    Expired,
    AccessDenied,
    Other(String),
}

impl AwsError {
    pub fn from_xml(body: &str) -> Self {
        if body.contains("<Code>InvalidClientTokenId</Code>") {
            Self::InvalidToken
        } else if body.contains("<Code>SignatureDoesNotMatch</Code>") {
            Self::SignatureMismatch
        } else if body.contains("<Code>ExpiredToken</Code>") {
            Self::Expired
        } else if body.contains("<Code>AccessDenied</Code>") {
            Self::AccessDenied
        } else {
            Self::Other(body.to_string())
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ══════════════════════════════════════════════════════════════════════════════

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<AwsFacts>, ValidationError> {
    let (access_key, secret_key) = extract_aws_keys(secret)?;
    
    // Format check
    if !access_key.starts_with("AKIA") && !access_key.starts_with("ASIA") {
        return Ok(Outcome::Invalid(InvalidReason::Malformed));
    }
    
    // GetCallerIdentity in us-east-1
    match call_get_caller_identity(ctx, &access_key, &secret_key, "us-east-1").await {
        Ok((arn, account, user_id)) => {
            let kind = parse_principal_kind(&arn);
            let user_name = extract_user_name(&arn);
            let region = "us-east-1".to_string();
            
            // Enumerate SES
            let (quota, stats, identities, sending_enabled, sandbox) =
                enumerate_ses(ctx, &access_key, &secret_key, &region).await;
            
            Ok(Outcome::Valid {
                facts: AwsFacts {
                    arn,
                    account,
                    user_id,
                    user_name,
                    kind,
                    region,
                    policies: Vec::new(),
                    inline_policies: Vec::new(),
                    groups: Vec::new(),
                    capabilities: BTreeSet::new(),
                    quota,
                    stats,
                    identities,
                    sending_enabled,
                    sandbox,
                    buckets: Vec::new(),
                },
                partial: false,
            })
        }
        Err(AwsError::AccessDenied) => {
            // Key valid but no GetCallerIdentity permission
            Ok(Outcome::Valid {
                facts: AwsFacts {
                    arn: "unknown".to_string(),
                    account: "unknown".to_string(),
                    user_id: "unknown".to_string(),
                    user_name: None,
                    kind: PrincipalKind::User,
                    region: "us-east-1".to_string(),
                    policies: Vec::new(),
                    inline_policies: Vec::new(),
                    groups: Vec::new(),
                    capabilities: BTreeSet::new(),
                    quota: None,
                    stats: None,
                    identities: Vec::new(),
                    sending_enabled: false,
                    sandbox: true,
                    buckets: Vec::new(),
                },
                partial: true,
            })
        }
        Err(AwsError::InvalidToken) | Err(AwsError::SignatureMismatch) => {
            Ok(Outcome::Invalid(InvalidReason::Unauthorized))
        }
        Err(AwsError::Expired) => {
            Ok(Outcome::Unknown(UnknownReason::Expired))
        }
        Err(AwsError::Other(msg)) => {
            Ok(Outcome::Unknown(UnknownReason::Network(msg)))
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// STS GetCallerIdentity
// ══════════════════════════════════════════════════════════════════════════════

async fn call_get_caller_identity(
    ctx: &ValidatorContext,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Result<(String, String, String), AwsError> {
    let endpoint = &ctx.config.sts_base;
    let now = Utc::now();
    let date = now.format("%Y%m%d").to_string();
    let timestamp = now.format("%Y%m%dT%H%M%SZ").to_string();
    
    let payload = "Action=GetCallerIdentity&Version=2011-06-15";
    let payload_hash = hex::encode(Sha256::digest(payload.as_bytes()));
    
    let canonical = format!(
        "POST\n/\n\ncontent-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-date:{}\n\ncontent-type;host;x-amz-date\n{}",
        endpoint.trim_start_matches("https://"),
        timestamp,
        payload_hash
    );
    
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}/{}/sts/aws4_request\n{}",
        timestamp,
        date,
        region,
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    
    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"sts");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}/{}/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature={}",
        access_key, date, region, signature
    );
    
    let resp = ctx.client
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Amz-Date", timestamp)
        .header("Authorization", authorization)
        .body(payload)
        .send()
        .await
        .map_err(|e| AwsError::Other(e.to_string()))?;
    
    let body = resp.text().await.map_err(|e| AwsError::Other(e.to_string()))?;
    
    if body.contains("<Error>") {
        return Err(AwsError::from_xml(&body));
    }
    
    let arn = extract_xml_tag(&body, "Arn").unwrap_or_default();
    let account = extract_xml_tag(&body, "Account").unwrap_or_default();
    let user_id = extract_xml_tag(&body, "UserId").unwrap_or_default();
    
    Ok((arn, account, user_id))
}

// ══════════════════════════════════════════════════════════════════════════════
// SES ENUMERATION
// ══════════════════════════════════════════════════════════════════════════════

async fn enumerate_ses(
    ctx: &ValidatorContext,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> (Option<SesQuota>, Option<SesStats>, Vec<SesIdentity>, bool, bool) {
    let quota = get_send_quota(ctx, access_key, secret_key, region).await;
    let stats = get_send_statistics(ctx, access_key, secret_key, region).await;
    let identities = list_identities(ctx, access_key, secret_key, region).await;
    let sending_enabled = quota.is_some();
    let sandbox = quota.as_ref().map(|q| q.max_24h < 1000.0).unwrap_or(true);
    
    (quota, stats, identities, sending_enabled, sandbox)
}

async fn get_send_quota(
    ctx: &ValidatorContext,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Option<SesQuota> {
    let endpoint = ctx.config.ses_base_template.replace("{region}", region);
    let payload = "Action=GetSendQuota&Version=2010-12-01";
    
    let resp = sign_and_send_ses(ctx, &endpoint, access_key, secret_key, region, payload).await.ok()?;
    
    let max_24h = extract_xml_tag(&resp, "Max24HourSend")?.parse().ok()?;
    let rate_per_sec = extract_xml_tag(&resp, "MaxSendRate")?.parse().ok()?;
    let sent_last_24h = extract_xml_tag(&resp, "SentLast24Hours")?.parse().ok()?;
    
    Some(SesQuota { max_24h, rate_per_sec, sent_last_24h })
}

async fn get_send_statistics(
    ctx: &ValidatorContext,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Option<SesStats> {
    let endpoint = ctx.config.ses_base_template.replace("{region}", region);
    let payload = "Action=GetSendStatistics&Version=2010-12-01";
    
    let resp = sign_and_send_ses(ctx, &endpoint, access_key, secret_key, region, payload).await.ok()?;
    
    let bounces = extract_xml_tag(&resp, "Bounces")?.parse().ok()?;
    let complaints = extract_xml_tag(&resp, "Complaints")?.parse().ok()?;
    let rejects = extract_xml_tag(&resp, "Rejects")?.parse().ok()?;
    
    Some(SesStats { bounces, complaints, rejects })
}

async fn list_identities(
    ctx: &ValidatorContext,
    access_key: &str,
    secret_key: &str,
    region: &str,
) -> Vec<SesIdentity> {
    let endpoint = ctx.config.ses_base_template.replace("{region}", region);
    let payload = "Action=ListIdentities&Version=2010-12-01";
    
    let resp = match sign_and_send_ses(ctx, &endpoint, access_key, secret_key, region, payload).await {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    
    let mut identities = Vec::new();
    for line in resp.lines() {
        if let Some(identity) = extract_xml_tag(line, "member") {
            let identity_type = if identity.contains('@') {
                IdentityType::EmailAddress
            } else {
                IdentityType::Domain
            };
            identities.push(SesIdentity { identity, identity_type });
        }
    }
    
    identities
}

async fn sign_and_send_ses(
    ctx: &ValidatorContext,
    endpoint: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    payload: &str,
) -> Result<String, AwsError> {
    let now = Utc::now();
    let date = now.format("%Y%m%d").to_string();
    let timestamp = now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = hex::encode(Sha256::digest(payload.as_bytes()));
    
    let host = endpoint.trim_start_matches("https://");
    let canonical = format!(
        "POST\n/\n\ncontent-type:application/x-www-form-urlencoded\nhost:{}\nx-amz-date:{}\n\ncontent-type;host;x-amz-date\n{}",
        host, timestamp, payload_hash
    );
    
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}/{}/ses/aws4_request\n{}",
        timestamp, date, region, hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    
    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"ses");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}/{}/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature={}",
        access_key, date, region, signature
    );
    
    let payload_owned = payload.to_string();
    
    let resp = ctx.client
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Amz-Date", timestamp)
        .header("Authorization", authorization)
        .body(payload_owned)
        .send()
        .await
        .map_err(|e| AwsError::Other(e.to_string()))?;
    
    let body = resp.text().await.map_err(|e| AwsError::Other(e.to_string()))?;
    
    if body.contains("<Error>") {
        return Err(AwsError::from_xml(&body));
    }
    
    Ok(body)
}

// ══════════════════════════════════════════════════════════════════════════════
// HELPERS
// ══════════════════════════════════════════════════════════════════════════════

fn extract_aws_keys(secret: &Secret) -> Result<(String, String), ValidationError> {
    let parts: Vec<&str> = secret.value.split(':').collect();
    if parts.len() != 2 {
        return Err(ValidationError::Parse("AWS keys must be ACCESS_KEY:SECRET_KEY".into()));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let start_tag = format!("<{}>", tag);
    let end_tag = format!("</{}>", tag);
    let start = xml.find(&start_tag)? + start_tag.len();
    let end = xml[start..].find(&end_tag)? + start;
    Some(xml[start..end].to_string())
}

fn parse_principal_kind(arn: &str) -> PrincipalKind {
    if arn.contains(":user/") {
        PrincipalKind::User
    } else if arn.contains(":role/") {
        PrincipalKind::Role
    } else if arn.contains(":assumed-role/") {
        PrincipalKind::AssumedRole
    } else {
        PrincipalKind::Root
    }
}

fn extract_user_name(arn: &str) -> Option<String> {
    arn.rsplit('/').next().map(|s| s.to_string())
}
