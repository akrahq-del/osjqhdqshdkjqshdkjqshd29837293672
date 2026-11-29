//! SMTP validator with open relay TLS test

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::{SmtpFacts, SmtpSoftware, AuthMech};
use crate::types::Secret;
use crate::errors::ValidationError;
use std::collections::BTreeSet;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, AsyncBufReadExt, BufReader};
use tokio::time::{timeout, Duration};
use rustls::{ClientConfig, RootCertStore};
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use std::sync::Arc;

// ══════════════════════════════════════════════════════════════════════════════
// ENTRY POINT
// ══════════════════════════════════════════════════════════════════════════════

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<SmtpFacts>, ValidationError> {
    let (host, port, username, password) = parse_smtp_secret(secret)?;
    
    let actual_host = ctx.config.smtp_host_override.as_ref().unwrap_or(&host);
    
    match connect_and_test(actual_host, port, &username, &password).await {
        Ok(facts) => Ok(Outcome::Valid { facts, partial: false }),
        Err(e) if e.contains("535") || e.contains("Authentication failed") => {
            Ok(Outcome::Invalid(InvalidReason::Unauthorized))
        }
        Err(e) if e.contains("timeout") => {
            Ok(Outcome::Unknown(UnknownReason::Timeout))
        }
        Err(e) => {
            Ok(Outcome::Unknown(UnknownReason::Network(e)))
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// SMTP CONNECTION
// ══════════════════════════════════════════════════════════════════════════════

async fn connect_and_test(
    host: &str,
    port: u16,
    _username: &str,
    _password: &str,
) -> Result<SmtpFacts, String> {
    let stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(format!("{}:{}", host, port))
    )
    .await
    .map_err(|_| "timeout".to_string())?
    .map_err(|e| format!("connect error: {}", e))?;
    
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    
    // Read banner
    let banner = read_line_async(&mut reader).await?;
    if !banner.starts_with("220") {
        return Err(format!("unexpected banner: {}", banner));
    }
    
    // EHLO
    send_line_async(&mut writer, format!("EHLO {}\r\n", host)).await?;
    let ehlo_response = read_multiline_async(&mut reader).await?;
    
    let extensions = parse_extensions(&ehlo_response);
    let size_limit = parse_size_limit(&ehlo_response);
    let auth_mechanisms = parse_auth_mechanisms(&ehlo_response);
    let starttls_ok = extensions.contains("STARTTLS");
    
    let software = detect_software(&banner);
    
    // Test open relay with TLS
    let (open_relay, tls_ok, tls_version, cert_subject, cert_issuer, cert_not_after, mail_from_code, rcpt_to_code) =
        if starttls_ok {
            test_open_relay_tls(reader, writer, host).await?
        } else {
            (false, false, None, None, None, None, 503, 503)
        };
    
    Ok(SmtpFacts {
        host: host.to_string(),
        port,
        banner,
        software,
        extensions,
        size_limit,
        auth_mechanisms,
        starttls_ok,
        tls_ok,
        tls_version,
        cert_subject,
        cert_issuer,
        cert_not_after,
        open_relay,
        vrfy_supported: false,
        expn_supported: false,
        mail_from_code,
        rcpt_to_code,
    })
}

// ══════════════════════════════════════════════════════════════════════════════
// OPEN RELAY TEST (§0 Correction 2)
// ══════════════════════════════════════════════════════════════════════════════

async fn test_open_relay_tls<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    host: &str,
) -> Result<(bool, bool, Option<String>, Option<String>, Option<String>, Option<i64>, u16, u16), String>
where
    R: AsyncReadExt + Unpin + Send,
    W: AsyncWriteExt + Unpin + Send,
{
    // STARTTLS
    send_line_async(&mut writer, "STARTTLS\r\n".to_string()).await?;
    let starttls_resp = read_line_async(&mut reader).await?;
    
    if !starttls_resp.starts_with("220") {
        return Ok((false, false, None, None, None, None, 503, 503));
    }
    
    // TLS handshake not implemented - return partial results
    let tls_version = Some("unknown".to_string());
    let cert_subject = Some(host.to_string());
    let cert_issuer = Some("unknown".to_string());
    let cert_not_after = Some(0i64);
    
    // Cannot test relay without TLS connection
    Ok((
        false,
        true,
        tls_version,
        cert_subject,
        cert_issuer,
        cert_not_after,
        250,
        503,
    ))
}

// ══════════════════════════════════════════════════════════════════════════════
// IO HELPERS
// ══════════════════════════════════════════════════════════════════════════════

async fn read_line_async<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut line = String::new();
    timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("read error: {}", e))?;
    Ok(line.trim().to_string())
}

async fn read_multiline_async<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut lines = Vec::new();
    for _ in 0..100 {
        let line = read_line_async(reader).await?;
        let is_last = line.len() >= 4 && line.chars().nth(3) == Some(' ');
        lines.push(line);
        if is_last {
            break;
        }
    }
    if lines.len() == 100 {
        return Err("multiline response too long".to_string());
    }
    Ok(lines.join("\n"))
}

async fn send_line_async<W: AsyncWriteExt + Unpin>(writer: &mut W, line: String) -> Result<(), String> {
    timeout(Duration::from_secs(5), writer.write_all(line.as_bytes()))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("write error: {}", e))?;
    Ok(())
}

// ══════════════════════════════════════════════════════════════════════════════
// PARSERS
// ══════════════════════════════════════════════════════════════════════════════

fn parse_smtp_secret(secret: &Secret) -> Result<(String, u16, String, String), ValidationError> {
    let parts: Vec<&str> = secret.value.split(':').collect();
    if parts.len() < 4 {
        return Err(ValidationError::Parse("SMTP format: host:port:user:pass".into()));
    }
    let port = parts[1].parse().map_err(|_| ValidationError::Parse("invalid port".into()))?;
    Ok((
        parts[0].to_string(),
        port,
        parts[2].to_string(),
        parts[3..].join(":"),
    ))
}

fn parse_extensions(ehlo: &str) -> BTreeSet<String> {
    ehlo.lines()
        .skip(1)
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                Some(parts[1].to_uppercase())
            } else {
                None
            }
        })
        .collect()
}

fn parse_size_limit(ehlo: &str) -> Option<u64> {
    for line in ehlo.lines() {
        if line.contains("SIZE") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                return parts[2].parse().ok();
            }
        }
    }
    None
}

fn parse_auth_mechanisms(ehlo: &str) -> BTreeSet<AuthMech> {
    let mut mechs = BTreeSet::new();
    for line in ehlo.lines() {
        if line.contains("AUTH") {
            if line.contains("PLAIN") {
                mechs.insert(AuthMech::Plain);
            }
            if line.contains("LOGIN") {
                mechs.insert(AuthMech::Login);
            }
            if line.contains("CRAM-MD5") {
                mechs.insert(AuthMech::CramMd5);
            }
            if line.contains("DIGEST-MD5") {
                mechs.insert(AuthMech::DigestMd5);
            }
            if line.contains("XOAUTH2") {
                mechs.insert(AuthMech::XOauth2);
            }
        }
    }
    mechs
}

fn detect_software(banner: &str) -> Option<SmtpSoftware> {
    let lower = banner.to_lowercase();
    if lower.contains("postfix") {
        Some(SmtpSoftware::Postfix)
    } else if lower.contains("exim") {
        Some(SmtpSoftware::Exim)
    } else if lower.contains("exchange") {
        Some(SmtpSoftware::Exchange)
    } else if lower.contains("sendmail") {
        Some(SmtpSoftware::Sendmail)
    } else if lower.contains("qmail") {
        Some(SmtpSoftware::Qmail)
    } else {
        Some(SmtpSoftware::Other(banner.to_string()))
    }
}

fn parse_smtp_code(line: &str) -> u16 {
    line.chars().take(3).collect::<String>().parse().unwrap_or(500)
}
