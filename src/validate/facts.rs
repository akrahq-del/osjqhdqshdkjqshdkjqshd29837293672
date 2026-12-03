//! Structs de faits typées — 25 providers complets

#![allow(dead_code)]

use serde::{Serialize, Deserialize};
use std::collections::{HashMap, BTreeSet};

// ══════════════════════════════════════════════════════════════════════════════
// CAPABILITY (§0 L30 avec wildcards)
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    All,
    MailSend,
    MailIdentityManage,
    S3Read,
    S3Write,
    IamWrite,
    SsmRead,
    SecretsRead,
    LambdaInvoke,
}

impl Capability {
    pub fn from_aws_actions(actions: &[String]) -> BTreeSet<Self> {
        let mut caps = BTreeSet::new();
        
        for action in actions {
            if action == "*" {
                caps.insert(Self::All);
                return caps;
            }
            
            match action.as_str() {
                "ses:*" => {
                    caps.insert(Self::MailSend);
                    caps.insert(Self::MailIdentityManage);
                }
                "s3:*" => {
                    caps.insert(Self::S3Read);
                    caps.insert(Self::S3Write);
                }
                s if s.starts_with("ses:Send") => {
                    caps.insert(Self::MailSend);
                }
                s if s.starts_with("ses:Verify") || s.starts_with("ses:Delete") => {
                    caps.insert(Self::MailIdentityManage);
                }
                s if s.starts_with("s3:Get") || s.starts_with("s3:List") => {
                    caps.insert(Self::S3Read);
                }
                s if s.starts_with("s3:Put") || s.starts_with("s3:Delete") => {
                    caps.insert(Self::S3Write);
                }
                s if s.starts_with("iam:") => {
                    caps.insert(Self::IamWrite);
                }
                s if s.starts_with("ssm:Get") => {
                    caps.insert(Self::SsmRead);
                }
                s if s.starts_with("secretsmanager:Get") => {
                    caps.insert(Self::SecretsRead);
                }
                s if s.starts_with("lambda:Invoke") => {
                    caps.insert(Self::LambdaInvoke);
                }
                _ => {}
            }
        }
        
        caps
    }
    
    pub fn from_sendgrid_scope(scope: &str) -> Option<Self> {
        match scope {
            "mail.send" => Some(Self::MailSend),
            _ => None,
        }
    }
    
    pub fn has_capability(set: &BTreeSet<Self>, cap: &Self) -> bool {
        set.contains(&Self::All) || set.contains(cap)
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// AWS
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsFacts {
    pub arn: String,
    pub account: String,
    pub user_id: String,
    pub user_name: Option<String>,
    pub kind: PrincipalKind,
    pub region: String,
    pub policies: Vec<String>,
    pub inline_policies: Vec<String>,
    pub groups: Vec<String>,
    pub capabilities: BTreeSet<Capability>,
    pub quota: Option<SesQuota>,
    pub stats: Option<SesStats>,
    pub identities: Vec<SesIdentity>,
    pub sending_enabled: bool,
    pub sandbox: bool,
    pub buckets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrincipalKind {
    User,
    Role,
    Root,
    AssumedRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SesQuota {
    pub max_24h: f64,
    pub rate_per_sec: f64,
    pub sent_last_24h: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SesStats {
    pub bounces: u32,
    pub complaints: u32,
    pub rejects: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SesIdentity {
    pub identity: String,
    pub identity_type: IdentityType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IdentityType {
    EmailAddress,
    Domain,
}

// ══════════════════════════════════════════════════════════════════════════════
// SMTP
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpFacts {
    pub host: String,
    pub port: u16,
    pub banner: String,
    pub software: Option<SmtpSoftware>,
    pub extensions: BTreeSet<String>,
    pub size_limit: Option<u64>,
    pub auth_mechanisms: BTreeSet<AuthMech>,
    pub starttls_ok: bool,
    pub tls_ok: bool,
    pub tls_version: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_not_after: Option<i64>,
    pub open_relay: bool,
    pub vrfy_supported: bool,
    pub expn_supported: bool,
    pub mail_from_code: u16,
    pub rcpt_to_code: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SmtpSoftware {
    Postfix,
    Exim,
    Exchange,
    Sendmail,
    Qmail,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AuthMech {
    Plain,
    Login,
    CramMd5,
    DigestMd5,
    XOauth2,
}

// ══════════════════════════════════════════════════════════════════════════════
// SendGrid
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendGridFacts {
    pub email: Option<String>,
    pub username: Option<String>,
    pub company: Option<String>,
    pub scopes: Vec<String>,
    pub credits_remaining: Option<u32>,
    pub credits_total: Option<u32>,
    pub senders: Vec<SendGridSender>,
    pub authenticated_domains: Vec<SendGridDomain>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendGridSender {
    pub email: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendGridDomain {
    pub domain: String,
    pub valid: bool,
}

// ══════════════════════════════════════════════════════════════════════════════
// Mailgun
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailgunFacts {
    pub region: MailgunRegion,
    pub domains: Vec<MailgunDomain>,
    pub sendable_domains: Vec<String>,
    pub accepted_30d: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MailgunRegion {
    Us,
    Eu,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailgunDomain {
    pub name: String,
    pub state: String,
    pub kind: String,
    pub spf_ok: bool,
    pub dkim_ok: bool,
}

// ══════════════════════════════════════════════════════════════════════════════
// Brevo
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrevoFacts {
    pub email: Option<String>,
    pub company: Option<String>,
    pub plan: Vec<BrevoPlan>,
    pub senders: Vec<BrevoSender>,
    pub sent_30d: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrevoPlan {
    pub plan_type: String,
    pub credits: Option<u32>,
    pub credits_used: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrevoSender {
    pub email: String,
    pub name: Option<String>,
    pub active: bool,
}

// ══════════════════════════════════════════════════════════════════════════════
// Postmark
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostmarkFacts {
    pub servers: Vec<PostmarkServer>,
    pub outbound_30d: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostmarkServer {
    pub name: String,
    pub server_id: u64,
    pub delivery_type: String,
    pub inbound_domain: Option<String>,
    pub sending_rate_limit: Option<u32>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Resend
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResendFacts {
    pub domains: Vec<ResendDomain>,
    pub sendable: Vec<String>,
    pub api_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResendDomain {
    pub name: String,
    pub status: String,
    pub region: Option<String>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Mailjet
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailjetFacts {
    pub api_key_id: Option<u64>,
    pub is_active: bool,
    pub acl: Vec<String>,
    pub senders: Vec<MailjetSender>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailjetSender {
    pub email: String,
    pub name: Option<String>,
    pub status: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// SparkPost
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SparkPostFacts {
    pub company_name: Option<String>,
    pub account_status: String,
    pub sending_domains: Vec<SparkPostDomain>,
    pub plan_volume: Option<u64>,
    pub plan_used: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SparkPostDomain {
    pub domain: String,
    pub status: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// Twilio
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwilioFacts {
    pub sid: String,
    pub friendly_name: Option<String>,
    pub account_status: String,
    pub account_type: Option<String>,
    pub balance: Option<f64>,
    pub currency: Option<String>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Stripe
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeFacts {
    pub available: HashMap<String, i64>,
    pub pending: HashMap<String, i64>,
    pub email: Option<String>,
    pub country: Option<String>,
    pub business_type: Option<String>,
    pub charges_enabled: bool,
    pub payouts_enabled: bool,
}

// ══════════════════════════════════════════════════════════════════════════════
// OpenAI
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAiFacts {
    pub models: Vec<String>,
    pub organization: Option<String>,
    pub usage: Option<OpenAiUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAiUsage {
    pub total_tokens: u64,
    pub total_cost_usd: Option<f64>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Anthropic
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnthropicFacts {
    pub models: Vec<String>,
    pub workspace_id: Option<String>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Cloudflare
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareFacts {
    pub email: String,
    pub zones: Vec<CloudflareZone>,
    pub account_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareZone {
    pub id: String,
    pub name: String,
    pub status: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// DigitalOcean
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigitalOceanFacts {
    pub email: String,
    pub droplets: Vec<DigitalOceanDroplet>,
    pub uuid: String,
    pub email_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigitalOceanDroplet {
    pub id: u64,
    pub name: String,
    pub status: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// PostgreSQL
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresFacts {
    pub version: String,
    pub databases: Vec<String>,
    pub username: String,
    pub host: String,
    pub port: u16,
    pub ssl_mode: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// MySQL
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysqlFacts {
    pub version: String,
    pub databases: Vec<String>,
    pub username: String,
    pub host: String,
    pub port: u16,
}

// ══════════════════════════════════════════════════════════════════════════════
// MongoDB
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MongoFacts {
    pub version: String,
    pub databases: Vec<String>,
    pub username: String,
    pub replica_set: Option<String>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Redis
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisFacts {
    pub version: String,
    pub used_memory: u64,
    pub connected_clients: u32,
    pub role: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// Elasticsearch
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElasticsearchFacts {
    pub cluster_name: String,
    pub version: String,
    pub indices: Vec<String>,
    pub cluster_health: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// GitHub
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubFacts {
    pub login: String,
    pub scopes: Vec<String>,
    pub repos: Vec<GitHubRepo>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubRepo {
    pub name: String,
    pub full_name: String,
    pub private: bool,
}

// ══════════════════════════════════════════════════════════════════════════════
// GitLab
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLabFacts {
    pub username: String,
    pub projects: Vec<GitLabProject>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitLabProject {
    pub id: u64,
    pub name: String,
    pub visibility: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// Slack
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackFacts {
    pub team: String,
    pub user: String,
    pub user_id: String,
    pub team_id: String,
    pub bot_id: Option<String>,
}

// ══════════════════════════════════════════════════════════════════════════════
// Discord
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscordFacts {
    pub username: String,
    pub discriminator: String,
    pub id: String,
    pub guilds: Vec<DiscordGuild>,
    pub is_bot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscordGuild {
    pub id: String,
    pub name: String,
}

// ══════════════════════════════════════════════════════════════════════════════
// Telegram Bot
// ══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramBotFacts {
    pub username: String,
    pub can_join_groups: bool,
    pub can_read_all_group_messages: bool,
    pub supports_inline_queries: bool,
}
