//! Module d'envoi vers Telegram
//! Gère l'envoi de messages formatés avec les résultats du scan

use crate::telegram::ScanResult;
use crate::utils::fmt_size;

#[derive(Debug)]
pub struct TelegramBot {
    token: String,
    chat_id: String,
}

impl TelegramBot {
    pub fn new(token: String, chat_id: String) -> Self {
        Self { token, chat_id }
    }

    /// URL de l'API Telegram
    fn api_url(&self, method: &str) -> String {
        format!("https://api.telegram.org/bot{}/{}", self.token, method)
    }

    /// Envoie un message formaté avec un résultat de scan
    pub fn send_scan_result(&self, result: &ScanResult) -> anyhow::Result<()> {
        let client = reqwest::blocking::Client::new();
        let url = self.api_url("sendMessage");

        // Formater le message
        let status_emoji = if result.status < 400 { "✅" } else { "❌" };

        let mut message = String::new();
        message.push_str(&format!("{}\n", "=".repeat(40)));
        message.push_str(&format!("* URL: `{}`\n", self.escape_md(&result.url)));
        message.push_str(&format!("* Path: `{}`\n", self.escape_md(&result.path)));
        message.push_str(&format!("* Status: {} (`{}`)\n", status_emoji, result.status));
        message.push_str(&format!("* Size: `{}`\n", fmt_size(result.size)));
        message.push_str(&format!("* Time: `{}`\n", result.timestamp));

        // Secrets trouvés
        if !result.secrets.is_empty() {
            message.push_str(&format!("\n* 🔐 SECRETS DÉTECTÉS: {}\n", result.secrets.len()));
            for secret in &result.secrets {
                message.push_str(&format!(
                    "  • *{}*: `{}`\n",
                    self.escape_md(&secret.service),
                    secret.masked_value()
                ));
                message.push_str(&format!("    `{}: {}`\n", secret.line, self.escape_md(&secret.context)));
            }
        } else {
            message.push_str("\n* No secrets found *\n");
        }

        let payload = serde_json::json!({
            "chat_id": self.chat_id,
            "text": message,
            "parse_mode": "MarkdownV2"
        });

        client.post(&url).body(payload.to_string()).send()?;
        Ok(())
    }

    /// Envoie un résumé à la fin du scan
    pub fn send_summary(&self, total_urls: u64, vulnerable: u64, secrets_found: u64, elapsed: &str) -> anyhow::Result<()> {
        let client = reqwest::blocking::Client::new();
        let url = self.api_url("sendMessage");

        let mut message = String::new();
        message.push_str(&format!("{}\n", "=".repeat(50)));
        message.push_str("*📊 SCAN TERMINÉ* 🎯\n");
        message.push_str(&format!("{}\n", "=".repeat(50)));
        message.push_str(&format!("* URLs traitées:* `{}`\n", total_urls));
        message.push_str(&format!("* Sites vulnérables:* `{}`\n", vulnerable));
        message.push_str(&format!("* Secrets exposés:* `{}`\n", secrets_found));
        message.push_str(&format!("* Durée:* `{}`\n", elapsed));
        message.push_str(&format!("{}\n", "=".repeat(50)));

        let payload = serde_json::json!({
            "chat_id": self.chat_id,
            "text": message,
            "parse_mode": "MarkdownV2"
        });

        client.post(&url).body(payload.to_string()).send()?;
        Ok(())
    }

    /// Envoie un message de test stylisé
    pub fn send_test_message(&self) -> anyhow::Result<bool> {
        let client = reqwest::blocking::Client::new();
        let url = self.api_url("sendMessage");

        let message = format!(
            "*Your Telegram bot has been successfully configured*\n\
            \n\
            ━━━━━━━━━━━━━━━━━━━━━━━━\n\
            \n\
            _You can now start your scan_\n\
            \n\
            by : *Moritz*"
        );

        let payload = serde_json::json!({
            "chat_id": self.chat_id,
            "text": message,
            "parse_mode": "Markdown"
        });

        match client.post(&url)
            .header("Content-Type", "application/json")
            .body(payload.to_string())
            .send() {
            Ok(response) => Ok(response.status().is_success()),
            Err(_) => Ok(false),
        }
    }

    /// Teste la connexion à Telegram
    pub fn test_connection(&self) -> anyhow::Result<bool> {
        let client = reqwest::blocking::Client::new();
        let url = self.api_url("getMe");

        match client.get(&url).send() {
            Ok(response) => {
                if response.status().is_success() {
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(_) => Ok(false),
        }
    }

    /// Escape les caractères spéciaux pour MarkdownV2
    fn escape_md(&self, text: &str) -> String {
        let special_chars = ['_', '*', '[', ']', '(', ')', '~', '`', '>', '#', '+', '-', '=', '|', '{', '}', '.', '!', '\\'];
        let mut result = String::new();
        for c in text.chars() {
            if special_chars.contains(&c) {
                result.push('\\');
            }
            result.push(c);
        }
        result
    }
}
