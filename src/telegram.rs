//! Configuration Telegram pour l'envoi des résultats
//! Stocke le token et chat_id dans un fichier JSON

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    pub token: String,
    pub chat_id: String,
}

impl TelegramConfig {
    const FILENAME: &'static str = "telegram_config.json";

    /// Charge la configuration depuis le fichier, ou retourne None si inexistant
    pub fn load() -> Option<Self> {
        let path = Path::new(Self::FILENAME);
        if !path.exists() {
            return None;
        }
        let content = fs::read_to_string(path).ok()?;
        serde_json::from_str(&content).ok()
    }

    /// Sauvegarde la configuration dans un fichier JSON
    pub fn save(&self) -> anyhow::Result<()> {
        let content = serde_json::to_string_pretty(self)?;
        fs::write(Self::FILENAME, content)?;
        Ok(())
    }
}

/// Structure pour les résultats d'extraction de secrets
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFound {
    pub service: String,           // Ex: "AWS", "SMTP", "SendGrid"
    pub field: String,             // Ex: "AWS_ACCESS_KEY_ID"
    pub value: String,             // La valeur du secret (truncated pour la sécurité)
    pub file: String,              // Le fichier où trouvé
    pub line: u64,                 // La ligne dans le fichier
    pub context: String,           // Ligne de contexte
}

impl SecretFound {
    /// Truncate la valeur pour l'affichage (garder que les premiers et derniers caractères)
    pub fn masked_value(&self) -> String {
        let val = &self.value;
        if val.len() <= 8 {
            return "****".to_string();
        }
        let first = &val[..4];
        let last = &val[val.len() - 4..];
        format!("{}****{}", first, last)
    }
}

/// Structure pour un résultat de scan
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub url: String,
    pub path: String,
    pub status: u16,
    pub size: u64,
    pub secrets: Vec<SecretFound>,
    pub timestamp: String,
}

impl ScanResult {
    #[cfg(test)]
    fn new(_url: String, _path: String, _status: u16, _size: u64) -> Self {
        Self {
            url: String::new(),
            path: String::new(),
            status: 200,
            size: 0,
            secrets: Vec::new(),
            timestamp: String::new(),
        }
    }
}
