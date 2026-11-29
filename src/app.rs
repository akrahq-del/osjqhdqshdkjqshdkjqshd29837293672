use std::{
    fs,
    io::ErrorKind,
    path::PathBuf,
    time::{Duration, Instant},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, KeyEventKind};

use crate::{
    count::{CountJob, CountOutcome},
    scanner::{ScanConfig, ScanJob, ScanOutcome},
};

// Import de utils pour fmt_duration (utilisé dans finish_scan)
use crate::utils::fmt_duration;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;
const TOAST_DURATION: Duration = Duration::from_millis(1800);
const SPLASH_AUTO_SECS: f32 = 1.5;

pub const MENU: [(&str, bool); 4] = [("START", true), ("TELEGRAM", true), ("OPTIONS", false), ("QUIT", true)];

#[derive(PartialEq)]
pub enum Screen {
    Splash,
    Menu,
    Load,
    Counting,
    Scanning,
    ScanDone,
    TelegramInputToken,
    TelegramInputChatId,
    TelegramConfirm,
    Error(String),
}

pub enum LoadCheck {
    Empty,
    Invalid(String),
    Valid { path: PathBuf, size: u64 },
}

pub struct ScanSummary {
    pub total: u64,
    pub success: u64,
    pub failed: u64,
    pub vulnerable: u64,
    pub elapsed: Duration,
}

pub struct App {
    pub screen: Screen,
    screen_since: Instant,
    epoch: Instant,
    pub menu_index: usize,
    pub input: String,
    pub check: LoadCheck,
    pub toast: Option<(String, Instant)>,
    pub count_job: Option<CountJob>,
    pub scan_job: Option<ScanJob>,
    pub scan_summary: Option<ScanSummary>,
    pub telegram_token: String,
    pub telegram_chat_id: String,
    pub telegram_input_mode: TelegramInputMode,
    pub too_small: bool,
    pub should_quit: bool,
}

pub enum TelegramInputMode {
    Token,
    ChatId,
}

impl Default for App {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            screen: Screen::Splash,
            screen_since: now,
            epoch: now,
            menu_index: 0,
            input: String::new(),
            check: LoadCheck::Empty,
            toast: None,
            count_job: None,
            scan_job: None,
            scan_summary: None,
            telegram_token: String::new(),
            telegram_chat_id: String::new(),
            telegram_input_mode: TelegramInputMode::Token,
            too_small: false,
            should_quit: false,
        }
    }
}

impl App {
    pub fn t(&self) -> f32 {
        self.epoch.elapsed().as_secs_f32()
    }

    pub fn age(&self) -> f32 {
        self.screen_since.elapsed().as_secs_f32()
    }

    /// Vérifie si Telegram est configuré
    pub fn is_telegram_configured(&self) -> bool {
        crate::telegram::TelegramConfig::load().is_some()
    }

    fn goto(&mut self, screen: Screen) {
        self.screen = screen;
        self.screen_since = Instant::now();
    }

    fn show_toast(&mut self, text: String) {
        self.toast = Some((text, Instant::now()));
    }

    fn fail(&mut self, message: String) {
        self.count_job = None;
        self.scan_job = None;
        self.goto(Screen::Error(message));
    }

    fn quit(&mut self) {
        if let Some(job) = self.count_job.as_mut() {
            job.cancel();
        }
        if let Some(job) = self.scan_job.as_mut() {
            job.cancel();
        }
        self.should_quit = true;
    }

    pub fn tick(&mut self) {
        let expired = self
            .toast
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > TOAST_DURATION);
        if expired {
            self.toast = None;
        }

        if matches!(self.screen, Screen::Splash) && self.age() >= SPLASH_AUTO_SECS {
            self.goto(Screen::Menu);
        }

        if matches!(self.screen, Screen::Counting) {
            if let Some(job) = self.count_job.as_mut() {
                job.sample();
                if let Some(result) = job.poll() {
                    self.finish_count(result);
                }
            }
        }

        if matches!(self.screen, Screen::Scanning) {
            if let Some(job) = self.scan_job.as_mut() {
                job.sample();
                if let Some(result) = job.poll() {
                    self.finish_scan(result);
                }
            }
        }
    }

    /// Comptage terminé → on enchaîne IMMÉDIATEMENT sur le scan, sans écran intermédiaire.
    fn finish_count(&mut self, result: anyhow::Result<CountOutcome>) {
        match result {
            Ok(CountOutcome::Done { lines, .. }) => {
                if let Some(job) = self.count_job.take() {
                    self.show_toast(format!("{lines} URL détectées"));
                    self.start_scan(job.path.clone(), job.size, lines);
                }
            }
            Ok(CountOutcome::Cancelled) => {
                self.count_job = None;
                self.show_toast("chargement annulé".to_string());
                self.goto(Screen::Load);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    fn finish_scan(&mut self, result: anyhow::Result<ScanOutcome>) {
        match result {
            Ok(ScanOutcome::Done { elapsed, vulnerable }) => {
                if let Some(job) = self.scan_job.take() {
                    let s = job.stats;
                    self.scan_summary = Some(ScanSummary {
                        total: s.processed,
                        success: s.success,
                        failed: s.failed,
                        vulnerable: s.vulnerable,
                        elapsed,
                    });

                    // Envoie une notification de fin de scan à Telegram
                    if let Some(config) = crate::telegram::TelegramConfig::load() {
                        let bot = crate::telegram_send::TelegramBot::new(config.token, config.chat_id);
                        let elapsed_str = fmt_duration(elapsed);
                        let _ = bot.send_summary(s.processed, vulnerable, s.vulnerable, &elapsed_str);
                    }
                }
                self.goto(Screen::ScanDone);
            }
            Ok(ScanOutcome::Cancelled) => {
                self.scan_job = None;
                self.show_toast("scan annulé".to_string());
                self.goto(Screen::Menu);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        // Ignorer tous les événements sauf Press pour éviter les doublons
        if key.kind != KeyEventKind::Press {
            return;
        }
        
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit();
            return;
        }
        if self.too_small {
            if key.code == KeyCode::Char('q') {
                self.quit();
            }
            return;
        }
        match self.screen {
            Screen::Splash => self.goto(Screen::Menu),
            Screen::Menu => self.key_menu(key.code),
            Screen::Load => self.key_load(key),
            Screen::Counting => {
                if key.code == KeyCode::Esc {
                    if let Some(job) = self.count_job.as_mut() {
                        job.cancel();
                    }
                }
            }
            Screen::Scanning => {
                if key.code == KeyCode::Esc {
                    if let Some(job) = self.scan_job.as_mut() {
                        job.cancel();
                    }
                }
            }
            Screen::ScanDone | Screen::Error(_) => match key.code {
                KeyCode::Enter | KeyCode::Esc => self.goto(Screen::Menu),
                KeyCode::Char('q') => self.quit(),
                _ => {}
            },
            Screen::TelegramInputToken => self.key_telegram_input(key),
            Screen::TelegramInputChatId => self.key_telegram_input(key),
            Screen::TelegramConfirm => self.key_telegram_input(key),
        }
    }

    fn key_menu(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.menu_step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.menu_step(1),
            KeyCode::Char('q') => self.quit(),
            KeyCode::Enter => match self.menu_index {
                0 => self.goto(Screen::Load),
                1 => self.goto(Screen::TelegramInputToken),
                3 => self.quit(),
                _ => {}
            },
            _ => {}
        }
    }

    fn menu_step(&mut self, dir: isize) {
        let n = MENU.len() as isize;
        let mut i = self.menu_index as isize;
        for _ in 0..n {
            i = (i + dir).rem_euclid(n);
            if MENU[i as usize].1 {
                self.menu_index = i as usize;
                return;
            }
        }
    }

    fn key_load(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.goto(Screen::Menu),
            KeyCode::Enter => self.submit(),
            KeyCode::Backspace => {
                self.input.pop();
                self.revalidate();
            }
            KeyCode::Char('u') if ctrl => {
                self.input.clear();
                self.revalidate();
            }
            KeyCode::Char(c) if !ctrl => {
                self.input.push(c);
                self.revalidate();
            }
            _ => {}
        }
    }

    fn key_telegram_input(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.goto(Screen::Menu),
            KeyCode::Enter => {
                match self.screen {
                    Screen::TelegramInputToken => {
                        if !self.input.is_empty() {
                            self.telegram_token = self.input.clone();
                            self.input.clear();
                            self.telegram_input_mode = TelegramInputMode::ChatId;
                            self.screen = Screen::TelegramInputChatId;
                            self.show_toast("Token enregistré".to_string());
                        } else {
                            self.show_toast("Veuillez entrer le token".to_string());
                        }
                    }
                    Screen::TelegramInputChatId => {
                        if !self.input.is_empty() {
                            self.telegram_chat_id = self.input.clone();
                            self.input.clear();
                            self.screen = Screen::TelegramConfirm;
                            self.show_toast("Chat ID enregistré".to_string());
                        } else {
                            self.show_toast("Veuillez entrer le chat ID".to_string());
                        }
                    }
                    Screen::TelegramConfirm => {
                        self.submit_telegram();
                    }
                    _ => {}
                }
            }
            KeyCode::Backspace => {
                if !self.input.is_empty() {
                    self.input.pop();
                }
            }
            KeyCode::Char('u') if ctrl => {
                self.input.clear();
            }
            KeyCode::Char(c) if !ctrl => {
                self.input.push(c);
            }
            _ => {}
        }
    }

    fn revalidate(&mut self) {
        self.check = validate(&self.input);
    }

    fn submit(&mut self) {
        match &self.check {
            LoadCheck::Valid { path, size } => {
                let (path, size) = (path.clone(), *size);
                self.start_counting(path, size);
            }
            _ => {
                if matches!(self.check, LoadCheck::Empty) {
                    self.check = LoadCheck::Invalid("saisissez ou collez un chemin".to_string());
                }
            }
        }
    }

    fn start_counting(&mut self, path: PathBuf, size: u64) {
        match CountJob::spawn(path, size) {
            Ok(job) => {
                self.count_job = Some(job);
                self.goto(Screen::Counting);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    /// Démarre le scan directement, sans action utilisateur.
    fn start_scan(&mut self, path: PathBuf, size: u64, total_urls: u64) {
        let config = ScanConfig::recommended();
        match ScanJob::spawn(path, size, total_urls, config) {
            Ok(job) => {
                self.scan_job = Some(job);
                self.goto(Screen::Scanning);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    fn submit_telegram(&mut self) {
        // On utilise input pour valider soit le token soit le chat_id
        // Si on est sur Token, on entre dans chat_id
        // Si on est sur Chat_id, on sauvegarde
        match self.screen {
            Screen::TelegramInputToken => {
                if !self.input.is_empty() {
                    self.telegram_token = self.input.clone();
                    self.input.clear();
                    self.telegram_input_mode = TelegramInputMode::ChatId;
                    self.screen = Screen::TelegramInputChatId;
                    self.show_toast("Token saisi".to_string());
                } else {
                    self.show_toast("Veuillez entrer le token".to_string());
                }
            }
            Screen::TelegramInputChatId => {
                if !self.input.is_empty() {
                    self.telegram_chat_id = self.input.clone();
                    self.input.clear();
                    self.screen = Screen::TelegramConfirm;
                    self.show_toast("Chat ID saisi".to_string());
                } else {
                    self.show_toast("Veuillez entrer le chat ID".to_string());
                }
            }
            Screen::TelegramConfirm => {
                if !self.telegram_token.is_empty() && !self.telegram_chat_id.is_empty() {
                    let config = crate::telegram::TelegramConfig {
                        token: self.telegram_token.clone(),
                        chat_id: self.telegram_chat_id.clone(),
                    };
                    match config.save() {
                        Ok(_) => {
                            let bot = crate::telegram_send::TelegramBot::new(config.token, config.chat_id);
                            if bot.test_connection().unwrap_or(false) {
                                // Envoyer le message de test stylisé
                                if bot.send_test_message().unwrap_or(false) {
                                    self.show_toast("Config Telegram sauvegardée ✓ Message envoyé !".to_string());
                                } else {
                                    self.show_toast("Config Telegram sauvegardée ✓".to_string());
                                }
                            } else {
                                self.show_toast("Erreur: test Telegram échoué".to_string());
                            }
                            self.goto(Screen::Menu);
                        }
                        Err(e) => self.fail(format!("Erreur sauvegarde: {e:#}")),
                    }
                } else {
                    self.show_toast("Token et Chat ID requis".to_string());
                }
            }
            _ => {}
        }
    }
}

fn validate(input: &str) -> LoadCheck {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return LoadCheck::Empty;
    }
    if !trimmed.to_lowercase().ends_with(".txt") {
        return LoadCheck::Invalid("extension .txt requise".to_string());
    }
    let meta = match fs::metadata(trimmed) {
        Ok(m) => m,
        Err(e) => {
            return LoadCheck::Invalid(match e.kind() {
                ErrorKind::NotFound => "fichier introuvable".to_string(),
                ErrorKind::PermissionDenied => "permission refusée".to_string(),
                _ => format!("accès impossible : {e}"),
            })
        }
    };
    if !meta.is_file() {
        return LoadCheck::Invalid("ce n'est pas un fichier".to_string());
    }
    if fs::File::open(trimmed).is_err() {
        return LoadCheck::Invalid("fichier illisible".to_string());
    }
    LoadCheck::Valid { path: PathBuf::from(trimmed), size: meta.len() }
}