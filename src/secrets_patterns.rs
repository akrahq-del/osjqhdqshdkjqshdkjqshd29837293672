//! Secret patterns table — données pures, source unique des motifs
//!
//! Deux familles :
//! - contextuels (`KEYED_SPECS`) : valeur précédée d'un nom de clé
//! - structurels (`BARE_SPECS`) : valeur autonome, préfixe distinctif
//!
//! Les hints et préfixes servent de préfiltres par ligne pour court-circuiter les
//! regex coûteuses lorsqu'aucun secret ne peut exister.

/// Spec contextuelle : famille, clés à échapper, pattern de valeur, capture group=1, score
pub struct KeyedSpec {
    pub family: &'static str,
    pub keys: &'static [&'static str],
    pub value_pattern: &'static str,
    pub base_score: u8,
}

/// Spec structurelle : famille, pattern complet, capture group=0, score
pub struct BareSpec {
    pub family: &'static str,
    pub pattern: &'static str,
    pub base_score: u8,
}

/// Mots-clés pour préfiltre contextuel : si aucun n'apparaît dans une ligne,
/// aucune des specs contextuelles ne peut matcher.
pub const HINTS: &[&str] = &[
    "access", "secret", "key", "token", "password", "passwd", "pass", "user",
    "username", "login", "mail", "smtp", "host", "port", "from", "sender",
    "api", "auth", "credential", "aws", "stripe", "mailgun", "twilio",
    "sendgrid", "brevo", "sendinblue", "resend",
];

/// Préfixes pour préfiltre structurel : si aucun n'apparaît, aucune spec
/// structurelle ne peut matcher.
pub const PREFIXES: &[&str] = &[
    "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ABIA", "ACCA",
    "sk_live_", "rk_live_",
    "SG.", "key-", "xkeysib-", "re_",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "glpat-", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
    "AIza", "dop_v1_", "v1.0-", "shpat_", "npm_", "AC",
    "-----BEGIN",
];

pub const KEYED_SPECS: &[KeyedSpec] = &[
    // ════════════════════════════════════════════════════════════════════════
    // AWS
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "AWS",
        keys: &[
            "AWS_ACCESS_KEY_ID", "aws_access_key_id", "accessKeyId", "AccessKeyId",
            "access_key_id", "aws_access", "accessKey", "access_key",
        ],
        value_pattern: r"((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})",
        base_score: 90,
    },
    KeyedSpec {
        family: "AWS_SECRET",
        keys: &[
            "AWS_SECRET_ACCESS_KEY", "aws_secret_access_key", "secretAccessKey",
            "SecretAccessKey", "secret_access_key", "aws_secret", "secretKey", "secret_key",
        ],
        value_pattern: r"([A-Za-z0-9+/]{40})",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // SMTP
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "SMTP_HOST",
        keys: &[
            "MAIL_HOST", "mail_host", "mailHost", "Mail_Host",
            "SMTP_HOST", "smtp_host", "smtpHost",
            "mail_server", "mailServer", "host",
        ],
        value_pattern: r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})",
        base_score: 70,
    },
    KeyedSpec {
        family: "SMTP_PORT",
        keys: &[
            "MAIL_PORT", "mail_port", "mailPort", "Mail_Port",
            "SMTP_PORT", "smtp_port", "smtpPort", "port",
        ],
        value_pattern: r"(\d{2,5})",
        base_score: 50,
    },
    KeyedSpec {
        family: "SMTP_USER",
        keys: &[
            "MAIL_USERNAME", "mail_username", "mailUsername", "Mail_Username",
            "SMTP_USER", "smtp_user", "smtpUser", "SMTP_USERNAME", "smtp_username",
            "username", "user", "login",
        ],
        value_pattern: r#"([^\s"']{1,128})"#,
        base_score: 60,
    },
    KeyedSpec {
        family: "SMTP_PASS",
        keys: &[
            "MAIL_PASSWORD", "mail_password", "mailPassword", "Mail_Password",
            "SMTP_PASS", "smtp_pass", "smtpPass", "SMTP_PASSWORD", "smtp_password",
            "password", "passwd", "pass",
        ],
        value_pattern: r#"([^\s"']{4,128})"#,
        base_score: 75,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Mailgun
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "MAILGUN_KEY",
        keys: &[
            "MAILGUN_API_KEY", "mailgun_api_key", "mailgunApiKey",
            "MAILGUN_KEY", "mailgun_key", "mailgunKey",
            "api_key", "apiKey",
        ],
        value_pattern: r"(key-[a-f0-9]{32})",
        base_score: 85,
    },
    KeyedSpec {
        family: "MAILGUN_DOMAIN",
        keys: &[
            "MAILGUN_DOMAIN", "mailgun_domain", "mailgunDomain",
            "domain",
        ],
        value_pattern: r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})",
        base_score: 70,
    },
    // ════════════════════════════════════════════════════════════════════════
    // SendGrid
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "SENDGRID_KEY",
        keys: &[
            "SENDGRID_API_KEY", "sendgrid_api_key", "sendgridApiKey",
            "SENDGRID_KEY", "sendgrid_key", "sendgridKey",
            "sendgrid",
        ],
        value_pattern: r"(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})",
        base_score: 85,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Stripe (LIVE uniquement, pas de test)
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "STRIPE_KEY",
        keys: &[
            "STRIPE_SECRET", "stripe_secret", "stripeSecret",
            "STRIPE_KEY", "stripe_key", "stripeKey",
            "stripe",
        ],
        value_pattern: r"((?:sk_live_|rk_live_)[A-Za-z0-9]{24,})",
        base_score: 85,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Brevo (Sendinblue)
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "BREVO_KEY",
        keys: &[
            "BREVO_KEY", "brevo_key", "brevoKey",
            "SENDINBLUE_KEY", "sendinblue_key", "sendinblueKey",
        ],
        value_pattern: r"(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})",
        base_score: 85,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Resend
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "RESEND_KEY",
        keys: &[
            "RESEND_API_KEY", "resend_api_key", "resendApiKey",
            "RESEND_KEY", "resend_key", "resendKey",
        ],
        value_pattern: r"(re_[A-Za-z0-9]{24,})",
        base_score: 85,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Twilio
    // ════════════════════════════════════════════════════════════════════════
    KeyedSpec {
        family: "TWILIO_SID",
        keys: &[
            "TWILIO_SID", "twilio_sid", "twilioSid",
            "TWILIO_ACCOUNT_SID", "twilio_account_sid", "twilioAccountSid",
            "account_sid", "accountSid",
        ],
        value_pattern: r"(AC[a-f0-9]{32})",
        base_score: 80,
    },
    KeyedSpec {
        family: "TWILIO_TOKEN",
        keys: &[
            "TWILIO_AUTH_TOKEN", "twilio_auth_token", "twilioAuthToken",
            "TWILIO_TOKEN", "twilio_token", "twilioToken",
            "auth_token", "authToken",
        ],
        value_pattern: r"([a-f0-9]{32})",
        base_score: 80,
    },
];

pub const BARE_SPECS: &[BareSpec] = &[
    // ════════════════════════════════════════════════════════════════════════
    // AWS (sans nom de clé, appairage auto sur ligne suivante)
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "AWS",
        pattern: r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})\b",
        base_score: 85,
    },
    // AWS secret seul : valeur base64 de 40 caractères (détection conservatrice,
    // score réduit car risque de faux positif élevé sans contexte)
    BareSpec {
        family: "AWS_SECRET_BARE",
        pattern: r"\b([A-Za-z0-9+/]{40})\b",
        base_score: 50,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Stripe (LIVE uniquement, pas de test)
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "STRIPE_KEY",
        pattern: r"\b((?:sk_live_|rk_live_)[A-Za-z0-9]{24,})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // SendGrid
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "SENDGRID_KEY",
        pattern: r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Mailgun
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "MAILGUN_KEY",
        pattern: r"\b(key-[a-f0-9]{32})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Brevo
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "BREVO_KEY",
        pattern: r"\b(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Resend
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "RESEND_KEY",
        pattern: r"\b(re_[A-Za-z0-9]{24,})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // GitHub
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "GITHUB_TOKEN",
        pattern: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // GitLab
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "GITLAB_TOKEN",
        pattern: r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Slack
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "SLACK_TOKEN",
        pattern: r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Telegram
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "TELEGRAM_BOT",
        pattern: r"\b(\d{9,10}:[A-Za-z0-9_-]{35})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Google
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "GOOGLE_API",
        pattern: r"\b(AIza[0-9A-Za-z_-]{35})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // DigitalOcean
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "DIGITALOCEAN_TOKEN",
        pattern: r"\b(dop_v1_[a-f0-9]{64})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Cloudflare
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "CLOUDFLARE_TOKEN",
        pattern: r"\b(v1\.0-[A-Za-z0-9_-]{40,})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // Shopify
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "SHOPIFY_TOKEN",
        pattern: r"\b(shpat_[a-f0-9]{32})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // npm
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "NPM_TOKEN",
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        base_score: 90,
    },
    // ════════════════════════════════════════════════════════════════════════
    // PEM private key
    // ════════════════════════════════════════════════════════════════════════
    BareSpec {
        family: "PEM_KEY",
        pattern: r"(-----BEGIN [A-Z ]+ PRIVATE KEY-----)",
        base_score: 95,
    },
];
