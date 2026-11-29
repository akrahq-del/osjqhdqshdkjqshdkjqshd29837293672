#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

mod analyze;
#[cfg(feature = "tui")]
mod app;
#[cfg(feature = "tui")]
mod banner;
mod brute;
mod config;
#[cfg(feature = "tui")]
mod count;
mod crawler_js;
mod dedup;
mod errors;
mod fetch;
mod gitdump;
mod journal;
mod mailmeta;
mod normalize;
mod paths;
mod pipeline;
mod probe;
mod proxy;
mod quota;
mod ratelimit;
mod report;
#[cfg(feature = "tui")]
mod scanner;
mod scheduler;
mod score;
mod secrets;
mod secrets_patterns;
mod state;
mod telegram;
mod telegram_send;
#[cfg(feature = "tui")]
mod theme;
mod types;
#[cfg(feature = "tui")]
mod utils;
mod validate;
mod waf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "leakd")]
#[command(about = "URL scanner, secret extractor, credential validator", long_about = None)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        #[arg(short = 'f', long, value_name = "FILE")]
        seeds: Option<String>,
        
        #[arg(short = 'u', long, value_name = "URL")]
        url: Option<String>,
        
        #[arg(long, default_value_t = num_cpus::get() * 100)]
        threads: usize,
        
        #[arg(long)]
        rate: Option<u32>,
        
        #[arg(long)]
        proxies: Option<String>,
        
        #[arg(long)]
        wordlist: Option<String>,
        
        #[arg(long, default_value_t = 3)]
        depth: u8,
        
        #[arg(long)]
        max_pages: Option<u64>,
        
        #[arg(long, default_value_t = true)]
        git: bool,
        
        #[arg(long)]
        no_git: bool,
        
        #[arg(long, default_value_t = true)]
        k8s: bool,
        
        #[arg(long)]
        no_k8s: bool,
        
        #[arg(long, default_value_t = true)]
        brute: bool,
        
        #[arg(long)]
        no_brute: bool,
        
        #[arg(long, default_value_t = true)]
        js: bool,
        
        #[arg(long)]
        no_js: bool,
        
        #[arg(long, default_value_t = false)]
        http3: bool,
        
        #[arg(long)]
        resume: bool,
        
        #[arg(long)]
        run_id: Option<String>,
        
        #[arg(long)]
        seed: Option<u64>,
        
        #[arg(long)]
        telegram_token: Option<String>,
        
        #[arg(long)]
        telegram_chat: Option<String>,
        
        #[arg(short = 'o', long, default_value = "run")]
        out: String,
        
        #[arg(long, value_name = "BYTES", default_value = "2147483648")]
        disk_quota: u64,
        
        #[arg(long, default_value_t = false)]
        compact: bool,
        
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        
        #[arg(long, default_value_t = false)]
        telegram_only_crit: bool,
        
        #[arg(long, default_value_t = 5)]
        stats_interval: u64,
        
        #[arg(short = 'v', long)]
        verbose: bool,
        
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    
    Validate {
        #[arg(value_name = "SECRET")]
        secret: String,
        
        #[arg(short = 't', long, value_name = "TYPE")]
        secret_type: Option<String>,
    },
    
    Report {
        #[arg(value_name = "RUN_ID")]
        run_id: String,
    },
    
    Resume {
        #[arg(value_name = "RUN_ID")]
        run_id: String,
    },
    
    Selftest,
    
    Audit,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    
    match cli.command {
        Commands::Scan {
            seeds,
            url,
            threads,
            depth,
            ..
        } => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            
            runtime.block_on(async {
                let cancel_token = tokio_util::sync::CancellationToken::new();
                let cancel_token_clone = cancel_token.clone();
                
                tokio::spawn(async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        eprintln!("\nReceived Ctrl-C, shutting down...");
                        cancel_token_clone.cancel();
                    }
                });
                
                let run_dir = std::path::PathBuf::from("run").join(format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)));
                std::fs::create_dir_all(&run_dir)?;
                
                let pipeline = pipeline::Pipeline::new(run_dir, threads, depth, cancel_token.clone())?;
                
                if let Some(url_str) = url {
                    pipeline.seed_url(url_str).await?;
                } else if let Some(seeds_file) = seeds {
                    pipeline.seed_file(std::path::PathBuf::from(seeds_file)).await?;
                } else {
                    eprintln!("Error: either --seeds or --url must be provided");
                    std::process::exit(1);
                }
                
                pipeline.run().await
            })
        }
        Commands::Validate { .. } => {
            println!("leakd v{} — validate not yet implemented", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Report { .. } => {
            println!("leakd v{} — report not yet implemented", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Resume { .. } => {
            println!("leakd v{} — resume not yet implemented", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Selftest => {
            println!("leakd v{} — selftest not yet implemented", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Audit => {
            println!("leakd v{} — audit not yet implemented", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}
