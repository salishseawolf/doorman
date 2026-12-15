use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use doorman::config::Config;
use doorman::hardening::{ZeroizingAlloc, harden_process};
use doorman::{Gate, hash_key, is_key, keygen, router};

/// Wipe freed heap memory so stray copies of credentials don't linger (see `hardening`).
#[global_allocator]
static ALLOC: ZeroizingAlloc = ZeroizingAlloc;

#[derive(Parser)]
#[command(version, about = "Credential-injecting reverse proxy for agents")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy.
    Serve {
        #[arg(
            long,
            env = "DOORMAN_CONFIG",
            default_value = "/etc/doorman/doorman.toml"
        )]
        config: PathBuf,
    },
    /// Validate a config file and print a summary.
    Check {
        #[arg(
            long,
            env = "DOORMAN_CONFIG",
            default_value = "/etc/doorman/doorman.toml"
        )]
        config: PathBuf,
    },
    /// Generate a new client key. Give the key to the client; put the hash in the config.
    Keygen,
    /// Print the SHA-256 hash of a client key (from `keygen`) read from stdin.
    Hash,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Before any secret is read: no core dumps, no same-user ptrace or /proc/<pid>/mem access.
    harden_process().context("hardening the process (core dumps / dumpable flag)")?;
    match Cli::parse().command {
        Command::Serve { config } => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_env("DOORMAN_LOG")
                        .unwrap_or_else(|_| "info".into()),
                )
                .init();
            let config = Config::load(&config)?;
            let listen = config.listen;
            let gate = Arc::new(Gate::new(config)?);
            gate.start_onepassword().await;
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, "doorman listening");
            axum::serve(listener, router(gate))
                .with_graceful_shutdown(shutdown())
                .await?;
        }
        Command::Check { config } => {
            let config = Config::load(&config)?;
            println!(
                "config OK: {} route(s), {} client(s)",
                config.routes.len(),
                config.clients.len()
            );
            for (name, route) in &config.routes {
                println!("  route {name} -> {}", route.upstream);
                for rule in &route.allow {
                    println!(
                        "    allow {} {}",
                        rule.methods.join(","),
                        rule.paths.join(" ")
                    );
                }
            }
            for (name, client) in &config.clients {
                let expires = client
                    .expires
                    .map(|e| format!(" (expires {e})"))
                    .unwrap_or_default();
                println!("  client {name}: {}{expires}", client.routes.join(", "));
            }
        }
        Command::Keygen => {
            let (key, hash) = keygen();
            println!("key:        {key}");
            println!("key_sha256: {hash}");
        }
        Command::Hash => {
            let mut key = String::new();
            std::io::stdin().read_to_string(&mut key)?;
            if !is_key(key.trim()) {
                bail!(
                    "not a doorman key: expected dmk_ and 64 lowercase hex digits, as printed by `doorman keygen`"
                );
            }
            println!("{}", hash_key(&key));
        }
    }
    Ok(())
}

async fn shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
}
