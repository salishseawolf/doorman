//! Resolves `op://` secret references with the 1Password CLI and a service account token.
//!
//! `op` runs with a cleared environment: only the service account token and a private, writable
//! config directory are passed, so nothing else from doorman's environment reaches it.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use zeroize::Zeroizing;

use crate::config::OnePassword;

pub struct OpClient {
    op_path: String,
    token_file: String,
    config_dir: PathBuf,
    timeout: Duration,
    pub refresh: Duration,
    pub retry: Duration,
}

impl OpClient {
    pub fn new(config: &OnePassword) -> Result<Self> {
        let config_dir = match &config.config_dir {
            Some(dir) => PathBuf::from(dir),
            None => std::env::temp_dir().join(format!("doorman-op-{}", std::process::id())),
        };
        create_private_dir(&config_dir)
            .with_context(|| format!("creating op config dir {}", config_dir.display()))?;
        Ok(Self {
            op_path: config.op_path.clone(),
            token_file: config
                .token_file
                .clone()
                .context("onepassword.token_file is required")?,
            config_dir,
            timeout: Duration::from_secs(config.timeout_secs),
            refresh: Duration::from_secs(config.refresh_secs),
            retry: Duration::from_secs(config.retry_secs),
        })
    }

    fn token(&self) -> Result<Zeroizing<String>, String> {
        // Re-read on every call so a rotated token file takes effect without a restart.
        let path = &self.token_file;
        let token = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("service account token file {path}: {e}"))?,
        );
        let token = Zeroizing::new(token.trim().to_owned());
        if token.is_empty() {
            return Err("1Password service account token is empty".into());
        }
        Ok(token)
    }

    /// Runs `op read <reference>`. Errors never contain secret values.
    pub async fn read(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        let token = self.token()?;
        let child = tokio::process::Command::new(&self.op_path)
            .args(["read", "--no-newline", reference])
            .env_clear()
            .env("OP_SERVICE_ACCOUNT_TOKEN", token.as_str())
            .env("OP_CONFIG_DIR", &self.config_dir)
            .env("HOME", &self.config_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("starting {}: {e}", self.op_path))?;
        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => output,
            Ok(Err(e)) => return Err(format!("running op: {e}")),
            Err(_) => return Err(format!("op read timed out after {:?}", self.timeout)),
        };
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            // op prints its error (with the reference, never a value) on stderr; skip its
            // "Using configuration at non-standard location" notice.
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = stderr
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with("Using configuration at"))
                .collect::<Vec<_>>()
                .join(" ");
            return Err(format!(
                "op read {reference} failed ({}): {message}",
                output.status
            ));
        }
        let value = std::str::from_utf8(&stdout)
            .map_err(|_| format!("op read {reference}: value is not UTF-8"))?;
        Ok(Zeroizing::new(value.trim().to_owned()))
    }
}

fn create_private_dir(dir: &PathBuf) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}
