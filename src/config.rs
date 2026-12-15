//! Configuration file format (TOML). Everything here is safe to commit: credentials are referenced
//! by file, environment variable or 1Password secret reference, and client keys are stored only as
//! SHA-256 hashes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use serde::Deserialize;

use crate::matcher::PathPattern;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Largest request body accepted from a client.
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    /// Largest upstream response body doorman will relay. Bodies are streamed, not buffered; a
    /// larger declared Content-Length gets 502, and a chunked body that grows past it is aborted.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_upstream_timeout_secs")]
    pub upstream_timeout_secs: u64,
    #[serde(default)]
    pub onepassword: OnePassword,
    #[serde(default)]
    pub kubernetes: Kubernetes,
    #[serde(default)]
    pub routes: BTreeMap<String, Route>,
    #[serde(default)]
    pub clients: BTreeMap<String, Client>,
}

/// How `op` credentials are resolved: doorman runs `op read <reference>` with a 1Password service
/// account token, caches the value in memory, and refreshes it periodically (service accounts are
/// rate limited, so `op` is never called per request).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OnePassword {
    /// The `op` binary (the image ships it at /usr/local/bin/op).
    pub op_path: String,
    /// File holding the service account token (e.g. a Kubernetes Secret volume). Required when
    /// any route uses an `op` credential. Deliberately file-only: an environment variable stays in
    /// `/proc/<pid>/environ` for the life of the process and can't be wiped.
    pub token_file: Option<String>,
    /// Writable directory for `op`'s config. Default: a private directory under $TMPDIR
    /// (mount an emptyDir at /tmp when the root filesystem is read-only).
    pub config_dir: Option<String>,
    /// How often to re-read every secret.
    pub refresh_secs: u64,
    /// How soon to retry after a failed read (the last good value keeps being used meanwhile).
    pub retry_secs: u64,
    /// Timeout for one `op read`.
    pub timeout_secs: u64,
}

impl Default for OnePassword {
    fn default() -> Self {
        Self {
            op_path: "op".into(),
            token_file: None,
            config_dir: None,
            refresh_secs: 3600,
            retry_secs: 60,
            timeout_secs: 30,
        }
    }
}

/// An upstream API. Clients reach it at `/<route name>/<path>`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Base URL, e.g. `https://api.ynab.com`. The client's path is appended to it.
    pub upstream: String,
    pub credential: CredentialSource,
    pub inject: Inject,
    /// Requests must match at least one rule; anything else is refused.
    pub allow: Vec<Rule>,
    /// Extra request headers to pass upstream, on top of the built-in safe set.
    #[serde(default)]
    pub forward_headers: Vec<String>,
    /// Permit a plain-http upstream (only for local testing).
    #[serde(default)]
    pub allow_insecure_upstream: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum CredentialSource {
    /// Read from a file (Kubernetes Secret volume, podman/docker secret). Re-read when it changes.
    File(String),
    /// Read from an environment variable.
    Env(String),
    /// A 1Password secret reference, e.g. `op://Doorman/YNAB API/token` (see [`OnePassword`]).
    Op(String),
}

/// Where the credential goes on the upstream request: a header (`value` is a template in which
/// `{credential}` is replaced) or a query parameter.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inject {
    pub header: Option<String>,
    #[serde(default = "default_inject_value")]
    pub value: String,
    pub query: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// HTTP methods, e.g. `["GET", "HEAD"]`.
    pub methods: Vec<String>,
    /// Path patterns relative to the upstream base: `*` matches within one segment, a `**`
    /// segment matches any number of segments, e.g. `/v1/**` or `/v1/plans/*/transactions`.
    pub paths: Vec<String>,
}

/// How in-cluster clients authenticate with Kubernetes service account tokens: each request's
/// token is checked with the API server's TokenReview, which also rejects tokens of deleted pods.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Kubernetes {
    /// API server URL. Default: in-cluster, from KUBERNETES_SERVICE_HOST/PORT.
    pub api_server: Option<String>,
    /// doorman's own service account token, used to call TokenReview (re-read on every call, so
    /// the kubelet's rotation is picked up).
    pub token_file: String,
    /// CA bundle for the API server; it is the only CA trusted for these calls.
    pub ca_file: String,
    /// Audience client tokens must be issued for. Tokens for any other audience (including the
    /// API server's default one) are rejected.
    pub audience: String,
    /// How long a successful review is cached. A deleted pod's token can keep working this long.
    pub cache_secs: u64,
    /// Permit a plain-http API server (only for local testing).
    pub allow_insecure_api_server: bool,
}

impl Default for Kubernetes {
    fn default() -> Self {
        Self {
            api_server: None,
            token_file: "/var/run/secrets/kubernetes.io/serviceaccount/token".into(),
            ca_file: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into(),
            audience: "doorman".into(),
            cache_secs: 60,
            allow_insecure_api_server: false,
        }
    }
}

/// An agent. It proves who it is with either a doorman key or a Kubernetes service account token.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// Hex SHA-256 of the client's doorman key (see `doorman keygen`). For agents outside the cluster.
    pub key_sha256: Option<String>,
    /// The client's Kubernetes service account. For agents in the cluster.
    pub kubernetes: Option<ServiceAccount>,
    /// Route names this client may use.
    pub routes: Vec<String>,
    /// Optional RFC 3339 time after which the key stops working.
    pub expires: Option<Timestamp>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccount {
    pub namespace: String,
    pub service_account: String,
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}
fn default_max_request_bytes() -> usize {
    1 << 20
}
fn default_max_response_bytes() -> usize {
    64 << 20
}
fn default_upstream_timeout_secs() -> u64 {
    60
}
fn default_inject_value() -> String {
    "{credential}".into()
}

pub const RESERVED_ROUTES: &[&str] = &["healthz"];

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        for (name, route) in &self.routes {
            let ctx = || format!("route `{name}`");
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                || RESERVED_ROUTES.contains(&name.as_str())
            {
                bail!(
                    "{}: name must be [a-z0-9-] and not one of {RESERVED_ROUTES:?}",
                    ctx()
                );
            }
            let url = reqwest::Url::parse(&route.upstream).with_context(ctx)?;
            match url.scheme() {
                "https" => {}
                "http" if route.allow_insecure_upstream => {}
                s => bail!("{}: upstream scheme `{s}` not allowed (https only)", ctx()),
            }
            if url.host_str().is_none()
                || url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
            {
                bail!(
                    "{}: upstream must be a plain base URL with a host and no query, fragment or userinfo",
                    ctx()
                );
            }
            if let CredentialSource::Op(reference) = &route.credential
                && (!reference.starts_with("op://")
                    || reference.len() <= "op://".len()
                    || reference.chars().any(char::is_control)
                    || reference.trim() != reference)
            {
                bail!(
                    "{}: `op` credential must be a secret reference like op://vault/item/field",
                    ctx()
                );
            }
            match (&route.inject.header, &route.inject.query) {
                (Some(h), None) => {
                    reqwest::header::HeaderName::try_from(h.as_str()).with_context(ctx)?;
                    if !route.inject.value.contains("{credential}") {
                        bail!("{}: inject.value must contain {{credential}}", ctx());
                    }
                }
                (None, Some(q)) if !q.is_empty() => {}
                _ => bail!("{}: inject needs exactly one of `header` or `query`", ctx()),
            }
            if route.allow.is_empty() {
                bail!("{}: at least one `allow` rule is required", ctx());
            }
            for rule in &route.allow {
                if rule.methods.is_empty() || rule.paths.is_empty() {
                    bail!("{}: allow rules need methods and paths", ctx());
                }
                for m in &rule.methods {
                    if m.is_empty() || !m.chars().all(|c| c.is_ascii_uppercase()) {
                        bail!("{}: method `{m}` must be uppercase, e.g. GET", ctx());
                    }
                }
                for p in &rule.paths {
                    PathPattern::parse(p).with_context(ctx)?;
                }
            }
            for h in &route.forward_headers {
                let name = reqwest::header::HeaderName::try_from(h.as_str()).with_context(ctx)?;
                if matches!(
                    name.as_str(),
                    "authorization" | "cookie" | "proxy-authorization" | "x-doorman-key" | "host"
                ) {
                    bail!("{}: header `{h}` can't be forwarded", ctx());
                }
            }
        }

        let op = &self.onepassword;
        if op.refresh_secs == 0 || op.retry_secs == 0 || op.timeout_secs == 0 {
            bail!("onepassword: refresh_secs, retry_secs and timeout_secs must be positive");
        }
        let uses_op = self
            .routes
            .values()
            .any(|r| matches!(r.credential, CredentialSource::Op(_)));
        if uses_op && op.token_file.is_none() {
            bail!("onepassword.token_file is required when a route uses an `op` credential");
        }

        let k8s = &self.kubernetes;
        if let Some(url) = &k8s.api_server {
            let url = reqwest::Url::parse(url).context("kubernetes.api_server")?;
            if url.scheme() != "https" && !(url.scheme() == "http" && k8s.allow_insecure_api_server)
            {
                bail!("kubernetes.api_server must be https");
            }
        }
        if k8s.audience.is_empty() || k8s.cache_secs == 0 {
            bail!("kubernetes: audience must be set and cache_secs must be positive");
        }

        let mut hashes = std::collections::HashSet::new();
        let mut accounts = std::collections::HashSet::new();
        for (name, client) in &self.clients {
            let ctx = || format!("client `{name}`");
            match (&client.key_sha256, &client.kubernetes) {
                (Some(key), None) => {
                    let hash = hex::decode(key).with_context(ctx)?;
                    if hash.len() != 32 {
                        bail!("{}: key_sha256 must be 64 hex characters", ctx());
                    }
                    if !hashes.insert(hash) {
                        bail!("{}: key_sha256 is shared with another client", ctx());
                    }
                }
                (None, Some(sa)) => {
                    let valid = |s: &str| {
                        !s.is_empty()
                            && s.chars().all(|c| {
                                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'
                            })
                    };
                    if !valid(&sa.namespace) || !valid(&sa.service_account) {
                        bail!(
                            "{}: kubernetes namespace and service_account must be valid Kubernetes names",
                            ctx()
                        );
                    }
                    if !accounts.insert(sa) {
                        bail!(
                            "{}: kubernetes service account is shared with another client",
                            ctx()
                        );
                    }
                }
                _ => bail!(
                    "{}: needs exactly one of `key_sha256` or `kubernetes`",
                    ctx()
                ),
            }
            for r in &client.routes {
                if !self.routes.contains_key(r) {
                    bail!("{}: unknown route `{r}`", ctx());
                }
            }
        }
        Ok(())
    }
}
