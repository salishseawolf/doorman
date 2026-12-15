//! Authenticates in-cluster clients by their Kubernetes service account token.
//!
//! Each token is checked with the API server's TokenReview, asking for doorman's audience. That
//! verifies the signature, expiry, audience and (for bound tokens) that the pod still exists.
//! Successful reviews are cached briefly, keyed by the token's hash, so most requests don't hit the
//! API server. doorman only ever sends JWT-shaped tokens to the API server, never doorman keys.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config;

/// Most cached reviews kept at once; the cache is cleared if it grows past this.
const MAX_CACHE: usize = 4096;
const USER_PREFIX: &str = "system:serviceaccount:";

pub struct TokenReviewer {
    http: reqwest::Client,
    url: String,
    token_file: String,
    audience: String,
    cache_ttl: Duration,
    cache: Mutex<HashMap<[u8; 32], (Instant, Identity)>>,
}

/// A verified service account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub namespace: String,
    pub service_account: String,
}

#[derive(Deserialize)]
struct Review {
    status: Option<ReviewStatus>,
}

#[derive(Deserialize)]
struct ReviewStatus {
    #[serde(default)]
    authenticated: bool,
    user: Option<ReviewUser>,
    #[serde(default)]
    audiences: Vec<String>,
}

#[derive(Deserialize)]
struct ReviewUser {
    username: String,
}

impl TokenReviewer {
    pub fn new(config: &config::Kubernetes) -> Result<Self> {
        let base = match &config.api_server {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => {
                let host = std::env::var("KUBERNETES_SERVICE_HOST")
                    .context("kubernetes clients are configured but KUBERNETES_SERVICE_HOST is not set (not in a cluster?) and kubernetes.api_server is empty")?;
                let port =
                    std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host
                };
                format!("https://{host}:{port}")
            }
        };
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        if base.starts_with("https://") {
            let pem = std::fs::read(&config.ca_file)
                .with_context(|| format!("reading Kubernetes CA {}", config.ca_file))?;
            // Trust only the cluster CA for API server calls.
            builder = builder.tls_certs_only([reqwest::Certificate::from_pem(&pem)?]);
        } else if !config.allow_insecure_api_server {
            bail!("kubernetes.api_server must be https");
        }
        Ok(Self {
            http: builder.build()?,
            url: format!("{base}/apis/authentication.k8s.io/v1/tokenreviews"),
            token_file: config.token_file.clone(),
            audience: config.audience.clone(),
            cache_ttl: Duration::from_secs(config.cache_secs),
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Whether a bearer value looks like a Kubernetes token (a JWT) rather than a doorman key.
    pub fn looks_like_token(bearer: &str) -> bool {
        bearer.starts_with("eyJ") && bearer.split('.').count() == 3
    }

    /// `Ok(Some(identity))` for a valid token issued for doorman's audience, `Ok(None)` if the API
    /// server rejects it, `Err` if it can't be checked (API server unreachable, misconfigured).
    pub async fn review(&self, token: &str) -> Result<Option<Identity>, String> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some((expires, identity)) = cache.get(&key) {
                if Instant::now() < *expires {
                    return Ok(Some(identity.clone()));
                }
                cache.remove(&key);
            }
        }

        let own_token = Zeroizing::new(std::fs::read_to_string(&self.token_file).map_err(|e| {
            format!(
                "reading doorman's service account token {}: {e}",
                self.token_file
            )
        })?);
        let body = Zeroizing::new(
            serde_json::json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": { "token": token, "audiences": [self.audience] },
            })
            .to_string(),
        );
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(own_token.trim())
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|e| format!("TokenReview request failed: {}", e.without_url()))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| format!("TokenReview response failed: {}", e.without_url()))?;
        if !status.is_success() {
            return Err(format!(
                "TokenReview returned HTTP {status} (does doorman have system:auth-delegator?)"
            ));
        }
        let review: Review = serde_json::from_str(&text)
            .map_err(|e| format!("TokenReview response not understood: {e}"))?;

        let Some(status) = review.status else {
            return Ok(None);
        };
        if !status.authenticated || !status.audiences.contains(&self.audience) {
            return Ok(None);
        }
        let Some(identity) = status.user.and_then(|u| parse_username(&u.username)) else {
            // Authenticated, but not as a service account (e.g. a user token).
            return Ok(None);
        };

        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= MAX_CACHE {
            cache.clear();
        }
        cache.insert(key, (Instant::now() + self.cache_ttl, identity.clone()));
        Ok(Some(identity))
    }
}

/// `system:serviceaccount:<namespace>:<name>` → identity.
fn parse_username(username: &str) -> Option<Identity> {
    let (namespace, service_account) = username.strip_prefix(USER_PREFIX)?.split_once(':')?;
    if namespace.is_empty() || service_account.is_empty() || service_account.contains(':') {
        return None;
    }
    Some(Identity {
        namespace: namespace.to_owned(),
        service_account: service_account.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_account_usernames_only() {
        assert_eq!(
            parse_username("system:serviceaccount:hermes:hermes"),
            Some(Identity {
                namespace: "hermes".into(),
                service_account: "hermes".into()
            })
        );
        for u in [
            "admin",
            "system:node:kube-01",
            "system:serviceaccount:ns",
            "system:serviceaccount::sa",
            "system:serviceaccount:a:b:c",
        ] {
            assert_eq!(parse_username(u), None, "{u}");
        }
    }

    #[test]
    fn token_shape() {
        assert!(TokenReviewer::looks_like_token("eyJhbGciOi.eyJpc3Mi.c2ln"));
        assert!(!TokenReviewer::looks_like_token("dmk_0123"));
        assert!(!TokenReviewer::looks_like_token("eyJonly.two"));
    }
}
