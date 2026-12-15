//! Credentials are read from a file, an environment variable or 1Password, never from the config
//! itself. File credentials are cached and re-read when the file's mtime changes, so a rotated
//! Kubernetes Secret (or re-created podman secret) is picked up without a restart. 1Password
//! credentials are fetched by [`crate::onepassword::OpClient`] on a schedule and served from memory.
//!
//! Each value is held once, in an `Arc<Secret>` together with its ready-made header value and the
//! leak guard's matcher for its echoed forms, so requests share it instead of each building their
//! own copy.

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use aho_corasick::{AhoCorasick, MatchKind};
use axum::http::HeaderValue;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::config::CredentialSource;
use crate::onepassword::OpClient;

/// Characters percent-encoded in a query parameter name or value: everything except unreserved
/// characters (RFC 3986), so the form sent upstream is the form upstreams most often echo back.
pub const QUERY_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A credential value: its echoed forms, its query encoding and, for header injection, the
/// finished header value.
pub struct Secret {
    header: Option<HeaderValue>,
    /// The value as sent in a query parameter.
    query: Zeroizing<String>,
    /// Finds every form an upstream might echo the value back in (raw, percent-encoded,
    /// JSON-escaped) in one pass, for the leak guard.
    leaks: AhoCorasick,
    /// Length of the longest form.
    longest_leak: usize,
}

impl Secret {
    pub(crate) fn new(
        value: Zeroizing<String>,
        header_template: Option<&str>,
        describe: &str,
    ) -> Result<Self, String> {
        let value = Zeroizing::new(value.trim().to_owned());
        if value.is_empty() {
            return Err(format!("{describe} is empty"));
        }
        let header = match header_template {
            Some(template) => {
                let rendered = Zeroizing::new(template.replace("{credential}", &value));
                let mut header = HeaderValue::from_str(&rendered)
                    .map_err(|_| format!("{describe} is not a valid header value"))?;
                header.set_sensitive(true);
                Some(header)
            }
            None => None,
        };
        let query = Zeroizing::new(utf8_percent_encode(&value, QUERY_COMPONENT).to_string());
        let forms = leak_forms(&value, &query);
        let longest_leak = forms.iter().map(|f| f.len()).max().unwrap_or(0);
        let leaks = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(forms.iter().map(|f| f.as_slice()))
            .map_err(|e| format!("{describe}: building the leak guard: {e}"))?;
        Ok(Self {
            header,
            query,
            leaks,
            longest_leak,
        })
    }

    /// The value percent-encoded for a query parameter.
    pub fn query_value(&self) -> &str {
        &self.query
    }

    /// Whether `haystack` contains the credential in any form it might be echoed in.
    pub fn found_in(&self, haystack: &[u8]) -> bool {
        self.leaks.is_match(haystack)
    }

    /// The matcher behind [`found_in`](Self::found_in): leftmost-longest over every echoed form.
    pub fn leaks(&self) -> &AhoCorasick {
        &self.leaks
    }

    /// Length of the longest echoed form, i.e. how much a streaming search must hold back.
    pub fn longest_leak(&self) -> usize {
        self.longest_leak
    }

    /// The rendered header value; cloning it shares the bytes rather than copying them.
    pub fn header(&self) -> Option<&HeaderValue> {
        self.header.as_ref()
    }
}

/// The raw value; percent-encoded as doorman sends it, with lowercase hex, with `+` for spaces,
/// and with every non-alphanumeric byte encoded; and JSON-escaped, with and without `\/`.
fn leak_forms(value: &str, query: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let json = Zeroizing::new(serde_json::to_string(value).expect("a string serializes"));
    let json = &json[1..json.len() - 1];
    let candidates = [
        value.to_owned(),
        query.to_owned(),
        lowercase_hex(query),
        query.replace("%20", "+"),
        utf8_percent_encode(value, NON_ALPHANUMERIC).to_string(),
        json.to_owned(),
        json.replace('/', "\\/"),
    ];
    let mut forms: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for c in candidates {
        let c = Zeroizing::new(c.into_bytes());
        if !forms.iter().any(|f| **f == *c) {
            forms.push(c);
        }
    }
    forms
}

/// `%2F` → `%2f`: the same encoding with lowercase hex digits.
fn lowercase_hex(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut hex_left = 0;
    for c in encoded.chars() {
        if hex_left > 0 {
            out.push(c.to_ascii_lowercase());
            hex_left -= 1;
        } else {
            hex_left = if c == '%' { 2 } else { 0 };
            out.push(c);
        }
    }
    out
}

pub struct Credential {
    source: CredentialSource,
    /// `inject.value` for header routes, so the header is rendered once per value.
    header_template: Option<String>,
    /// File credentials: the secret and the mtime it was read at.
    file_cache: Mutex<Option<(SystemTime, Arc<Secret>)>>,
    /// Env credentials: read once.
    env_cache: Mutex<Option<Arc<Secret>>>,
    /// 1Password credentials: the last secret fetched, and the last error if the latest fetch failed.
    op_cache: Mutex<(Option<Arc<Secret>>, Option<String>)>,
}

impl Credential {
    pub fn new(source: CredentialSource, header_template: Option<String>) -> Self {
        Self {
            source,
            header_template,
            file_cache: Mutex::new(None),
            env_cache: Mutex::new(None),
            op_cache: Mutex::new((None, None)),
        }
    }

    /// Where the credential comes from, for log messages (never the value).
    pub fn describe(&self) -> String {
        match &self.source {
            CredentialSource::File(p) => format!("file {p}"),
            CredentialSource::Env(v) => format!("env {v}"),
            CredentialSource::Op(r) => format!("1Password {r}"),
        }
    }

    pub fn is_onepassword(&self) -> bool {
        matches!(self.source, CredentialSource::Op(_))
    }

    fn secret(&self, value: Zeroizing<String>) -> Result<Arc<Secret>, String> {
        Secret::new(value, self.header_template.as_deref(), &self.describe()).map(Arc::new)
    }

    pub fn get(&self) -> Result<Arc<Secret>, String> {
        match &self.source {
            CredentialSource::Env(var) => {
                let mut cache = self.env_cache.lock().unwrap();
                if let Some(secret) = &*cache {
                    return Ok(secret.clone());
                }
                let value = Zeroizing::new(
                    std::env::var(var).map_err(|_| format!("env {var} is not set"))?,
                );
                let secret = self.secret(value)?;
                *cache = Some(secret.clone());
                Ok(secret)
            }
            CredentialSource::File(path) => {
                let mtime = std::fs::metadata(path)
                    .and_then(|m| m.modified())
                    .map_err(|e| format!("file {path}: {e}"))?;
                let mut cache = self.file_cache.lock().unwrap();
                if let Some((cached_mtime, secret)) = &*cache
                    && *cached_mtime == mtime
                {
                    return Ok(secret.clone());
                }
                let value = Zeroizing::new(
                    std::fs::read_to_string(path).map_err(|e| format!("file {path}: {e}"))?,
                );
                let secret = self.secret(value)?;
                *cache = Some((mtime, secret.clone()));
                Ok(secret)
            }
            CredentialSource::Op(reference) => match &*self.op_cache.lock().unwrap() {
                (Some(secret), _) => Ok(secret.clone()),
                (None, Some(error)) => Err(error.clone()),
                (None, None) => Err(format!("1Password {reference} not fetched yet")),
            },
        }
    }

    /// Fetches a 1Password credential again. On failure the last good value stays in use.
    /// A no-op for other sources.
    pub async fn refresh(&self, op: &OpClient) -> Result<(), String> {
        let CredentialSource::Op(reference) = &self.source else {
            return Ok(());
        };
        let result = op
            .read(reference)
            .await
            .and_then(|value| self.secret(value));
        let mut cache = self.op_cache.lock().unwrap();
        match result {
            Ok(secret) => {
                *cache = (Some(secret), None);
                Ok(())
            }
            Err(e) => {
                cache.1 = Some(e.clone());
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leak_forms_cover_encoded_and_escaped_echoes() {
        let secret = Secret::new(Zeroizing::new("a/b c\"d-e".into()), None, "test").unwrap();
        assert_eq!(secret.query_value(), "a%2Fb%20c%22d-e");
        for echo in [
            "a/b c\"d-e",
            "a%2Fb%20c%22d-e",
            "a%2fb%20c%22d-e",
            "a%2Fb+c%22d-e",
            "a%2Fb%20c%22d%2De",
            "a/b c\\\"d-e",
            "a\\/b c\\\"d-e",
        ] {
            assert!(secret.found_in(echo.as_bytes()), "{echo}");
        }
        assert!(!secret.found_in(b"a/b c"));
    }
}
