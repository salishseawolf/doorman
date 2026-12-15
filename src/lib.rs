//! doorman: a credential-injecting reverse proxy for agents.
//!
//! Clients call `/<route>/<path>` with their own doorman key. doorman checks the key, the route's
//! allow rules (method + path), adds the real credential, forwards to the fixed upstream, and
//! logs an audit line. Clients never see upstream credentials.

pub mod config;
pub mod credential;
pub mod hardening;
pub mod kubernetes;
pub mod matcher;
pub mod onepassword;
pub mod redact;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::credential::Credential;
use crate::kubernetes::{Identity, TokenReviewer};
use crate::matcher::{PathPattern, split_path};
use crate::onepassword::OpClient;
use crate::redact::Redactor;

/// Header clients may use instead of `Authorization: Bearer <key>`.
pub const KEY_HEADER: &str = "x-doorman-key";

/// Request headers passed upstream by default. Everything else (notably Authorization and Cookie)
/// is dropped.
const DEFAULT_FORWARD: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];

/// Response headers never returned to clients.
const DROP_RESPONSE: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "content-length",
];

struct Rule {
    methods: Vec<Method>,
    paths: Vec<PathPattern>,
}

enum Inject {
    /// The header value itself is rendered once per credential value, in [`credential::Secret`].
    Header(HeaderName),
    Query(String),
}

struct Route {
    upstream: reqwest::Url,
    credential: Credential,
    inject: Inject,
    rules: Vec<Rule>,
    forward: HashSet<HeaderName>,
}

enum ClientAuth {
    /// SHA-256 of a doorman key (agents outside the cluster).
    Key([u8; 32]),
    /// A Kubernetes service account (agents in the cluster).
    ServiceAccount(Identity),
}

struct Client {
    name: String,
    auth: ClientAuth,
    routes: HashSet<String>,
    expires: Option<Timestamp>,
}

enum Auth<'a> {
    Client(&'a Client),
    Denied(&'static str),
    /// The credential couldn't be checked (e.g. the API server is unreachable).
    Unavailable(String),
}

pub struct Gate {
    routes: HashMap<String, Route>,
    clients: Vec<Client>,
    http: reqwest::Client,
    max_request_bytes: usize,
    max_response_bytes: usize,
    /// Set when any route uses a 1Password credential.
    op: Option<OpClient>,
    /// Set when any client authenticates with a Kubernetes service account token.
    reviewer: Option<TokenReviewer>,
}

impl Gate {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        let mut routes = HashMap::new();
        for (name, r) in config.routes {
            let (inject, header_template) = match (r.inject.header, r.inject.query) {
                (Some(h), _) => (
                    Inject::Header(HeaderName::try_from(h)?),
                    Some(r.inject.value),
                ),
                (None, Some(q)) => (Inject::Query(q), None),
                (None, None) => unreachable!("validated"),
            };
            let rules = r
                .allow
                .iter()
                .map(|rule| {
                    Ok(Rule {
                        methods: rule
                            .methods
                            .iter()
                            .map(|m| Method::from_bytes(m.as_bytes()))
                            .collect::<Result<_, _>>()?,
                        paths: rule
                            .paths
                            .iter()
                            .map(|p| PathPattern::parse(p))
                            .collect::<anyhow::Result<_>>()?,
                    })
                })
                .collect::<anyhow::Result<_>>()?;
            let forward = DEFAULT_FORWARD
                .iter()
                .map(|h| HeaderName::from_static(h))
                .chain(
                    r.forward_headers
                        .iter()
                        .map(|h| HeaderName::try_from(h.as_str()).unwrap()),
                )
                .collect();
            let credential = Credential::new(r.credential, header_template);
            if credential.is_onepassword() {
                // Fetched by start_onepassword().
            } else if let Err(e) = credential.get() {
                tracing::warn!(route = %name, "credential unavailable at startup ({e}); route will fail closed until it appears");
            }
            routes.insert(
                name,
                Route {
                    upstream: reqwest::Url::parse(&r.upstream)?,
                    credential,
                    inject,
                    rules,
                    forward,
                },
            );
        }
        let clients = config
            .clients
            .into_iter()
            .map(|(name, c)| Client {
                name,
                auth: match (c.key_sha256, c.kubernetes) {
                    (Some(key), _) => {
                        ClientAuth::Key(hex::decode(key).unwrap().try_into().unwrap())
                    }
                    (None, Some(sa)) => ClientAuth::ServiceAccount(Identity {
                        namespace: sa.namespace,
                        service_account: sa.service_account,
                    }),
                    (None, None) => unreachable!("validated"),
                },
                routes: c.routes.into_iter().collect(),
                expires: c.expires,
            })
            .collect::<Vec<_>>();
        let reviewer = if clients
            .iter()
            .any(|c| matches!(c.auth, ClientAuth::ServiceAccount(_)))
        {
            Some(TokenReviewer::new(&config.kubernetes)?)
        } else {
            None
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(config.upstream_timeout_secs))
            .user_agent(concat!("doorman/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let op = if routes.values().any(|r| r.credential.is_onepassword()) {
            Some(OpClient::new(&config.onepassword)?)
        } else {
            None
        };
        Ok(Self {
            routes,
            clients,
            http,
            max_request_bytes: config.max_request_bytes,
            max_response_bytes: config.max_response_bytes,
            op,
            reviewer,
        })
    }

    /// Fetches every 1Password credential once, then keeps refreshing them in the background
    /// (every `refresh_secs`, or `retry_secs` after a failure). Routes whose credential hasn't been
    /// fetched yet fail closed. Call before serving.
    pub async fn start_onepassword(self: &Arc<Self>) {
        let Some(op) = &self.op else { return };
        let mut ok = self.refresh_onepassword().await;
        let gate = self.clone();
        let (refresh, retry) = (op.refresh, op.retry);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(if ok { refresh } else { retry }).await;
                ok = gate.refresh_onepassword().await;
            }
        });
    }

    async fn refresh_onepassword(&self) -> bool {
        let Some(op) = &self.op else { return true };
        let mut ok = true;
        for (name, route) in &self.routes {
            if !route.credential.is_onepassword() {
                continue;
            }
            match route.credential.refresh(op).await {
                Ok(()) => {
                    tracing::info!(route = %name, "fetched credential from {}", route.credential.describe())
                }
                Err(e) => {
                    ok = false;
                    tracing::error!(route = %name, "1Password: {e}; keeping the last good value if any");
                }
            }
        }
        ok
    }

    async fn authenticate(&self, headers: &HeaderMap) -> Auth<'_> {
        let Some(bearer) = headers
            .get(KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            .or_else(|| {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| {
                        v.strip_prefix("Bearer ")
                            .or_else(|| v.strip_prefix("bearer "))
                    })
            })
            .map(str::trim)
        else {
            return Auth::Denied("no credentials");
        };

        // Kubernetes service account token: only these are ever sent to the API server.
        if let Some(reviewer) = &self.reviewer
            && TokenReviewer::looks_like_token(bearer)
        {
            return match reviewer.review(bearer).await {
                Ok(Some(identity)) => self
                    .clients
                    .iter()
                    .find(|c| matches!(&c.auth, ClientAuth::ServiceAccount(i) if *i == identity))
                    .map_or(
                        Auth::Denied("service account not configured as a client"),
                        Auth::Client,
                    ),
                Ok(None) => Auth::Denied("service account token rejected"),
                Err(e) => Auth::Unavailable(e),
            };
        }

        if !is_key(bearer) {
            return Auth::Denied("not a doorman key");
        }
        let hash: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
        // Compare against every client so timing doesn't reveal which one matched.
        let mut found = None;
        for c in &self.clients {
            if let ClientAuth::Key(key_hash) = &c.auth
                && bool::from(key_hash.ct_eq(&hash))
            {
                found = Some(c);
            }
        }
        found.map_or(Auth::Denied("unknown doorman key"), Auth::Client)
    }
}

pub fn router(gate: Arc<Gate>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .fallback(handle)
        .with_state(gate)
}

/// Generates a new client key and its SHA-256 hash.
pub fn keygen() -> (String, String) {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random number generator");
    let key = format!("dmk_{}", hex::encode(bytes));
    let hash = hash_key(&key);
    (key, hash)
}

/// Whether `key` has the shape `doorman keygen` produces: `dmk_` and 64 lowercase hex digits, i.e.
/// 256 random bits. Anything else is refused before it's hashed. The config stores a plain SHA-256
/// of each key, which is safe to publish only because a key like this can't be guessed; refusing
/// other shapes means a weak key (`dmk_changeme`) can't be configured at all.
pub fn is_key(key: &str) -> bool {
    key.strip_prefix("dmk_").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.trim().as_bytes()))
}

fn error(status: StatusCode, message: &str) -> Response {
    let body = format!(
        "{{\"error\":{{\"source\":\"doorman\",\"status\":{},\"detail\":{:?}}}}}",
        status.as_u16(),
        message
    );
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

struct Audit {
    client: String,
    route: String,
    method: Method,
    path: String,
    started: Instant,
}

impl Audit {
    fn log(&self, status: StatusCode, outcome: &str, response_bytes: usize) -> StatusCode {
        tracing::info!(
            target: "audit",
            client = self.client,
            route = self.route,
            method = %self.method,
            path = self.path,
            status = status.as_u16(),
            outcome,
            response_bytes,
            duration_ms = self.started.elapsed().as_millis() as u64,
        );
        status
    }
}

async fn handle(State(gate): State<Arc<Gate>>, req: Request) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let raw_path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    let (route_name, rest) = match raw_path
        .strip_prefix('/')
        .map(|p| p.split_once('/').unwrap_or((p, "")))
    {
        Some((r, rest)) => (r.to_owned(), format!("/{rest}")),
        None => (String::new(), "/".to_owned()),
    };
    let mut audit = Audit {
        client: "-".to_owned(),
        route: route_name.clone(),
        method: method.clone(),
        path: rest.clone(),
        started,
    };

    let client = match gate.authenticate(req.headers()).await {
        Auth::Client(c) => c,
        Auth::Denied(reason) => {
            audit.log(StatusCode::UNAUTHORIZED, &format!("denied: {reason}"), 0);
            return error(
                StatusCode::UNAUTHORIZED,
                "missing, unknown or invalid client credentials",
            );
        }
        Auth::Unavailable(e) => {
            tracing::error!("cannot verify client identity: {e}");
            audit.log(
                StatusCode::SERVICE_UNAVAILABLE,
                "error: client identity unverifiable",
                0,
            );
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "cannot verify client identity right now",
            );
        }
    };
    audit.client = client.name.clone();
    if client.expires.is_some_and(|e| Timestamp::now() >= e) {
        audit.log(StatusCode::UNAUTHORIZED, "denied: client expired", 0);
        return error(StatusCode::UNAUTHORIZED, "client access has expired");
    }
    let Some(route) = gate
        .routes
        .get(&route_name)
        .filter(|_| client.routes.contains(&route_name))
    else {
        audit.log(StatusCode::FORBIDDEN, "denied: route not granted", 0);
        return error(StatusCode::FORBIDDEN, "route not granted to this client");
    };
    let Some(segments) = split_path(&rest) else {
        audit.log(StatusCode::BAD_REQUEST, "denied: ambiguous path", 0);
        return error(
            StatusCode::BAD_REQUEST,
            "path contains dot segments, empty segments or encoded slashes",
        );
    };
    if !route
        .rules
        .iter()
        .any(|r| r.methods.contains(&method) && r.paths.iter().any(|p| p.matches(&segments)))
    {
        audit.log(StatusCode::FORBIDDEN, "denied: no allow rule", 0);
        return error(
            StatusCode::FORBIDDEN,
            &format!("{method} {rest} is not allowed on route {route_name}"),
        );
    }
    let secret = match route.credential.get() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(route = %route_name, "credential unavailable: {e}");
            audit.log(
                StatusCode::SERVICE_UNAVAILABLE,
                "error: credential unavailable",
                0,
            );
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream credential unavailable",
            );
        }
    };

    let mut url = route.upstream.clone();
    url.set_path(&format!(
        "{}{}",
        route.upstream.path().trim_end_matches('/'),
        rest
    ));
    let mut pairs: Vec<String> = query
        .iter()
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    if let Inject::Query(name) = &route.inject {
        // Drop any client-supplied value for the credential parameter, then add the real one.
        pairs.retain(|p| {
            let key = p.split('=').next().unwrap_or("");
            percent_encoding::percent_decode_str(key).decode_utf8_lossy() != name.as_str()
        });
        pairs.push(format!(
            "{}={}",
            percent_encoding::utf8_percent_encode(name, credential::QUERY_COMPONENT),
            secret.query_value()
        ));
    }
    let query = Zeroizing::new(pairs.join("&"));
    url.set_query((!query.is_empty()).then_some(query.as_str()));

    let mut headers = HeaderMap::new();
    for (name, value) in req.headers() {
        if route.forward.contains(name) {
            headers.append(name.clone(), value.clone());
        }
    }
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    if let (Inject::Header(name), Some(value)) = (&route.inject, secret.header()) {
        // Shares the secret's bytes; no per-request copy of the credential.
        headers.insert(name.clone(), value.clone());
    }

    let body = match axum::body::to_bytes(req.into_body(), gate.max_request_bytes).await {
        Ok(b) => b,
        Err(_) => {
            audit.log(
                StatusCode::PAYLOAD_TOO_LARGE,
                "denied: request body too large",
                0,
            );
            return error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    };

    let upstream = gate
        .http
        .request(method.clone(), url)
        .headers(headers)
        .body(body)
        .send()
        .await;
    let upstream = match upstream {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(route = %route_name, "upstream request failed: {}", e.without_url());
            audit.log(StatusCode::BAD_GATEWAY, "error: upstream unreachable", 0);
            return error(StatusCode::BAD_GATEWAY, "upstream request failed");
        }
    };

    let status = upstream.status();
    let mut response_headers = HeaderMap::new();
    for (name, value) in upstream.headers() {
        if DROP_RESPONSE.contains(&name.as_str()) {
            continue;
        }
        if secret.found_in(value.as_bytes()) {
            tracing::warn!(route = %route_name, header = %name, "upstream echoed the credential in a response header; dropped it");
            continue;
        }
        response_headers.append(name.clone(), value.clone());
    }

    // doorman asks for `identity`; a compressed body can't be searched for the credential.
    let compressed = response_headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    let has_body = method != Method::HEAD
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    if compressed && has_body {
        tracing::warn!(route = %route_name, "upstream sent a compressed response despite Accept-Encoding: identity");
        audit.log(
            StatusCode::BAD_GATEWAY,
            "error: upstream response compressed",
            0,
        );
        return error(
            StatusCode::BAD_GATEWAY,
            "upstream sent a compressed response",
        );
    }
    if upstream
        .content_length()
        .is_some_and(|n| n > gate.max_response_bytes as u64)
    {
        audit.log(
            StatusCode::BAD_GATEWAY,
            "error: upstream response too large",
            0,
        );
        return error(StatusCode::BAD_GATEWAY, "upstream response too large");
    }

    let relay = Relay {
        upstream,
        redactor: Redactor::new(secret),
        max_bytes: gate.max_response_bytes,
        received: 0,
        sent: 0,
        audit,
        status,
        outcome: "error: client went away",
        done: false,
    };
    let mut response = Response::new(Body::from_stream(relay.into_stream()));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
}

/// Streams an upstream body to the client through the redactor. The status and headers are sent
/// first, so a failure partway through (upstream error, size cap) aborts the response instead of
/// ending it cleanly, and the client sees a truncated body rather than a complete-looking one. The
/// audit line is written when the relay is dropped: at the end of the body, on failure, or when
/// the client goes away.
struct Relay {
    upstream: reqwest::Response,
    redactor: Redactor,
    max_bytes: usize,
    received: usize,
    sent: usize,
    audit: Audit,
    status: StatusCode,
    outcome: &'static str,
    done: bool,
}

impl Relay {
    fn into_stream(self) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
        futures_util::stream::unfold(self, |mut relay| async move {
            let item = relay.next().await?;
            if let Ok(bytes) = &item {
                relay.sent += bytes.len();
            }
            Some((item, relay))
        })
    }

    /// The next non-empty piece of redacted body, an error that aborts the response, or `None`
    /// once the body is complete.
    async fn next(&mut self) -> Option<std::io::Result<Bytes>> {
        if self.done {
            return None;
        }
        loop {
            match self.upstream.chunk().await {
                Ok(Some(chunk)) => {
                    self.received += chunk.len();
                    if self.received > self.max_bytes {
                        return Some(self.fail("error: upstream response too large"));
                    }
                    let out = self.redactor.push(&chunk);
                    if !out.is_empty() {
                        return Some(Ok(out));
                    }
                }
                Ok(None) => {
                    self.done = true;
                    self.outcome = "allowed";
                    let out = self.redactor.finish();
                    return (!out.is_empty()).then_some(Ok(out));
                }
                Err(e) => {
                    tracing::warn!(route = %self.audit.route, "reading upstream response failed: {}", e.without_url());
                    return Some(self.fail("error: upstream response failed"));
                }
            }
        }
    }

    fn fail(&mut self, outcome: &'static str) -> std::io::Result<Bytes> {
        self.done = true;
        self.outcome = outcome;
        Err(std::io::Error::other(outcome))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if self.redactor.redactions() > 0 {
            tracing::warn!(
                route = %self.audit.route,
                redactions = self.redactor.redactions(),
                "upstream echoed the credential in a response body; redacted it"
            );
        }
        self.audit.log(self.status, self.outcome, self.sent);
    }
}
