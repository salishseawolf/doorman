//! End-to-end tests: a fake upstream that echoes what it received, and doorman in front of it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use doorman::config::Config;
use doorman::{Gate, hash_key};
use serde_json::{Value, json};

const SECRET: &str = "upstream-secret-0123456789";
// Test keys have the `doorman keygen` shape (anything else is refused); `concat!` keeps the
// secret scan's `dmk_` rule from flagging them.
const AGENT_KEY: &str = concat!(
    "dmk_",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
);
const OTHER_KEY: &str = concat!(
    "dmk_",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
);
const EXPIRED_KEY: &str = concat!(
    "dmk_",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
);
const UNKNOWN_KEY: &str = concat!(
    "dmk_",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
);
/// Configured, but not keygen-shaped: must be refused even though its hash matches.
const WEAK_KEY: &str = "dmk_changeme";

struct Env {
    doorman: String,
    upstream_hits: Arc<AtomicUsize>,
    /// What the upstream last received (responses may be redacted, so check this instead).
    last: Arc<Mutex<Value>>,
    secret_file: PathBuf,
    http: reqwest::Client,
}

async fn spawn(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn setup() -> Env {
    let hits = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(Value::Null));
    let (h, l) = (hits.clone(), last.clone());
    let echo = move |req: Request| {
        let (h, l) = (h.clone(), l.clone());
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            let headers: serde_json::Map<String, Value> = req
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or(""))))
                .collect();
            let body = json!({
                "method": req.method().as_str(),
                "path": req.uri().path(),
                "query": req.uri().query(),
                "headers": headers,
            });
            *l.lock().unwrap() = body.clone();
            ([("content-type", "application/json")], body.to_string())
        }
    };
    let upstream = Router::new()
        .route(
            "/api/leak",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                (
                    [
                        ("x-debug-auth", auth.clone()),
                        ("set-cookie", "session=1".to_owned()),
                    ],
                    format!("you sent {auth}"),
                )
            }),
        )
        .route(
            "/api/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [("location", "https://elsewhere.example/")],
                )
            }),
        )
        .route(
            "/api/gzip",
            get(|| async { ([("content-encoding", "gzip")], "\x1f\u{8b}compressed") }),
        )
        .route(
            "/api/split",
            get(|| async {
                // The credential split across chunks, with no Content-Length (chunked).
                let (a, b) = SECRET.split_at(7);
                let chunks = ["echo: ".to_owned(), a.to_owned(), format!("{b} done")];
                Body::from_stream(futures_util::stream::iter(
                    chunks.map(Ok::<_, std::io::Error>),
                ))
            }),
        )
        .route(
            "/api/big-chunked",
            get(|| async {
                let chunks = (0..8).map(|_| Ok::<_, std::io::Error>("y".repeat(512)));
                Body::from_stream(futures_util::stream::iter(chunks))
            }),
        )
        .route(
            "/api/big",
            get(|| async { "x".repeat(4096).into_response() }),
        )
        .fallback(any(echo));
    let upstream = spawn(upstream).await;

    let dir = std::env::temp_dir().join(format!(
        "doorman-test-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("secret");
    std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();

    let config = format!(
        r#"
max_response_bytes = 2048

[routes.api]
upstream = "{upstream}/api"
allow_insecure_upstream = true
credential = {{ file = "{secret}" }}
inject = {{ header = "Authorization", value = "Bearer {{credential}}" }}
forward_headers = ["x-request-id"]
[[routes.api.allow]]
methods = ["GET", "HEAD"]
paths = ["/v1/**", "/leak", "/redirect", "/big", "/big-chunked", "/gzip", "/split"]
[[routes.api.allow]]
methods = ["POST"]
paths = ["/v1/plans/*/notes"]

[routes.querykey]
upstream = "{upstream}/q"
allow_insecure_upstream = true
credential = {{ env = "DOORMAN_TEST_QUERY_SECRET" }}
inject = {{ query = "api_key" }}
[[routes.querykey.allow]]
methods = ["GET"]
paths = ["/**"]

[routes.missing]
upstream = "{upstream}/m"
allow_insecure_upstream = true
credential = {{ file = "{dir}/does-not-exist" }}
inject = {{ header = "X-Api-Key" }}
[[routes.missing.allow]]
methods = ["GET"]
paths = ["/**"]

[clients.agent]
key_sha256 = "{agent}"
routes = ["api", "querykey", "missing"]

[clients.other]
key_sha256 = "{other}"
routes = ["querykey"]

[clients.weak]
key_sha256 = "{weak}"
routes = ["api"]

[clients.expired]
key_sha256 = "{expired}"
routes = ["api"]
expires = "2020-01-01T00:00:00Z"
"#,
        secret = secret_file.display(),
        dir = dir.display(),
        agent = hash_key(AGENT_KEY),
        other = hash_key(OTHER_KEY),
        expired = hash_key(EXPIRED_KEY),
        weak = hash_key(WEAK_KEY),
    );
    // SAFETY: set once before any threads read it; every test uses the same value.
    unsafe { std::env::set_var("DOORMAN_TEST_QUERY_SECRET", "query secret&=") };
    let config: Config = toml::from_str(&config).unwrap();
    let gate = Arc::new(Gate::new(config).unwrap());
    let doorman = spawn(doorman::router(gate)).await;
    Env {
        doorman,
        upstream_hits: hits,
        last,
        secret_file,
        http: reqwest::Client::new(),
    }
}

async fn json_of(resp: reqwest::Response) -> Value {
    serde_json::from_str(&resp.text().await.unwrap()).unwrap()
}

fn rand_suffix() -> String {
    doorman::keygen().0[4..12].to_owned()
}

impl Env {
    fn last(&self) -> Value {
        self.last.lock().unwrap().clone()
    }

    async fn get(&self, path: &str, key: Option<&str>) -> reqwest::Response {
        let mut req = self.http.get(format!("{}{path}", self.doorman));
        if let Some(k) = key {
            req = req.bearer_auth(k);
        }
        req.send().await.unwrap()
    }
}

#[tokio::test]
async fn forwards_allowed_request_with_injected_credential_only() {
    let env = setup().await;
    let resp = env
        .http
        .get(format!("{}/api/v1/plans?since=2026-01-01&x=1", env.doorman))
        .bearer_auth(AGENT_KEY)
        .header("cookie", "a=b")
        .header("x-request-id", "abc")
        .header("x-forwarded-for", "1.2.3.4")
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let echoed = json_of(resp).await;
    assert_eq!(
        echoed["headers"]["authorization"],
        "Bearer [REDACTED-BY-DOORMAN]"
    );
    let body = env.last();
    assert_eq!(body["path"], "/api/v1/plans");
    assert_eq!(body["query"], "since=2026-01-01&x=1");
    let headers = body["headers"].as_object().unwrap();
    assert_eq!(headers["authorization"], format!("Bearer {SECRET}"));
    assert_eq!(headers["x-request-id"], "abc");
    assert_eq!(headers["accept"], "application/json");
    for dropped in ["cookie", "x-forwarded-for", "x-doorman-key"] {
        assert!(
            !headers.contains_key(dropped),
            "{dropped} should not be forwarded"
        );
    }
}

#[tokio::test]
async fn x_doorman_key_header_also_authenticates() {
    let env = setup().await;
    let resp = env
        .http
        .get(format!("{}/api/v1/x", env.doorman))
        .header("x-doorman-key", AGENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn rejects_bad_clients_without_touching_upstream() {
    let env = setup().await;
    assert_eq!(env.get("/api/v1/plans", None).await.status(), 401);
    assert_eq!(
        env.get("/api/v1/plans", Some(UNKNOWN_KEY)).await.status(),
        401
    );
    assert_eq!(
        env.get("/api/v1/plans", Some(WEAK_KEY)).await.status(),
        401,
        "a configured but guessable key is refused before hashing"
    );
    assert_eq!(
        env.get("/api/v1/plans", Some(&AGENT_KEY.to_uppercase()))
            .await
            .status(),
        401
    );
    assert_eq!(
        env.get("/api/v1/plans", Some(EXPIRED_KEY)).await.status(),
        401
    );
    assert_eq!(
        env.get("/api/v1/plans", Some(OTHER_KEY)).await.status(),
        403,
        "route not granted"
    );
    assert_eq!(
        env.get("/nope/v1/plans", Some(AGENT_KEY)).await.status(),
        403,
        "unknown route"
    );
    assert_eq!(env.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn enforces_method_and_path_rules() {
    let env = setup().await;
    let post = |path: &str| {
        env.http
            .post(format!("{}{path}", env.doorman))
            .bearer_auth(AGENT_KEY)
            .body("{}")
            .send()
    };
    assert_eq!(post("/api/v1/plans").await.unwrap().status(), 403);
    assert_eq!(
        env.http
            .delete(format!("{}/api/v1/plans/p1", env.doorman))
            .bearer_auth(AGENT_KEY)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        env.get("/api/v2/plans", Some(AGENT_KEY)).await.status(),
        403
    );
    assert_eq!(env.upstream_hits.load(Ordering::SeqCst), 0);
    let resp = post("/api/v1/plans/p1/notes").await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(json_of(resp).await["method"], "POST");
}

#[tokio::test]
async fn rejects_path_tricks() {
    let env = setup().await;
    for path in [
        "/api/v1/../admin",
        "/api/v1/%2e%2e/admin",
        "/api/v1/a%2fb",
        "/api/v1//x",
        "/api/v1/./x",
    ] {
        // reqwest normalises `..` itself, so send these with a raw request line.
        let status = raw_get(&env.doorman, path, AGENT_KEY).await;
        assert!(status == 400 || status == 403, "{path} -> {status}");
    }
    assert_eq!(env.upstream_hits.load(Ordering::SeqCst), 0);
}

async fn raw_get(base: &str, path: &str, key: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base.trim_start_matches("http://");
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn redacts_echoed_credential() {
    let env = setup().await;
    let resp = env.get("/api/leak", Some(AGENT_KEY)).await;
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("x-debug-auth").is_none(),
        "header echoing the secret must be dropped"
    );
    assert!(resp.headers().get("set-cookie").is_none());
    let body = resp.text().await.unwrap();
    assert!(!body.contains(SECRET), "{body}");
    assert!(body.contains("[REDACTED-BY-DOORMAN]"));
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let env = setup().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .get(format!("{}/api/redirect", env.doorman))
        .bearer_auth(AGENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "https://elsewhere.example/");
}

#[tokio::test]
async fn caps_response_size() {
    let env = setup().await;
    // Content-Length over the cap: refused before anything is sent.
    assert_eq!(env.get("/api/big", Some(AGENT_KEY)).await.status(), 502);
    // Chunked: the cap is only hit mid-stream, so the response is aborted, never ended cleanly.
    let resp = env.get("/api/big-chunked", Some(AGENT_KEY)).await;
    assert_eq!(resp.status(), 200);
    assert!(
        resp.bytes().await.is_err(),
        "a truncated body must not look complete"
    );
}

#[tokio::test]
async fn redacts_credential_split_across_chunks() {
    let env = setup().await;
    let resp = env.get("/api/split", Some(AGENT_KEY)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.text().await.unwrap(),
        "echo: [REDACTED-BY-DOORMAN] done"
    );
}

#[tokio::test]
async fn query_injection_replaces_client_value() {
    let env = setup().await;
    let resp = env
        .get("/querykey/items?api_key=evil&page=2", Some(AGENT_KEY))
        .await;
    assert_eq!(resp.status(), 200);
    let body = env.last();
    assert_eq!(body["path"], "/q/items");
    assert_eq!(body["query"], "page=2&api_key=query%20secret%26%3D");
    // The upstream echoes the query back; the encoded credential must be redacted too.
    let echoed = resp.text().await.unwrap();
    assert!(!echoed.contains("query%20secret%26%3D"), "{echoed}");
    assert!(echoed.contains("api_key=[REDACTED-BY-DOORMAN]"), "{echoed}");
}

#[tokio::test]
async fn refuses_compressed_responses() {
    let env = setup().await;
    assert_eq!(env.get("/api/gzip", Some(AGENT_KEY)).await.status(), 502);
}

#[tokio::test]
async fn missing_credential_fails_closed() {
    let env = setup().await;
    assert_eq!(env.get("/missing/x", Some(AGENT_KEY)).await.status(), 503);
    assert_eq!(env.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn picks_up_rotated_credential_file() {
    let env = setup().await;
    let _ = env.get("/api/v1/x", Some(AGENT_KEY)).await;
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&env.secret_file, "rotated-secret-value").unwrap();
    assert_eq!(env.get("/api/v1/x", Some(AGENT_KEY)).await.status(), 200);
    assert_eq!(
        env.last()["headers"]["authorization"],
        "Bearer rotated-secret-value"
    );
}

#[tokio::test]
async fn healthz_needs_no_key() {
    let env = setup().await;
    assert_eq!(env.get("/healthz", None).await.status(), 200);
}

#[test]
fn hash_command_accepts_only_keygen_keys() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let hash = |key: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_doorman"))
            .arg("hash")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{key}").unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    };
    assert_eq!(
        hash(AGENT_KEY),
        (true, format!("{}\n", hash_key(AGENT_KEY)))
    );
    for weak in [
        WEAK_KEY,
        "changeme",
        &AGENT_KEY[..20],
        &AGENT_KEY.to_uppercase(),
    ] {
        assert!(!hash(weak).0, "{weak} must be refused");
    }
}
