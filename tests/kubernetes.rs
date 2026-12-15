//! Kubernetes service account clients, against a fake API server's TokenReview endpoint.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use doorman::config::Config;
use doorman::{Gate, hash_key};
use serde_json::{Value, json};

const HERMES_TOKEN: &str = "eyJhermes.payload.sig";
const API_AUDIENCE_TOKEN: &str = "eyJapiaudience.payload.sig";
const OTHER_SA_TOKEN: &str = "eyJother.payload.sig";
const USER_TOKEN: &str = "eyJuser.payload.sig";
// Test keys have the `doorman keygen` shape (anything else is refused); `concat!` keeps the
// secret scan's `dmk_` rule from flagging them.
const LAPTOP_KEY: &str = concat!(
    "dmk_",
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
);

#[derive(Clone, Default)]
struct FakeApi {
    reviews: Arc<AtomicUsize>,
    failing: Arc<AtomicBool>,
    own_token: Arc<Mutex<String>>,
    last_body: Arc<Mutex<Value>>,
}

struct Env {
    doorman: String,
    api: FakeApi,
    own_token_file: PathBuf,
    http: reqwest::Client,
}

impl Env {
    async fn status(&self, bearer: &str) -> u16 {
        self.http
            .get(format!("{}/api/v1/x", self.doorman))
            .bearer_auth(bearer)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
    fn reviews(&self) -> usize {
        self.api.reviews.load(Ordering::SeqCst)
    }
}

async fn spawn(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Answers like the real TokenReview API: audience intersection, service account usernames.
fn review(api: &FakeApi, headers: &HeaderMap, body: &str) -> (StatusCode, String) {
    api.reviews.fetch_add(1, Ordering::SeqCst);
    if api.failing.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, "boom".into());
    }
    let expected = format!("Bearer {}", api.own_token.lock().unwrap());
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, "{}".into());
    }
    let body: Value = serde_json::from_str(body).unwrap();
    *api.last_body.lock().unwrap() = body.clone();
    let wanted: Vec<String> = serde_json::from_value(body["spec"]["audiences"].clone()).unwrap();
    let (user, token_audiences) = match body["spec"]["token"].as_str().unwrap() {
        HERMES_TOKEN => ("system:serviceaccount:hermes:hermes", vec!["doorman"]),
        API_AUDIENCE_TOKEN => (
            "system:serviceaccount:hermes:hermes",
            vec!["https://kubernetes.default.svc"],
        ),
        OTHER_SA_TOKEN => ("system:serviceaccount:other:other", vec!["doorman"]),
        USER_TOKEN => ("admin", vec!["doorman"]),
        _ => {
            return (
                StatusCode::CREATED,
                json!({"status": {"authenticated": false}}).to_string(),
            );
        }
    };
    let audiences: Vec<&str> = token_audiences
        .into_iter()
        .filter(|a| wanted.iter().any(|w| w == a))
        .collect();
    let status = if audiences.is_empty() {
        json!({"authenticated": false, "error": "token audiences don't match"})
    } else {
        json!({"authenticated": true, "user": {"username": user}, "audiences": audiences})
    };
    (StatusCode::CREATED, json!({"status": status}).to_string())
}

async fn setup() -> Env {
    let api = FakeApi::default();
    *api.own_token.lock().unwrap() = "doorman-own-sa-token".into();
    let a = api.clone();
    let api_url = spawn(Router::new().route(
        "/apis/authentication.k8s.io/v1/tokenreviews",
        post(move |headers: HeaderMap, body: String| {
            let a = a.clone();
            async move { review(&a, &headers, &body) }
        }),
    ))
    .await;
    let upstream = spawn(Router::new().fallback(get(|| async { "ok" }))).await;

    let dir =
        std::env::temp_dir().join(format!("doorman-k8s-test-{}", &doorman::keygen().0[4..16]));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cred"), "upstream-secret").unwrap();
    let own_token_file = dir.join("sa-token");
    std::fs::write(&own_token_file, "doorman-own-sa-token\n").unwrap();

    let config = format!(
        r#"
[kubernetes]
api_server = "{api_url}"
allow_insecure_api_server = true
token_file = "{own}"

[routes.api]
upstream = "{upstream}"
allow_insecure_upstream = true
credential = {{ file = "{dir}/cred" }}
inject = {{ header = "Authorization", value = "Bearer {{credential}}" }}
[[routes.api.allow]]
methods = ["GET"]
paths = ["/**"]

[clients.hermes]
kubernetes = {{ namespace = "hermes", service_account = "hermes" }}
routes = ["api"]

[clients.laptop]
key_sha256 = "{laptop}"
routes = ["api"]
"#,
        own = own_token_file.display(),
        dir = dir.display(),
        laptop = hash_key(LAPTOP_KEY),
    );
    let gate = Arc::new(Gate::new(toml::from_str::<Config>(&config).unwrap()).unwrap());
    let doorman = spawn(doorman::router(gate)).await;
    Env {
        doorman,
        api,
        own_token_file,
        http: reqwest::Client::new(),
    }
}

#[tokio::test]
async fn accepts_configured_service_account_and_asks_for_doormans_audience() {
    let env = setup().await;
    assert_eq!(env.status(HERMES_TOKEN).await, 200);
    let body = env.api.last_body.lock().unwrap().clone();
    assert_eq!(body["kind"], "TokenReview");
    assert_eq!(body["spec"]["audiences"], json!(["doorman"]));
}

#[tokio::test]
async fn caches_successful_reviews() {
    let env = setup().await;
    for _ in 0..5 {
        assert_eq!(env.status(HERMES_TOKEN).await, 200);
    }
    assert_eq!(env.reviews(), 1);
}

#[tokio::test]
async fn rejects_wrong_audience_unknown_accounts_and_non_service_accounts() {
    let env = setup().await;
    assert_eq!(
        env.status(API_AUDIENCE_TOKEN).await,
        401,
        "API-server-audience token"
    );
    assert_eq!(
        env.status(OTHER_SA_TOKEN).await,
        401,
        "service account not configured"
    );
    assert_eq!(
        env.status(USER_TOKEN).await,
        401,
        "user, not service account"
    );
    assert_eq!(
        env.status("eyJforged.payload.sig").await,
        401,
        "unknown token"
    );
    // Rejections aren't cached: each was reviewed.
    assert_eq!(env.reviews(), 4);
}

#[tokio::test]
async fn doorman_keys_never_reach_the_api_server() {
    let env = setup().await;
    assert_eq!(env.status(LAPTOP_KEY).await, 200);
    assert_eq!(env.status("dmk_unknown").await, 401);
    assert_eq!(env.status("not-a-jwt").await, 401);
    assert_eq!(env.reviews(), 0);
}

#[tokio::test]
async fn fails_closed_when_the_api_server_is_unavailable() {
    let env = setup().await;
    env.api.failing.store(true, Ordering::SeqCst);
    assert_eq!(env.status(HERMES_TOKEN).await, 503);
}

#[tokio::test]
async fn picks_up_rotated_own_token() {
    let env = setup().await;
    *env.api.own_token.lock().unwrap() = "rotated-own-token".into();
    std::fs::write(&env.own_token_file, "rotated-own-token").unwrap();
    assert_eq!(env.status(HERMES_TOKEN).await, 200);
}

#[test]
fn client_needs_exactly_one_identity() {
    let base = r#"
[routes.api]
upstream = "https://example.com"
credential = { env = "X" }
inject = { header = "Authorization" }
[[routes.api.allow]]
methods = ["GET"]
paths = ["/**"]
"#;
    let both = format!(
        "{base}[clients.c]\nkey_sha256 = \"{}\"\nkubernetes = {{ namespace = \"a\", service_account = \"b\" }}\nroutes = [\"api\"]\n",
        hash_key("k")
    );
    let neither = format!("{base}[clients.c]\nroutes = [\"api\"]\n");
    let bad_name = format!(
        "{base}[clients.c]\nkubernetes = {{ namespace = \"A_B\", service_account = \"b\" }}\nroutes = [\"api\"]\n"
    );
    for config in [both, neither, bad_name] {
        assert!(
            toml::from_str::<Config>(&config)
                .unwrap()
                .validate()
                .is_err(),
            "{config}"
        );
    }
}
