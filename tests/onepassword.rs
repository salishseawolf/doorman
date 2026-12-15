//! 1Password credentials, using a fake `op` script that records how it was called and returns a
//! value from a file the test controls.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::get;
use doorman::config::Config;
use doorman::{Gate, hash_key};

// Test keys have the `doorman keygen` shape (anything else is refused); `concat!` keeps the
// secret scan's `dmk_` rule from flagging them.
const KEY: &str = concat!(
    "dmk_",
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
);
const SA_TOKEN: &str = "ops_fake_service_account_token";

struct Env {
    doorman: String,
    dir: PathBuf,
    seen_auth: Arc<Mutex<Option<String>>>,
    http: reqwest::Client,
}

impl Env {
    async fn status(&self) -> u16 {
        self.http
            .get(format!("{}/api/v1/x", self.doorman))
            .bearer_auth(KEY)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
    fn seen(&self) -> Option<String> {
        self.seen_auth.lock().unwrap().clone()
    }
    fn set_value(&self, v: &str) {
        std::fs::write(self.dir.join("value"), v).unwrap();
    }
    fn set_failing(&self, failing: bool) {
        let f = self.dir.join("fail");
        if failing {
            std::fs::write(f, "").unwrap();
        } else {
            let _ = std::fs::remove_file(f);
        }
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }
}

/// A fake `op` that only uses shell builtins (doorman clears its environment, including PATH).
fn write_fake_op(dir: &Path) -> PathBuf {
    let d = dir.display();
    let script = format!(
        r#"#!/bin/sh
export -p > {d}/env.txt
printf '%s\n' "$@" > {d}/args.txt
if [ -e {d}/fail ]; then echo "[ERROR] could not read secret '$3': simulated failure" >&2; exit 1; fi
read -r v < {d}/value
printf '%s' "$v"
"#
    );
    let path = dir.join("op");
    std::fs::write(&path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Parses `export -p` output into name → value. Shells format it differently (dash: `export
/// X='v'`, bash as sh: `export X="v"`, and a bare `export X` for unset values), so normalize.
fn exported(export_p: &str) -> std::collections::HashMap<String, String> {
    export_p
        .lines()
        .filter_map(|line| line.strip_prefix("export "))
        .map(|decl| match decl.split_once('=') {
            Some((name, value)) => {
                let unquoted = value
                    .strip_prefix('\'')
                    .and_then(|v| v.strip_suffix('\''))
                    .or_else(|| value.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
                    .unwrap_or(value);
                (name.to_owned(), unquoted.to_owned())
            }
            None => (decl.to_owned(), String::new()),
        })
        .collect()
}

async fn setup(initial: Option<&str>, token: &str) -> Env {
    let seen_auth = Arc::new(Mutex::new(None));
    let s = seen_auth.clone();
    let upstream = Router::new().fallback(get(move |headers: HeaderMap| {
        let s = s.clone();
        async move {
            *s.lock().unwrap() = headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned());
            "ok"
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    let dir = std::env::temp_dir().join(format!("doorman-op-test-{}", &doorman::keygen().0[4..16]));
    std::fs::create_dir_all(&dir).unwrap();
    let op = write_fake_op(&dir);
    std::fs::write(dir.join("sa-token"), format!("{token}\n")).unwrap();
    let env = Env {
        doorman: String::new(),
        dir: dir.clone(),
        seen_auth,
        http: reqwest::Client::new(),
    };
    match initial {
        Some(v) => env.set_value(v),
        None => env.set_failing(true),
    }

    let config = format!(
        r#"
[onepassword]
op_path = "{op}"
token_file = "{dir}/sa-token"
config_dir = "{dir}/op-config"
refresh_secs = 1
retry_secs = 1

[routes.api]
upstream = "{upstream_url}"
allow_insecure_upstream = true
credential = {{ op = "op://Doorman/Test API/credential" }}
inject = {{ header = "Authorization", value = "Bearer {{credential}}" }}
[[routes.api.allow]]
methods = ["GET"]
paths = ["/v1/**"]

[clients.agent]
key_sha256 = "{hash}"
routes = ["api"]
"#,
        op = op.display(),
        dir = dir.display(),
        hash = hash_key(KEY),
    );
    let gate = Arc::new(Gate::new(toml::from_str::<Config>(&config).unwrap()).unwrap());
    gate.start_onepassword().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doorman = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, doorman::router(gate)).await.unwrap() });
    Env { doorman, ..env }
}

/// Polls until `f` holds (refreshes run every second).
async fn eventually(mut f: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..40 {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn fetches_at_startup_with_a_minimal_environment() {
    // SAFETY: only this test reads it, and only via the child-process environment check below.
    unsafe { std::env::set_var("DOORMAN_TEST_LEAK_CANARY", "must-not-reach-op") };
    let env = setup(Some("real-upstream-secret"), SA_TOKEN).await;
    assert_eq!(env.status().await, 200);
    assert_eq!(env.seen().as_deref(), Some("Bearer real-upstream-secret"));

    assert_eq!(
        env.read("args.txt"),
        "read\n--no-newline\nop://Doorman/Test API/credential\n"
    );
    let op_env = env.read("env.txt");
    let vars = exported(&op_env);
    assert_eq!(
        vars.get("OP_SERVICE_ACCOUNT_TOKEN").map(String::as_str),
        Some(SA_TOKEN),
        "{op_env}"
    );
    assert!(vars.contains_key("OP_CONFIG_DIR"), "{op_env}");
    assert!(
        !vars.contains_key("DOORMAN_TEST_LEAK_CANARY"),
        "doorman's env must not reach op: {op_env}"
    );
    assert!(!vars.contains_key("PATH"), "{op_env}");

    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(env.dir.join("op-config"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[tokio::test]
async fn fails_closed_until_the_first_fetch_succeeds() {
    let env = setup(None, SA_TOKEN).await;
    assert_eq!(env.status().await, 503);
    assert!(
        env.seen().is_none(),
        "nothing may reach the upstream without a credential"
    );

    env.set_value("arrived-later");
    env.set_failing(false);
    assert!(
        eventually(async || env.status().await == 200).await,
        "retry should pick the secret up"
    );
    assert_eq!(env.seen().as_deref(), Some("Bearer arrived-later"));
}

#[tokio::test]
async fn keeps_last_good_value_when_refresh_fails_and_picks_up_rotation() {
    let env = setup(Some("first-value"), SA_TOKEN).await;
    assert_eq!(env.status().await, 200);

    env.set_failing(true);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        env.status().await,
        200,
        "a failed refresh must not drop the cached value"
    );
    assert_eq!(env.seen().as_deref(), Some("Bearer first-value"));

    env.set_value("rotated-value");
    env.set_failing(false);
    assert!(
        eventually(async || {
            env.status().await;
            env.seen().as_deref() == Some("Bearer rotated-value")
        })
        .await,
        "refresh should pick up the rotated secret"
    );
}

#[tokio::test]
async fn missing_service_account_token_fails_closed() {
    let env = setup(Some("never-fetched"), "").await;
    assert_eq!(env.status().await, 503);
    assert_eq!(
        env.read("args.txt"),
        "",
        "op must not even run without a token"
    );
}

#[test]
fn rejects_malformed_references() {
    for reference in [
        "Doorman/item/field",
        "-op://x",
        "op://",
        " op://a/b/c",
        "op://a/b/c\n",
    ] {
        let config = format!(
            r#"
[onepassword]
token_file = "/run/secrets/token"

[routes.api]
upstream = "https://example.com"
credential = {{ op = {reference:?} }}
inject = {{ header = "Authorization" }}
[[routes.api.allow]]
methods = ["GET"]
paths = ["/**"]
"#
        );
        let parsed: Config = toml::from_str(&config).unwrap();
        assert!(
            parsed.validate().is_err(),
            "{reference:?} should be rejected"
        );
    }
}

#[test]
fn op_credentials_require_a_token_file() {
    let config = r#"
[routes.api]
upstream = "https://example.com"
credential = { op = "op://Doorman/item/field" }
inject = { header = "Authorization" }
[[routes.api.allow]]
methods = ["GET"]
paths = ["/**"]
"#;
    let parsed: Config = toml::from_str(config).unwrap();
    let err = parsed.validate().unwrap_err().to_string();
    assert!(err.contains("token_file"), "{err}");
    assert!(
        toml::from_str::<Config>("[onepassword]\ntoken_env = \"X\"\n").is_err(),
        "token_env must no longer be accepted"
    );
}
