# doorman

A credential-injecting reverse proxy for agents. Agents call REST APIs through doorman with their
own identity: a Kubernetes service account token in the cluster, or a **doorman key** outside it.
doorman checks what they're allowed to do, adds the real API credential, and forwards the request.
**Agents never see upstream credentials.**

```
agent ──GET /ynab/v1/plans──▶ doorman ──GET /v1/plans + Authorization: Bearer <real token>──▶ api.ynab.com
  Authorization: Bearer <SA token|dmk_…> │ identity → client → route granted? → method+path allowed?
                                        │ credential from 1Password/file/env (never in config, never returned)
                                        └ JSON audit line per request (stdout)
```

It's a single static binary in a distroless image (amd64 + arm64, with the 1Password CLI included),
configured by one TOML file, so it runs on any container platform: Kubernetes, podman, Docker.

## What it enforces
- **Per-client identity.** Each agent is a client with its own set of routes and an optional expiry.
  It's identified either by its Kubernetes service account or by a doorman key (see
  [Client authentication](#client-authentication)). The config stores only key hashes, so it's safe to commit.
- **Allow rules.** Each route lists the allowed methods and path patterns (`*` matches within one segment, `**` matches any number of segments).
  Anything else gets 403 and never reaches the upstream.
- **Fixed upstreams.** Each route goes to one base URL (https only), and redirects are passed back to the client, not followed.
  Paths with dot segments, empty segments, encoded slashes or backslashes are rejected before matching, so
  the path that's checked is the path that's sent.
- **Header hygiene.** Only a small safe set of request headers is forwarded (plus any extras listed per route).
  The client's `Authorization` and `Cookie` headers are always dropped, and `Set-Cookie` is never returned.
- **Leak guard.** If an upstream echoes the credential back, raw, percent-encoded or JSON-escaped,
  doorman drops that response header or redacts it in the body (`[REDACTED-BY-DOORMAN]`) and logs
  a warning. Bodies are streamed: redaction holds back only a few bytes at a time, so an echo split
  across chunks is still caught. If the upstream fails partway through, or the body passes
  `max_response_bytes`, the response is aborted (never ended cleanly), so a truncated body can't
  pass for a complete one. Upstreams are asked for uncompressed responses; a compressed body can't be checked, so
  it gets 502.
- **Fails closed.** If a route's credential is missing, requests get 503 and the route never sends an unauthenticated request upstream.
  File credentials are re-read when the file changes, so rotating a Kubernetes Secret needs no restart.

## Memory protection
- **Non-dumpable, no core dumps.** At startup doorman sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`.
  Processes running as the same uid (for example a `kubectl debug` container) and container root without
  `CAP_SYS_PTRACE` can't ptrace doorman or read `/proc/<pid>/mem` or `/proc/<pid>/environ`, and no
  core file is ever written.
- **Freed memory is wiped.** A zeroizing global allocator zeroes every heap block before freeing it, so
  copies of a credential made inside libraries (HTTP buffers, header values, URLs) don't linger.
  Measured after 300 proxied requests: 2 copies of the secret in memory (the live value and its
  header) versus 20 without the allocator.
- **One copy per credential.** Each value is held once, with its rendered header and the leak
  guard's matcher for its echoed forms, in a shared `Secret`. Requests share it, and credential
  buffers doorman owns are zeroized when dropped. (The "2 copies" figure above predates the
  matcher, which keeps its own copies of each form; re-measure before relying on it.)

Limits: root on the host (or anything with `CAP_SYS_PTRACE` over the pod) can still read live
memory, and hyper briefly holds the plaintext header while encrypting it. The `op` child process is
dumpable while it runs, because `execve` resets the flag. Swap isn't locked out; Kubernetes nodes
normally run without swap.

## Credentials from 1Password
Give a route a secret reference and doorman fetches it with the bundled `op` CLI and a
**1Password service account**:
```toml
[onepassword]
token_file = "/run/secrets/doorman/op-service-account-token"   # required; file only

[routes.ynab]
credential = { op = "op://Doorman/YNAB API/token" }
```
- doorman reads every reference at startup, keeps the values only in memory, and re-reads them every
  `refresh_secs` (default 1 h). Service accounts are rate-limited, so `op` never runs per request.
  If a refresh fails, the last good value stays in use and doorman retries every `retry_secs`. A route whose secret has never
  been fetched fails closed (503).
- The service account token is read **only from a file**, re-read on each fetch so rotation needs no
  restart. An environment variable would stay in `/proc/<pid>/environ` for the life of the process.
- `op` runs with a cleared environment: only the service account token and a private 0700 config directory
  (under `$TMPDIR` by default). With a read-only root filesystem, mount an emptyDir/tmpfs at `/tmp`.
- **Vault setup:** service accounts can't read personal or Private vaults. Create a dedicated vault
  (e.g. `Doorman`), move or copy the agent-facing API secrets into it, and give the service account
  **read-only access to that vault only**. Whoever holds that token can read everything in the vault, so it's
  doorman's one root secret.
- Rotating a secret in 1Password takes effect at the next refresh. Revoking the service account
  stops new fetches, but cached values remain until doorman restarts.

### Rotating the service account (on your workstation)
Service accounts can't be changed after creation, so rotating means creating a new one:
```sh
mise run sa:rotate                      # defaults: --vault Doorman --store Private --expires 90d
```
The task:
1. Creates an expiring service account with `read_items` on the doorman vault only.
2. Pipes its token (shown only once) straight into a new 1Password item, so it never appears in a
   command line or the terminal.
3. Renames the previous item to "… (replaced <date>)" and promotes the new one to
   `op://Private/Doorman Service Account/credential`.

Then re-encrypt the deployment's Secret from that reference, check doorman works, and **revoke the old service
account in 1Password** (Developer → Service Accounts). The CLI can't revoke accounts, and expiry
alone may not revoke one. Review changes to this task before running it, because it runs with your
1Password access and agents can edit this repo.

What it doesn't do: TLS on its own listener (run it on a private network or behind a mesh),
WebSockets, or long-lived streams: `upstream_timeout_secs` (default 60 s) covers the whole response,
body included.

## Configuration
See [`examples/doorman.toml`](examples/doorman.toml). In short:

```toml
[routes.ynab]
upstream = "https://api.ynab.com"
credential = { file = "/run/secrets/doorman/ynab" }   # or { env = "YNAB_TOKEN" }
inject = { header = "Authorization", value = "Bearer {credential}" }   # or { query = "api_key" }
[[routes.ynab.allow]]
methods = ["GET", "HEAD"]
paths = ["/v1/**"]

[clients.hermes]                          # in the cluster
kubernetes = { namespace = "hermes", service_account = "hermes" }
routes = ["ynab"]

[clients.workstation]                     # outside the cluster
key_sha256 = "…"                          # from `doorman keygen`
routes = ["ynab"]
expires = "2027-01-31T00:00:00Z"          # optional, for either kind
```

```sh
doorman keygen                       # new client key + the hash for the config
doorman check --config doorman.toml  # validate and print a summary
doorman serve --config doorman.toml  # default config path: /etc/doorman/doorman.toml (or $DOORMAN_CONFIG)
```
Logging is JSON on stdout. Audit lines have `"target":"audit"`, and the level is set with `DOORMAN_LOG` (default `info`).

## Client authentication
Point the agent at `http://doorman:8080/<route>` as its base URL. It authenticates with
`Authorization: Bearer …` (most SDKs send their API key that way) or `X-Doorman-Key`.

**In the cluster: service account tokens.** There are no static secrets. The agent pod mounts a projected
token for audience `doorman` (see [`deploy/kubernetes/agent-example.yaml`](deploy/kubernetes/agent-example.yaml)).
The kubelet rotates it, it expires after 10 minutes, and it stops working once the pod is gone. The agent re-reads the file
before each request. doorman verifies it with the API server's **TokenReview**:
- it asks for audience `doorman`, so the pod's normal API-server token is rejected, and a doorman token
  can't be used against the API server;
- the authenticated user must be `system:serviceaccount:<namespace>:<name>` matching a client;
- successful reviews are cached for `cache_secs` (default 60 s), so a deleted pod's token can work for at most that long;
- if the API server can't be reached, requests fail closed with 503.

doorman needs the `system:auth-delegator` ClusterRole (TokenReview only) and its own service account
token mounted. Only JWT-shaped tokens are ever sent to the API server, never doorman keys.

**Outside the cluster: doorman keys.** `doorman keygen` prints a `dmk_…` key for the agent and its hash
for the config. Keys are compared in constant time against every client. Give them an `expires`
date and rotate them like any API key.

The config holds a plain (unsalted) SHA-256 of each key. That's safe to commit because a key is 256
random bits: no salt or slow hash would make it harder to guess, and a fast hash keeps
authentication cheap. To keep it that way, doorman only accepts keys in the `keygen` format
(`dmk_` + 64 lowercase hex digits): any other bearer is refused before it's hashed, and `doorman
hash` refuses to hash one, so a weak, guessable key can't be configured.
```sh
curl -H "Authorization: Bearer $DOORMAN_KEY" http://doorman:8080/ynab/v1/plans
```
`GET /healthz` needs no credentials.

## Running it
**Kubernetes (first target: the Pi cluster).** [`deploy/kubernetes/`](deploy/kubernetes/) is a reference
deployment (`mise run manifests` renders it). It includes:
- a PSA `restricted` namespace;
- the TokenReview RBAC;
- a non-root deployment with a read-only root filesystem, the token Secret mounted 0440, and `/tmp` as a memory emptyDir;
- an internal-only Service;
- a Cilium policy allowing ingress only from pods labelled `doorman.wolfbox.dev/client=true`, and egress only to DNS, the API
  server, the upstreams and 1Password.

The token Secret itself comes from your secret store (SOPS in pi-cluster). RBAC is additive, so keep the namespace locked down by
**not** granting anyone else `secrets` or `pods/exec|attach|ephemeralcontainers` there.

**Podman / Docker.**
```sh
podman run -d --name doorman --network agents \
  -v ./doorman.toml:/etc/doorman/doorman.toml:ro,z \
  --secret op-sa-token,target=/run/secrets/doorman/op-service-account-token \
  --read-only --tmpfs /tmp --cap-drop=all localhost/doorman:dev
```

## Development
Every tool is pinned in `mise.toml`: Rust 1.100.1 with clippy, rustfmt and the musl targets, zig
and cargo-zigbuild for cross-compiling, gitleaks, jq and kubectl. The 1Password CLI is the exception:
the host tasks (`sa:rotate`, `local:*`) need the one from 1Password's package, signed in through the
desktop app, which only accepts that copy. The tests use a fake `op`, and the image copies `op` from
`docker.io/1password/op`.
```sh
mise run test          # unit + end-to-end tests (fake upstream, fake `op`)
mise run lint          # rustfmt --check + clippy -D warnings
mise run build         # static musl binaries for amd64 + arm64 → dist/
mise run image [tag]   # multi-arch image from dist/ (no qemu needed)
mise run check-config  # validate examples/doorman.toml
mise run manifests     # render deploy/kubernetes and validate its config
mise run sa:rotate     # HOST: new expiring 1Password service account (see above)
mise run local:up      # HOST: run doorman here against real 1Password + YNAB (then local:smoke, local:down)
mise run secrets       # scan the git history and working tree for secrets (gitleaks)
mise run hooks         # enable the git hooks, once per clone
```
The hooks (`.githooks/`) block a commit that adds a secret or unformatted Rust, and a push whose
commits contain a secret or fail lint or tests. Secret rules are gitleaks' defaults plus doorman's
own in `.gitleaks.toml`: client keys (`dmk_…`), 1Password service account tokens (`ops_…`), and
credential files by name (`.env`, `*service-account-token*`, kubeconfigs, SSH keys). CI
(`.github/workflows/ci.yml`) scans the full history, runs lint, tests and both config checks, and
builds the binaries and the image on every push to `main`, every PR and every version tag.

**Publishing.** Pushes to `main` publish `ghcr.io/salishseawolf/doorman:main` and `:sha-<short>`.
To release, bump `version` in `Cargo.toml`, commit, and push a matching tag (`git tag v0.2.0 &&
git push origin v0.2.0`): CI refuses a tag that doesn't match, then publishes `:0.2.0` and `:latest`
and creates a GitHub release with both binaries and `SHA256SUMS`. The image and binaries carry
signed build provenance; check an image before deploying it with
`gh attestation verify oci://ghcr.io/salishseawolf/doorman:0.2.0 -R salishseawolf/doorman`.

Planned hardening (policy engine, signed requests, zero-trust items) is in
[`docs/roadmap.md`](docs/roadmap.md).
