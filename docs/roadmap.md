# Roadmap

Planned hardening, in rough priority order. Nothing here is implemented yet; the README describes
what doorman does today. Items marked **(doorman)** are code in this repo; **(cluster)** and
**(GitHub)** are settings elsewhere.

## Principles

- **Protect the config's integrity, not its secrecy.** `doorman.toml` holds no secrets: key hashes
  of 256-bit random keys, credential *references*, and service account names. But anyone who can
  change it can grant themselves routes, widen rules, or point a route's `upstream` at their own
  host and receive the real credential. Every item below assumes the config can be tampered with.
- **Deny by default; the narrowest rule wins.** A route's `allow` rules are the most anyone may
  ever do on it; client grants narrow that; explicit `deny` overrides everything.
- **Zero trust.** The network location is a hint, not proof. Verify every request, prefer short-lived
  and sender-bound credentials, and assume an agent can be compromised.

## 1. Encrypt the hop to doorman (cluster)

Agents send bearer credentials over plain HTTP today.

- Turn on Cilium transparent encryption (WireGuard) in pi-cluster.
- Out-of-cluster clients reach doorman only over TLS (Traefik with a certificate, or Tailscale).

## 2. Quick fixes (doorman)

- **Placeholder key hash.** The examples use `844102d8…`, a real SHA-256 whose key may still exist
  somewhere. Replace it with 64 zeros (no known input hashes to that) and make `doorman check` and
  startup refuse the all-zero hash, so an unedited placeholder fails loudly.
- **Example `workstation` client in `deploy/kubernetes/doorman.toml`** can't reach doorman: the
  Service is internal-only and the network policy admits only labelled pods. Remove it or document
  how it's meant to connect.
- **TokenReview amplification.** Any JWT-shaped bearer triggers an API-server call; failures
  aren't cached and nothing limits the rate. Add a short negative cache or a semaphore.
- **Proxy environment variables.** reqwest honours `HTTPS_PROXY`/`HTTP_PROXY`; call `.no_proxy()`
  on both HTTP clients so upstreams are fixed regardless of the environment.
- **Smaller items:** build `error()` bodies with `serde_json` (not `{:?}`); document or reject `;`
  and `%00` in path segments for upstreams that treat them specially; HEAD responses lose
  `Content-Length`; a failed request-body read always reports 413; re-measure the README's
  "2 copies in memory" figure now that the leak guard keeps its own copies of each form.

## 3. Policy engine (doorman)

Today each route has one set of `allow` rules and a client gets a route all or nothing. Build on
the TOML (typed rules, easy to review), not an embedded policy language. If conditions ever outgrow
it, the model below maps directly onto Cedar (Rust-native, deny by default, statically analyzable).

Sketch:

```toml
[[clients.hermes.grants]]
route = "ynab"
methods = ["GET"]
paths = ["/v1/plans/{plan}/**"]
params.plan = ["7f3c…"]                 # path value must be one of these
rate = "120/min"

[[clients.workstation.grants]]
route = "ynab"
methods = ["PATCH"]
paths = ["/v1/plans/{plan}/transactions/{id}"]
params.plan = ["7f3c…"]
body.only_fields = ["transaction.memo", "transaction.category_id", "transaction.approved"]
rate = "30/hour"

[[routes.ynab.deny]]                    # nobody, whatever their grants
methods = ["DELETE"]
paths = ["/**"]

[[tests]]                               # run by `doorman check` and CI
client = "hermes"
request = "PATCH /ynab/v1/plans/7f3c…/transactions/1"
expect = "deny"
```

Existing configs keep working: `routes = ["ynab"]` means "everything the route allows".

Stages:

1. Per-client grants, path parameters bound to values, `deny` rules, the deciding rule's name in
   every audit line, policy tests in the config (`doorman check` fails on a mismatch), and
   `doorman explain <client> <method> <path>`. Also: bind clients to source addresses
   (`source = ["10.0.20.15/32"]`), cheap and effective for services on stable hosts.
2. Rate limits and write budgets per client and grant (in memory; counts reset on restart).
3. JSON request-body constraints: allowed fields, fixed or bounded values. The request body is
   already buffered (1 MiB cap), so this doesn't affect response streaming.
4. Audit-only mode for new rules: log "would deny" without enforcing.
5. Later: human approval for exceptional operations (refused with "needs approval", approved from a
   phone, the agent retries within the window). Response-field filtering is out of scope: it would
   mean buffering JSON responses again.

Open questions: which writes agents actually need (decides how soon stage 3 is needed); whether
rate limits must survive restarts (would need shared state, e.g. MariaDB).

## 4. Signed requests for out-of-cluster clients (doorman)

Out-of-cluster agents are planned to be non-interactive services, so a stolen `dmk_` key (a
bearer token) is the main risk. Replace keys with Ed25519 key pairs for those clients:

- The private key stays on the client's host; the config holds only the public key (no secret of
  any kind, not even a hash).
- Each request is signed with HTTP Message Signatures (RFC 9421), covering the method, path,
  body digest (RFC 9530), creation time, a nonce and the key ID. doorman rejects signatures older
  than ~60 s or already seen, so captured requests can't be replayed.
- A `doorman-agent` sidecar (same binary, separate subcommand) listens on `127.0.0.1`, signs and
  forwards over TLS. Agents keep using a plain base URL; the key lives only in the sidecar, so a
  compromised agent can't copy it elsewhere. Key file readable by the sidecar's user only, sealed
  with `systemd-creds` where a TPM exists.
- Rotation: the sidecar generates the next pair; both public keys are configured for a short overlap.
- Requires synchronized clocks (chrony) and TLS on the hop (item 1).

Open question: could these services run in the cluster instead? Service account tokens already
give them short-lived, pod-bound credentials with no keys to manage; this item would then only be
needed for what truly has to run outside.

## 5. Limit damage from a compromised agent (doorman)

- **Automatic lockout:** N denials within M minutes suspends the client and alerts. Locks stay
  until cleared by hand; low-risk triggers (rate limit hits) may reopen after a cool-down.
- **Revocation without redeploy:** a watched file of revoked clients or keys, re-read on change
  like file credentials, plus an emergency read-only switch for all routes.
- **Short-lived keys by rule:** `doorman check` requires `expires` on every key client and caps it
  (e.g. 90 days).
- **Least-privilege upstream credentials:** the narrowest token each API offers, e.g. a read-only
  token for read routes and a separate one for writes.
- **Pod details from TokenReview:** use the pod name it returns in policy and audit lines.

## 6. Config integrity

- **Bind each credential to its upstream host (doorman).** doorman reads the 1Password item's
  website field (e.g. `op://Doorman/YNAB API/website`) and fails the route closed unless it matches
  `upstream`. Redirecting a credential then needs a vault change too, which the read-only service
  account can't make.
- **Log a SHA-256 of the loaded config at startup (doorman)**, so the audit trail records what ran.
- **Keep the egress allowlist narrow (cluster)**, and owned separately from the doorman config.
  It's the backstop when `upstream` is tampered with.
- **Require review (GitHub):** CODEOWNERS for `doorman.toml`, `deploy/**`, `.github/**`,
  `.githooks/**` and `mise.toml`; branch protection on `main` requiring the CI jobs; no direct
  pushes, agents included.
- **Require signed commits (cluster):** Flux `GitRepository` verification in pi-cluster.
- **Restrict `configmaps` writes in the `doorman` namespace (cluster)** as tightly as `secrets`.

## 7. Verify the workload (cluster)

Admission policy (Kyverno or sigstore policy-controller) that only admits doorman images with
valid build provenance from this repo's CI workflow, so a modified image can't be deployed.

## 8. Observability (doorman)

- `/metrics` with decision counts by client, route and rule; alerts through the monitoring stack.
- Tamper-evident audit: each line carries a hash of the previous one, so a deleted or edited line
  is detectable once logs are shipped.

## Settings to change outside this repo

- **GitHub:** secret scanning with push protection; branch protection on `main` (see item 6).
- **ghcr.io:** the first publish creates a private package; make it public or give the cluster a
  pull secret. `:0.1.0` (referenced by `deploy/kubernetes/deployment.yaml`) exists only after a
  `v0.1.0` tag is pushed.
