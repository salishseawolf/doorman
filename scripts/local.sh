#!/usr/bin/env bash
# Runs doorman on this workstation against the real 1Password vault and upstream, for testing.
#   up [image]  fetch the service account token, generate a client key and config, start doorman
#   smoke       check that allowed requests work and everything else is refused
#   down        stop doorman and delete the token, key and config
# Secrets live only in $XDG_RUNTIME_DIR (tmpfs, private to you) and never appear in argv or the
# terminal. Review changes to this script before running it: it runs with your 1Password access.
# With more than one 1Password account, pick one: OP_ACCOUNT=<sign-in address or ID> (see
# `op account list`). Needs the 1Password CLI from 1Password's package, signed in through the app.
set -euo pipefail

SA_REF="${DOORMAN_SA_REF:-op://Doorman/Doorman 1Password Service Account/token}"
YNAB_REF="${DOORMAN_YNAB_REF:-op://Doorman/YNAB API/token}"
PORT="${DOORMAN_PORT:-8080}"
NAME=doorman-local
DIR="${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR is not set}/doorman-local"
URL="http://127.0.0.1:$PORT"

up() {
  local image="${1:-ghcr.io/salishseawolf/doorman:main}"
  podman image exists "$image" || podman pull "$image" || {
    echo "Can't pull $image. If the package is private: podman login ghcr.io" >&2
    echo "(or build one: mise run image, then mise run local:up localhost/doorman:dev)" >&2
    exit 1
  }
  umask 077
  mkdir -p "$DIR/secrets"
  op read --no-newline "$SA_REF" > "$DIR/secrets/op-service-account-token"

  local keygen key hash
  keygen=$(podman run --rm "$image" keygen)
  key=$(awk '$1 == "key:" { print $2 }' <<< "$keygen")
  hash=$(awk '$1 == "key_sha256:" { print $2 }' <<< "$keygen")
  printf '%s' "$key" > "$DIR/client-key"

  cat > "$DIR/doorman.toml" <<TOML
[onepassword]
token_file = "/run/secrets/doorman/op-service-account-token"

[routes.ynab]
upstream = "https://api.ynab.com"
credential = { op = "$YNAB_REF" }
inject = { header = "Authorization", value = "Bearer {credential}" }
[[routes.ynab.allow]]
methods = ["GET", "HEAD"]
paths = ["/v1/**"]

[clients.workstation]
key_sha256 = "$hash"
routes = ["ynab"]
expires = "$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)"
TOML

  podman rm -f "$NAME" >/dev/null 2>&1 || true
  # keep-id maps you to doorman's non-root user (65532), so it can read your 0600 files.
  podman run -d --name "$NAME" -p "127.0.0.1:$PORT:8080" \
    --read-only --tmpfs /tmp --cap-drop=all --security-opt no-new-privileges \
    --userns=keep-id:uid=65532,gid=65532 \
    -v "$DIR/doorman.toml:/etc/doorman/doorman.toml:ro,Z" \
    -v "$DIR/secrets:/run/secrets/doorman:ro,Z" \
    "$image" >/dev/null

  for _ in $(seq 30); do
    curl -fs "$URL/healthz" >/dev/null && break
    sleep 1
  done
  curl -fs "$URL/healthz" >/dev/null || { podman logs "$NAME" >&2; exit 1; }
  echo "doorman is up at $URL (image $image)."
  echo "Client key: \$(cat $DIR/client-key)   Logs: podman logs -f $NAME"
  echo "Next: mise run local:smoke"
}

smoke() {
  local key fails=0
  key=$(cat "$DIR/client-key")
  check() { # expected status, description, curl args...
    local want=$1 what=$2 got
    shift 2
    got=$(curl -s -o /dev/null -w '%{http_code}' "$@")
    if [ "$got" = "$want" ]; then echo "ok    $got  $what"; else echo "FAIL  $got (want $want)  $what"; fails=$((fails + 1)); fi
  }
  local auth=(-H "Authorization: Bearer $key")
  check 200 "health check, no key" "$URL/healthz"
  check 401 "no key" "$URL/ynab/v1/user"
  check 401 "a key that isn't keygen-shaped" -H "Authorization: Bearer dmk_changeme" "$URL/ynab/v1/user"
  check 401 "the config's hash used as the key" -H "Authorization: Bearer $(printf '%s' "$key" | sha256sum | cut -c1-64)" "$URL/ynab/v1/user"
  check 200 "GET /v1/user through to YNAB" "${auth[@]}" "$URL/ynab/v1/user"
  check 200 "X-Doorman-Key header instead" -H "X-Doorman-Key: $key" "$URL/ynab/v1/user"
  check 403 "POST (only GET/HEAD allowed)" "${auth[@]}" -X POST "$URL/ynab/v1/user"
  check 403 "path outside /v1" "${auth[@]}" "$URL/ynab/v2/user"
  check 403 "route not granted" "${auth[@]}" "$URL/github/user"
  check 400 "encoded dot segment" "${auth[@]}" --path-as-is "$URL/ynab/v1/%2e%2e/v2/user"
  echo
  echo "Audit lines (last 10):"
  podman logs "$NAME" 2>&1 | grep '"target":"audit"' | tail -n 10
  [ "$fails" -eq 0 ] || { echo "$fails check(s) failed" >&2; exit 1; }
}

down() {
  podman rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$DIR"
  echo "Stopped doorman and deleted $DIR."
}

case "${1:-}" in
  up) shift; up "$@" ;;
  smoke) smoke ;;
  down) down ;;
  *) echo "usage: $0 up [image] | smoke | down" >&2; exit 2 ;;
esac
