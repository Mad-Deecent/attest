#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

HYDRA_IMAGE="${HYDRA_IMAGE:-oryd/hydra:v26.2.0}"
KRATOS_IMAGE="${KRATOS_IMAGE:-oryd/kratos:v26.2.0}"

ATTEST_ORIGIN="http://127.0.0.1:18420"
ATTEST_BACKEND_PORT="18421"
HYDRA_PUBLIC_PORT="14444"
HYDRA_ADMIN_PORT="14445"
HYDRA_ORIGIN="http://127.0.0.1:${HYDRA_PUBLIC_PORT}"
KRATOS_PUBLIC_PORT="14433"
KRATOS_ADMIN_PORT="14434"
KRATOS_PUBLIC_URL="${ATTEST_ORIGIN}/kratos"
MOCK_PROTECT_PORT="19443"
MOCK_PROTECT_URL="https://127.0.0.1:${MOCK_PROTECT_PORT}"
MOCK_PROTECT_KEY="test-protect-api-key-123"
UAT_SECRETS_KEY="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

TMP="$(mktemp -d)"
HYDRA_CID=""
KRATOS_CID=""
ATTEST_PID=""
PROXY_PID=""
PROTECT_PID=""
EXIT_CODE=0

cleanup() {
  EXIT_CODE=$?
  set +e
  if [[ "$EXIT_CODE" -ne 0 ]]; then
    echo "=== UAT FAILED (exit=$EXIT_CODE): dumping logs ==="
    if [[ -f "$TMP/attest.log" ]]; then
      echo "--- attest.log ---"
      cat "$TMP/attest.log"
    fi
    if [[ -f "$TMP/proxy.log" ]]; then
      echo "--- proxy.log ---"
      cat "$TMP/proxy.log"
    fi
    if [[ -f "$TMP/protect.log" ]]; then
      echo "--- protect.log ---"
      cat "$TMP/protect.log"
    fi
    if [[ -n "$HYDRA_CID" ]]; then
      echo "--- hydra logs ---"
      docker logs "$HYDRA_CID" 2>&1 | tail -n 80
    fi
    if [[ -n "$KRATOS_CID" ]]; then
      echo "--- kratos logs ---"
      docker logs "$KRATOS_CID" 2>&1 | tail -n 80
    fi
  fi
  [[ -n "$PROTECT_PID" ]] && kill "$PROTECT_PID" 2>/dev/null || true
  [[ -n "$PROXY_PID" ]] && kill "$PROXY_PID" 2>/dev/null || true
  [[ -n "$ATTEST_PID" ]] && kill "$ATTEST_PID" 2>/dev/null || true
  [[ -n "$HYDRA_CID" ]] && docker rm -f "$HYDRA_CID" >/dev/null 2>&1 || true
  [[ -n "$KRATOS_CID" ]] && docker rm -f "$KRATOS_CID" >/dev/null 2>&1 || true
  rm -rf "$TMP"
  exit "$EXIT_CODE"
}
trap cleanup EXIT

mkdir -p "$TMP/etc" "$TMP/hydra-db" "$TMP/kratos-db" "$TMP/attest-data"
chmod 0777 "$TMP/hydra-db" "$TMP/kratos-db"

cat > "$TMP/etc/hydra.yaml" <<YAML
version: v26.2.0
log:
  level: info
  format: json
  leak_sensitive_values: false
serve:
  public:
    host: 0.0.0.0
    port: ${HYDRA_PUBLIC_PORT}
  admin:
    host: 127.0.0.1
    port: ${HYDRA_ADMIN_PORT}
urls:
  self:
    issuer: "${HYDRA_ORIGIN}"
    public: "${HYDRA_ORIGIN}"
  login: "${ATTEST_ORIGIN}/auth/login"
  consent: "${ATTEST_ORIGIN}/auth/consent"
  logout: "${ATTEST_ORIGIN}/auth/logout"
  error: "${ATTEST_ORIGIN}/auth/error"
YAML

cat > "$TMP/etc/kratos.yaml" <<YAML
version: v26.2.0
log:
  level: info
  format: json
  leak_sensitive_values: false
serve:
  public:
    host: 0.0.0.0
    port: ${KRATOS_PUBLIC_PORT}
    base_url: "${KRATOS_PUBLIC_URL}"
  admin:
    host: 127.0.0.1
    port: ${KRATOS_ADMIN_PORT}
    base_url: "http://127.0.0.1:${KRATOS_ADMIN_PORT}"
cookies:
  path: /
  same_site: Lax
session:
  cookie:
    path: /
    same_site: Lax
selfservice:
  default_browser_return_url: "${ATTEST_ORIGIN}/"
  allowed_return_urls:
    - "${ATTEST_ORIGIN}"
    - "${HYDRA_ORIGIN}"
  methods:
    password:
      enabled: true
    oidc:
      enabled: false
    profile:
      enabled: false
  flows:
    error:
      ui_url: "${ATTEST_ORIGIN}/auth/error"
    settings:
      ui_url: "${ATTEST_ORIGIN}/auth/error"
      privileged_session_max_age: 15m
    login:
      ui_url: "${ATTEST_ORIGIN}/auth/login"
      lifespan: 10m
    registration:
      enabled: false
      ui_url: "${ATTEST_ORIGIN}/auth/error"
      lifespan: 10m
    logout:
      after:
        default_browser_return_url: "${ATTEST_ORIGIN}/"
identity:
  default_schema_id: default
  schemas:
    - id: default
      url: "file:///etc/ory/identity.default.schema.json"
courier:
  smtp: {}
YAML

cat > "$TMP/etc/identity.default.schema.json" <<JSON
{
  "\$id": "${KRATOS_PUBLIC_URL}/schemas/default",
  "\$schema": "http://json-schema.org/draft-07/schema#",
  "title": "attest Identity",
  "type": "object",
  "properties": {
    "traits": {
      "type": "object",
      "properties": {
        "email": {
          "type": "string",
          "format": "email",
          "title": "Email",
          "ory.sh/kratos": {
            "credentials": {
              "password": {
                "identifier": true
              }
            }
          }
        },
        "name": {
          "type": "object",
          "properties": {
            "first": { "type": "string", "title": "First Name" },
            "last": { "type": "string", "title": "Last Name" }
          }
        }
      },
      "required": ["email"],
      "additionalProperties": false
    }
  }
}
JSON

echo "Migrating Ory Hydra SQLite database..."
docker run --rm \
  --network host \
  -v "$TMP/etc:/etc/ory:ro" \
  -v "$TMP/hydra-db:/var/lib/ory-hydra" \
  -e "DSN=sqlite:///var/lib/ory-hydra/hydra.sqlite?_fk=true" \
  -e "SECRETS_SYSTEM=uat-hydra-system-secret-0123456789abcdef012345" \
  -e "SECRETS_COOKIE=uat-hydra-cookie-secret-0123456789abcdef012345" \
  "$HYDRA_IMAGE" migrate sql -e --yes >/dev/null

echo "Migrating Ory Kratos SQLite database..."
docker run --rm \
  --network host \
  -v "$TMP/etc:/etc/ory:ro" \
  -v "$TMP/kratos-db:/var/lib/ory-kratos" \
  -e "DSN=sqlite:///var/lib/ory-kratos/kratos.sqlite?_fk=true" \
  -e "SECRETS_DEFAULT=uat-kratos-default-secret-0123456789abcdef0123" \
  -e "SECRETS_COOKIE=uat-kratos-cookie-secret-0123456789abcdef0123" \
  -e "SECRETS_CIPHER=0123456789abcdef0123456789abcdef" \
  "$KRATOS_IMAGE" migrate sql -e --yes >/dev/null

echo "Starting Ory Hydra and Kratos..."
HYDRA_CID="$(docker run -d \
  --network host \
  -v "$TMP/etc:/etc/ory:ro" \
  -v "$TMP/hydra-db:/var/lib/ory-hydra" \
  -e "DSN=sqlite:///var/lib/ory-hydra/hydra.sqlite?_fk=true" \
  -e "SECRETS_SYSTEM=uat-hydra-system-secret-0123456789abcdef012345" \
  -e "SECRETS_COOKIE=uat-hydra-cookie-secret-0123456789abcdef012345" \
  "$HYDRA_IMAGE" serve all --dev -c /etc/ory/hydra.yaml)"

KRATOS_CID="$(docker run -d \
  --network host \
  -v "$TMP/etc:/etc/ory:ro" \
  -v "$TMP/kratos-db:/var/lib/ory-kratos" \
  -e "DSN=sqlite:///var/lib/ory-kratos/kratos.sqlite?_fk=true" \
  -e "SECRETS_DEFAULT=uat-kratos-default-secret-0123456789abcdef0123" \
  -e "SECRETS_COOKIE=uat-kratos-cookie-secret-0123456789abcdef0123" \
  -e "SECRETS_CIPHER=0123456789abcdef0123456789abcdef" \
  "$KRATOS_IMAGE" serve --dev -c /etc/ory/kratos.yaml)"

wait_ready() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 60); do
    if curl -sf --max-time 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "Timed out waiting for $name at $url" >&2
  return 1
}

wait_ready "hydra public" "${HYDRA_ORIGIN}/health/ready"
wait_ready "hydra admin" "http://127.0.0.1:${HYDRA_ADMIN_PORT}/health/ready"
wait_ready "kratos public" "http://127.0.0.1:${KRATOS_PUBLIC_PORT}/health/ready"
wait_ready "kratos admin" "http://127.0.0.1:${KRATOS_ADMIN_PORT}/health/ready"

echo "Starting self-signed mock UniFi Protect server..."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$TMP/protect-key.pem" \
  -out "$TMP/protect-cert.pem" \
  -days 1 -subj "/CN=127.0.0.1" >/dev/null 2>&1
MOCK_PROTECT_PORT="$MOCK_PROTECT_PORT" \
MOCK_PROTECT_API_KEY="$MOCK_PROTECT_KEY" \
MOCK_PROTECT_CERT="$TMP/protect-cert.pem" \
MOCK_PROTECT_KEY="$TMP/protect-key.pem" \
  node "$SCRIPT_DIR/mock-protect.mjs" > "$TMP/protect.log" 2>&1 &
PROTECT_PID=$!

echo "Building attest binary..."
(cd "$REPO_ROOT" && go build -o "$TMP/attest" ./cmd/attest)

echo "Starting attest and same-origin proxy..."
(
  cd "$TMP"
  ATTEST_SECRETS_KEY="$UAT_SECRETS_KEY" \
  ATTEST_DISCOVERY_INTERVAL="2s" \
  ATTEST_ORY_HYDRA_PUBLIC_URL="$HYDRA_ORIGIN" \
  ATTEST_ORY_HYDRA_ADMIN_URL="http://127.0.0.1:${HYDRA_ADMIN_PORT}" \
  ATTEST_ORY_KRATOS_PUBLIC_URL="$KRATOS_PUBLIC_URL" \
  ATTEST_ORY_KRATOS_ADMIN_URL="http://127.0.0.1:${KRATOS_ADMIN_PORT}" \
  "$TMP/attest" -listen "127.0.0.1:${ATTEST_BACKEND_PORT}" -data "$TMP/attest-data/attest.json" > "$TMP/attest.log" 2>&1
) &
ATTEST_PID=$!

PROXY_HOST=127.0.0.1 PROXY_PORT=18420 ATTEST_PORT="$ATTEST_BACKEND_PORT" KRATOS_PORT="$KRATOS_PUBLIC_PORT" \
  node "$SCRIPT_DIR/proxy.mjs" > "$TMP/proxy.log" 2>&1 &
PROXY_PID=$!

wait_ready "attest" "${ATTEST_ORIGIN}/v1/setup/status"

SETUP_CODE=""
for _ in $(seq 1 30); do
  SETUP_CODE="$(sed -n 's/.*One-time setup code: \([A-Z0-9-]*\).*/\1/p' "$TMP/attest.log" | tail -n 1)"
  if [[ -n "$SETUP_CODE" ]]; then
    break
  fi
  sleep 0.2
done
if [[ -z "$SETUP_CODE" ]]; then
  echo "Could not find one-time setup code in attest.log" >&2
  exit 1
fi

echo "Running Playwright UAT against real Chromium + real Hydra/Kratos + mock Protect..."
ATTEST_UAT_URL="$ATTEST_ORIGIN" \
ATTEST_SETUP_CODE="$SETUP_CODE" \
PROTECT_UAT_HOST="$MOCK_PROTECT_URL" \
PROTECT_UAT_KEY="$MOCK_PROTECT_KEY" \
  npx --prefix "$SCRIPT_DIR" playwright test --config "$SCRIPT_DIR/playwright.config.mjs"
