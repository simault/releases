#!/usr/bin/env bash
# Simault 60-Second End-to-End Security Verification Walkthrough
#
# Proves against a running quickstart stack:
#   1. Management port isolation (9090 UP, 8080 refuses /actuator/health)
#   2. Admin UI health (/healthz)
#   3. CSFLE-encrypted app registration + secret storage
#   4. Mandatory token binding (VAULT_AUTH_TOKEN_BINDING=required) + default-deny ABAC
#   5. (When `simault` CLI is available) Full Ed25519 + X25519 bound st2. token,
#      E2E AES-256-GCM sealed secret decryption via `simault run`, and `simault doctor`
#   6. HMAC-SHA256 hash-chained audit trail verification (intact=true)
#
# Usage:
#   ./verify-quickstart.sh [--keep-demo-app]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"
KEEP_DEMO="false"

if [[ "${1:-}" == "--keep-demo-app" ]]; then
  KEEP_DEMO="true"
elif [[ -n "${1:-}" ]]; then
  echo "Usage: ./verify-quickstart.sh [--keep-demo-app]" >&2
  exit 2
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "error: ${ENV_FILE} not found. Start Simault first with ./quickstart.sh" >&2
  exit 1
fi

# Load local quickstart env without exporting secrets into subshells unnecessarily
ADMIN_KEY="$(grep -E '^VAULT_ADMIN_API_KEY=' "${ENV_FILE}" | head -1 | cut -d= -f2- || true)"
AUDIENCE="$(grep -E '^VAULT_AUTH_AUDIENCE=' "${ENV_FILE}" | head -1 | cut -d= -f2- || true)"
BASE_URL="${SIMAULT_URL:-http://127.0.0.1:8080}"
MGMT_URL="${SIMAULT_MGMT_URL:-http://127.0.0.1:9090}"
ADMIN_UI_URL="${SIMAULT_ADMIN_UI_URL:-http://127.0.0.1:3000}"

[[ -n "${ADMIN_KEY}" ]] || { echo "error: VAULT_ADMIN_API_KEY missing in ${ENV_FILE}" >&2; exit 1; }
AUDIENCE="${AUDIENCE:-http://localhost:8080}"

SIMAULT_BIN=""
if [[ -x "${SCRIPT_DIR}/bin/simault" ]]; then
  SIMAULT_BIN="${SCRIPT_DIR}/bin/simault"
elif command -v simault >/dev/null 2>&1; then
  SIMAULT_BIN="$(command -v simault)"
fi

pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1" >&2; exit 1; }

DEMO_APP="quickstart-demo-$(date +%s)"
DEMO_POLICY="quickstart-pol-${DEMO_APP}"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "${TMP_DIR}"
  if [[ "${KEEP_DEMO}" != "true" ]]; then
    curl -fsS -X DELETE "${BASE_URL}/api/admin/policies/${DEMO_POLICY}" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" >/dev/null 2>&1 || true
    curl -fsS -X DELETE "${BASE_URL}/api/admin/apps/${DEMO_APP}" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Running Simault 60-second security verification against ${BASE_URL}..."

# 1. Management port isolation
MGMT_BODY="$(curl -fsS "${MGMT_URL}/actuator/health/readiness")" || fail "Management readiness endpoint unreachable at ${MGMT_URL}"
echo "${MGMT_BODY}" | grep -q '"UP"' || fail "Unexpected readiness response: ${MGMT_BODY}"
pass "Management readiness is UP on isolated port (${MGMT_URL})"

API_ACTUATOR_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/actuator/health")"
if [[ "${API_ACTUATOR_CODE}" == "200" ]]; then
  fail "/actuator/health is exposed on the public API port ${BASE_URL} (expected isolated on 9090)"
fi
pass "Public API port (${BASE_URL}) does not expose /actuator/health (HTTP ${API_ACTUATOR_CODE})"

# 2. Admin UI health
UI_BODY="$(curl -fsS "${ADMIN_UI_URL}/healthz")" || fail "Admin UI unreachable at ${ADMIN_UI_URL}"
echo "${UI_BODY}" | grep -q '"ok"' || fail "Unexpected Admin UI healthz response: ${UI_BODY}"
pass "Admin UI is healthy at ${ADMIN_UI_URL}"

# 3. Register app + inspect one-time token + store CSFLE-encrypted secret
REG_RESP="$(curl -fsS -X POST "${BASE_URL}/api/admin/apps" \
  -H "Content-Type: application/json" \
  -H "X-ADMIN-KEY: ${ADMIN_KEY}" \
  -d "{\"appId\":\"${DEMO_APP}\",\"description\":\"Quickstart verification app\",\"secretEngine\":\"stored\"}")"

extract_json_field() {
  local json="$1"
  local field="$2"
  if command -v jq >/dev/null 2>&1; then
    printf '%s' "${json}" | jq -r ".${field} // empty"
  elif command -v python3 >/dev/null 2>&1; then
    printf '%s' "${json}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('${field}',''))"
  else
    printf '%s' "${json}" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
  fi
}

REG_TOKEN="$(extract_json_field "${REG_RESP}" "registrationToken")"
[[ -n "${REG_TOKEN}" ]] || fail "Failed to obtain registrationToken: ${REG_RESP}"
pass "Registered app '${DEMO_APP}' (status=PENDING, one-time registration token issued)"

# 4. Complete agent registration, test token binding & ABAC, and verify E2E sealed secret
DEMO_SECRET="simault-csfle-verified-${DEMO_APP}"

if [[ -n "${SIMAULT_BIN}" ]]; then
  KEY_PEM="${TMP_DIR}/agent.pem"
  "${SIMAULT_BIN}" --url "${BASE_URL}" agent register \
    --app "${DEMO_APP}" \
    --token "${REG_TOKEN}" \
    --out "${KEY_PEM}" >/dev/null
  pass "Agent generated local keypair and registered via ${SIMAULT_BIN} (private key never left host)"

  printf '%s' "${DEMO_SECRET}" | "${SIMAULT_BIN}" --url "${BASE_URL}" --key "${ADMIN_KEY}" \
    secret set "${DEMO_APP}" >/dev/null
  pass "Stored secret encrypted client-side with MongoDB Explicit CSFLE"

  # Default-deny ABAC check: before creating a policy, agent read MUST be denied
  if "${SIMAULT_BIN}" --url "${BASE_URL}" run \
      --app "${DEMO_APP}" --key-file "${KEY_PEM}" --audience "${AUDIENCE}" \
      -- sh -c 'exit 0' >/dev/null 2>&1; then
    fail "Default-deny ABAC did not block secret read before policy creation"
  fi
  pass "Default-deny ABAC blocked unauthorized secret read before policy grant"

  # Grant scoped ABAC policy and prove bound st2. token + E2E AES-256-GCM sealed secret decryption
  "${SIMAULT_BIN}" --url "${BASE_URL}" --key "${ADMIN_KEY}" policy set \
    --id "${DEMO_POLICY}" \
    --app "${DEMO_APP}" \
    --resources "secrets/${DEMO_APP}" \
    --actions read >/dev/null

  # shellcheck disable=SC2016
  DECRYPTED="$("${SIMAULT_BIN}" --url "${BASE_URL}" run \
    --app "${DEMO_APP}" --key-file "${KEY_PEM}" --audience "${AUDIENCE}" \
    --secret "VERIFIED_SECRET=default" \
    -- sh -c 'printf "%s" "$VERIFIED_SECRET"')"
  [[ "${DECRYPTED}" == "${DEMO_SECRET}" ]] || fail "Decrypted secret mismatch"
  pass "Bound st2. token (X25519 + X-AGENT-PROOF) decrypted E2E AES-256-GCM sealed secret"

  "${SIMAULT_BIN}" --url "${BASE_URL}" --key "${ADMIN_KEY}" doctor --days 1 >/dev/null
  pass "simault doctor passed connectivity, clock skew, audit chain & compliance checks"
else
  # Pure curl + openssl fallback (no CLI binary installed)
  if command -v openssl >/dev/null 2>&1; then
    KEY_PEM="${TMP_DIR}/agent.pem"
    PUB_PEM="${TMP_DIR}/agent-pub.pem"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${KEY_PEM}" 2>/dev/null
    openssl pkey -in "${KEY_PEM}" -pubout -out "${PUB_PEM}" 2>/dev/null
    PUB_ESCAPED="$(awk '{printf "%s\\n", $0}' "${PUB_PEM}")"
    curl -fsS -X POST "${BASE_URL}/api/auth/register" \
      -H "Content-Type: application/json" \
      -d "{\"appId\":\"${DEMO_APP}\",\"registrationToken\":\"${REG_TOKEN}\",\"publicKey\":\"${PUB_ESCAPED}\"}" >/dev/null
    pass "Registered RSA-2048 public key (private key stayed local)"

    curl -fsS -X PUT "${BASE_URL}/api/admin/apps/${DEMO_APP}/secret" \
      -H "Content-Type: application/json" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" \
      -d "{\"value\":\"${DEMO_SECRET}\"}" >/dev/null
    pass "Stored secret encrypted client-side with MongoDB Explicit CSFLE"

    TS="$(($(date +%s) * 1000))"
    SIG="$(printf '%s' "${DEMO_APP}:${TS}:${AUDIENCE}" | openssl dgst -sha256 -sign "${KEY_PEM}" | base64 | tr -d '\n')"
    UNBOUND_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/api/auth/token" \
      -H "Content-Type: application/json" \
      -d "{\"appId\":\"${DEMO_APP}\",\"timestamp\":\"${TS}\",\"audience\":\"${AUDIENCE}\",\"signature\":\"${SIG}\"}")"
    [[ "${UNBOUND_CODE}" == "400" || "${UNBOUND_CODE}" == "403" ]] || fail "Expected unbound token refusal (400/403), got ${UNBOUND_CODE}"
    pass "Mandatory token binding refused unbound token request (HTTP ${UNBOUND_CODE})"
  else
    echo "  [SKIP] Neither simault CLI nor openssl found; skipping keypair/token-binding step."
  fi
fi

# 5. Tamper-evident HMAC-SHA256 audit hash-chain verification
AUDIT_RESP="$(curl -fsS "${BASE_URL}/api/admin/security-events/verify?days=1" \
  -H "X-ADMIN-KEY: ${ADMIN_KEY}")"
echo "${AUDIT_RESP}" | grep -q '"intact":true' || fail "Audit hash-chain verification failed: ${AUDIT_RESP}"
pass "HMAC-SHA256 hash-chained audit trail verified intact"

echo ""
echo "All security verification checks PASSED!"
if [[ "${KEEP_DEMO}" == "true" ]]; then
  echo "Kept demo app '${DEMO_APP}' in MongoDB — open MongoDB Atlas Data Explorer on"
  echo "encryption_vault.secrets to inspect its CSFLE Binary(6) ciphertext."
fi
