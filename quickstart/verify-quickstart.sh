#!/usr/bin/env bash
# Simault 60-Second End-to-End Security & Database-per-Tenant Verification
#
# Proves against a running quickstart stack:
#   1. Management port isolation (9090 UP, 8080 refuses /actuator/health)
#   2. Admin UI health (/healthz)
#   3. CSFLE-encrypted app registration + secret storage
#   4. Mandatory token binding (always on) + default-deny ABAC
#   5. (When `simault` CLI is available) Full Ed25519 + X25519 bound st2. token,
#      E2E AES-256-GCM sealed secret decryption via `simault run`, and `simault doctor`
#   6. Database-per-tenant isolation: creates a named tenant, stores a CSFLE secret inside
#      its dedicated MongoDB database (<prefix>_t_<tenantId>) with clean unprefixed collections,
#      verifies cross-tenant admin rejection, and (in local MongoDB mode) directly
#      verifies MongoDB edition/version, dedicated tenant database, Binary(6) ciphertext,
#      and absence of legacy t_<tenantId>__* collections in the primary database
#   7. HMAC-SHA256 hash-chained audit trail verification (intact=true)
#
# Usage:
#   ./verify-quickstart.sh [--config <file>] [--keep-demo-app]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"
CONFIG_FILE="${SIMAULT_CONFIG_FILE:-}"
EXPLICIT_CONFIG="false"
if [[ -n "${CONFIG_FILE}" ]]; then
  EXPLICIT_CONFIG="true"
fi
KEEP_DEMO="false"

usage() {
  echo "Usage: ./verify-quickstart.sh [--config <file>] [--keep-demo-app]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep-demo-app)
      KEEP_DEMO="true"
      shift
      ;;
    --config)
      [[ $# -ge 2 ]] || { echo "error: --config requires a value" >&2; exit 2; }
      CONFIG_FILE="$2"
      EXPLICIT_CONFIG="true"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "${EXPLICIT_CONFIG}" == "true" && ! -f "${CONFIG_FILE}" ]]; then
  echo "error: config file not found: ${CONFIG_FILE}" >&2
  exit 2
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "error: ${ENV_FILE} not found. Start Simault first with ./quickstart.sh" >&2
  exit 1
fi

# Safely load KEY=VALUE settings from simault.conf without executing shell code.
# Explicit environment variables take precedence over values in the config file.
load_config_file() {
  local file="$1"
  local line key val
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*# || "${line}" =~ ^[[:space:]]*$ ]] && continue
    if [[ "${line}" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)[[:space:]]*$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"
      if [[ "${val}" == \"*\" && "${val}" == *\" && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      elif [[ "${val}" == \'*\' && "${val}" == *\' && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      fi
      if [[ -z "${!key+x}" ]]; then
        printf -v "${key}" '%s' "${val}"
      fi
    fi
  done < "${file}"
}

read_env_key() {
  local file="$1"
  local target="$2"
  local line key val
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*# || "${line}" =~ ^[[:space:]]*$ ]] && continue
    [[ "${line}" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    if [[ "${key}" == "${target}" ]]; then
      if [[ "${val}" == \"*\" && "${val}" == *\" && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      elif [[ "${val}" == \'*\' && "${val}" == *\' && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      fi
      printf '%s' "${val}"
      return 0
    fi
  done < "${file}"
  return 0
}

probe_host_for() {
  local host="$1"
  if [[ "${host}" == \[*\] ]]; then
    host="${host:1:${#host}-2}"
  fi
  if [[ -z "${host}" || "${host}" == "0.0.0.0" ]]; then
    printf '127.0.0.1'
  elif [[ "${host}" == "::" || "${host}" == "::1" ]]; then
    printf '[::1]'
  elif [[ "${host}" == *:* ]]; then
    printf '[%s]' "${host}"
  else
    printf '%s' "${host}"
  fi
}

if [[ "${EXPLICIT_CONFIG}" == "true" ]]; then
  load_config_file "${CONFIG_FILE}"
fi

# Load local quickstart env without exporting secrets into subshells unnecessarily
ADMIN_KEY="$(read_env_key "${ENV_FILE}" "VAULT_ADMIN_API_KEY")"
AUDIENCE="$(read_env_key "${ENV_FILE}" "VAULT_AUTH_AUDIENCE")"
LOCAL_MONGO="$(read_env_key "${ENV_FILE}" "SIMAULT_LOCAL_MONGO")"
PRIMARY_DB="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_DATABASE")"
ENV_BIND_HOST="$(read_env_key "${ENV_FILE}" "SIMAULT_BIND_HOST")"
ENV_PORT="$(read_env_key "${ENV_FILE}" "SIMAULT_PORT")"
ENV_MGMT_PORT="$(read_env_key "${ENV_FILE}" "SIMAULT_MANAGEMENT_PORT")"
ENV_UI_PORT="$(read_env_key "${ENV_FILE}" "SIMAULT_ADMIN_UI_PORT")"
ENV_MONGO_PORT="$(read_env_key "${ENV_FILE}" "SIMAULT_MONGO_PORT")"

SIMAULT_BIND_HOST="${SIMAULT_BIND_HOST:-${ENV_BIND_HOST:-127.0.0.1}}"
SIMAULT_PORT="${SIMAULT_PORT:-${ENV_PORT:-8080}}"
SIMAULT_MANAGEMENT_PORT="${SIMAULT_MANAGEMENT_PORT:-${ENV_MGMT_PORT:-9090}}"
SIMAULT_ADMIN_UI_PORT="${SIMAULT_ADMIN_UI_PORT:-${ENV_UI_PORT:-3000}}"
SIMAULT_MONGO_PORT="${SIMAULT_MONGO_PORT:-${ENV_MONGO_PORT:-27017}}"

PROBE_HOST="$(probe_host_for "${SIMAULT_BIND_HOST}")"
BASE_URL="${SIMAULT_URL:-http://${PROBE_HOST}:${SIMAULT_PORT}}"
MGMT_URL="${SIMAULT_MGMT_URL:-http://127.0.0.1:${SIMAULT_MANAGEMENT_PORT}}"
ADMIN_UI_URL="${SIMAULT_ADMIN_UI_URL:-http://${PROBE_HOST}:${SIMAULT_ADMIN_UI_PORT}}"

[[ -n "${ADMIN_KEY}" ]] || { echo "error: VAULT_ADMIN_API_KEY missing in ${ENV_FILE}" >&2; exit 1; }
AUDIENCE="${AUDIENCE:-http://localhost:${SIMAULT_PORT}}"
DB_PREFIX="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_DATABASE_PREFIX")"
DB_PREFIX="${DB_PREFIX:-simault}"
PRIMARY_DB="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_SYSTEM_DATABASE")"
[[ -n "${PRIMARY_DB}" ]] || PRIMARY_DB="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_DATABASE")"
PRIMARY_DB="${PRIMARY_DB:-${DB_PREFIX}_system}"
DEFAULT_DB="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_DEFAULT_TENANT_DATABASE")"
[[ -n "${DEFAULT_DB}" ]] || DEFAULT_DB="$(read_env_key "${ENV_FILE}" "VAULT_TENANTS_DEFAULT_DATABASE")"
DEFAULT_DB="${DEFAULT_DB:-${DB_PREFIX}_t_default}"

SIMAULT_BIN=""
if [[ -x "${SCRIPT_DIR}/bin/simault" ]]; then
  SIMAULT_BIN="${SCRIPT_DIR}/bin/simault"
elif command -v simault >/dev/null 2>&1; then
  SIMAULT_BIN="$(command -v simault)"
fi

pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1" >&2; exit 1; }

TS_SUFFIX="$(date +%s)"
DEMO_APP="quickstart-demo-${TS_SUFFIX}"
DEMO_POLICY="quickstart-pol-${DEMO_APP}"
DEMO_TENANT="qs${TS_SUFFIX}"
DEMO_TENANT_APP="billing"
TMP_DIR="$(mktemp -d)"

# Container engine: SIMAULT_CONTAINER_ENGINE=docker|podman, or the first of them that is running.
container_engine() {
  case "${SIMAULT_CONTAINER_ENGINE:-}" in
    docker|podman) echo "${SIMAULT_CONTAINER_ENGINE}"; return ;;
    "") ;;
    *) echo "error: SIMAULT_CONTAINER_ENGINE must be docker or podman" >&2; exit 2 ;;
  esac
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    echo docker
  elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
    echo podman
  fi
}

compose_cmd() {
  local engine
  local files=(-f "${SCRIPT_DIR}/docker-compose.yml")
  # With the local MongoDB, Simault reaches it on loopback (docker-compose.local-mongo.yml says why)
  if [[ "$(read_env_key "${ENV_FILE}" "SIMAULT_LOCAL_MONGO")" == "true" ]]; then
    files+=(-f "${SCRIPT_DIR}/docker-compose.local-mongo.yml")
  fi
  engine="$(container_engine)"
  if [[ "${engine}" == "podman" ]]; then
    podman compose "${files[@]}" --env-file "${ENV_FILE}" "$@"
  elif [[ "${engine}" == "docker" ]] && docker compose version >/dev/null 2>&1; then
    docker compose "${files[@]}" --env-file "${ENV_FILE}" "$@"
  elif [[ "${engine}" == "docker" ]] && command -v docker-compose >/dev/null 2>&1; then
    docker-compose "${files[@]}" --env-file "${ENV_FILE}" "$@"
  else
    echo "error: a running Docker or Podman with Compose is required (or use --portable with Java 25)." >&2
    exit 1
  fi
}

cleanup() {
  rm -rf "${TMP_DIR}"
  if [[ "${KEEP_DEMO}" != "true" ]]; then
    curl -fsS -X DELETE "${BASE_URL}/api/admin/policies/${DEMO_POLICY}" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" >/dev/null 2>&1 || true
    curl -fsS -X DELETE "${BASE_URL}/api/admin/apps/${DEMO_APP}" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" >/dev/null 2>&1 || true
    curl -fsS -X DELETE "${BASE_URL}/api/tenants/${DEMO_TENANT}" \
      -H "X-ADMIN-KEY: ${ADMIN_KEY}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "Running Simault security & database-per-tenant verification against ${BASE_URL}..."

# 1. Management port isolation
MGMT_BODY="$(curl -fsS "${MGMT_URL}/actuator/health/readiness")" || fail "Management readiness endpoint unreachable at ${MGMT_URL}"
echo "${MGMT_BODY}" | grep -q '"UP"' || fail "Unexpected readiness response: ${MGMT_BODY}"
pass "Management readiness is UP on isolated port (${MGMT_URL})"

API_ACTUATOR_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/actuator/health")"
if [[ "${API_ACTUATOR_CODE}" == "200" ]]; then
  fail "/actuator/health is exposed on the public API port ${BASE_URL} (expected isolated on ${SIMAULT_MANAGEMENT_PORT})"
fi
pass "Public API port (${BASE_URL}) does not expose /actuator/health (HTTP ${API_ACTUATOR_CODE})"

# 2. Admin UI health
UI_BODY="$(curl -fsS "${ADMIN_UI_URL}/healthz")" || fail "Admin UI unreachable at ${ADMIN_UI_URL}"
echo "${UI_BODY}" | grep -q '"ok"' || fail "Unexpected Admin UI healthz response: ${UI_BODY}"
pass "Admin UI is healthy at ${ADMIN_UI_URL}"

extract_json_field() {
  local json="$1"
  local field="$2"
  if command -v jq >/dev/null 2>&1; then
    printf '%s' "${json}" | jq -r ".${field} // empty"
  elif command -v python3 >/dev/null 2>&1; then
    printf '%s' "${json}" | python3 -c 'import json,sys; val = json.load(sys.stdin).get(sys.argv[1]); print("" if val is None else val)' "${field}"
  else
    printf '%s' "${json}" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
  fi
}

# 3. Register app + inspect one-time token + store CSFLE-encrypted secret (default tenant)
REG_RESP="$(curl -fsS -X POST "${BASE_URL}/api/admin/apps" \
  -H "Content-Type: application/json" \
  -H "X-ADMIN-KEY: ${ADMIN_KEY}" \
  -d "{\"appId\":\"${DEMO_APP}\",\"description\":\"Quickstart verification app\",\"secretEngine\":\"stored\"}")"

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
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "${KEY_PEM}" 2>/dev/null
    openssl pkey -in "${KEY_PEM}" -pubout -out "${PUB_PEM}" 2>/dev/null
    PUB_ESCAPED="$(awk '{printf "%s\\n", $0}' "${PUB_PEM}")"
    curl -fsS -X POST "${BASE_URL}/api/auth/register" \
      -H "Content-Type: application/json" \
      -d "{\"appId\":\"${DEMO_APP}\",\"registrationToken\":\"${REG_TOKEN}\",\"publicKey\":\"${PUB_ESCAPED}\"}" >/dev/null
    pass "Registered RSA-3072 public key (private key stayed local)"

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

# 5. Database-per-tenant isolation verification
TENANT_RESP="$(curl -fsS -X POST "${BASE_URL}/api/tenants" \
  -H "Content-Type: application/json" \
  -H "X-ADMIN-KEY: ${ADMIN_KEY}" \
  -d "{\"tenantId\":\"${DEMO_TENANT}\",\"name\":\"Quickstart Tenant\"}")"
TENANT_ADMIN_KEY="$(extract_json_field "${TENANT_RESP}" "adminKey")"
[[ -n "${TENANT_ADMIN_KEY}" ]] || fail "Failed to create demo tenant '${DEMO_TENANT}': ${TENANT_RESP}"
TENANT_DB="${DB_PREFIX}_t_${DEMO_TENANT//-/_}"
pass "Created named tenant '${DEMO_TENANT}' (dedicated MongoDB database: '${TENANT_DB}')"

TENANT_APP_RESP="$(curl -fsS -X POST "${BASE_URL}/api/t/${DEMO_TENANT}/admin/apps" \
  -H "Content-Type: application/json" \
  -H "X-ADMIN-KEY: ${TENANT_ADMIN_KEY}" \
  -d "{\"appId\":\"${DEMO_TENANT_APP}\",\"description\":\"Tenant isolation verification app\",\"secretEngine\":\"stored\"}")"
TENANT_REG_TOKEN="$(extract_json_field "${TENANT_APP_RESP}" "registrationToken")"
[[ -n "${TENANT_REG_TOKEN}" ]] || fail "Failed to register app inside tenant '${DEMO_TENANT}': ${TENANT_APP_RESP}"

TENANT_APP_ACTIVATED="false"
if [[ -n "${SIMAULT_BIN}" ]]; then
  "${SIMAULT_BIN}" --url "${BASE_URL}" --tenant "${DEMO_TENANT}" agent register \
    --app "${DEMO_TENANT_APP}" \
    --token "${TENANT_REG_TOKEN}" \
    --out "${TMP_DIR}/tenant-agent.pem" >/dev/null
  TENANT_APP_ACTIVATED="true"
elif command -v openssl >/dev/null 2>&1; then
  T_KEY_PEM="${TMP_DIR}/tenant-agent.pem"
  T_PUB_PEM="${TMP_DIR}/tenant-agent-pub.pem"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "${T_KEY_PEM}" 2>/dev/null
  openssl pkey -in "${T_KEY_PEM}" -pubout -out "${T_PUB_PEM}" 2>/dev/null
  T_PUB_ESCAPED="$(awk '{printf "%s\\n", $0}' "${T_PUB_PEM}")"
  curl -fsS -X POST "${BASE_URL}/api/auth/register" \
    -H "Content-Type: application/json" \
    -d "{\"tenantId\":\"${DEMO_TENANT}\",\"appId\":\"${DEMO_TENANT_APP}\",\"registrationToken\":\"${TENANT_REG_TOKEN}\",\"publicKey\":\"${T_PUB_ESCAPED}\"}" >/dev/null
  TENANT_APP_ACTIVATED="true"
fi

if [[ "${TENANT_APP_ACTIVATED}" == "true" ]]; then
  curl -fsS -X PUT "${BASE_URL}/api/t/${DEMO_TENANT}/admin/apps/${DEMO_TENANT_APP}/secret" \
    -H "Content-Type: application/json" \
    -H "X-ADMIN-KEY: ${TENANT_ADMIN_KEY}" \
    -d "{\"value\":\"tenant-csfle-secret-${DEMO_TENANT}\"}" >/dev/null
  pass "Activated agent and stored CSFLE-encrypted secret inside named tenant '${DEMO_TENANT}'"
fi

# Tenant admin key must NOT be accepted on default-tenant operator routes
CROSS_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/api/admin/apps" \
  -H "X-ADMIN-KEY: ${TENANT_ADMIN_KEY}")"
[[ "${CROSS_CODE}" == "401" || "${CROSS_CODE}" == "403" ]] || fail "Tenant admin key was not rejected on operator route (HTTP ${CROSS_CODE})"
pass "Tenant admin key isolated from operator routes (HTTP ${CROSS_CODE})"

if [[ "${LOCAL_MONGO}" == "true" && -n "$(container_engine)" ]]; then
  # Without the password MongoDB must answer nothing: the Admin UI shares its network
  if compose_cmd --profile local-mongo exec -T mongodb mongosh --quiet --port "${SIMAULT_MONGO_PORT}" \
      --eval "db.adminCommand({ listDatabases: 1 })" >/dev/null 2>&1; then
    fail "Local MongoDB answers without a password"
  fi
  pass "Local MongoDB refuses a client without the password"
  # Verify local MongoDB edition/version, dedicated per-tenant DB, unprefixed collections, and Binary(6) CSFLE
  MONGO_CHECK="$(compose_cmd --profile local-mongo exec -T mongodb mongosh --quiet --port "${SIMAULT_MONGO_PORT}" --eval "
    db.getSiblingDB('admin').auth('simault', process.env.SIMAULT_MONGO_PASSWORD);
    const info = db.adminCommand({ buildInfo: 1 });
    const edition = (Array.isArray(info.modules) && info.modules.includes('enterprise')) ? 'Enterprise' : 'Community';
    const dbs = db.adminCommand({ listDatabases: 1, nameOnly: true }).databases.map(d => d.name);
    if (!dbs.includes('${TENANT_DB}')) { print('ERR:missing-tenant-db:' + dbs.join(',')); quit(1); }
    const primaryColls = db.getSiblingDB('${PRIMARY_DB}').getCollectionNames();
    const tenantData = primaryColls.filter(c => c.startsWith('t_') || ['secrets', 'apps', 'allowed_apps'].includes(c));
    if (tenantData.length > 0) { print('ERR:tenant-data-in-system-db:' + tenantData.join(',')); quit(1); }
    if (!db.getSiblingDB('${DEFAULT_DB}').getCollectionNames().includes('secrets')) {
      print('ERR:missing-default-tenant-db:${DEFAULT_DB}'); quit(1);
    }
    const tdb = db.getSiblingDB('${TENANT_DB}');
    const tColls = tdb.getCollectionNames();
    if (!tColls.includes('secrets') || !tColls.includes('apps') || tColls.includes('audit_events') || tColls.includes('auth_events')) {
      print('ERR:unexpected-tenant-colls:' + tColls.join(',')); quit(1);
    }
    const auditDoc = db.getSiblingDB('${PRIMARY_DB}').getCollection('audit_events')
      .findOne({ tenantId: '${DEMO_TENANT}', appId: '${DEMO_TENANT_APP}' });
    if (!auditDoc) { print('ERR:missing-central-audit-event'); quit(1); }
    const appDoc = tdb.getCollection('apps').find({ appId: '${DEMO_TENANT_APP}' }).sort({ _v: -1 }).limit(1).toArray()[0];
    if (!appDoc || appDoc.status !== 'ACTIVE') { print('ERR:missing-tenant-app:' + (appDoc ? appDoc.status : 'none')); quit(1); }
    const secDoc = tdb.getCollection('secrets').find({ appId: '${DEMO_TENANT_APP}' }).sort({ _v: -1 }).limit(1).toArray()[0];
    if (!secDoc || !secDoc.secretValue || secDoc.secretValue._bsontype !== 'Binary' || secDoc.secretValue.sub_type !== 6) {
      print('ERR:secret-not-csfle-binary6'); quit(1);
    }
    print('OK:' + edition + ' ' + info.version + ':' + tColls.length);
  " 2>/dev/null || true)"
  if [[ "${MONGO_CHECK}" == OK:* ]]; then
    pass "MongoDB ${MONGO_CHECK#OK:} verified — dedicated DB '${TENANT_DB}' with unprefixed collections & Binary(6) CSFLE secret"
  else
    fail "Local MongoDB database-per-tenant check failed: ${MONGO_CHECK}"
  fi
fi

# 6. Tamper-evident HMAC-SHA256 audit hash-chain verification
AUDIT_RESP="$(curl -fsS "${BASE_URL}/api/admin/security-events/verify?days=1" \
  -H "X-ADMIN-KEY: ${ADMIN_KEY}")"
echo "${AUDIT_RESP}" | grep -q '"intact":true' || fail "Audit hash-chain verification failed: ${AUDIT_RESP}"
pass "HMAC-SHA256 hash-chained audit trail verified intact"

echo ""
echo "All security & database-per-tenant verification checks PASSED!"
if [[ "${KEEP_DEMO}" == "true" ]]; then
  echo "Kept demo app '${DEMO_APP}' (${DEFAULT_DB}.secrets) and demo tenant '${DEMO_TENANT}' (${TENANT_DB}.secrets)"
  echo "so you can inspect their BSON Binary(6) CSFLE ciphertext directly in MongoDB."
fi
