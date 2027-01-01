#!/usr/bin/env bash
# Simault Core Quickstart Launcher (Database-per-Tenant + Full Production Security)
#
# Launches Simault Core with full production security intact (VAULT_EDITION=core,
# VAULT_ENVIRONMENT=production, database-per-tenant isolation, strict 96-byte 0600 local
# master key, 32-byte admin + HMAC audit signing keys, required X25519MLKEM768/X25519/ECDH-P256
# token binding, default-deny ABAC, isolated port 9090).
#
# Modes:
#   ./quickstart.sh                                     Local launch: spins up MongoDB Community 9.0 RS (non-FIPS 140-3)
#   ./quickstart.sh --local-mongo                       Explicit local MongoDB Community 9.0 RS (non-FIPS 140-3)
#   ./quickstart.sh --mongodb-uri "mongodb://..."       Containers + your own self-managed replica set
#   ./quickstart.sh --portable --mongodb-uri "..."      No containers: portable bundle (Java 25 + Go bins)
#
# Docker or Podman: the first one running, or SIMAULT_CONTAINER_ENGINE=docker|podman.
# Simault Core targets MongoDB Community or any self-managed MongoDB replica set.
#   ./quickstart.sh --config /path/to/simault.conf      Use custom port config file (default: ./simault.conf)
#   ./quickstart.sh --down                              Stop running quickstart stack
#   ./quickstart.sh --reset                             Stop stack and remove generated local state

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="${SCRIPT_DIR}/.secrets"
ENV_FILE="${SCRIPT_DIR}/.env"
CONFIG_FILE="${SIMAULT_CONFIG_FILE:-${SCRIPT_DIR}/simault.conf}"
EXPLICIT_CONFIG="false"
PID_DIR="${SECRETS_DIR}/pids"

MODE="docker"
LOCAL_MONGO="false"
EXPLICIT_LOCAL_MONGO="false"
MONGODB_URI=""
MONGODB_CA=""
ACTION="up"
SIMAULT_VERSION="${SIMAULT_VERSION:-1.1.0}"

usage() {
  cat <<'EOF'
Simault Quickstart (Database-per-Tenant + Full Production Security)

Usage:
  ./quickstart.sh                                      Local launch with a MongoDB Community 9.0 RS container (non-FIPS 140-3)
  ./quickstart.sh --local-mongo                        Explicitly launch with a MongoDB Community 9.0 RS (non-FIPS 140-3)
  ./quickstart.sh --mongodb-uri "<mongodb://...>"      Start with your own self-managed replica set
                                                       (DB user must have readWriteAnyDatabase for per-tenant DBs;
                                                       not on this machine: the URI needs tls=true)
  ./quickstart.sh --portable --mongodb-uri "<uri>"     Start without containers, using the local simault.jar + Go binaries
  ./quickstart.sh --down                               Stop the running quickstart services
  ./quickstart.sh --reset                              Stop services and wipe ./.secrets, ./.env, and local DB volume

Options:
  --config <file>             Port/server config file (default: ./simault.conf, or env SIMAULT_CONFIG_FILE)
  --mongodb-ca <file>         With --mongodb-uri: the CA certificate (PEM) of a MongoDB whose certificate comes from
                              a private CA. Kept in ./.secrets for later starts
  --version <ver>             Release tag to run (default: 1.1.0, or env SIMAULT_VERSION)
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mongodb-uri)
      [[ $# -ge 2 ]] || { echo "error: --mongodb-uri requires a value" >&2; exit 2; }
      MONGODB_URI="$2"
      shift 2
      ;;
    --mongodb-ca)
      [[ $# -ge 2 ]] || { echo "error: --mongodb-ca requires a file" >&2; exit 2; }
      MONGODB_CA="$2"
      shift 2
      ;;
    --local-mongo)
      LOCAL_MONGO="true"
      EXPLICIT_LOCAL_MONGO="true"
      shift
      ;;
    --portable)
      MODE="portable"
      shift
      ;;
    --config)
      [[ $# -ge 2 ]] || { echo "error: --config requires a value" >&2; exit 2; }
      CONFIG_FILE="$2"
      EXPLICIT_CONFIG="true"
      shift 2
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      SIMAULT_VERSION="$2"
      shift 2
      ;;
    --down)
      ACTION="down"
      shift
      ;;
    --reset)
      ACTION="reset"
      shift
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
      # Strip optional matching single or double quotes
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

# Safely read a single KEY's value from an env/config file without shell evaluation.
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

read_env_key_if_present() {
  [[ ! -f "${ENV_FILE}" ]] || read_env_key "${ENV_FILE}" "$1"
}

# Safely load and export KEY=VALUE pairs from .env without shell evaluation
# (prevents & backgrounding or $(...) / backtick execution in URIs or secrets).
load_env_file() {
  local file="$1"
  local line key val
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*# || "${line}" =~ ^[[:space:]]*$ ]] && continue
    [[ "${line}" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    if [[ ! "${key}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      continue
    fi
    if [[ "${val}" == \"*\" && "${val}" == *\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "${val}" == \'*\' && "${val}" == *\' && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi
    export "${key}=${val}"
  done < "${file}"
}

validate_no_newlines() {
  local name="$1"
  local val="$2"
  if [[ "${val}" == *$'\n'* || "${val}" == *$'\r'* ]]; then
    echo "error: ${name} must not contain newline characters" >&2
    exit 2
  fi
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

if [[ "${EXPLICIT_CONFIG}" == "true" && ! -f "${CONFIG_FILE}" ]]; then
  echo "error: config file not found: ${CONFIG_FILE}" >&2
  exit 2
fi
if [[ -f "${CONFIG_FILE}" ]]; then
  load_config_file "${CONFIG_FILE}"
fi

SIMAULT_BIND_HOST="${SIMAULT_BIND_HOST:-127.0.0.1}"
PROBE_HOST="$(probe_host_for "${SIMAULT_BIND_HOST}")"
SIMAULT_PORT="${SIMAULT_PORT:-8080}"
SIMAULT_MANAGEMENT_PORT="${SIMAULT_MANAGEMENT_PORT:-9090}"
SIMAULT_ADMIN_UI_PORT="${SIMAULT_ADMIN_UI_PORT:-3000}"
SIMAULT_MONGO_PORT="${SIMAULT_MONGO_PORT:-27017}"

validate_port() {
  local name="$1"
  local val="$2"
  if [[ ! "${val}" =~ ^[0-9]+$ ]] || (( val < 1 || val > 65535 )); then
    echo "error: ${name} must be an integer port between 1 and 65535 (got '${val}')" >&2
    exit 2
  fi
}

validate_port "SIMAULT_PORT" "${SIMAULT_PORT}"
validate_port "SIMAULT_MANAGEMENT_PORT" "${SIMAULT_MANAGEMENT_PORT}"
validate_port "SIMAULT_ADMIN_UI_PORT" "${SIMAULT_ADMIN_UI_PORT}"
validate_port "SIMAULT_MONGO_PORT" "${SIMAULT_MONGO_PORT}"

if [[ "${SIMAULT_PORT}" == "${SIMAULT_MANAGEMENT_PORT}" || "${SIMAULT_PORT}" == "${SIMAULT_ADMIN_UI_PORT}" || "${SIMAULT_MANAGEMENT_PORT}" == "${SIMAULT_ADMIN_UI_PORT}" ]]; then
  echo "error: SIMAULT_PORT (${SIMAULT_PORT}), SIMAULT_MANAGEMENT_PORT (${SIMAULT_MANAGEMENT_PORT}), and SIMAULT_ADMIN_UI_PORT (${SIMAULT_ADMIN_UI_PORT}) must be distinct." >&2
  exit 2
fi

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

stop_portable() {
  if [[ -d "${PID_DIR}" ]]; then
    local pidfile pid deadline alive
    local -a pids=()
    local -a pidfiles=()
    for pidfile in "${PID_DIR}"/*.pid; do
      [[ -f "${pidfile}" ]] || continue
      pid="$(tr -d '[:space:]' < "${pidfile}")"
      pidfiles+=("${pidfile}")
      if [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" 2>/dev/null; then
        kill "${pid}" 2>/dev/null || true
        pids+=("${pid}")
      fi
    done
    if [[ ${#pids[@]} -gt 0 ]]; then
      deadline=$((SECONDS + 15))
      while (( SECONDS < deadline )); do
        alive="false"
        for pid in "${pids[@]}"; do
          if kill -0 "${pid}" 2>/dev/null; then
            alive="true"
            break
          fi
        done
        [[ "${alive}" == "false" ]] && break
        sleep 0.2
      done
      for pid in "${pids[@]}"; do
        if kill -0 "${pid}" 2>/dev/null; then
          kill -9 "${pid}" 2>/dev/null || true
        fi
      done
      for _ in 1 2 3 4 5; do
        alive="false"
        for pid in "${pids[@]}"; do
          if kill -0 "${pid}" 2>/dev/null; then
            alive="true"
            break
          fi
        done
        [[ "${alive}" == "false" ]] && break
        sleep 0.2
      done
    fi
    # ${a[@]+...}: an empty array is "unbound" to bash 3.2 (macOS) under set -u
    for pidfile in ${pidfiles[@]+"${pidfiles[@]}"}; do
      rm -f "${pidfile}"
    done
  fi
}

if [[ "${ACTION}" == "down" ]]; then
  stop_portable
  if [[ -f "${ENV_FILE}" && -n "$(container_engine)" ]]; then
    compose_cmd --profile local-mongo down || true
  fi
  echo "Simault quickstart stopped."
  exit 0
fi

if [[ "${ACTION}" == "reset" ]]; then
  stop_portable
  if [[ -f "${ENV_FILE}" && -n "$(container_engine)" ]]; then
    compose_cmd --profile local-mongo down -v || true
  fi
  rm -rf "${SECRETS_DIR}" "${ENV_FILE}"
  echo "Simault quickstart stopped and local state removed."
  exit 0
fi

rand_hex32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

# The local MongoDB's sign-in, kept across restarts: its data volume knows only the first password
MONGO_PASSWORD="$(read_env_key_if_present SIMAULT_MONGO_PASSWORD)"
MONGO_REPLICA_KEY="$(read_env_key_if_present SIMAULT_MONGO_REPLICA_KEY)"
MONGO_PASSWORD="${MONGO_PASSWORD:-$(rand_hex32)}"
MONGO_REPLICA_KEY="${MONGO_REPLICA_KEY:-$(rand_hex32)}"

local_mongo_uri() {
  printf 'mongodb://simault:%s@127.0.0.1:%s/?replicaSet=rs0&authSource=admin' "${MONGO_PASSWORD}" "${SIMAULT_MONGO_PORT}"
}

# Validate MongoDB selection
if [[ -n "${MONGODB_CA}" && -z "${MONGODB_URI}" ]]; then
  echo "error: --mongodb-ca goes with --mongodb-uri" >&2
  exit 2
fi
if [[ -n "${MONGODB_CA}" ]] && ! grep -q -e '-----BEGIN CERTIFICATE-----' "${MONGODB_CA}" 2>/dev/null; then
  echo "error: --mongodb-ca ${MONGODB_CA}: no such file, or it holds no PEM certificate" >&2
  exit 2
fi
KEEP_MONGODB_CA="false"
[[ -n "${MONGODB_URI}" ]] || KEEP_MONGODB_CA="true"
if [[ "${EXPLICIT_LOCAL_MONGO}" == "true" && "${MODE}" == "portable" ]]; then
  echo "error: --local-mongo runs MongoDB in a container. For --portable, pass --mongodb-uri \"mongodb://...\" (your own self-managed replica set)." >&2
  exit 2
fi

if [[ "${EXPLICIT_LOCAL_MONGO}" == "true" ]]; then
  LOCAL_MONGO="true"
  MONGODB_URI="$(local_mongo_uri)"
elif [[ -z "${MONGODB_URI}" ]]; then
  if [[ -f "${ENV_FILE}" ]]; then
    # Reuse previously configured URI from .env
    MONGODB_URI="$(read_env_key "${ENV_FILE}" "VAULT_MONGODB_URI")"
    PREV_LOCAL="$(read_env_key "${ENV_FILE}" "SIMAULT_LOCAL_MONGO")"
    if [[ "${PREV_LOCAL}" == "true" || "${MONGODB_URI}" == mongodb://mongodb:* ]]; then
      LOCAL_MONGO="true"
      # Always align local MongoDB URI with the active SIMAULT_MONGO_PORT from simault.conf
      MONGODB_URI="$(local_mongo_uri)"
    fi
  fi
  if [[ -z "${MONGODB_URI}" ]]; then
    if [[ "${MODE}" == "portable" ]]; then
      echo "error: --portable requires --mongodb-uri \"mongodb://...\" (or run ./quickstart.sh with Docker or Podman for local MongoDB Community)." >&2
      exit 2
    fi
    # Default local launch: spin up local MongoDB Community 9.0 replica set container (non-FIPS 140-3)
    LOCAL_MONGO="true"
    MONGODB_URI="$(local_mongo_uri)"
    echo "No --mongodb-uri provided: launching local MongoDB Community 9.0 replica set container on port ${SIMAULT_MONGO_PORT} (non-FIPS 140-3)."
  fi
fi

if [[ "${LOCAL_MONGO}" == "true" ]]; then
  if [[ "${SIMAULT_MONGO_PORT}" == "${SIMAULT_PORT}" || "${SIMAULT_MONGO_PORT}" == "${SIMAULT_MANAGEMENT_PORT}" || "${SIMAULT_MONGO_PORT}" == "${SIMAULT_ADMIN_UI_PORT}" ]]; then
    echo "error: SIMAULT_MONGO_PORT (${SIMAULT_MONGO_PORT}) must differ from SIMAULT_PORT, SIMAULT_MANAGEMENT_PORT, and SIMAULT_ADMIN_UI_PORT." >&2
    exit 2
  fi
fi

# Validate the URI scheme. mongodb+srv:// stays accepted for self-managed clusters published in DNS.
if [[ "${MONGODB_URI}" != mongodb://* && "${MONGODB_URI}" != mongodb+srv://* ]]; then
  echo "error: --mongodb-uri must start with mongodb:// or mongodb+srv://" >&2
  exit 2
fi
if [[ "${MONGODB_URI}" == *.mongodb.net* ]]; then
  echo "warning: this looks like a MongoDB Atlas URI. Simault Core targets MongoDB Community or" >&2
  echo "         a self-managed MongoDB replica set and refuses MongoDB Atlas in production mode." >&2
fi

# Simault runs in production mode, which refuses an unencrypted connection to a MongoDB on another machine. Say so here,
# and not in the log of a container that stopped. Sets URI_LOOPBACK to true if every host is this machine, and URI_TLS.
inspect_mongodb_uri() {
  local rest="${MONGODB_URI#*://}" hosts host query=""
  [[ "${rest}" == *\?* ]] && query="$(printf '%s' "${rest#*\?}" | tr '[:upper:]' '[:lower:]')"
  hosts="${rest%%[/?]*}"
  hosts="${hosts##*@}"
  URI_TLS="false"
  if [[ "${MONGODB_URI}" == mongodb+srv://* || "&${query}&" == *"&tls=true&"* || "&${query}&" == *"&ssl=true&"* ]]; then
    URI_TLS="true"
  fi
  URI_LOOPBACK="true"
  while IFS= read -r host; do
    case "${host}" in
      localhost|localhost:*|127.*|"[::1]"|"[::1]:"*) ;;
      *) URI_LOOPBACK="false" ;;
    esac
  done < <(printf '%s\n' "${hosts}" | tr ',' '\n')
}
if [[ "${LOCAL_MONGO}" != "true" ]]; then
  inspect_mongodb_uri
  if [[ "${URI_LOOPBACK}" == "true" && "${MODE}" == "docker" && "${MONGODB_URI}" != mongodb+srv://* ]]; then
    echo "error: inside Simault's container, localhost is the container itself. Give --mongodb-uri an address it can reach," >&2
    echo "       such as host.docker.internal (Docker Desktop) or host.containers.internal (Podman), with tls=true;" >&2
    echo "       use --portable; or leave --mongodb-uri out to have MongoDB started for you." >&2
    exit 2
  fi
  if [[ "${URI_LOOPBACK}" != "true" && "${URI_TLS}" != "true" ]]; then
    echo "error: a MongoDB on another machine needs TLS. Turn it on there, and add tls=true to --mongodb-uri" >&2
    echo "       (for example ...:27017/?tls=true&replicaSet=rs0). If its certificate comes from a private CA," >&2
    echo "       also give that CA's certificate: --mongodb-ca ca.crt" >&2
    exit 2
  fi
fi

# Prepare secrets directory with strict permissions (never committed)
umask 077
mkdir -p "${SECRETS_DIR}" "${PID_DIR}"
chmod 700 "${SECRETS_DIR}"

MASTER_KEY_FILE="${SECRETS_DIR}/master-key.txt"
if [[ ! -f "${MASTER_KEY_FILE}" ]]; then
  echo "Generating fresh 96-byte local master key (${MASTER_KEY_FILE})..."
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -out "${MASTER_KEY_FILE}" 96
  else
    head -c 96 /dev/urandom > "${MASTER_KEY_FILE}"
  fi
fi

# Always there, as the container mounts it; empty unless MongoDB's certificate comes from a private CA
MONGODB_CA_FILE="${SECRETS_DIR}/mongodb-ca.crt"
if [[ -n "${MONGODB_CA}" ]]; then
  [[ "${MONGODB_CA}" -ef "${MONGODB_CA_FILE}" ]] || cat "${MONGODB_CA}" > "${MONGODB_CA_FILE}"
elif [[ "${KEEP_MONGODB_CA}" != "true" || "${LOCAL_MONGO}" == "true" || ! -f "${MONGODB_CA_FILE}" ]]; then
  : > "${MONGODB_CA_FILE}"
fi
MONGODB_CA_IN_USE="false"
[[ ! -s "${MONGODB_CA_FILE}" ]] || MONGODB_CA_IN_USE="true"

# Keep strict mode permissions (0600 or 0400) compatible with non-root container UID
HOST_UID="$(id -u)"
if [[ "${HOST_UID}" == "0" ]]; then
  chown 10001:0 "${MASTER_KEY_FILE}"
  chmod 0400 "${MASTER_KEY_FILE}"
  chown 10001:0 "${MONGODB_CA_FILE}"
  CONTAINER_USER="10001:0"
else
  chmod 0600 "${MASTER_KEY_FILE}"
  CONTAINER_USER="${HOST_UID}:0"
fi

# Preserve existing generated keys across restarts if present
EXISTING_ADMIN_KEY=""
EXISTING_AUDIT_KEY=""
if [[ -f "${ENV_FILE}" ]]; then
  EXISTING_ADMIN_KEY="$(read_env_key "${ENV_FILE}" "VAULT_ADMIN_API_KEY")"
  EXISTING_AUDIT_KEY="$(read_env_key "${ENV_FILE}" "VAULT_AUDIT_SIGNING_KEY")"
fi

ADMIN_KEY="${VAULT_ADMIN_API_KEY:-${EXISTING_ADMIN_KEY:-$(rand_hex32)}}"
AUDIT_KEY="${VAULT_AUDIT_SIGNING_KEY:-${EXISTING_AUDIT_KEY:-$(rand_hex32)}}"
PRIMARY_DB="${VAULT_MONGODB_DATABASE:-simault_system}"
AUTH_AUDIENCE="${VAULT_AUTH_AUDIENCE:-http://localhost:${SIMAULT_PORT}}"

validate_no_newlines "VAULT_MONGODB_URI" "${MONGODB_URI}"
validate_no_newlines "VAULT_ADMIN_API_KEY" "${ADMIN_KEY}"
validate_no_newlines "VAULT_AUDIT_SIGNING_KEY" "${AUDIT_KEY}"
validate_no_newlines "SIMAULT_BIND_HOST" "${SIMAULT_BIND_HOST}"
validate_no_newlines "VAULT_MONGODB_DATABASE" "${PRIMARY_DB}"
validate_no_newlines "SIMAULT_VERSION" "${SIMAULT_VERSION}"
validate_no_newlines "VAULT_AUTH_AUDIENCE" "${AUTH_AUDIENCE}"

{
  echo "# Generated locally by quickstart.sh — never commit this file."
  echo "SIMAULT_VERSION=${SIMAULT_VERSION}"
  if [[ -n "${SIMAULT_IMAGE:-}" ]]; then
    echo "SIMAULT_IMAGE=${SIMAULT_IMAGE}"
  fi
  if [[ -n "${SIMAULT_ADMIN_UI_IMAGE:-}" ]]; then
    echo "SIMAULT_ADMIN_UI_IMAGE=${SIMAULT_ADMIN_UI_IMAGE}"
  fi
  if [[ -n "${SIMAULT_MONGO_IMAGE:-}" ]]; then
    echo "SIMAULT_MONGO_IMAGE=${SIMAULT_MONGO_IMAGE}"
  fi
  if [[ -n "${SIMAULT_MONGO_USER:-}" ]]; then
    echo "SIMAULT_MONGO_USER=${SIMAULT_MONGO_USER}"
  fi
  echo "SIMAULT_LOCAL_MONGO=${LOCAL_MONGO}"
  echo "SIMAULT_CONTAINER_USER=${CONTAINER_USER}"
  echo "SIMAULT_BIND_HOST=${SIMAULT_BIND_HOST}"
  echo "SIMAULT_PORT=${SIMAULT_PORT}"
  echo "SIMAULT_MANAGEMENT_PORT=${SIMAULT_MANAGEMENT_PORT}"
  echo "SIMAULT_ADMIN_UI_PORT=${SIMAULT_ADMIN_UI_PORT}"
  echo "SIMAULT_MONGO_PORT=${SIMAULT_MONGO_PORT}"
  echo "SIMAULT_MONGO_PASSWORD=${MONGO_PASSWORD}"
  echo "SIMAULT_MONGO_REPLICA_KEY=${MONGO_REPLICA_KEY}"
  echo "VAULT_MONGODB_URI=${MONGODB_URI}"
  if [[ "${MONGODB_CA_IN_USE}" == "true" ]]; then
    echo "SIMAULT_MONGODB_CA_MOUNT=/etc/simault/mongodb-ca.crt"
  fi
  echo "VAULT_MONGODB_DATABASE_PREFIX=${VAULT_MONGODB_DATABASE_PREFIX:-simault}"
  echo "VAULT_MONGODB_SYSTEM_DATABASE=${PRIMARY_DB}"
  echo "VAULT_MONGODB_DEFAULT_TENANT_DATABASE=${VAULT_MONGODB_DEFAULT_TENANT_DATABASE:-simault_t_default}"
  echo "VAULT_TENANTS_MULTI_TENANT=${VAULT_TENANTS_MULTI_TENANT:-true}"
  echo "SIMAULT_MULTI_TENANT=${SIMAULT_MULTI_TENANT:-true}"
  echo "VAULT_ADMIN_API_KEY=${ADMIN_KEY}"
  echo "VAULT_AUDIT_SIGNING_KEY=${AUDIT_KEY}"
  echo "VAULT_AUTH_AUDIENCE=${AUTH_AUDIENCE}"
} > "${ENV_FILE}"
chmod 0600 "${ENV_FILE}"

wait_for_ready() {
  local url="$1"
  local label="$2"
  local attempts="$3"
  for _ in $(seq 1 "${attempts}"); do
    if curl -fsSg "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "error: ${label} did not become ready at ${url}" >&2
  return 1
}

if [[ "${MODE}" == "docker" ]]; then
  if [[ -z "$(container_engine)" ]]; then
    echo "error: neither Docker nor Podman is running (start Docker Desktop, OrbStack, Colima or 'podman machine start', or use --portable with Java 25)." >&2
    exit 1
  fi
  if [[ "${LOCAL_MONGO}" == "true" ]]; then
    echo "Starting local MongoDB Community 9.0 replica set on port ${SIMAULT_MONGO_PORT} (non-FIPS 140-3)..."
    compose_cmd --profile local-mongo up -d mongodb
    echo "Waiting for MongoDB replica set rs0 to elect primary..."
    MONGO_READY="false"
    for _ in $(seq 1 45); do
      # shellcheck disable=SC2016 # expanded inside the container
      if compose_cmd --profile local-mongo exec -T mongodb \
          sh -c 'mongosh --quiet --port "$SIMAULT_MONGO_PORT" --eval "$SIMAULT_MONGO_SETUP"' >/dev/null 2>&1; then
        MONGO_READY="true"
        break
      fi
      sleep 1
    done
    if [[ "${MONGO_READY}" != "true" ]]; then
      echo "error: MongoDB replica set rs0 did not become primary in time." >&2
      compose_cmd --profile local-mongo logs --tail 60 mongodb >&2 || true
      exit 1
    fi
  fi
  echo "Starting Simault (${SIMAULT_IMAGE:-${SIMAULT_VERSION}}) and Admin UI in production security + database-per-tenant mode..."
  STARTED="true"
  if [[ "${LOCAL_MONGO}" == "true" ]]; then
    # Simault lives in MongoDB's network namespace, which is new each time that container restarts
    compose_cmd up -d --force-recreate simault admin-ui || STARTED="false"
  else
    compose_cmd up -d simault admin-ui || STARTED="false"
  fi
  # A server that stopped at once fails "up" already: its log says why
  if [[ "${STARTED}" != "true" ]] || ! wait_for_ready "http://127.0.0.1:${SIMAULT_MANAGEMENT_PORT}/actuator/health/readiness" "Simault" 60; then
    echo "--- Recent Simault logs ---" >&2
    compose_cmd logs --tail 60 simault >&2 || true
    echo "" >&2
    if [[ "${LOCAL_MONGO}" != "true" ]]; then
      echo "Hint for your own replica set: database-per-tenant requires a DB user with readWriteAnyDatabase (so Simault can create a database per tenant, <prefix>_t_<tenantId>, alongside its key vault and '${PRIMARY_DB}'), and Simault must be able to reach the cluster. If MongoDB's certificate comes from a private CA, also give --mongodb-ca ca.crt." >&2
    fi
    exit 1
  fi
  wait_for_ready "http://${PROBE_HOST}:${SIMAULT_ADMIN_UI_PORT}/healthz" "Admin UI" 30
else
  # Portable mode: run simault.jar (Java 25) + bin/simault-admin-ui directly
  java_version="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.version = \([0-9.]*\).*/\1/p')"
  if [[ "$(printf '25.0.4\n%s\n' "${java_version}" | sort -V | head -n 1)" != "25.0.4" ]]; then
    echo "error: Java 25.0.4 or later is required for --portable mode (found: ${java_version:-none})." >&2
    exit 1
  fi
  JAR_PATH="${SCRIPT_DIR}/simault.jar"
  ADMIN_UI_BIN="${SCRIPT_DIR}/bin/simault-admin-ui"
  [[ -f "${JAR_PATH}" ]] || { echo "error: ${JAR_PATH} not found. Run from an extracted portable release bundle." >&2; exit 1; }
  [[ -x "${ADMIN_UI_BIN}" ]] || { echo "error: ${ADMIN_UI_BIN} not found or not executable." >&2; exit 1; }

  stop_portable
  mkdir -p "${SECRETS_DIR}/logs"

  echo "Starting Simault (portable Java 25) in production security + database-per-tenant mode..."
  (
    load_env_file "${ENV_FILE}"
    export VAULT_EDITION=core
    export VAULT_ENVIRONMENT=production
    export VAULT_SECURITY_KMS_PROVIDER=local
    export VAULT_SECURITY_KEY_CUSTODY=platform-secret
    export VAULT_SECURITY_MASTER_KEY_PATH="${MASTER_KEY_FILE}"
    export VAULT_SECURITY_MASTER_KEY_CHECKS=strict
    if [[ "${MONGODB_CA_IN_USE}" == "true" ]]; then
      export VAULT_MONGODB_TLS_CA_FILE="${MONGODB_CA_FILE}"
    fi
    export SERVER_PORT="${SIMAULT_PORT}"
    export SERVER_ADDRESS="${SIMAULT_BIND_HOST}"
    export MANAGEMENT_SERVER_PORT="${SIMAULT_MANAGEMENT_PORT}"
    export MANAGEMENT_SERVER_ADDRESS=127.0.0.1
    export SIMAULT_LOG_DIR="${SECRETS_DIR}/logs"
    nohup java -XX:MaxRAMPercentage=75.0 -XX:+UseG1GC -XX:+ExitOnOutOfMemoryError \
      -jar "${JAR_PATH}" > "${SECRETS_DIR}/logs/simault-stdout.log" 2>&1 &
    echo $! > "${PID_DIR}/simault.pid"
  )

  if ! wait_for_ready "http://127.0.0.1:${SIMAULT_MANAGEMENT_PORT}/actuator/health/readiness" "Simault" 60; then
    tail -n 60 "${SECRETS_DIR}/logs/simault-stdout.log" >&2 || true
    exit 1
  fi

  echo "Starting Admin UI (portable static Go binary)..."
  (
    export PORT="${SIMAULT_ADMIN_UI_PORT}"
    export SIMAULT_ADMIN_UI_BIND_HOST="${SIMAULT_BIND_HOST}"
    export SIMAULT_BACKEND_URL="http://${PROBE_HOST}:${SIMAULT_PORT}"
    # Both run on this machine, so what goes to one of its own addresses never leaves it.
    export SIMAULT_ALLOW_INSECURE_BACKEND_HTTP="true"
    export SIMAULT_MULTI_TENANT="${SIMAULT_MULTI_TENANT:-true}"
    nohup "${ADMIN_UI_BIN}" > "${SECRETS_DIR}/logs/admin-ui.log" 2>&1 &
    echo $! > "${PID_DIR}/admin-ui.pid"
  )
  wait_for_ready "http://${PROBE_HOST}:${SIMAULT_ADMIN_UI_PORT}/healthz" "Admin UI" 20
fi

MONGO_SUMMARY="External MongoDB (${PRIMARY_DB})"
if [[ "${LOCAL_MONGO}" == "true" ]]; then
  MONGO_SUMMARY="Local MongoDB Community 9.0 RS (127.0.0.1:${SIMAULT_MONGO_PORT}, container: mongodb, non-FIPS 140-3)"
fi

cat <<EOF

====================================================================
Simault is UP (production security + database-per-tenant isolation)
====================================================================
  API URL:          http://${PROBE_HOST}:${SIMAULT_PORT}
  Admin UI:         http://${PROBE_HOST}:${SIMAULT_ADMIN_UI_PORT}
  Management Port:  http://127.0.0.1:${SIMAULT_MANAGEMENT_PORT}/actuator/health (isolated)
  MongoDB:          ${MONGO_SUMMARY}
  Config File:      ${CONFIG_FILE}
  Tenant Databases: ${VAULT_MONGODB_DATABASE_PREFIX:-simault}_t_<tenantId>
  Master Key:       ${MASTER_KEY_FILE} (96 bytes, strict mode)
  Admin API Key:    stored in ${ENV_FILE} (VAULT_ADMIN_API_KEY)

Next steps:
  1. Run the end-to-end security & database-per-tenant verification:
       ./verify-quickstart.sh
  2. Open the Admin UI at http://${PROBE_HOST}:${SIMAULT_ADMIN_UI_PORT} and sign in with
     VAULT_ADMIN_API_KEY from ${ENV_FILE}.
  3. To stop cleanly:
       ./quickstart.sh --down
====================================================================
EOF
