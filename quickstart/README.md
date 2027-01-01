# Simault Core Quickstart (Database-per-Tenant + Full Production Security)

Run **Simault Core** (`BUSL-1.1`, `vault.edition=core`) locally in under 2 minutes with an automatic **MongoDB Community 9.0** replica set container — or connect to your own self-managed replica set — with **database-per-tenant isolation** and **every production security guardrail enabled by default**:

| Control | Enforced Default in Quickstart |
| :--- | :--- |
| **Edition & Mode** | `VAULT_EDITION=core` (`BUSL-1.1`) + `VAULT_ENVIRONMENT=production` (strict key, replica-set & emulator checks) |
| **Multi-Tenant Isolation** | **Database-per-tenant**: every tenant gets its own MongoDB database named `simault_t_<tenantId>` (`-` written as `_`; the default tenant's is `simault_t_default`) holding `secrets`, `apps`, `access_policies`, ...; the control plane and every tenant's audit trail (`audit_events`) live in the system database `simault_system`, which holds no tenant's data |
| **Local Database** | Official **MongoDB Community Server 9.0** (`mongo:9.0.9`, non-root UID `999:999`, single-node `rs0` replica set; **non-FIPS 140-3**) |
| **Encryption at Rest** | Explicit **MongoDB CSFLE** (`AEAD_AES_256_CBC_HMAC_SHA_512-Random`) with one DEK per tenant in `simault_keyvault.__keyVault` (works natively on MongoDB Community — no `mongocryptd` or `crypt_shared` required) |
| **FIPS 140-3 Support** | **Not included in Simault Core quickstart** (`mongo:9.0.9` and standard Temurin JRE images do not include FIPS 140-3 validated modules) |
| **Master Key** | Auto-generated fresh per-machine **96-byte `0600` local key** (`key-custody=platform-secret`, never shipped in binaries) |
| **Token Binding & E2E Sealing** | Always on, no setting (`X25519MLKEM768` / `X25519` / `ECDH-P256` + `X-AGENT-PROOF` + `AES-256-GCM` sealed secrets) |
| **Authorization** | Always default-deny, no setting: an app reads nothing until an ABAC policy allows it |
| **Tamper-Evident Audit Trail** | Auto-generated 32-byte `VAULT_AUDIT_SIGNING_KEY` (HMAC-SHA256 hash chain) |
| **Management Isolation** | `/actuator/**` served strictly on `127.0.0.1:9090`, never on port `8080` |
| **Container Hardening** | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID |

---

## Step 0: Verify Supply-Chain Provenance Before Running

Every release artifact is built exclusively in GitHub Actions (`release.yml`) — never on a developer laptop — and signed with **Cosign keyless OIDC** (recorded in the public Sigstore Rekor transparency log) alongside a **CycloneDX SBOM**:

```bash
VERSION=1.1.0

# 1. Verify keyless OIDC Cosign signatures on the container images (cosign 3 or later)
cosign verify "ghcr.io/simault/simault:${VERSION}" \
  --certificate-identity-regexp='https://github.com/simault/simault/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'

cosign verify "ghcr.io/simault/simault-admin-ui:${VERSION}" \
  --certificate-identity-regexp='https://github.com/simault/simault/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'

# 2. Independently scan the image for CVEs (expected: 0 actionable HIGH/CRITICAL)
trivy image --severity HIGH,CRITICAL --ignore-unfixed "ghcr.io/simault/simault:${VERSION}"
```

For downloaded GitHub Release tarballs (portable bundle or CLI) from [simault/releases](https://github.com/simault/releases/releases):
```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
cosign verify-blob SHA256SUMS.txt \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp='https://github.com/simault/simault/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
```

---

## Lane 1 (Default): Local Launch with MongoDB Community 9.0 Container

Works identically on **macOS (Apple Silicon / Intel)**, **Linux (`amd64` / `arm64`)**, and **Windows (Docker Desktop / WSL2)**, with **Docker or Podman** (the first one running, or set `SIMAULT_CONTAINER_ENGINE=docker|podman`) — zero external accounts or commercial database licenses required:

```bash
chmod +x quickstart.sh verify-quickstart.sh
./quickstart.sh
```

What this starts automatically:
1. **`mongodb`** (`mongo:9.0.9`) — non-root **MongoDB Community Server 9.0** single-node replica set (`rs0`) with persistent volume `simault-mongo-data`. Simault uses **Explicit MongoDB CSFLE**, so full client-side encryption works natively on MongoDB Community Edition.
2. **`simault`** — hardened API + Explicit CSFLE engine in production security mode + database-per-tenant isolation (`127.0.0.1:8080`, isolated management on `127.0.0.1:9090`). It reaches MongoDB on `127.0.0.1` by sharing its network namespace ([`docker-compose.local-mongo.yml`](./docker-compose.local-mongo.yml)), because production mode refuses an unencrypted connection to anywhere else. Needs Docker Compose 2.24.4 or later. If the MongoDB container ever restarts on its own, run `./quickstart.sh` again to reconnect Simault; your data is kept.
3. **`admin-ui`** — multi-tenant Admin UI (`127.0.0.1:3000`).

> **Non-FIPS 140-3 Notice:** The Simault Core quickstart uses **MongoDB Community Server 9.0** (`mongo:9.0.9`) and standard non-FIPS Temurin JRE container images, so `vault.crypto.fips=true` is not supported in this local stack.

On first run, `quickstart.sh` creates `./.secrets/master-key.txt` (96 random bytes, mode `0600`) and `./.env` (fresh 32-byte `VAULT_ADMIN_API_KEY` and `VAULT_AUDIT_SIGNING_KEY`). Neither file is ever committed.

### Customizing Server & Local MongoDB Ports (`simault.conf`)

All ports are configurable in [`simault.conf`](./simault.conf) (or pass `--config /path/to/simault.conf`; explicit environment variables override the file):

| Setting | Default | Description |
| :--- | :--- | :--- |
| `SIMAULT_BIND_HOST` | `127.0.0.1` | Host interface to bind the API and Admin UI |
| `SIMAULT_PORT` | `8080` | Simault API server port |
| `SIMAULT_MANAGEMENT_PORT` | `9090` | Isolated management/actuator port (always `127.0.0.1`) |
| `SIMAULT_ADMIN_UI_PORT` | `3000` | Admin UI HTTP port |
| `SIMAULT_MONGO_PORT` | `27017` | Local MongoDB Community 9.0 server port (ignored with `--mongodb-uri`) |

Both `./quickstart.sh` (containers and `--portable`) and `./verify-quickstart.sh` automatically read these ports.

---

## Lane 2: Connect to Your Own Self-Managed Replica Set

Simault Core runs on **MongoDB Community Server** or any self-managed MongoDB replica set (managed cloud MongoDB Atlas URIs are not supported in `vault.edition=core`).

1. Run a replica set (MongoDB 9.0; three members for high availability) that the Simault container can reach, with
   **TLS** turned on. Simault refuses an unencrypted connection to a MongoDB on another machine.
2. Create a Simault database user with **`readWriteAnyDatabase`**, so Simault can create a database per tenant (`simault_t_default`, then `simault_t_<tenantId>` for each named tenant) alongside `simault_system` and `simault_keyvault`.
3. Launch Simault:
   ```bash
   ./quickstart.sh --mongodb-uri "mongodb://<user>:<password>@<host1>:27017,<host2>:27017/?tls=true&replicaSet=<name>&authSource=admin"
   ```

For hosts **without containers** (requires Java 25.0.4 or later + portable release bundle from [simault/releases](https://github.com/simault/releases/releases)):
```bash
./quickstart.sh --portable --mongodb-uri "mongodb://<user>:<password>@<host1>:27017/?tls=true&replicaSet=<name>&authSource=admin"
```
A MongoDB on the same machine, at `127.0.0.1`, may do without `tls=true` here.

**A private CA.** If MongoDB's certificate isn't from a public authority, give your CA's certificate too. Simault then
accepts only certificates from that CA:
```bash
./quickstart.sh --mongodb-uri "mongodb://...?tls=true&..." --mongodb-ca /path/to/ca.crt
```
It is kept in `.secrets/`, so a later `./quickstart.sh` on its own uses it again.

---

## Step 3: Run End-to-End Security & Database-per-Tenant Verification

```bash
./verify-quickstart.sh
```

This verifies:
- Management port isolation (`9090` UP, `8080` refuses `/actuator/health`)
- Admin UI health (`/healthz`)
- Client-side CSFLE encryption, mandatory token binding (`st2.` + `X25519` + `X-AGENT-PROOF`), default-deny ABAC, and E2E `AES-256-GCM` secret sealing
- **Database-per-tenant isolation:** creates a named tenant, checks its own MongoDB database (`simault_t_<tenantId>`) holds `secrets` and `apps` but no audit events, the default tenant's data is in `simault_t_default`, the system database `simault_system` holds no tenant's data, its audit event is in `simault_system.audit_events`, and its secret is stored as CSFLE `Binary(6)`
- HMAC-SHA256 hash-chained audit trail integrity (`intact: true`)

Pass `--keep-demo-app` to leave the demo tenant and app in MongoDB so you can inspect them yourself:
```bash
./verify-quickstart.sh --keep-demo-app
```

### Open the Admin UI
1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).
2. Copy `VAULT_ADMIN_API_KEY` from `./.env` and sign in.
3. Create named tenants under **Tenants** — each one immediately gets its own dedicated MongoDB database named `simault_t_<tenantId>` and its own CSFLE data encryption key.

---

## Step 4: Stop or Clean Up

```bash
# Stop services (preserves ./.secrets/master-key.txt, ./.env, and local MongoDB volume)
./quickstart.sh --down

# Stop services AND remove ./.secrets, ./.env, and local MongoDB volume
./quickstart.sh --reset
```

This build installs fresh only. If a quickstart from an earlier build left data in the local MongoDB volume, Simault refuses to start and says so: run `./quickstart.sh --reset` first.

The local MongoDB requires a password. `quickstart.sh` generates it into `./.env` and keeps it across restarts, so deleting `./.env` without `--reset` locks you out of the data. To look inside: `mongosh "$(grep '^VAULT_MONGODB_URI=' .env | cut -d= -f2-)"`.

---

## Licensing & Third-Party Acknowledgments

- **Simault Core License (`BUSL-1.1`) & SDKs (`MIT`):** Simault Core (server, Admin UI, CLI, Helm chart, and quickstart) is source-available software licensed under the Business Source License 1.1 (`BUSL-1.1`, converting to Apache-2.0 on 2031-01-01). Client SDKs under `sdks/` are licensed under the MIT License (`MIT`).
- **MongoDB®:** The default local container uses **MongoDB Community Server 9.0** (`mongo:9.0.9`), licensed by MongoDB, Inc. under the [Server Side Public License (SSPL v1)](https://www.mongodb.com/licensing/server-side-public-license). MongoDB® is a registered trademark of MongoDB, Inc.
