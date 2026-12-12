# Simault Quickstart (Database-per-Tenant + Full Production Security)

Run **Simault** locally in under 2 minutes with an automatic **MongoDB Community 8.0** replica set container — or connect to your own **MongoDB Atlas** / external replica set — with **database-per-tenant isolation** and **every production security guardrail enabled by default**:

| Control | Enforced Default in Quickstart |
| :--- | :--- |
| **Deployment Mode** | `VAULT_ENVIRONMENT=production` (strict key, replica-set & emulator checks) |
| **Multi-Tenant Isolation** | **Database-per-tenant**: every tenant gets its own MongoDB database named after its `tenantId` (the default tenant's is `default`) holding `secrets`, `allowed_apps`, `access_policies`, ...; the control plane and every tenant's audit trail (`auth_events`) live in the system database `simault_system`, which holds no tenant's data |
| **Local Database** | Official **MongoDB Community Server 8.0** (`mongo:8.0`, non-root UID `999:999`, single-node `rs0` replica set; **non-FIPS 140-3**) |
| **Encryption at Rest** | Explicit **MongoDB CSFLE** (`AEAD_AES_256_CBC_HMAC_SHA_512-Random`) with one DEK per tenant in `encryption.__keyVault` (works natively on MongoDB Community and Atlas M0 — no `mongocryptd` or `crypt_shared` required) |
| **FIPS 140-3 Support** | **Not supported in local quickstart** (`mongo:8.0` and standard Temurin JRE images do not include FIPS 140-3 validated modules). For FIPS 140-3 deployments (`vault.crypto.fips=true`), use **Simault Enterprise** (Red Hat UBI 9 FIPS images) with a **Bring-Your-Own (BYO) MongoDB Enterprise** or FIPS-enabled external cluster |
| **Master Key** | Auto-generated fresh per-machine **96-byte `0600` local key** (`key-custody=platform-secret`, never shipped in binaries) |
| **Token Binding & E2E Sealing** | `VAULT_AUTH_TOKEN_BINDING=required` (`X25519` / `ECDH-P256` + `X-AGENT-PROOF` + `AES-256-GCM` sealed secrets) |
| **Authorization** | `VAULT_POLICY_DEFAULT_ALLOW=false` (default-deny ABAC policies) |
| **Tamper-Evident Audit Trail** | Auto-generated 32-byte `VAULT_AUDIT_SIGNING_KEY` (HMAC-SHA256 hash chain) |
| **Management Isolation** | `/actuator/**` served strictly on `127.0.0.1:9090`, never on port `8080` |
| **Container Hardening** | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID |

---

## Step 0: Verify Supply-Chain Provenance Before Running

Every release artifact is built exclusively in GitHub Actions (`release.yml`) — never on a developer laptop — and signed with **Cosign keyless OIDC** (recorded in the public Sigstore Rekor transparency log) alongside a **CycloneDX SBOM**:

```bash
VERSION=0.1.0-beta.2

# 1. Verify keyless OIDC Cosign signatures on the container images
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

## Lane 1 (Default): Local Launch with MongoDB Community 8.0 Container

Works identically on **macOS (Apple Silicon / Intel)**, **Linux (`amd64` / `arm64`)**, and **Windows (Docker Desktop / WSL2)** — zero external accounts or commercial database licenses required:

```bash
chmod +x quickstart.sh verify-quickstart.sh
./quickstart.sh
```

What this starts automatically:
1. **`mongodb`** (`mongo:8.0`) — non-root **MongoDB Community Server 8.0** single-node replica set (`rs0`) with persistent Docker volume `simault-mongo-data`. Simault uses **Explicit MongoDB CSFLE**, so full client-side encryption works natively on MongoDB Community Edition.
2. **`simault`** — hardened API + Explicit CSFLE engine in production security mode + database-per-tenant isolation (`127.0.0.1:8080`, isolated management on `127.0.0.1:9090`).
3. **`admin-ui`** — multi-tenant Admin UI (`127.0.0.1:3000`).

> **Non-FIPS 140-3 Notice:** The local quickstart bundles **MongoDB Community Server 8.0** (`mongo:8.0`) and standard non-FIPS container images. It does **not** provide FIPS 140-3 validated cryptography (`vault.crypto.fips=true` is not supported in this local stack). For FIPS 140-3 validated deployments (such as regulated environments or Red Hat OpenShift with `fips: true`), deploy **Simault Enterprise** (Red Hat UBI 9 FIPS images + OpenShift Operator) with a **Bring-Your-Own (BYO)** FIPS-configured **MongoDB Enterprise** replica set or external cluster licensed directly from MongoDB, Inc. See [`docs/crypto-inventory.md`](https://github.com/simault/simault/blob/main/docs/crypto-inventory.md) for FIPS 140-3 details.

On first run, `quickstart.sh` creates `./.secrets/master-key.txt` (96 random bytes, mode `0600`) and `./.env` (fresh 32-byte `VAULT_ADMIN_API_KEY` and `VAULT_AUDIT_SIGNING_KEY`). Neither file is ever committed.

### Customizing Server & Local MongoDB Ports (`simault.conf`)

All ports are configurable in [`simault.conf`](./simault.conf) (or pass `--config /path/to/simault.conf`; explicit environment variables override the file):

| Setting | Default | Description |
| :--- | :--- | :--- |
| `SIMAULT_BIND_HOST` | `127.0.0.1` | Host interface to bind the API and Admin UI |
| `SIMAULT_PORT` | `8080` | Simault API server port |
| `SIMAULT_MANAGEMENT_PORT` | `9090` | Isolated management/actuator port (always `127.0.0.1`) |
| `SIMAULT_ADMIN_UI_PORT` | `3000` | Admin UI HTTP port |
| `SIMAULT_MONGO_PORT` | `27017` | Local MongoDB Community 8.0 server port (ignored for MongoDB Atlas `mongodb+srv://...`, whose port is fixed by Atlas SRV DNS) |

Both `./quickstart.sh` (Docker and `--portable`) and `./verify-quickstart.sh` automatically read these ports.

---

## Lane 2: Connect to MongoDB Atlas or an External Replica Set

1. Create a replica set cluster (e.g. MongoDB Atlas).
2. Under **Database Access**, grant the Simault database user **`readWriteAnyDatabase`** so Simault can create a database per tenant (`default`, then `<tenantId>` for each named tenant) alongside `simault_system` and `encryption.__keyVault`.
3. Under **Network Access**, allow your IP address.
4. Launch Simault:
   ```bash
   ./quickstart.sh --mongodb-uri "mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority&maxPoolSize=20"
   ```

For **no-Docker** hosts (requires Java 21 + portable release bundle from [simault/releases](https://github.com/simault/releases/releases)):
```bash
./quickstart.sh --portable --mongodb-uri "mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority&maxPoolSize=20"
```

---

## Step 3: Run End-to-End Security & Database-per-Tenant Verification

```bash
./verify-quickstart.sh
```

This verifies:
- Management port isolation (`9090` UP, `8080` refuses `/actuator/health`)
- Admin UI health (`/healthz`)
- Client-side CSFLE encryption, mandatory token binding (`st2.` + `X25519` + `X-AGENT-PROOF`), default-deny ABAC, and E2E `AES-256-GCM` secret sealing
- **Database-per-tenant isolation:** creates a named tenant, checks its own MongoDB database (`<tenantId>`) holds `secrets` and `allowed_apps` but no audit events, the default tenant's data is in `default`, the system database `simault_system` holds no tenant's data, its audit event is in `simault_system.auth_events`, and its secret is stored as CSFLE `Binary(6)`
- HMAC-SHA256 hash-chained audit trail integrity (`intact: true`)

Pass `--keep-demo-app` to leave the demo tenant and app in MongoDB so you can inspect them yourself:
```bash
./verify-quickstart.sh --keep-demo-app
```

### Open the Admin UI
1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).
2. Copy `VAULT_ADMIN_API_KEY` from `./.env` and sign in.
3. Create named tenants under **Tenants** — each one immediately gets its own dedicated MongoDB database named `<tenantId>` and its own CSFLE data encryption key.

---

## Step 4: Stop or Clean Up

```bash
# Stop services (preserves ./.secrets/master-key.txt, ./.env, and local MongoDB volume)
./quickstart.sh --down

# Stop services AND remove ./.secrets, ./.env, and local MongoDB volume
./quickstart.sh --reset
```

This build installs fresh only. If a quickstart from an earlier build left data in the local MongoDB volume, Simault refuses to start and says so: run `./quickstart.sh --reset` first.

---

## Licensing & Third-Party Acknowledgments

- **Simault License (`Apache-2.0`):** Simault core (server, Admin UI, CLI, Helm charts, quickstart, and client SDKs) is open-source software licensed under the [Apache License, Version 2.0](../LICENSE).
- **MongoDB®:** The default local container uses **MongoDB Community Server 8.0** (`mongo:8.0`), licensed by MongoDB, Inc. under the [Server Side Public License (SSPL v1)](https://www.mongodb.com/licensing/server-side-public-license). **MongoDB Enterprise Advanced** and **MongoDB Atlas** require separate commercial subscriptions or cloud terms directly from MongoDB, Inc. (Simault Enterprise follows a **BYO MongoDB Enterprise** model and does not bundle or sublicense MongoDB Enterprise).
- **Red Hat® OpenShift® & UBI:** Running Simault Enterprise on Red Hat OpenShift requires your own valid Red Hat subscription under the [Red Hat Enterprise Agreement](https://www.redhat.com/en/about/agreements); Red Hat Universal Base Images (UBI) are governed by the [Red Hat UBI EULA](https://www.redhat.com/en/about/red-hat-end-user-license-agreements#UBI).
