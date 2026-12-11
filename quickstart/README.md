# Simault Trusted Beta Quickstart (Full Production Security)

Run **Simault** in under 2 minutes against your own **MongoDB Atlas M0 (Free Tier)** cluster — or an offline local MongoDB replica set — with **every production security guardrail enabled by default**:

| Control | Enforced Default in Quickstart |
| :--- | :--- |
| **Deployment Mode** | `VAULT_ENVIRONMENT=production` (strict key, replica-set & emulator checks) |
| **Encryption at Rest** | Explicit **MongoDB CSFLE** (`AEAD_AES_256_CBC_HMAC_SHA_512-Random`), works on Atlas M0 & Community |
| **Master Key** | Auto-generated fresh per-machine **96-byte `0600` local key** (`key-custody=platform-secret`, never shipped in binaries) |
| **Token Binding & E2E Sealing** | `VAULT_AUTH_TOKEN_BINDING=required` (`X25519` / `ECDH-P256` + `X-AGENT-PROOF` + `AES-256-GCM` sealed secrets) |
| **Authorization** | `VAULT_POLICY_DEFAULT_ALLOW=false` (default-deny ABAC policies) |
| **Tamper-Evident Audit Trail** | Auto-generated 32-byte `VAULT_AUDIT_SIGNING_KEY` (HMAC-SHA256 hash chain) |
| **Management Isolation** | `/actuator/**` served strictly on `127.0.0.1:9090`, never on port `8080` |
| **Container Hardening** | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID |

---

## Step 0: Verify Supply-Chain Provenance Before Running

Every release artifact is built exclusively in GitHub Actions (`release.yml`) — never on a developer laptop — and signed with **Cosign keyless OIDC** (recorded in the public Sigstore Rekor transparency log) alongside a **CycloneDX SBOM**. Verify the release before you run a single byte:

```bash
VERSION=0.1.0-beta.1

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

## Lane 1 (Recommended): Docker + MongoDB Atlas M0 (Zero OS Dependency)

Works identically on **macOS (Apple Silicon / Intel)**, **Linux (`amd64` / `arm64`)**, and **Windows (Docker Desktop / WSL2)**.

### 1. Prepare a Free MongoDB Atlas M0 Cluster (2 minutes)
1. Create a free **M0** cluster at [cloud.mongodb.com](https://cloud.mongodb.com) (M0 runs as a 3-node replica set, which passes Simault's production topology check).
2. Under **Database Access**, create a database user with **`readWrite` on BOTH `encryption` AND `encryption_vault`** (or the built-in `readWriteAnyDatabase` role).
   - *Why both?* Simault stores CSFLE Data Encryption Keys in `encryption.__keyVault` and application state in `encryption_vault`.
3. Under **Network Access**, add your current IP address.
4. Click **Connect → Drivers** and copy your `mongodb+srv://...` connection string.

### 2. Launch Simault
```bash
chmod +x quickstart.sh verify-quickstart.sh
./quickstart.sh --mongodb-uri "mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority&maxPoolSize=20"
```

> **No Atlas account yet?** Run completely offline with an ephemeral local MongoDB 8.0 replica set:
> ```bash
> ./quickstart.sh --local-mongo
> ```

On first run, `quickstart.sh` creates `./.secrets/master-key.txt` (96 random bytes, mode `0600`) and `./.env` (fresh 32-byte `VAULT_ADMIN_API_KEY` and `VAULT_AUDIT_SIGNING_KEY`). Neither file is ever committed.

---

## Lane 2 (No-Docker): Portable Release Bundle (Java 21 + Static Go Binaries)

If you cannot run Docker, download `simault-<version>-<os>-<arch>.tar.gz` from [GitHub Releases (`simault/releases`)](https://github.com/simault/releases/releases) (requires **Java 21** on your host):

```bash
tar -xzf simault-0.1.0-beta.1-darwin-arm64.tar.gz
cd simault-0.1.0-beta.1-darwin-arm64
./quickstart.sh --portable --mongodb-uri "mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority&maxPoolSize=20"
```

---

## Step 3: Run the 60-Second Security Verification & Inspect Ciphertext

```bash
./verify-quickstart.sh
```

To inspect Simault's client-side encryption directly in **MongoDB Atlas Data Explorer**, keep the demo app:

```bash
./verify-quickstart.sh --keep-demo-app
```

Then open **Atlas → Browse Collections → `encryption_vault.secrets`**: the `secret` field is stored strictly as **BSON Binary(6) ciphertext** — MongoDB Atlas itself never sees plaintext.

### Open the Admin UI
1. Open [http://127.0.0.1:3000](http://127.0.0.1:3000).
2. Copy `VAULT_ADMIN_API_KEY` from `./.env` and sign in.
3. Explore **Applications**, **Access Policies**, **Security Alerts & Audit Integrity**, and **Usage**.

### Optional: Enable Admin MCP Server (Portable Bundle)
The portable bundle includes the opt-in Admin Control Plane MCP server (`POST /mcp`, disabled by default). To test it:
```bash
VAULT_MCP_ENABLED=true ./quickstart.sh --portable --mongodb-uri "mongodb+srv://..."
```

---

## Step 4: Stop or Clean Up

```bash
# Stop services (preserves ./.secrets/master-key.txt and ./.env for restart)
./quickstart.sh --down

# Stop services AND remove ./.secrets, ./.env, and local MongoDB volume
./quickstart.sh --reset
```

---

## Atlas M0 Known Limits
- **Dynamic `mongodb` secret engine:** M0 Free Tier blocks `createUser`/`dropUser`. Use the `static` (generated) and `stored` (API key) engines on M0; use Atlas M10+ or self-hosted MongoDB for dynamic database users.
- **Connection pool:** `quickstart.sh` automatically appends `maxPoolSize=20` to `mongodb+srv://` URIs when omitted so you stay well below M0's 500-connection ceiling.
