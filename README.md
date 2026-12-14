# 🔐 Simault® Core (OSS) — Public Releases & Quickstart

> **Validate every agent, every session.** *Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — and never exposes a raw secret to an AI runtime.*

This repository is the **public distribution hub** for **Simault Core (OSS)** (`Apache-2.0`, `vault.edition=core`) beta & production releases, signed container images, standalone CLI/portable bundles, and quickstart guides targeting **MongoDB Community Server 8.0** and self-managed MongoDB replica sets.

---

## 🚀 2-Minute Quickstart (Full Production Security)

Run **Simault Core (OSS)** locally with an automatic **MongoDB Community 8.0** replica set container (Docker or Podman) — or connect to your own self-managed MongoDB replica set — with **every production guardrail enabled by default** (`VAULT_EDITION=core`, `VAULT_ENVIRONMENT=production`, explicit MongoDB CSFLE with local 96-byte master-key custody, mandatory `X25519MLKEM768` / `X25519` / `ECDH-P256` token binding + `AES-256-GCM` E2E sealed secrets, default-deny ABAC, HMAC-SHA256 hash-chained audit logs, isolated port `9090`, and read-only `cap_drop: ALL` containers):

```bash
git clone https://github.com/simault/releases.git simault-quickstart
cd simault-quickstart/quickstart

# Option 1 (Default): Local launch with automatic MongoDB Community 8.0 replica set container (Docker or Podman)
./quickstart.sh

# Option 2: Connect to your own self-managed MongoDB replica set (DB user needs readWriteAnyDatabase)
./quickstart.sh --mongodb-uri "mongodb://<user>:<password>@<host1>:27017,<host2>:27017/?replicaSet=<name>&authSource=admin"

# Run the 60-second end-to-end security verification
./verify-quickstart.sh
```

> **Non-FIPS 140-3 Notice:** The Simault Core (OSS) quickstart uses **MongoDB Community Server 8.0 (`mongo:8.0`)** and standard Temurin JRE container images with full client-side Explicit CSFLE, and is **not FIPS 140-3 validated**.

See **[quickstart/README.md](quickstart/README.md)** for full self-managed MongoDB setup instructions, custom port configuration (`simault.conf`), Admin UI login (`http://127.0.0.1:3000`), and the no-Docker portable bundle guide.

---

## 📦 Distribution Channels (Simault Core OSS)

| Artifact | Location |
| :--- | :--- |
| **GitHub Releases (Portable Bundles, CLI, SBOM, Checksums)** | [github.com/simault/releases/releases](https://github.com/simault/releases/releases) |
| **Signed Multi-Arch Server Image (`amd64` + `arm64`)** | `ghcr.io/simault/simault:<version>` |
| **Signed Multi-Arch Admin UI Image (~10 MB `scratch`)** | `ghcr.io/simault/simault-admin-ui:<version>` |
| **Signed Multi-Arch CLI / Proxy Sidecar Image (`amd64` + `arm64`)** | `ghcr.io/simault/simault-cli:<version>` |
| **Signed OCI Helm Chart (`edition: core`)** | `oci://ghcr.io/simault/charts/simault` |

---

## 🛡️ Verify Before You Run

Every image and archive is built exclusively in GitHub Actions, **Cosign keyless OIDC signed** (public Sigstore Rekor log), accompanied by a **CycloneDX SBOM**, and continuously hardened by a 5-stage Deep Checks pipeline (Jazzer fuzz targets across 13 suites, Gitleaks, Semgrep, Trivy, OWASP ZAP, chaos failover, and zero-downtime Kubernetes upgrade/rollback testing).

```bash
VERSION=<release-version> # e.g., 0.1.0-beta.3 (see Releases for the latest Simault Core OSS tag)

# Verify Cosign keyless signature on the container image
cosign verify "ghcr.io/simault/simault:${VERSION}" \
  --certificate-identity-regexp='https://github.com/simault/simault/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'

# Independently scan for CVEs (expected: 0 actionable HIGH/CRITICAL)
trivy image --severity HIGH,CRITICAL --ignore-unfixed "ghcr.io/simault/simault:${VERSION}"
```

---

## 🔒 Security & Licensing

- **Security vulnerability disclosure:** See [SECURITY.MD](SECURITY.MD).
- **Beta feedback & bug reports:** Open an issue in [simault/releases/issues](https://github.com/simault/releases/issues).
- **License:** [Apache-2.0](LICENSE) (**Simault Core OSS**: server, Admin UI, CLI, Helm chart, quickstart, and client SDKs).
- **Third-Party Licensing Notice:** The default local quickstart uses **MongoDB Community Server 8.0** (`mongo:8.0`, non-FIPS 140-3), licensed by MongoDB, Inc. under the [Server Side Public License (SSPL v1)](https://www.mongodb.com/licensing/server-side-public-license). MongoDB® is a registered trademark of MongoDB, Inc.
