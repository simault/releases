# 🔐 Simault® — Public Releases & Quickstart

> **Validate every agent, every session.** *Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — and never exposes a raw secret to an AI runtime.*

This repository is the **public distribution hub** for **Simault** beta & production releases, signed container images, standalone CLI/portable bundles, and quickstart guides.

---

## 🚀 2-Minute Quickstart (Full Production Security)

Run Simault against your own **MongoDB Atlas M0 (Free Tier)** cluster — or an offline local MongoDB 8.0 replica set — with **every production guardrail enabled by default** (`VAULT_ENVIRONMENT=production`, explicit MongoDB CSFLE, mandatory `X25519` token binding + `AES-256-GCM` E2E sealed secrets, default-deny ABAC, HMAC-SHA256 hash-chained audit logs, isolated port `9090`, and read-only `cap_drop: ALL` containers):

```bash
git clone https://github.com/simault/releases.git simault-quickstart
cd simault-quickstart/quickstart

# Option 1 (Default): Local launch with automatic MongoDB Community 8.0 replica set container (non-FIPS 140-3)
./quickstart.sh

# Option 2: Connect to MongoDB Atlas (or any external MongoDB replica set with readWriteAnyDatabase)
./quickstart.sh --mongodb-uri "mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority&maxPoolSize=20"

# Run the 60-second end-to-end security verification
./verify-quickstart.sh
```

> **Non-FIPS 140-3 Notice:** The local quickstart bundles **MongoDB Community 8.0 (`mongo:8.0`)** with full client-side Explicit CSFLE, but is **not FIPS 140-3 validated**. For FIPS 140-3 deployments (`vault.crypto.fips=true`), use **Simault Enterprise** (Red Hat UBI 9 FIPS images) with MongoDB Enterprise or a FIPS-enabled external cluster.

See **[quickstart/README.md](quickstart/README.md)** for full Atlas M0 setup instructions, custom port configuration (`simault.conf`), Admin UI login (`http://127.0.0.1:3000`), and the no-Docker portable bundle guide.

---

## 📦 Distribution Channels

| Artifact | Location |
| :--- | :--- |
| **GitHub Releases (Portable Bundles, CLI, SBOM, Checksums)** | [github.com/simault/releases/releases](https://github.com/simault/releases/releases) |
| **Signed Multi-Arch Server Image (`amd64` + `arm64`)** | `ghcr.io/simault/simault:<version>` |
| **Signed Multi-Arch Admin UI Image (~10 MB `scratch`)** | `ghcr.io/simault/simault-admin-ui:<version>` |
| **Signed OCI Helm Chart** | `oci://ghcr.io/simault/charts/simault` |

---

## 🛡️ Verify Before You Run

Every image and archive is built exclusively in GitHub Actions, **Cosign keyless OIDC signed** (public Sigstore Rekor log), accompanied by a **CycloneDX SBOM**, and continuously hardened by a 5-stage Deep Checks pipeline (40 Jazzer fuzz targets across 13 suites, Gitleaks, Semgrep, Trivy, OWASP ZAP, chaos failover, and zero-downtime Kubernetes upgrade/rollback testing).

```bash
VERSION=0.1.0-beta.2

# Verify Cosign keyless signature on the container image
cosign verify "ghcr.io/simault/simault:${VERSION}" \
  --certificate-identity-regexp='https://github.com/simault/simault/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'

# Independently scan for CVEs (expected: 0 actionable HIGH/CRITICAL)
trivy image --severity HIGH,CRITICAL --ignore-unfixed "ghcr.io/simault/simault:${VERSION}"
```

---

## 🔒 Security & Feedback

- **Security vulnerability disclosure:** See [SECURITY.MD](SECURITY.MD).
- **Beta feedback & bug reports:** Open an issue in [simault/releases/issues](https://github.com/simault/releases/issues).
- **License:** [Apache-2.0](LICENSE) (Simault core).
- **Third-Party Licensing & BYO Notice:** The default local quickstart and self-hosted SaaS deployments use **MongoDB Community Server 8.0** (`mongo:8.0`, non-FIPS 140-3), licensed by MongoDB, Inc. under the [SSPL v1](https://www.mongodb.com/licensing/server-side-public-license). **Simault Enterprise** operates on a **Bring Your Own (BYO)** model for **MongoDB Enterprise Advanced / Atlas** (governed by MongoDB, Inc.'s commercial terms) and **Red Hat OpenShift / UBI** (governed by the [Red Hat Enterprise Agreement](https://www.redhat.com/en/about/agreements) and [UBI EULA](https://www.redhat.com/en/about/red-hat-end-user-license-agreements#UBI)). MongoDB® is a registered trademark of MongoDB, Inc.; Red Hat® and OpenShift® are registered trademarks of Red Hat, Inc.
