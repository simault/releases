# 🔐 Simault® Core — Public Releases & Quickstart

> **Validate every agent, every session.** *Your IdP validates who started the process. Simault cryptographically validates every agent across the entire session — and never exposes a raw secret to an AI runtime.*

This repository is the **public distribution hub** for **Simault Core** (`MITNC-1.0`, `vault.edition=core`) releases, signed container images, standalone CLI/portable bundles, and quickstart guides targeting **MongoDB Community Server 8.0** and self-managed MongoDB replica sets.

---

## 🚀 2-Minute Quickstart (Full Production Security)

Run **Simault Core** locally with an automatic **MongoDB Community 8.0** replica set container (Docker or Podman) — or connect to your own self-managed MongoDB replica set — with **every production guardrail enabled by default** (`VAULT_EDITION=core`, `VAULT_ENVIRONMENT=production`, explicit MongoDB CSFLE with local 96-byte master-key custody, mandatory `X25519MLKEM768` / `X25519` / `ECDH-P256` token binding + `AES-256-GCM` E2E sealed secrets, default-deny ABAC, HMAC-SHA256 hash-chained audit logs, isolated port `9090`, and read-only `cap_drop: ALL` containers):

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

> **Non-FIPS 140-3 Notice:** The Simault Core quickstart uses **MongoDB Community Server 8.0 (`mongo:8.0`)** and standard Temurin JRE container images with full client-side Explicit CSFLE, and is **not FIPS 140-3 validated**.

See **[quickstart/README.md](quickstart/README.md)** for full self-managed MongoDB setup instructions, custom port configuration (`simault.conf`), Admin UI login (`http://127.0.0.1:3000`), and the no-Docker portable bundle guide.

---

## 📦 Distribution Channels (Simault Core)

| Artifact | Location |
| :--- | :--- |
| **GitHub Releases (Portable Bundles, CLI, SBOM, Checksums)** | [github.com/simault/releases/releases](https://github.com/simault/releases/releases) |
| **Signed Multi-Arch Server Image (`amd64` + `arm64`)** | `ghcr.io/simault/simault:<version>` |
| **Signed Multi-Arch Admin UI Image (~10 MB `scratch`)** | `ghcr.io/simault/simault-admin-ui:<version>` |
| **CLI and `simault proxy`** | `simault-cli-<version>-<os>-<arch>.tar.gz` in [GitHub Releases](https://github.com/simault/releases/releases) |
| **Signed OCI Helm Chart (`edition: core`)** | `oci://ghcr.io/simault/charts/simault` |

---

## 📋 What `v0.1.0` Includes

`v0.1.0` (20 December 2026) is the current public release. **It has not had an independent security review**: read the known gaps in [SECURITY.MD](SECURITY.MD) before you protect production secrets with it.

| In `v0.1.0` | Built since, in the next release |
| :--- | :--- |
| A key pair per agent; every token bound to the agent's key | MCP gateway with a policy per tool |
| `simault proxy`: the agent never holds the real key | Short-lived database logins |
| Default-deny policies, human approval (CIBA) | AWS, Google Cloud, Azure and GitHub credentials |
| WAG, token exchange, ID-JAG, MCP sign-in, DPoP | SSH and TLS certificates |
| Hash-chained audit trail, tenant webhooks | A kill switch per feature, SSF/CAEP events |

The next release has no date yet.

---

## 🛡️ Verify Before You Run

Every image and archive is built exclusively in GitHub Actions, **Cosign keyless OIDC signed** (public Sigstore Rekor log), accompanied by a **CycloneDX SBOM**, and tested with an on-demand Deep Checks pipeline (Jazzer fuzz targets across 13 suites, Gitleaks, Semgrep, Trivy, OWASP ZAP, chaos failover, and zero-downtime Kubernetes upgrade/rollback testing).

```bash
VERSION=0.1.0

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
- **Feedback and bug reports:** Open an issue in [simault/releases/issues](https://github.com/simault/releases/issues).
- **License:** [MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`; **Simault Core**: server, Admin UI, CLI, Helm chart, quickstart, and client SDKs).
- **Third-Party Licensing Notice:** The default local quickstart uses **MongoDB Community Server 8.0** (`mongo:8.0`, non-FIPS 140-3), licensed by MongoDB, Inc. under the [Server Side Public License (SSPL v1)](https://www.mongodb.com/licensing/server-side-public-license). MongoDB® is a registered trademark of MongoDB, Inc.
