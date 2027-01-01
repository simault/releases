# Simault® Core: public releases and quickstart

**Let AI agents work without giving them your keys.** Simault gives every AI agent its own identity, adds credentials on the way so the agent never holds them, asks a person to approve risky actions, and ends an agent's access when you say so. It runs on your own servers, next to the identity provider you already have.

This repository is where you get **Simault Core**: releases, signed images, the command-line tool and the quickstart. The current release is **`v1.1.0`** (1 January 2027).

[Release page](https://github.com/simault/releases/releases/latest) · [Website](https://www.simault.com) · [Security policy](SECURITY.MD) · [Report a problem](https://github.com/simault/releases/issues)

---

## Quickstart

You need Docker or Podman, with Docker Compose 2.24.4 or later. It starts Simault, the Admin UI and a local MongoDB Community 9.0.

```bash
git clone https://github.com/simault/releases.git simault-quickstart
cd simault-quickstart/quickstart

./quickstart.sh          # start
./verify-quickstart.sh   # check it end to end
```

Then open the Admin UI at `http://127.0.0.1:3000`.

You can also download `simault-quickstart-1.1.0.tar.gz` from the release page.

> Only the latest release can be downloaded. If you have an earlier one, please upgrade: releases since `v1.0.0` have no breaking changes, and stored data stays as it is.

To use your own MongoDB 9.0 replica set (the database user needs `readWriteAnyDatabase`). It must use TLS. If its certificate comes from a private CA, add `--mongodb-ca ca.crt`:

```bash
./quickstart.sh --mongodb-uri "mongodb://<user>:<password>@<host1>:27017,<host2>:27017/?tls=true&replicaSet=<name>&authSource=admin"
```

Ports, the setup without containers and clean-up are in [quickstart/README.md](quickstart/README.md). The quickstart is not FIPS 140-3 validated.

---

## What's new in `v1.1.0`

- **Signals from your identity provider go further.** When it tells Simault that a person's access ended, the browser, gateway or SIEM that listens to Simault hears it too, and can end that person's session.
- **The quickstart works with your own MongoDB and a private CA** (`--mongodb-ca ca.crt`). A MongoDB on another machine needs `tls=true` in its address. The earlier example left that out; the script now tells you, and shows why the server stopped.
- There are no breaking changes, and stored data stays as it is.

## Fixed since `v1.0.0`

- The quickstart starts again, and Docker and Podman no longer report a healthy server as unhealthy.
- The webhook that adds the proxy to pods finds the public proxy image by itself.
- A failed DNS lookup can be retried at once.

## What's new in `v1.0.0`

| Area | What you get |
| :--- | :--- |
| **MCP gateway** | Rules per tool and per argument. A person's approval covers one call, with the values they saw |
| **Short-lived credentials** | AWS, Google Cloud, Azure, GitHub, Snowflake, Databricks, PostgreSQL, SQL Server, MongoDB, SSH and TLS certificates |
| **Kill switches** | Turn off a feature for one tenant or everywhere |
| **Security events** | Receive and send OpenID Shared Signals (SSF/CAEP) |
| **Document-level rules** | Optional checks with OpenFGA or Cedar |
| **Post-quantum cryptography** | ML-KEM key exchange and ML-DSA signatures, from Java 25 |
| **Audit** | A tamper-evident trail, with a strict mode that refuses work it can't record |

**Before you upgrade from `v0.1.0`:** `v1.0.0` and later need MongoDB 9.0. The portable bundle needs Java 25.0.4 or later. The licence has changed (see below).

**It has not had an independent security review.** Read the known gaps in [SECURITY.MD](SECURITY.MD) before you protect production secrets with it.

---

## Downloads

| What | Where |
| :--- | :--- |
| Server image (amd64, arm64) | `ghcr.io/simault/simault:1.1.0` |
| Admin UI image (amd64, arm64) | `ghcr.io/simault/simault-admin-ui:1.1.0` |
| Helm chart | `oci://ghcr.io/simault/charts/simault` (version `1.1.0`) |
| Command-line tool, with `simault proxy` and `simault mcp-gateway` | `simault-cli-1.1.0-<os>-<arch>.tar.gz` on the [release page](https://github.com/simault/releases/releases/tag/v1.1.0) |
| Portable bundle, without containers | `simault-1.1.0-<os>-<arch>.tar.gz` on the release page |
| Node.js SDK | `npm install https://github.com/simault/releases/releases/download/v1.1.0/simault-sdk-1.1.0.tgz` |
| Python SDK | `pip install https://github.com/simault/releases/releases/download/v1.1.0/simault-1.1.0-py3-none-any.whl` |

The SDKs aren't on npm or PyPI yet.

**Agent images** (amd64, arm64), each in its own repository:

| What | Image | Repository |
| :--- | :--- | :--- |
| Command-line tool | `ghcr.io/simault/cli:1.1.0` | [cli](https://github.com/simault/cli) |
| Proxy that runs beside an agent | `ghcr.io/simault/proxy:1.1.0` | [proxy](https://github.com/simault/proxy) |
| Webhook that adds the proxy to pods | `ghcr.io/simault/webhook:1.1.0` | [webhook](https://github.com/simault/webhook) |
| MCP gateway | `ghcr.io/simault/mcp-gateway:1.1.0` | [mcp-gateway](https://github.com/simault/mcp-gateway) |
| Kubernetes secrets provider | `ghcr.io/simault/k8s-provider:1.1.0` | [k8s-provider](https://github.com/simault/k8s-provider) |
| SSH relay | `ghcr.io/simault/ssh-relay:1.1.0` | [ssh-relay](https://github.com/simault/ssh-relay) |

---

## Verify before you run

Images, the chart and the checksum file are signed in GitHub Actions. You need **cosign 3 or later**: older versions answer "no signatures found".

```bash
VERSION=1.1.0
ID='https://github.com/simault/simault/.github/workflows/release.yml@.*'
ISSUER='https://token.actions.githubusercontent.com'

# An image
cosign verify "ghcr.io/simault/simault:${VERSION}" \
  --certificate-identity-regexp="$ID" --certificate-oidc-issuer="$ISSUER"

# An agent image: signed by the workflow that publishes it
cosign verify "ghcr.io/simault/proxy:${VERSION}" \
  --certificate-identity-regexp='^https://github.com/simault/releases/.github/workflows/publish-image.yml@' \
  --certificate-oidc-issuer="$ISSUER"

# Downloaded files
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
cosign verify-blob SHA256SUMS.txt --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp="$ID" --certificate-oidc-issuer="$ISSUER"

# Known vulnerabilities
trivy image --severity HIGH,CRITICAL --ignore-unfixed "ghcr.io/simault/simault:${VERSION}"
```

---

## About Simault

Simault gives every AI agent its own identity, adds credentials on the way so the agent never holds them, asks a person to approve risky actions, and ends an agent's access when you say so. It runs on your own servers, next to the identity provider you already have.

| | |
| :--- | :--- |
| **Get it** | [Latest release](https://github.com/simault/releases/releases/latest) · [Quickstart](https://github.com/simault/releases#quickstart) · [Demos](https://github.com/simault/demos) · [Website](https://www.simault.com) |
| **Needs** | MongoDB 9.0. Without containers, also Java 25.0.4 or later |
| **Licence** | Simault Core is source-available under the Business Source License 1.1 (`BUSL-1.1`). The client SDKs are `MIT` |
| **Security** | No independent security review yet. Known gaps and how to report a problem: [security policy](https://github.com/simault/releases/blob/main/SECURITY.MD) |
| **Contact** | [hello@simault.com](mailto:hello@simault.com) |

---

## Licence

- **Simault Core `v1.0.0` and later** is source-available under the Business Source License 1.1 (`BUSL-1.1`). The client SDKs are `MIT`. The licence text is in each download.
- **`v0.1.0`** was released under `MITNC-1.0`.
- The local quickstart uses MongoDB Community Server 9.0, licensed by MongoDB, Inc. under the [Server Side Public License](https://www.mongodb.com/licensing/server-side-public-license). MongoDB® is a registered trademark of MongoDB, Inc.

Questions: [hello@simault.com](mailto:hello@simault.com)
