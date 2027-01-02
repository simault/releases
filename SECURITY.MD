# Security Policy for Simault®

Simault stands between AI agents and the credentials they depend on, so we hold its own security to a higher standard than most software. This document is written for the security architects, platform teams and auditors who evaluate it. It sets out the controls in place today, the limitations we know of and how to mitigate them, and how to report a vulnerability to us in confidence.

Latest release: `v1.1.0`. Simault has not yet had an independent security review. Evaluate the [known security gaps](#️-known-security-gaps) against your own threat model before using it to protect production secrets.

**On this page:** [Security at a glance](#-security-at-a-glance) · [Security architecture](#️-security-architecture) · [Known security gaps](#️-known-security-gaps) · [Reporting a vulnerability](#-reporting-a-vulnerability) · [Supported versions](#-supported-versions) · [Production hardening checklist](#-production-hardening-checklist)

---

## 🔎 Security at a Glance

| Principle | How Simault applies it |
| :--- | :--- |
| **Encrypt before storage** | Secret values are encrypted inside Simault, before they reach the database. MongoDB and its backups hold only ciphertext |
| **Deny by default** | A request for a secret is refused unless a policy explicitly allows it, and an explicit `DENY` always wins |
| **Bind every native token** | A native agent token is useless without the session key that signs each request, and that key never crosses the network |
| **Keep credentials short-lived** | Access tokens and generated secrets last one hour by default, and dynamic database logins end with their lease |
| **Isolate every tenant** | Each tenant has its own database, data key and admin key, and every query is checked against the tenant making it |
| **Revoke promptly** | An administrator can end an app's tokens, suspend a tenant or revoke a delegated agent without redeploying anything |
| **Leave evidence** | Security events go into a hash-chained audit trail, which is also signed when a signing key is configured |

---

## 🛡️ Security Architecture

### 1. Encryption at rest
* **Client-side encryption:** Simault encrypts secrets and agent public keys with **MongoDB explicit Client-Side Field Level Encryption (CSFLE)** before writing them. MongoDB stores only ciphertext (BSON binary subtype 6), so neither a database administrator nor a stolen backup reveals a secret value.
* **Algorithm:** `AEAD_AES_256_CBC_HMAC_SHA_512-Random`. Encrypting the same value twice produces different ciphertext, so equal secrets cannot be recognised. Values written by earlier builds with the deterministic variant remain readable.
* **Key hierarchy:** A data encryption key in the key vault (`simault_keyvault.__keyVault`) is wrapped by a master key. With the `local` provider, the master key is a 96-byte file, and whoever holds both that file and access to the database can decrypt everything. In `vault.environment=production` (the Helm chart default), the `local` provider is therefore accepted only with `vault.security.key-custody=platform-secret`, which declares that the platform holds the key file as a Secret, and key files are checked strictly against the key file standard.
* **Master key escrow:** The dependency-free CLI (`simault master-key generate|verify|split|combine`) verifies key files against the server's own check values and provides offline M-of-N escrow through **Shamir's Secret Sharing (GF(2^8))**.
* **Cloud KMS and workload identity:** AWS, GCP, Azure and KMIP can each supply the master key. When no static KMS credentials are configured, Simault obtains them dynamically from the platform (AWS IRSA, AWS EKS Pod Identity, Azure Workload Identity or the GCP metadata server). It also verifies at startup that the data key can be unwrapped, so a broken IAM grant or key URI fails fast. Both paths are unit-tested, but **live end-to-end verification against a real cloud KMS account is still pending**.
* **Master key rotation:** `POST /api/admin/keys/rewrap` wraps the data key again under the configured master key without rewriting any secrets. A local key file is rotated by loading the new key alongside the old one (`vault.security.master-key-id`, `previous-master-keys`), rewrapping, and then retiring the old file. Simault refuses to start if any data key is wrapped by a master key that is not loaded.

### 2. Short-lived secrets and tokens
* **Bounded lifetimes:** Secrets and access tokens live for one hour by default, and the period is configurable. MongoDB TTL indexes delete expired secrets, and Simault also checks their age on every use, so a delay in MongoDB's clean-up never extends their life.
* **Single-use registration:** Registration tokens work once and expire after 15 minutes by default (`vault.mongodb.ttl.pending`).
* **Administrator-supplied secrets:** A secret stored through the `stored` engine is the exception. It does not expire, and only an administrator replaces it. It is encrypted like every other secret, and the Admin API never returns it.
* **Atomic rotation:** A rotation replaces a secret in one atomic write, and rotations of the same app run one at a time across all replicas.
* **No silent replacement:** A stored secret that cannot be decrypted, for example during a KMS outage, is reported as an error and never quietly replaced.

### 3. Identity and access control

#### Administrators
* **Admin API:** `vault.admin.auth` selects one of three authentication modes:
  * `keys` (default): a shared API key in the `X-ADMIN-KEY` header, compared in constant time. Simault does not start without one, or without an audience (`vault.auth.audience`). An optional read-only operator key (`vault.admin.read-only-api-key`) is accepted on `GET` admin routes only and refused on every route that changes something.
  * `openshift`: an OpenShift bearer token, validated through TokenReview and SubjectAccessReviews on the `simault.com` resources `vaults` and `tenants`.
  * `oidc`: a JWT from any OpenID Connect provider, validated offline against the issuer's cached JWKS. Only asymmetric algorithms are accepted: `none` and symmetric `HS*` are rejected, and `EdDSA` is excluded in FIPS mode. Issuer, audience, expiry, issue time and lifetime are strictly checked, key refreshes for an unknown `kid` are rate-limited, roles map to operator or tenant access, and the audit trail names the individual.

#### Agents and workloads
* **Agent keys:** Each app registers a PEM-encoded Ed25519, ECDSA (P-256 or P-384) or RSA (2048 to 8192 bits) public key, checked at registration and rotation. In FIPS 140-3 mode, only ECDSA and RSA are accepted. A key expires after 90 days unless the agent rotates it with a request signed by both the old and the new key.
* **Agent authentication:** To obtain an access token, an agent signs `appId:timestamp:audience`, where the audience identifies the deployment (`vault.auth.audience`). Simault rejects a request made for another audience or more than 60 seconds from its own clock, and accepts each signed request **once**, so a captured request cannot be replayed against this deployment or another. An unknown app and a wrong signature receive the same `401`, and Simault does the same decryption and signature check for both, which narrows, but does not eliminate, what response times reveal.
* **Mandatory token binding:** Every native agent token is bound at sign-in to a post-quantum hybrid (`X25519MLKEM768`), `X25519` or `ECDH-P256` key agreement (`ECDH-P256` in FIPS 140-3 mode), and the agent's signature covers that choice. Unbound native tokens are refused. Each request carries an HMAC proof (`X-AGENT-PROOF`) under a session key that never crosses the network. The proof of a request that changes something, such as `POST /api/secrets/{appId}/rotate`, is accepted once across the whole deployment.
* **Sealed responses:** To an agent with a native token, secret values are always returned sealed with AES-256-GCM under a key derived from the session key and bound to the request. A proxy that terminates TLS sees only ciphertext.
* **Tokens at rest:** Access tokens are not stored. They are sealed with AES-256-GCM under a key that is itself encrypted with the data key. Registration tokens are stored only as SHA-256 hashes. Reading the database does not yield a token the API accepts.
* **Kubernetes attestation:** With `vault.attestation.kubernetes.enabled=true`, the pods of an app bound to a namespace and service account create their keys in memory and register them with a projected service-account token issued for Simault's audience and verified through the TokenReview API. Each pod holds one active key at a time, and signing a new request with a superseded key quarantines the pod.
* **Client API:** Every request needs an access token issued for the same `appId` (`X-AGENT-TOKEN`, with `X-AGENT-PROOF` for a bound token). Simault checks on each one that the app, or the pod's key, is still active.

#### Federation and delegation
* **Workload Authorization Grant (WAG):** RFC 7523 `jwt-bearer` token exchange (`/api/oauth/token`, `/api/t/{tenantId}/oauth/token`) works against the workload identity providers each tenant chooses to trust. It supports RFC 9449 DPoP proof-of-possession, optional or required per issuer, SPIFFE X.509-SVID verification, AWS IAM attestation through STS `GetCallerIdentity`, short-lived ES256 assertions with a published JWKS, and revocation per issuer and per subject.
* **Forwarded client certificates:** The `X-SSL-Client-Cert` header is accepted only when `vault.wag.x509.trust-forwarded-cert-header` is turned on (it is off by default) **and** the TCP peer is listed in `vault.network.trusted-proxies`, which prevents certificate spoofing.
* **Delegated agents (RFC 8693 token exchange, `act`):** An agent acts for a person by presenting that person's token (`subject_token`, from a `USER_OIDC` issuer such as Okta, Entra ID or Dex) together with its own assertion (`actor_token`).
  * Impersonation, meaning a request without an `actor_token`, is refused. A person's token is never accepted as a workload's, or an agent's as a person's.
  * The token issued names the person as subject and the agent in `act`. Its scopes and apps are the intersection of both issuers' allowances, it expires no later than the person's token, and DPoP binds it to the agent's key.
  * Revoking the person or the agent, or disabling either issuer, ends it at once.
  * Audit records name both (`wag:<issuer>:<person>;act=wag:<issuer>:<agent>`), and policies can match `act_subject` and `act_issuer_id`.
* **DPoP server nonces (RFC 9449 §8/§9):** With `vault.wag.dpop.nonce-required=true`, every DPoP proof at the token endpoint and `/api/secrets` must carry a nonce that Simault issued, so a proof cannot be signed in advance and used later. Nonces are scoped to a tenant, expire after 300 seconds (`vault.wag.dpop.nonce-lifetime-seconds`) and are valid on every replica without shared state. `simault proxy` handles the exchange automatically.

#### Authorization, credentials and revocation
* **Access policies:** Attribute-based policies (app, resource, action, client address as CIDR, and signed context claims) are enforced on the client API with **unconditional default-deny**. A request is refused unless an explicit `ALLOW` matches, and an explicit `DENY` always overrides it.
* **Dynamic credentials (`credentials.db`, `credentials.pki`, `credentials.ssh`, `credentials.cloud`):** `credentials.db` issues a short-lived database login for each lease and drops it when the lease expires or is revoked. PostgreSQL, Microsoft SQL Server and MongoDB are built in; Oracle and MySQL/MariaDB work with JDBC drivers you supply (`vault.databases.driver-dir`). Target hosts are restricted by `vault.databases.allowed-hosts` (required in production, alongside TLS), checked against cloud metadata and link-local addresses and Simault's own MongoDB, and DNS-pinned when dialled. A lease is recorded before its credential is created and removed only after revocation succeeds, so a crash cannot leave an orphaned database user.
* **Revocation:** Removing or re-registering an app ends its tokens immediately and deletes its pod keys and secret, along with any tokens stored by earlier builds. Simault first waits for a rotation in flight, so nothing is left behind. `POST /api/admin/apps/{appId}/revoke-tokens` ends all of an app's tokens and revokes its pod keys without removing the app.
* **Detection and containment:** Every sign-in, key registration, rotation and revocation is recorded in the audit trail with the key's fingerprint and the client address. Anomalies raise alerts in the log, a metric, the Admin API and an optional signed webhook (`https://` only in production). They include a key used from a new network, a pod key used away from its pod, a burst of failed signatures, and a rotation signed with an old key. Events lost to a saturated queue are counted in `simault.security.events.dropped`. Administrators can restrict each app to known networks, end all its tokens at once, and have pod keys refused away from their pod.

#### Request and input protection
* **Outbound request (SSRF) protection:** Every outbound HTTP fetch (OIDC discovery, JWKS, SPIFFE trust bundles, AWS STS, external secret engines) goes through one hardened client, `SafeHttp`. It follows no redirects, bounds the size and duration of every read, and requires HTTPS in production. It blocks cloud metadata endpoints, link-local, loopback, RFC 1918, CGNAT (`100.64.0.0/10`) and IPv6 ULA (`fc00::/7`) addresses, obfuscated IP encodings, and host names that resolve to internal addresses.
* **Strict request paths:** A path containing `%`, `;`, a backslash, an empty segment or a dot segment is refused with `400` before any other check. This closes a bypass in earlier builds, where such paths could reach the MCP endpoints without the admin key and any endpoint without rate limiting.
* **Input validation:** App IDs, policy IDs and key names are restricted to letters, digits, `_` and `-`.
* **Rate limiting:** Token, admin and secret endpoints are limited per client address (`429` with `Retry-After`), which slows brute-force attempts against the admin key and tokens.
* **Least disclosure:** The app list never contains registration tokens or key material, and error responses never contain exception details.
* **Continuous fuzzing:** **14 Jazzer suites (41 `@FuzzTest` targets)** exercise the parsers that handle untrusted input, including JWT, JWKS, OIDC, DPoP, SPIFFE, AWS STS, SSH keys, Kubernetes attestation, policies and access tokens. Their committed regression corpora are replayed on every `mvn verify`.

### 4. Tenant isolation
* **Separate databases:** Each tenant's data lives in a MongoDB database of its own (`simault_t_<tenantId>`, from `vault.mongodb.database-prefix`; the default tenant's is `simault_t_default`). The control plane (tenant registry, deployment metadata, token sealing keys) and every tenant's audit trail, usage and cluster counters live in the system database (`vault.mongodb.system-database`, default `simault_system`), and data keys in the key vault (`vault.mongodb.key-vault-database`, default `simault_keyvault`). Installations that share a MongoDB each take their own database prefix, so they never share a database.
* **Separate encryption keys:** Each tenant has its own data key, and deleting a tenant deletes that key, which leaves its data unreadable even in backups. A tenant is tied to its key by key ID, never by name, so two deployments that share a key vault cannot adopt or delete each other's keys.
* **Separate admin keys:** Each tenant has its own admin key, stored as a hash, which works in that tenant only. The operator key (`VAULT_ADMIN_API_KEY`) works in every tenant and is the only key that can manage tenants or rewrap data keys.
* **Checked queries:** Every tenant-aware collection is opened through `TenantCollections`, which checks each filter, document, update and aggregation against the current tenant and refuses, before MongoDB is reached, anything that could touch another tenant's documents. A build rule (`TenantIsolationArchitectureTest`) stops any other class from opening a collection itself and lists the few deliberately cross-tenant ones.
* **Ciphertext enforced by the database:** Collection validators make MongoDB itself refuse a secret value, public key, WAG signing key or token sealing key that is not CSFLE ciphertext, whichever client writes it.
* **Unambiguous tenant context:** The tenant comes from the path for admin calls (`/api/t/{tenantId}/admin`), from the signed request for token requests (`tenantId:appId:timestamp:audience`), and from the access token itself for secret reads.
* **Operator separation:** With `vault.tenants.operator-access=false`, the operator key manages tenants but cannot act inside a named one.
* **Suspension:** A suspended tenant's agents get no new tokens, the tokens they hold stop working, and its admin key is refused until the tenant is resumed. Other replicas follow within about five seconds.
* **Tenant database connections:** Each tenant registers its own connections for `credentials.db`, subject to `vault.databases.allowed-hosts` (host names, `*.suffix` or CIDR ranges), and never touches Simault's own MongoDB.
* **Fair use and limits:** A tenant can be given an allowance of authenticated requests per minute. Requests that fail authentication are not charged to it, so nobody else can spend it. The number of apps and policies per tenant is capped, at most `vault.auth.max-concurrent` token requests are processed at once (the rest get `503`), and bodies over `vault.http.max-request-bytes` are refused before parsing.
* **Closing the default tenant:** With `vault.tenants.default-enabled=false`, requests that name no tenant are refused, along with the default tenant's admin routes.
* **Idle tenant clean-up (off by default):** With `vault.tenants.idle-collection-ttl` set (for example `P60D`), a named tenant with no app, active pod key or token for that long loses its apps, secrets, tokens, nonces, pod keys and leases collections. Its policies, audit trail, locks, tenant record, admin key and data key are kept. A registry lock ensures that an app registration is never lost to the clean-up. Deleting a tenant also keeps its audit trail until it expires.
* **Upgrading:** This layout starts only on an empty MongoDB or on its own data. Simault refuses to start on the earlier layout (the `encryption_vault` database of builds up to `0.1.0-beta.1`) rather than migrating it: install fresh, or keep running the earlier build.
* **Limit of the guarantee:** Every tenant has its own database and data key, but all tenants share one MongoDB user and one master key. Isolation is enforced by Simault, not by MongoDB, and Simault itself can decrypt every tenant's data. Customers who need cluster-level separation should each have a dedicated installation.

### 5. Logging and audit integrity
* **Redaction:** Every application log message and stack trace passes through a redaction pattern, on the console and in `app.log`. It masks bearer and DPoP credentials, Simault's own key, token, proof and signature headers, values after `token=`, `password=`, `secret=`, `sessionKey=`, `mcp_key=` and `tenant_key=`, MongoDB URI passwords, PEM private keys, and any JSON field whose name contains `key`, `token`, `password`, `pwd` or `secret`.
* **Defence in depth:** Application code does not log secret values, tokens or the admin key in the first place. Redaction is a backstop, not the primary control.
* **Verifiable audit log:** Hash-chained audit records go to a dedicated `simault.audit` logger (console and `audit.log`), which escapes line breaks and keeps every field exactly as written, so the chain can be verified offline (`AuditVerifier`).
* **Tested on every build:** `LogRedactionTest` runs events through the real logging configuration, so a broken redaction pattern or a corrupted audit line fails the build.

### 6. Network and proxy hardening
* **Trusted proxies:** A `vault.network.trusted-proxies` range must be at least /8 (IPv4) or /7 (IPv6). A broader one would let most of the address space declare its own client address, so Simault refuses to start with it.
* **IPv6-aware rate limits:** External IPv6 clients share one allowance per /64, so a host cannot gain a fresh one by changing address within its network. Internal IPv6 clients (unique local, link-local, loopback and `vault.ratelimit.per-address-networks`) are counted individually.

---

## ⚠️ Known Security Gaps

We publish our limitations because you need them to make a sound risk decision. Each one below comes with its impact and what you can do about it today.

| # | Gap | Impact | What you can do |
| :--- | :--- | :--- | :--- |
| 1 | By default, address rate limits are counted in memory by each replica (`vault.ratelimit.scope=replica`) | With N replicas, the effective limit per address is up to N times higher. Behind a proxy that is not listed as trusted, all callers share one address. Failed-signature alerts (`FAILURE_BURST`) do hold across replicas | Set `vault.ratelimit.scope=deployment` to share limits across replicas, list your proxies in `vault.network.trusted-proxies`, or add a limiter at the edge |
| 2 | TLS inside the pod is off by default, except with `tls.openshiftServiceCA`, which Simault Enterprise turns on | Traffic between the proxy and Simault, including admin keys, OAuth bearer tokens and metadata, crosses the cluster network in clear text. Native agent secrets stay sealed end to end | Turn on `tls.enabled` or `tls.openshiftServiceCA` |
| 3 | In `keys` mode, operators share API keys (`VAULT_ADMIN_API_KEY`, and optionally `VAULT_ADMIN_READ_ONLY_API_KEY`) | The audit trail cannot tell which person acted | Use `vault.admin.auth=oidc` or `openshift`, which record individuals. Where `keys` mode stays, isolate the read-only key |
| 4 | The health endpoint (`/actuator/health`) on the management port (`9090`) needs no authentication, so that the kubelet can probe it | Anyone who can reach that port can read health status. Metrics are never served on the API port (`8080`) and need a bearer token (`VAULT_METRICS_SCRAPE_TOKEN`); without one they are off | Keep the management port off public ingress, and set `networkPolicy.enabled=true` with `management.ingressFrom` limited to Prometheus (the Helm chart requires this in production) |
| 5 | IP conditions and per-app network allowlists rely on the TCP peer address, or on `X-Forwarded-For` when the peer is a trusted proxy | Behind an unlisted proxy, checks see the proxy and not the client. A listed address can claim to be any client | List only your proxies' own addresses in `vault.network.trusted-proxies` |
| 6 | Cloud KMS support, including workload identity, the startup check and rewrapping, is unit-tested but not yet verified end to end against a live cloud account | A problem specific to a provider could surface only in your environment | Validate against a staging account with your KMS before production cutover |
| 7 | The audit trail (kept 90 days by default) is hash-chained per replica but stored on the same MongoDB deployment as the data it describes. It is signed with HMAC-SHA256 only when `vault.audit.signing-key` is set | Restoring or deleting a tenant cannot touch it, but someone with write access to the system database could delete records or cut off the end of a chain | Set `vault.audit.signing-key`, verify with `GET /api/admin/security-events/verify`, and ship `simault.audit` or signed alert webhooks to external immutable storage, where a truncated chain can be detected |
| 8 | Address rate limits are shared by all tenants. Tenant request allowances are separate | Where tenants share a client address, one of them can use up its limit for the others | Give each tenant its own egress address, or add a limiter at the edge |
| 9 | The operator key opens every tenant unless `vault.tenants.operator-access=false`. Even then, the operator can delete a tenant, replace its admin key and holds the master key that wraps every tenant's data key | Compromise of the operator key or the master key affects every tenant | Protect the operator key more strictly than any tenant key, turn operator access off, and give tenant administrators their own keys |
| 10 | A copied pod key can be detected but not prevented, because there is no hardware attestation (TPM/HSM) | A key copied out of a running pod works until it is used elsewhere or a superseded key triggers quarantine. A copied service-account token can register a key from another host, which the address check does not catch | Restrict each app to known networks, and set `vault.detection.pod-key-address=enforce` where agents reach Simault without NAT. The pod's next sign-in quarantines a key registered elsewhere |
| 11 | By default, the proof of a read (`GET`) is not remembered, so it stays valid for `vault.auth.proof-max-age` (60 seconds) | A captured read can be replayed within that time, although its answer stays sealed for the agent. Requests that change something are accepted once across all replicas | Set `vault.auth.replay-protect-reads=true`, which costs one database write per read. For WAG, set `vault.wag.dpop.nonce-required=true` |
| 12 | Federated WAG/OAuth tokens can be plain bearer tokens unless the trusted issuer requires DPoP. Native agent tokens are always bound | A copied bearer token works until it expires | Set `requireDpop=true` on trusted issuers, and `vault.wag.dpop.nonce-required=true` for fresh server nonces |

---

## 🐛 Reporting a Vulnerability

We value the work of security researchers and welcome responsible disclosure. If you believe you have found a vulnerability, **please do not open a public issue**. Report it to us privately, so that we can protect users before the details become known.

* **Email:** hello@simault.com
* **Subject:** `[VULN] Simault - <Short Description>`

**What to include**
* The steps needed to reproduce the issue, and the version you tested.
* A proof of concept, such as a script or `curl` commands.
* Your assessment of the impact, for example "allows unauthorized secret retrieval" or "bypasses log redaction".

**What to expect from us**

| Stage | Our target |
| :--- | :--- |
| **Acknowledgment** | Within 48 hours |
| **Assessment** | Severity and an estimated timeline for a fix within 5 business days |
| **Fix and disclosure** | Once the fix is released, we credit you in the release notes, with your permission |

### Out of scope

* Attacks that require physical access to the server, such as taking the master key file from its disk.
* Social engineering of employees.
* Denial of service that does not exploit a flaw in the code.
* The items listed under [Known Security Gaps](#️-known-security-gaps), unless you have found a more severe variant.

---

## 📦 Supported Versions

Security fixes go into the next release. Earlier releases are not patched, and only the latest release can be downloaded, so we recommend staying on the latest version.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.0` | ✅ | Latest public Simault Core release |
| `1.0.2` | ❌ | Superseded by `1.1.0` |
| `1.0.1` | ❌ | Superseded by `1.1.0` |
| `1.0.0` | ❌ | Superseded by `1.1.0` |
| `0.1.0` | ❌ | Superseded by `1.1.0` |
| `0.1.0-beta.*` | ❌ | Retired beta builds (superseded by `1.1.0`) |

---

## ✅ Production Hardening Checklist

Simault's security also depends on how it is deployed. Work through this list before running it anywhere other than a developer machine.

### Keys and encryption
1. **Admin key:** Set `VAULT_ADMIN_API_KEY` to a random value of at least 32 characters (`openssl rand -hex 32`). Never reuse `super-secret-admin-password-123`, which appeared in older documentation.
2. **Master key:** Set `VAULT_ENVIRONMENT=production` (the Helm chart default) and use a KMS where possible. If the platform holds a local key file as a Secret (`vault.security.key-custody=platform-secret`):
   * Encrypt etcd and limit who may read Secrets.
   * Follow the key file standard: exactly 96 random bytes, mode `600`, or `440` on Kubernetes.
   * Keep the file out of the image and version control, and back it up separately from the database. **Losing it makes all stored data unreadable.**

### Network and transport
3. **Transport security:** Put Simault behind a reverse proxy or ingress with TLS 1.2 or later.
4. **Network exposure:** Do not expose the service port publicly. Restrict `/api/admin/**` at the network layer, and keep `/actuator` on its own port (`MANAGEMENT_SERVER_PORT`; the Helm chart uses 9090).
5. **MongoDB:** Enable authentication and TLS.
6. **Rate limiting:** Review the `vault.ratelimit.*` limits. With several replicas or a proxy in front, also set `vault.network.trusted-proxies`, or use a limiter at the edge.
7. **Flood protection:** Review `vault.auth.max-concurrent` and the tenant limits, and put an edge rate limiter or WAF in front of the service. Simault bounds the damage of a flood; it does not stop the traffic.

### Identity and access
8. **Audience:** Set `VAULT_AUTH_AUDIENCE` to the deployment's public URL, and never give two environments the same value. Deployments that share an audience accept each other's token requests.
9. **Clock synchronisation:** Keep server and agent clocks in step. Token requests fail when they differ by more than 60 seconds (`vault.auth.max-clock-skew`). `GET /api/auth/time` returns the server's time.
10. **Policies:** Create an explicit `ALLOW` policy for each app, resource and action. An app without a matching one is refused.
11. **Default tenant:** If all apps live in named tenants, set `VAULT_TENANTS_DEFAULT_ENABLED=false`. Use the operator key only to manage tenants and rotate the master key.
12. **Federated tokens:** For WAG issuers, set `requireDpop=true` and `vault.wag.dpop.nonce-required=true`, so that federated tokens are bound as well. Native agent tokens always are.
13. **Dynamic database credentials:** Set `VAULT_DATABASES_ALLOWED_HOSTS` to the exact host names, `*.suffix` domains or CIDR ranges tenants may connect to (required in production, alongside TLS). Grant each registered admin connection only the user-management privileges its database roles need.

### Monitoring and response
14. **Alerts and containment:** Set `vault.detection.webhook-url` and `vault.detection.webhook-secret` to send alerts off the host. Set per-app network allowlists where agents sign in from known ranges, and `vault.detection.pod-key-address=enforce` for in-cluster pod keys when agents reach Simault directly without NAT.
15. **Log files:** Protect `logs/app.log`, `logs/audit.log` and their rolled files as carefully as the host itself, and ship `simault.audit` lines to external immutable storage.
16. **Log level:** Keep the root level at `INFO` in production.
