# Security Policy for Simault®

Simault is a secrets service, so its own security posture matters more than most. This document describes the controls that exist today, the gaps we know about, and how to report a vulnerability.

Latest release: `v1.1.0`. Simault has not yet had an independent security review. Review the gaps listed below before using it to protect production secrets.

## 🛡️ Security Architecture

### 1. Encryption at rest
* **Client-side encryption:** Secrets and agent public keys are encrypted in the application with **MongoDB explicit Client-Side Field Level Encryption** before they are written. MongoDB stores only ciphertext (BSON binary subtype 6), so a database administrator or a stolen backup does not reveal secret values.
* **Algorithm:** `AEAD_AES_256_CBC_HMAC_SHA_512-Random`. Equal plaintexts produce different ciphertexts. Values written by earlier builds with the deterministic variant remain readable.
* **Key hierarchy:** A data encryption key in the key vault (`simault_keyvault.__keyVault`) is wrapped by a master key. With the `local` provider the master key is a 96-byte file: whoever holds that file and database access can decrypt everything. In `vault.environment=production` (the Helm chart default), the `local` provider is accepted only with `vault.security.key-custody=platform-secret`, which says the platform holds the key file as a Secret, and local key files are checked strictly against the key file standard. The zero-dependency CLI (`simault master-key generate|verify|split|combine`) provides strict key verification matching server check values and offline **Shamir's Secret Sharing (GF(2^8))** M-of-N master-key escrow.
* **Cloud KMS & Workload Identity:** AWS, GCP, Azure and KMIP can be configured as the master key source. When static KMS credentials are omitted, `EncryptionConfig` / `KeyUtils.loadKmsProviderPropertySuppliers` wires zero-dependency dynamic `kmsProviderPropertySuppliers` (AWS IRSA, AWS EKS Pod Identity, Azure Workload Identity, and GCP metadata server), and `TenantKeyService.verifyCloudKmsDefaultDataKey` verifies DEK unwrap at startup so broken cloud IAM or key URIs fail fast. Both static and workload-identity paths are unit-tested, but **live end-to-end verification against a real cloud KMS account is still pending**.
* **Master key rotation:** `POST /api/admin/keys/rewrap` wraps the data key again with the configured master key, without rewriting secrets. Local key files can be rotated by loading the new key alongside the old one (`vault.security.master-key-id`, `previous-master-keys`), rewrapping, and retiring the old file; startup refuses to run if any data key is wrapped by a master key that is not loaded.

### 2. Short-lived secrets and tokens
* Secrets and access tokens live for one hour by default (configurable). MongoDB TTL indexes delete stored secrets, and the application checks age on every use, so the delay of MongoDB's TTL monitor does not extend their life.
* Registration tokens are single use and expire after 15 minutes by default (`vault.mongodb.ttl.pending`).
* A secret that an administrator stores (the `stored` engine) is the exception: it does not expire and is replaced only by the administrator. It is encrypted like every other secret and never returned by the Admin API.
* Rotation replaces a secret in one atomic write, and rotations of the same app run one at a time across all replicas.
* A stored secret that cannot be decrypted (for example during a KMS outage) is reported as an error. It is never silently replaced.

### 3. Access control
* **Admin API:** supports three authentication modes via `vault.admin.auth`:
  * `keys` (default): a shared API key in the `X-ADMIN-KEY` header, compared in constant time. The application does not start without one, or without an audience (`vault.auth.audience`). An optional read-only operator key (`vault.admin.read-only-api-key`) is accepted on `GET` admin routes only and refused on all mutating routes.
  * `openshift`: `Authorization: Bearer <OpenShift token>` validated via `OpenShiftAccess` (TokenReview + SubjectAccessReviews on `simault.com` `vaults` and `tenants`).
  * `oidc`: vendor-neutral OIDC / Dex Bearer JWTs validated offline via `OidcAccess` (using shared `JwksSupport` and `BoundedJwksHttp`) against the issuer's cached JWKS with an asymmetric-only algorithm allowlist (rejecting `none` and symmetric `HS*`, excluding `EdDSA` in FIPS mode), strict `iss`/`aud`/`exp`/`nbf`/`iat`/lifetime checks, rate-limited JWKS refresh on unknown `kid`, role-to-operator/tenant mapping, and per-user audit principals (`AdminCaller.PRINCIPAL`).
* **Agent authentication:** each app registers an Ed25519, ECDSA (P-256, P-384) or RSA public key (ECDSA or RSA in FIPS 140-3 mode), which expires after 90 days unless the agent rotates it (signed by the old and the new key). To get an access token, the agent signs `appId:timestamp:audience` with that key, where the audience identifies the deployment (`vault.auth.audience`). The server rejects a request made for another audience, rejects timestamps more than 60 seconds from its own clock, and accepts each signed request **once**, so a captured request cannot be replayed here or against another deployment. An unknown app and a wrong signature get the same `401` response, and the server does the same decryption and signature check for both, which narrows (but does not remove) what response time reveals.
* **Tokens at rest:** access tokens are not stored: they are sealed with AES-256-GCM under a key that is itself encrypted with the data key. Registration tokens are stored only as SHA-256 hashes. Reading the database does not yield a token the API accepts.
* **Detection and containment:** every sign-in, key registration, rotation and revocation is recorded in an audit trail with the key's fingerprint and the client address. Anomalies (a key from a new network, a pod key used away from its pod, bursts of failed signatures, a rotation signed with an old key) raise alerts in the log, a metric, the Admin API and an optional signed webhook (which must use `https://` in `vault.environment=production`). Saturated audit/webhook queues increment `simault.security.events.dropped`. Administrators can limit each app to networks, end all of an app's tokens at once, and have pod keys refused away from their pod.
* **Token binding (mandatory):** every native agent token is unconditionally bound at sign-in to a post-quantum hybrid (`X25519MLKEM768`), `X25519`, or `ECDH-P256` key agreement (`sessionKeyAlg`, covered by its signature; `ECDH-P256` in FIPS 140-3 mode). Unbound native agent tokens are refused. Every token works only with a per-request HMAC proof (`X-AGENT-PROOF`) under a session key that never crosses the network, and mutating requests (such as `POST /api/secrets/{appId}/rotate`) are accepted once across the whole deployment (each proof is recorded in MongoDB until it expires). Secret values are always returned sealed with AES-256-GCM under a key derived from the session key and bound to the request, so a proxy that terminates TLS sees only ciphertext.
* **Kubernetes key registration:** when `vault.attestation.kubernetes.enabled=true`, pods of an app bound to a Kubernetes namespace and service account create keys in memory and register them with a projected service-account token issued for Simault's audience, verified via the TokenReview API. Each pod holds one active key at a time; signing a new request with a superseded key quarantines the pod.
* **Workload Authorization Grant (WAG) & federated workload attestation (`com.simault.wag`):** supports RFC 7523 `jwt-bearer` token exchange (`/api/oauth/token`, `/api/t/{tenantId}/oauth/token`) against tenant-configured trusted Workload IdPs with optional or per-issuer RFC 9449 DPoP proof-of-possession (`WagCrypto`, `dpop_jkt` binding), SPIFFE X.509-SVID verification (`SpiffeSvidVerifier`), AWS IAM STS `GetCallerIdentity` attestation (`AwsIamAttestationVerifier`), Role B short-lived ES256 assertion minting + JWKS (`WagIssuerController`), and per-issuer / per-subject revocation (`WorkloadRevocationRepository`). Forwarded client certificate headers (`X-SSL-Client-Cert`, `vault.wag.x509.trust-forwarded-cert-header=false` by default) are accepted only when explicitly enabled **and** the TCP peer matches `vault.network.trusted-proxies`, preventing client certificate spoofing.
* **Delegated agents (RFC 8693 token exchange, `act`):** `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` accepts a person's token (`subject_token`, from a `USER_OIDC` issuer such as Okta, Entra ID or Dex) together with an agent's own assertion (`actor_token`). Impersonation (no `actor_token`) is refused, a person's token is never accepted as a workload assertion, and an agent's token is never accepted as a person's. The token issued names the person as subject and the agent in `act`; its scopes and apps are the intersection of both issuers' allowances; it expires no later than the person's token; DPoP binds it to the agent's key; and revoking either the person or the agent (or disabling either issuer) ends it at once. Audit records name both (`wag:<issuer>:<person>;act=wag:<issuer>:<agent>`) and policies can match `act_subject` / `act_issuer_id`.
* **DPoP server nonces (RFC 9449 §8/§9):** with `vault.wag.dpop.nonce-required=true` every DPoP proof at the token endpoint and `/api/secrets` must carry a nonce Simault issued (`DPoP-Nonce` header; `use_dpop_nonce` error otherwise), so a proof cannot be signed in advance and used later. Nonces are sealed under the shared token key ring, scoped to a tenant and expire after `vault.wag.dpop.nonce-lifetime-seconds` (300 s), so every replica accepts every other replica's nonces without shared state. `simault proxy` retries with the server's nonce at token endpoints and remembers resource servers' nonces.
* **Outbound SSRF defense (`SafeHttp`):** all outbound HTTP fetches (OIDC discovery, JWKS, SPIFFE trust bundles, AWS STS, external secret engines) are validated by `com.simault.common.SafeHttp` (`Redirect.NEVER`, size- and time-bounded reads): blocks cloud instance/pod metadata endpoints (AWS IMDS/ECS/EKS Pod Identity, GCP, Azure), link-local, loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), embedded/obfuscated IP encodings, and DNS-resolved internal IPs, and enforces HTTPS-only in `vault.environment=production`.
* **Untrusted parser hardening (fuzzing):** **14 Jazzer `*FuzzTest` suites (41 `@FuzzTest` targets)** covering JWT/JWKS/OIDC, WAG/DPoP, SPIFFE X.509-SVID, AWS IAM STS, SSH public keys (`SshPublicKeyFuzzTest`), identifiers, Kubernetes attestation, audit chain, client address, path sanity, policy evaluation, access token codec, token binding, and key parsing replay committed regression corpora on every `mvn verify`.
* **Agent keys:** a public key must be a PEM-encoded Ed25519, ECDSA (P-256 or P-384), or RSA (2048 to 8192 bits) key, checked at registration and rotation (ECDSA and RSA only in FIPS 140-3 mode).
* **Client API:** requires an access token in `X-AGENT-TOKEN` that was issued for the same `appId` (plus `X-AGENT-PROOF` for bound tokens), and checks on every request that the app (and `tokensValidAfter`), or the pod's key, is still active.
* **Revocation:** removing or re-registering an app ends its tokens immediately and deletes its pod keys, stored tokens of earlier builds, and secret. It waits for a rotation of that app that is in flight, so the rotation cannot leave a secret or database user behind. `POST /api/admin/apps/{appId}/revoke-tokens` ends all tokens of an app and revokes its pod keys without removing the app.
* **Access policies:** attribute-based policies (app, resource, action, client address as CIDR, signed context claims) are stored in MongoDB and enforced on the client API with **unconditional default-deny**: a request is refused unless an explicit `ALLOW` policy matches, and an explicit `DENY` always overrides `ALLOW`.
* **Rate limiting:** token, admin and secret endpoints are limited per client address (`429` with `Retry-After`), which slows brute-force attempts against the admin key and tokens.
* **Dynamic credentials (`credentials.db`, `credentials.pki`, `credentials.ssh`, `credentials.cloud`):** `credentials.db` mints short-lived, per-lease database logins (PostgreSQL, Microsoft SQL Server, and MongoDB built-in; customer-supplied Oracle and MySQL/MariaDB JDBC drivers via `vault.databases.driver-dir`) and drops each user on lease expiry or revocation. Target hosts are restricted by `vault.databases.allowed-hosts` (required in production alongside TLS), validated against cloud metadata/link-local addresses and Simault's own MongoDB, and DNS-pinned at dial time. Leases are recorded before credential creation and removed only after revocation succeeds, so crashes cannot leave orphaned database users.
* **Request paths:** a path containing `%`, `;`, a backslash, an empty segment or a dot segment is refused with `400` before any other check. The filters decide from the path as sent and the router from the decoded path, so such spellings previously reached the MCP endpoints without the admin key and every endpoint without rate limiting.
* **Input validation:** app IDs, policy IDs and key names are restricted to letters, digits, `_` and `-`.
* **Least disclosure:** the app list never contains registration tokens or key material, and error responses never contain exception details.

### 4. Tenant isolation
* **Model:** one deployment can hold several tenants. Each tenant's data lives in a MongoDB database of its own (`simault_t_<tenantId>`, from `vault.mongodb.database-prefix`; the default tenant's is `simault_t_default`) with the same collection names in each. The control plane (tenant registry, deployment metadata, token sealing keys) and every tenant's audit trail, usage and cluster counters live in the system database (`vault.mongodb.system-database`, default `simault_system`), and the data keys in the key vault (`vault.mongodb.key-vault-database`, default `simault_keyvault`). Every tenant-aware collection is opened through `TenantCollections` for the current tenant. MongoDB itself refuses a secret value, public key, WAG signing key or token sealing key that is not CSFLE ciphertext: collection validators check every write, from any client. Installations sharing a MongoDB each take their own `vault.mongodb.database-prefix`, so they never share a database.
* **Upgrading:** this layout starts only on an empty MongoDB or on its own data. Startup refuses data written in an earlier layout (the `encryption_vault` database of builds up to `0.1.0-beta.1`) rather than migrating it: install fresh, or keep running the earlier build.
* **Idle tenant cleanup (off by default):** with `vault.tenants.idle-collection-ttl` set (for example `P60D`), a named tenant with no app, no active pod key and no token for that long loses its apps, secrets, tokens, nonces, pod keys and leases collections. Its policies, audit trail and locks are kept, as are the tenant record, admin key and data key. The check and the drop hold the tenant's registry lock, which every app registration takes, so a registration is never lost to the drop. Each drop raises the tenant's `collectionsEpoch`, and every replica recreates a collection's indexes before using it again. Deleting a tenant keeps its audit trail until it expires.
* **Query checks:** every tenant-aware collection is opened through `TenantCollections`, which checks each filter, document, update and aggregation against the current tenant and refuses, before MongoDB is reached, anything that could touch another tenant's documents. A build rule (`TenantIsolationArchitectureTest`) keeps every other class from opening a collection itself and lists the few deliberately cross-tenant ones.
* **Where the tenant comes from:** the path for admin calls (`/api/t/{tenantId}/admin`), the signed request for token requests (the agent signs `tenantId:appId:timestamp:audience`), and the access token itself for secret reads.
* **Keys:** each tenant has its own admin key, stored as a hash, which works in that tenant only. The operator key (`VAULT_ADMIN_API_KEY`) works in every tenant and is the only key that can manage tenants or rewrap data keys.
* **Encryption:** each tenant has its own data key. Deleting a tenant deletes its data key, so its data is unreadable even in backups.
* **Dynamic database credentials (`credentials.db`):** each tenant registers its own database connections subject to `vault.databases.allowed-hosts` (hostnames, `*.suffix`, or CIDR ranges; required in production alongside TLS), never touching Simault's own MongoDB.
* **Tenant keys:** a tenant is tied to its data key by the key ID in its tenant document, never by name, so two deployments that share a key vault cannot adopt or delete each other's keys.
* **Suspension:** the SaaS admin can suspend a tenant. Its agents get no tokens, the tokens they hold stop working, and its admin key is refused, until it is resumed. Other replicas follow within about five seconds.
* **Operator kept out:** with `vault.tenants.operator-access=false` the operator key manages tenants but cannot act inside a named one.
* **Fair use:** a tenant can be given an allowance of authenticated requests per minute. Requests that fail authentication are not charged to it, so the allowance cannot be spent by someone else.
* **Closing the default tenant:** with `vault.tenants.default-enabled=false`, requests that name no tenant are refused, along with the default-tenant admin routes.
* **Bounds on misuse:** tenants are capped in apps and policies, at most `vault.auth.max-concurrent` token requests are worked on at once (the rest get `503`), and request bodies over `vault.http.max-request-bytes` are refused before parsing.
* **Limit of the guarantee:** each tenant has its own database and data key, but all tenants share one MongoDB user and one master key. Isolation is enforced by the application (verified by `TenantIsolationArchitectureTest`), not by MongoDB, and Simault itself can decrypt every tenant's data. A dedicated installation per customer gives cluster-level separation.

### 5. Log redaction and audit log integrity (Log4j 2)
* Every application log message and stack trace passes through a redaction pattern in both the `Console` and `File` (`app.log`) appenders. It masks the value after `Bearer `, `Authorization: DPoP `, `DPoP:`, `token=`, `password=`, `secret=`, `sessionKey=`, `mcp_key=`, `tenant_key=`, `X-ADMIN-KEY:`, `X-AGENT-TOKEN:`, `X-AGENT-PROOF:`, `X-Simault-Signature:`, MongoDB URI passwords, PEM `PRIVATE KEY` blocks, and the value of any JSON field whose name contains `key`, `token`, `password`, `pwd` or `secret`.
* Hash-chained audit records are emitted on a dedicated `simault.audit` logger (`additivity="false"`) to `AuditConsole` and `AuditFile` (`audit.log`) using a CRLF-escaping layout without redaction regexes so canonical JSON fields (`keyKind`, `keyId`, `keyFingerprint`, `secretEngine`) are preserved verbatim for offline hash-chain verification (`AuditVerifier`).
* `LogRedactionTest` runs events through the real appender layouts from `log4j2.xml`, so a broken redaction pattern or corrupted audit line fails the build.
* Application code does not log secret values, tokens or the admin key. Redaction is a backstop, not the primary control.

### 6. Network & proxy hardening
* **Trusted proxies:** a `vault.network.trusted-proxies` range must be at least /8 (IPv4) or /7 (IPv6); a broader one would let most of the address space set its own client address, and Simault refuses to start with it.
* **Rate limits by IPv6 network:** IPv6 clients from outside share one bucket per /64, so a host cannot take a fresh allowance with each address of its /64. Internal IPv6 clients (unique local, link-local, loopback, and `vault.ratelimit.per-address-networks`) are counted per address.

---

## ⚠️ Known Security Gaps

| # | Gap | Impact |
| :--- | :--- | :--- |
| 1 | Address rate limits default to in-memory per instance (`vault.ratelimit.scope=replica`), though `vault.ratelimit.scope=deployment` enables cross-replica shared limits in MongoDB. Failed-signature alerts (`FAILURE_BURST`) hold across replicas. | In `replica` mode, across N replicas effective per-IP limits are up to N times higher, and behind a proxy all callers share one address unless listed in `vault.network.trusted-proxies`. Set `vault.ratelimit.scope=deployment` or add an edge limiter for strict global limits. |
| 2 | TLS in the pod is off by default (`tls.enabled`, or `tls.openshiftServiceCA`, which Simault Enterprise turns on). | With it off, traffic between the proxy and Simault (such as admin keys, OAuth bearer tokens, and metadata — native agent secrets remain sealed end-to-end) crosses the cluster network in clear text. |
| 3 | In `keys` mode, operator identity uses shared API keys (`VAULT_ADMIN_API_KEY`, optional `VAULT_ADMIN_READ_ONLY_API_KEY`) rather than per-user tokens. | No per-human operator identity in audit logs in `keys` mode; enable `vault.admin.auth=oidc` (OIDC/Dex/enterprise IdP JWTs) or `vault.admin.auth=openshift` (OpenShift RBAC) for per-human audit principals, or isolate the read-only key where `keys` mode is used. |
| 4 | Management health probes (`/actuator/health`) on `:9090` are unauthenticated for kubelet probes; `/actuator/metrics` and `/actuator/prometheus` are never served on the API port (`:8080`) and require Bearer token authentication (`VAULT_METRICS_SCRAPE_TOKEN`) on `:9090` (disabled when unset). | Keep `management.port` (`9090`) off public ingress and enable `networkPolicy.enabled=true` with `management.ingressFrom` scoped exclusively to Prometheus (required by the Helm chart in production). |
| 5 | The `ip_range` condition and per-app network allowlists use the TCP peer address, or the `X-Forwarded-For` address when the peer is in `vault.network.trusted-proxies`. | Behind a proxy that is not listed, IP checks see the proxy. A listed address can claim to be any client, so the list must hold only the proxies' own addresses. |
| 6 | Cloud KMS configuration, zero-dependency Workload Identity (`kmsProviderPropertySuppliers` for AWS IRSA/EKS Pod Identity, Azure Workload Identity, GCP metadata), startup DEK unwrap check, and rewrap wiring are unit-tested, but live cloud KMS E2E verification is still pending. | Validate against a real staging cloud KMS account before production cutover. |
| 7 | The audit trail (`audit_events`, kept 90 days by default) is per-replica hash-chained (`AuditChain`, HMAC-SHA256 signed when `vault.audit.signing-key` is configured, verifiable via `GET /api/admin/security-events/verify`). It lives in the system database (`simault_system`), apart from tenant databases, but on the same MongoDB deployment. | Restoring or deleting a tenant cannot touch it, but someone with write access to the system database can truncate a chain from the tail or delete records; configure `vault.audit.signing-key` and ship `simault.audit` (`audit.log` / stdout) or signed alert webhooks to external immutable storage so truncation is detected externally. |
| 8 | Address rate limits are shared by all tenants (tenant allowances in `TenantUsageService` are separate). | One tenant can use up a shared address rate limit for a client address unless each tenant connects from distinct egress IPs or an edge limiter is added. |
| 9 | The operator key opens every tenant unless `vault.tenants.operator-access=false`. Even then it can delete a tenant, replace its admin key, and hold the master key that wraps every tenant's data key. | Treat it as more sensitive than any tenant key, and give tenant administrators their own key. |
| 10 | Copied pod keys cannot be prevented, only caught. | Pod keys live in memory and are tied to their pod, but there is no hardware attestation (TPM/HSM): a key copied out of a running pod works until used elsewhere or until a superseded key triggers quarantine. A copied service-account token can register a key from another host that the address check does not catch, since the key's address is where it was registered from; per-app allowed networks limit that, and the pod's next sign-in quarantines it. |
| 11 | Safe (`GET`) bound request proofs are stateless within `vault.auth.proof-max-age` (60 seconds); mutating (`POST /rotate`) proofs are recorded in MongoDB and accepted once across all replicas. | A captured `GET` proof can be replayed for 60 seconds (answer stays sealed for the agent); mutating replays are rejected on every replica. WAG DPoP proofs can be pinned to fresh server nonces with `vault.wag.dpop.nonce-required=true`. |
| 12 | Native agent tokens are always sender-constrained (mandatory token binding + sealed secrets), whereas federated WAG/OAuth tokens can be bearer tokens unless `requireDpop=true` is set on the trusted issuer. | A copied bearer WAG token works until expiry over TLS. Enable `requireDpop=true` on trusted WAG issuers and `vault.wag.dpop.nonce-required=true` to require DPoP proof-of-possession with fresh server nonces. |

---

## 🐛 Reporting a Vulnerability

We strongly encourage responsible disclosure of security vulnerabilities.

**1. Private Disclosure**
If you discover a vulnerability, please **DO NOT** open a public issue on GitHub.
* **Email:** hello@simault.com
* **Subject:** `[VULN] Simault - <Short Description>`

**2. What to Include**
* Step-by-step instructions to reproduce the issue.
* Proof-of-concept (PoC) scripts or `curl` commands.
* Impact assessment (e.g., "Allows unauthorized secret retrieval" or "Bypasses log redaction").

**3. Response Timeline**
* **Acknowledgment:** We aim to acknowledge reports within 48 hours.
* **Assessment:** We will assess the severity and provide an estimated timeline for a fix within 5 business days.
* **Fix & Disclosure:** Once a patch is released, we will credit you (with your permission) in the release notes.

---

## 🚫 Out of Scope

The following are generally considered out of scope for security reports:
* Attacks requiring physical access to the server (e.g., stealing `master-key.txt` from the disk).
* Social engineering attacks against employees.
* Denial of Service (DoS) attacks that do not exploit a code vulnerability.
* The items already listed under Known Security Gaps, unless you have found a more severe variant.

---

## 📦 Supported Versions

Security fixes go into the next release. Earlier releases are not patched, and only the latest release can be downloaded.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.0` | ✅ | Latest public Simault Core release |
| `1.0.2` | ❌ | Superseded by `1.1.0` |
| `1.0.1` | ❌ | Superseded by `1.1.0` |
| `1.0.0` | ❌ | Superseded by `1.1.0` |
| `0.1.0` | ❌ | Superseded by `1.1.0` |
| `0.1.0-beta.*` | ❌ | Retired beta builds (superseded by `1.1.0`) |

---

## ✅ Critical Configuration Checks

Before running Simault anywhere other than a developer machine:

1.  **Admin key:** Set `VAULT_ADMIN_API_KEY` to a randomly generated value of at least 32 characters (`openssl rand -hex 32`). Never reuse `super-secret-admin-password-123`, which appeared in older documentation.
2.  **Master key:** Set `VAULT_ENVIRONMENT=production` (the Helm chart default) and use a KMS where possible. With the local key file held as a platform Secret (`vault.security.key-custody=platform-secret`), encrypt etcd, limit who may read Secrets, follow the key file standard (exactly 96 random bytes, mode `600` or `440` on Kubernetes), keep it out of the image and out of version control, and back it up separately from the database. Losing it makes all stored data unreadable.
3.  **Transport security:** Put Simault behind a reverse proxy or ingress with TLS 1.2 or later.
4.  **Network exposure:** Do not expose the service port publicly. Restrict `/api/admin/**` at the network layer, and keep `/actuator` on its own port (`MANAGEMENT_SERVER_PORT`; the Helm chart uses 9090).
5.  **MongoDB:** Enable authentication and TLS on MongoDB.
6.  **Log level:** Keep the root level at `INFO` in production.
7.  **Log files:** Protect `logs/app.log`, `logs/audit.log`, and their rolled files with the same care as the application host, and ship `simault.audit` lines to external immutable log storage.
8.  **Clock sync:** Keep server and agent clocks synchronized. Token requests fail when they differ by more than 60 seconds (`vault.auth.max-clock-skew`); `GET /api/auth/time` returns the server's clock.
9.  **Audience:** Set `VAULT_AUTH_AUDIENCE` to the deployment's public URL, and never give two environments the same value. Two deployments that share an audience accept each other's token requests.
10. **Policies:** Access policies are unconditionally default-deny. Create explicit `ALLOW` policies per app, resource, and action; apps without a matching `ALLOW` policy are refused.
11. **Rate limiting:** Review the `vault.ratelimit.*` limits. With several replicas or a proxy in front, also set `vault.network.trusted-proxies` or use an edge rate limiter.
12. **Default tenant:** if all apps live in named tenants, set `VAULT_TENANTS_DEFAULT_ENABLED=false`. Use the operator key only to manage tenants and rotate the master key.
13. **Flood protection:** review `vault.auth.max-concurrent` and the tenant limits, and put an edge rate limiter or WAF in front of the service. Simault bounds the damage of a flood; it does not stop the traffic.
14. **Dynamic database credentials (`credentials.db`):** Set `VAULT_DATABASES_ALLOWED_HOSTS` (`vault.databases.allowed-hosts`) to the exact database hostnames, `*.suffix` domains, or CIDR ranges tenants may connect to (required in production alongside TLS), and grant each registered admin connection only the narrowest user-management privileges needed for its database roles.
15. **Token binding & DPoP:** Native agent token binding (`X25519MLKEM768` / `X25519` / `ECDH-P256`) and sealed secret responses are unconditionally enforced. For federated WAG issuers, also set `requireDpop=true` and `vault.wag.dpop.nonce-required=true` so every federated token is sender-constrained with server nonces.
16. **Detection and containment:** Configure `vault.detection.webhook-url` and `vault.detection.webhook-secret` to ship alerts off the host, set per-app network allowlists where agents sign in from known ranges, and set `vault.detection.pod-key-address=enforce` for in-cluster Kubernetes pod keys when agents reach Simault directly without NAT.
