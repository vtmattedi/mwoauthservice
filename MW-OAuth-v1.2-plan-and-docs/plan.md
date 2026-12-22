# MW OAuth v1.2 — Centralized Provider Broker Implementation Plan

**Status:** Proposed / ready for contract freeze and implementation  
**Repository:** [`vtmattedi/mwoauthservice`](https://github.com/vtmattedi/mwoauthservice)  
**Starting point:** `feat/1.1` at `9118587379e07be15beb12d2063f672f1f295ff2` (reviewed November 6, 2026)  
**New branch:** `feat/1.2` from `feat/1.1`  
**Implementation scope:** MW OAuth backend, SQLite schema, API, tests, security/operations/docs. **No MW Identity changes. No MW Web Admin changes until the last phase.**

> This is an implementation plan, not a claim that v1.2 already exists. Explicitly freeze the decisions in P0 before implementing consumer-visible contracts. Preserve the useful v1.1 commits; do **not** publish the now-superseded v1.1 consumer contract as a release.

## 0. Executive decision and the problem to solve

MW OAuth was conceived as a central external-provider OAuth broker for **many products and many deployments**. It should relieve each deployment of external-provider OAuth client setup, consent/callback plumbing, provider secrets, token refresh and provider-specific error handling.

**Primary acceptance case:** CMapp runs at 100 clinics as 100 independently authenticated deployments **of one product**. They share one appropriately branded **CMapp Production** Google OAuth provider application, one Google-facing redirect, and common broker infrastructure; their MW client secrets, local user databases, callback destinations, provider connections and authorization boundaries remain isolated. They must not configure 100 Google OAuth client IDs/secrets or 100 Google-facing callback URIs.

**What changes from unmerged v1.1:**

| Concern | Unmerged v1.1 | v1.2 target |
|---|---|---|
| Provider Google OAuth credentials | One active Google client per `project` | Provider application owned by broker, reusable across a product's deployments |
| Consumer model | `project` with one MW client | Explicit `product` and many `deployment`s, each with independent MW client auth |
| Provider client setup | Mandatory per project | Configure once per product brand/environment; dedicated/BYOC optional later |
| Google consent callback | Shared upstream callback | Keep; transaction pins deployment and provider credential version |
| Refresh-token custody | Consumer stores and submits Google refresh token | **Broker stores encrypted refresh token**, consumer holds `connection_ref` |
| Token API | `POST /v1/oauth/google/refresh` with raw refresh token | Obtain short-lived Google access token by authorized connection reference |
| Callback payload | Google access/refresh tokens delivered | Signed reference-only completion event; no provider tokens |
| MW Identity | Optional admin federation | Same, and **no coupling to Identity OIDC clients** |
| Admin experience | Old Go BFF/React admin | Defer UI until Bun/Hono/Vite admin migration |

### Deliverable that MUST exist before code changes

Create and maintain **`docs/purpose-and-boundaries.md`** in the MW OAuth repository. This is a **separate, permanent product/architecture document** (not merely a paragraph in this plan). The companion version of this document has been drafted with this plan. It must explicitly cover:

1. The problem being solved and why a broker exists rather than direct Google integrations.
2. The CMapp 100-deployment/one-product/shared-Google-brand example.
3. Definitions of product, deployment, provider application, provider credential version, connection, and local consumer user.
4. **MW OAuth versus MW Identity** as a table and non-negotiable ownership rules.
5. Why Identity OIDC clients have **zero effect** on MW OAuth clients, tokens, provider credentials, and connections.
6. That administrative Identity token introspection is optional, narrow, and not a consumer-flow dependency.
7. Security, provider policy, provider-level blast-radius, and non-goals.

**Documentation gate:** `README.md` must introduce this purpose in its opening section and link to `docs/purpose-and-boundaries.md`. New API documentation and the implementation must agree with it. When a design PR changes these boundaries, update this document in the same PR.

---

## 1. Architectural contracts to freeze (P0)

### 1.1 Authoritative ownership model

- `product`: logical consumer product (e.g. CMapp); brand/policy boundary. A product can have many deployments.
- `deployment`: one instance of a product (e.g. Clinic A production); **authentication and isolation boundary**. Owns independent client credentials, registered backend callbacks/returns, provider connections, suspension/deletion lifecycle, audit scope and rate-limit bucket.
- `provider_application`: centrally managed Google OAuth application/brand/environment, with Google OAuth client ID and encrypted secret versions. It is assigned to products or deployments by explicit broker administration. **A deployment does not have to bring a Google client.**
- `provider_credential_version`: credential actually used for authorization and refresh; pinned before redirect. Replacing the default does not retroactively alter existing connections.
- `authorization_transaction`: random one-time state, PKCE verifier, requesting deployment, permitted callback/return URI, requested scopes and pinned provider credential version, expiry/status.
- `provider_connection`: one authorized grant, owned by exactly one deployment, with opaque `connection_ref`, actual granted scopes, status and encrypted Google refresh-token material. A connection reference is **not** a bearer credential.
- `mw_application_client`: broker-owned confidential application credential for a deployment, with versioned hashed secrets, grantable scopes, disable/rotation/revocation, and short-lived opaque broker access tokens.

**Database boundaries:** `mw_application_clients` and other broker tables MUST NOT reference Identity clients, Identity application IDs or human Identity `sub`. The `client_reference` supplied by a deployment is only a correlation value; do not interpret it as globally unique or as proof of user identity. The consumer is authoritative for its own user/connection mapping.

**Provider profile reuse:** For v1.2, default one Google provider application per *product brand and environment*, assignable to any number of that product's deployments. Cross-product sharing requires explicit operator approval and truthful identical branding; it must never happen implicitly. Production and testing use separate Google Cloud projects.

### 1.2 Flow

```text
CMapp Clinic A backend                 MW OAuth                    Google
  | POST /v1/auth/token (MW client)       |                           |
  |------------------------------------->|                           |
  |<--------- short-lived mw_at_ ---------|                           |
  | POST /v1/oauth/google/authorize      |                           |
  |------------------------------------->|                           |
  |<----------- authorization URL --------|                           |
  | browser follows Google consent ----------------------------------->|
  |                                       |<-- central callback (state,code) |
  |                                       | exchange with pinned client     |
  |                                       | encrypt+commit refresh token   |
  |<--- signed callback: connection_ref --|                           |
  | POST /v1/connections/{ref}/access-token                         |
  |------------------------------------->|-- renew if necessary -------->|
  |<---------- Google access token -------|<------ access token ----------|
```

Never redirect a Google code to a customer domain. Google-facing redirect must be the exact registered MW OAuth endpoint, e.g. `https://oauth.mattediworks.com/oauth/google/callback`. Client backend notification and browser return URLs are **separate** concepts, exactly allowlisted for the authenticated deployment.

### 1.3 No MW Identity runtime coupling

- MW OAuth creates, authenticates and rotates its **own** backend client credentials.
- Identity OIDC client creation, deletion, scopes, credentials, consent, user deletion and policy changes **do not propagate** into MW OAuth.
- `POST /v1/auth/token`, authorize, Google callback, access-token retrieval, refresh and connection lifecycle must run without Identity introspection or Identity availability.
- Existing Identity-backed admin federation (`ADMIN_AUTH_MODE=local|hybrid|federated`) may stay **solely for operator admin endpoints**. Do not route MW OAuth client tokens through Identity.
- Test with the Identity URL unreachable to prove consumer operations continue.

### 1.4 Decisions to sign off before P1

| Decision | Proposed v1.2 default | Why |
|---|---|---|
| Vault | Broker holds encrypted provider refresh tokens | Central broker responsibility |
| Provider sharing | Product/environment-scoped profiles | CMapp 100-deployment use case |
| Deployment key | Generated opaque stable `deployment_id`; friendly display name separate | Avoid identity reuse/renaming bugs |
| Client count | One confidential MW client per deployment initially, max two overlapping secrets | Preserve v1.1 client-auth foundation |
| Token TTL | Keep 900 seconds for MW broker tokens | Already implemented |
| Token scopes | Explicit allowlist per deployment; require explicit scope on token requests | Least privilege |
| Google callback | One broker callback, pinned provider client | Existing v1.1 work reusable |
| Consumer callback | HMAC-signed **reference-only** event | No long-lived provider secrets delivered |
| Refresh behavior | Broker refreshes, serializes per connection, persists rotation atomically | Prevent lost/duplicate tokens |
| Revocation | Local disconnect by default; upstream Google revocation separate, carefully scoped | Shared Google-client blast radius |
| Compatibility | v1.1 never released; prefer clean consumer contract over legacy shape | Avoid dual-model complexity |
| Implemented providers | Google only | No premature abstractions |

**Do not proceed with schema/API mutations until these are written as accepted decisions.**

---

## 2. Proposed API contract (P0 output; refine before coding)

These are proposed shapes; choose final naming once and publish as `docs/api-v1.2.md`. All consumer endpoints require TLS externally. Credential and access-token responses are `Cache-Control: no-store`; browser calls never receive machine/provider tokens.

### 2.1 Authenticate deployment (reuse implementation)

```http
POST /v1/auth/token
Authorization: Basic base64(<mw_client_id>:<mw_client_secret>)
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=google.authorize
```

Return opaque `mw_at_...` broker bearer token (`expires_in: 900`), bound to its deployment and requested scopes. Require explicit scope selection, never silently grant all available scopes; old tokens become unusable immediately after client/secret/deployment suspension as applicable.

Proposed v1.2 scopes (freeze names in P0): `google.authorize`, `google.connections.read`, `google.access_token`, `google.connections.manage`. Remove consumer use of `google.refresh`; refresh is now an **internal implementation operation**.

### 2.2 Begin authorization

```http
POST /v1/oauth/google/authorize
Authorization: Bearer mw_at_...
Content-Type: application/json

{
  "client_reference": "opaque-local-user-or-connection-correlation",
  "callback_url": "https://clinic-a.example.com/api/integrations/google/result",
  "return_url": "https://clinic-a.example.com/integrations",
  "scopes": ["https://www.googleapis.com/auth/calendar.app.created"]
}
```

Return `transaction_id`, `authorization_url`, `expires_in`. Server resolves `deployment_id` solely from the authenticated MW client, selects its product-approved Google provider application, validates exact callback/return allowlists and provider scopes, and atomically stores the transaction with the **pinned Google credential version**. Reject any `project_id`, `deployment_id`, provider client secret, or arbitrary Google token endpoint supplied in the request. `client_reference` is not authorization.

### 2.3 Provider callback / broker-owned connection

Google calls `GET /oauth/google/callback` with state/code or error. Consume state once, exchange code with pinned credential using PKCE S256, and **commit encrypted refresh-token material in a deployment-owned connection before reporting success**.

Signed backend event (example):

```json
{
  "event": "oauth.connection.authorized",
  "event_id": "evt_...",
  "transaction_id": "oauth_txn_...",
  "client_reference": "opaque-local-correlation",
  "provider": "google",
  "connection_ref": "conn_...",
  "scopes": ["https://www.googleapis.com/auth/calendar.app.created"]
}
```

The callback contains **no** Google token or MW client secret. Preserve HMAC `delivery_id.timestamp.raw_body`, signed timestamp, deduplication and exactly allowlisted HTTPS destination. A non-secret browser return is allowed only to the transaction's validated `return_url`. Consumer correlates the event to its *local*, authenticated user/request; never auto-link by email.

Google may omit `refresh_token` on subsequent grants. Do not report a reusable active connection unless the broker has the durable refresh-token material required to serve future token requests; define reauthorization/repair behavior clearly.

### 2.4 Read/use/disconnect connection

```http
GET /v1/connections/{connection_ref}
Authorization: Bearer mw_at_...   # google.connections.read
```

Return non-secret metadata (`provider`, `status`, `scopes`, timestamps). Return `404` for both nonexistent and other-deployment connections.

```http
POST /v1/connections/{connection_ref}/access-token
Authorization: Bearer mw_at_...   # google.access_token
Content-Type: application/json

{"required_scopes": ["https://www.googleapis.com/auth/calendar.app.created"]}
```

Return short-lived provider access token, token type, actual expiry and actual provider-granted scopes. `required_scopes` is an **eligibility check**, **not** a claim that the Google bearer token has been downscoped. Verify connection owner, provider profile validity, deployment grant and requested scope subset on **every** request. Store/cycle provider refresh tokens only in MW OAuth; consumer must never send one.

```http
DELETE /v1/connections/{connection_ref}
Authorization: Bearer mw_at_...   # google.connections.manage
```

Idempotently block access and erase usable token material locally; schedule any separately approved upstream revocation according to a documented policy. Do **not** blindly revoke a shared Google grant in a way that can disconnect other deployments of the same product/account.

### 2.5 Transaction status and delivery recovery

```http
GET /v1/transactions/{transaction_id}
Authorization: Bearer mw_at_...   # google.authorize
```

Return deployment-owned status only (`pending`, `authorized`, `delivery_pending`, `delivered`, `failed`, `expired`) and permitted `connection_ref` after authorization. This supports callback recovery without repeating consent. Use a durable signed-event outbox, bounded retries, last error category, and idempotent delivery identifiers.

### 2.6 Admin API (backend first, UI last)

Admin operations must be scoped and auditable; local admin is sufficient for backend development:

- Product CRUD and provider policy/scopes.
- Provider application creation, product/environment assignment and encrypted credential rotation/retirement/disabling, with impact counts and explicit destructive confirmation.
- Deployment create/disable/delete, callback/return allowlists, MW client credentials lifecycle.
- Aggregate readiness/status and sanitized audits; administrative connection metadata but never provider refresh tokens.
- New credential secrets shown **once**. Provider secrets must never be returned by GET.

Do not allow ordinary deployment clients to administer products, provider applications or another deployment.

### 2.7 Error contract

Stable, machine-readable errors and HTTP statuses: `invalid_client` (401), `invalid_token` (401), `insufficient_scope` (403), `deployment_disabled` (403), `provider_disabled` (403), `invalid_request` (400), `invalid_callback` (400), `connection_not_found` (404 non-enumerating), `reauthorization_required` (409), `credential_unavailable` (409), `rate_limited` (429 with Retry-After), `provider_rate_limited` (503), `provider_unavailable` (502/503), `delivery_pending` (recoverable status, not a reason to restart consent). No provider bodies/secrets in errors or audit.

---

## 3. Data model and migration strategy (P1)

Implement versioned SQLite migrations consistent with `internal/store/sqlite/`. Suggested tables/records:

| Record | Essential properties |
|---|---|
| `products` | ID, immutable slug, display name, enabled, timestamps |
| `deployments` | ID, product FK, label/environment, status, callbacks/returns, timestamps |
| `provider_applications` | ID, provider, brand/environment, enabled, owning product/allowed assignment, timestamps |
| `provider_credentials` | ID/ref, provider application FK, client_id, encrypted secret/key version, active/retiring/disabled, timestamps |
| `product_provider_policies` | Product/provider app assignment, allowed scopes, enablement |
| `mw_application_clients` | Deployment FK, client_id, status, allowed broker scopes, timestamps |
| `mw_application_client_secrets` | Client FK, hashed secret, active/revoked, last used |
| `mw_application_access_tokens` | Hashed token, deployment/client/secret FK, scope, expiry, revocation |
| `oauth_transactions` | Deployment FK, provider credential version, state hash, encrypted PKCE, callback/return refs, scopes, status/expiry |
| `provider_connections` | Opaque ref, deployment FK, provider credential FK, provider/account metadata if necessary, scopes, encrypted refresh token + key version, status/timestamps |
| `delivery_outbox` | Event ID, deployment, connection/transaction, signed payload data (no tokens), retry state/attempts, timestamps |

Constraints: unique generated IDs; deployment and product FK enforcement; one active credential version per provider app; token hash indexes/expiry cleanup; no shared provider connection record between deployments; transactions immutable in identity/pinned credential fields. Atomic transaction for persisting connection and outbox event.

Encryption: AES-256-GCM or a well-reviewed AEAD, separate purpose-specific keys for Google client secrets vs user refresh tokens vs callback signing vs PKCE. Random nonces, associated data binding connection/deployment/provider/credential ID, versioned keyrings, decrypt with old versions, encrypt new/rotated data with active version. Never store raw bearer tokens, provider tokens or secrets in audit/log/metrics. Prepare keyring backup and restored-data smoke tests.

**Existing v1.1 migrations:** `010_google_client_credentials.sql`, `011_application_auth.sql`, `012_project_legacy_mode.sql`, `013_remove_project_api_keys.sql` encode the old project-centric ownership. Inspect their consumers before refactoring. Prefer forward migrations if a real database must be upgraded; do not rewrite already-deployed migration history. Since v1.1 was not merged/released, a fresh-test-database path may simplify the new contract. **Never delete a deployed database or production data implicitly**; document explicit cutover/migration or an operator-approved clean install.

If moving existing connection tokens from consumer databases into the vault, that is a **separate explicit migration** with consumer consent/coordination and safe idempotent transfer; no automatic ability to retrieve another application's secrets.

---

## 4. Engineering delivery phases

### P0 — Freeze product contract and documentation (first PR/commit)

**Work:** Add `docs/purpose-and-boundaries.md`; rewrite opening README; add `docs/api-v1.2.md` with request/response DTOs, authentication, callback signatures, error/status semantics, provider-profile selection, scopes, example CMapp flow, and non-goals. Decide schema ownership, connection uniqueness/upsert rules, exact scope names, local versus upstream revocation, product brand/environment mapping, and cutover policy.

**Gate:** A reviewer can trace “CMapp product -> 100 deployments -> one Google provider application” and verify Identity OIDC clients are unrelated. No contract contradicts the purpose doc. No consumer-facing v1.1 token-delivery/refresh contract remains in the v1.2 docs.

### P1 — Product/deployment/provider application model

**Work:** Add domain types, SQLite schema/migrations and services for product, deployment, provider application/credentials and assignment policy; migrate/refactor `internal/domain`, `internal/project`, `internal/googlecred`, `internal/store/sqlite`, `internal/secretbox`. Preserve encryption and credential versioning, but remove the mandatory per-project Google client assumption. Add local-admin API; use `googlecred` only as a provider-application credential store, not as deployment ownership.

**Gate:** One CMapp provider application is assigned to 100 test deployments without duplicating Google secrets. Another product cannot read or use it without explicit permitted assignment. Rotation retains pinned old grants. All CRUD/isolation/crypto tests pass.

### P2 — Deployment-scoped machine authentication

**Work:** Refactor `internal/appauth` and its store from project-owned client to deployment-owned client. Reuse hashed one-time secrets and opaque 900-second broker tokens; explicit allowed scopes; client disable, secret revoke, token revoke, cleanup and rate limits. Implement fine-grained deployment callback/return URL allowlists and product policy restrictions.

**Gate:** Disabling Clinic A does not disable Clinic B; Clinic A's token cannot authorize or query Clinic B's objects. Secret rotation revokes issued tokens appropriately. Identity offline has no effect.

### P3 — Shared Google authorization and pinned callback

**Work:** Refactor `internal/oauth/service.go`, `internal/oauth/callback.go`, `internal/providers/google/client.go` and transaction persistence. Resolve Google credential via authenticated deployment -> product provider assignment, save pinned credential version, validate exact URLs and Google scopes, preserve one-time state and PKCE S256. Keep the single MW OAuth upstream Google callback.

**Gate:** Concurrent transactions from two deployments using the same Google OAuth client remain isolated. Replacing provider credential mid-consent does not change the client's exchange credential. No open redirect, callback swap or unauthorized destination.

### P4 — Central encrypted connection/token vault

**Work:** Implement connection state and durable encrypted provider-refresh-token custody under `internal/connections/` (new), with focused store/crypto abstractions. Persist a completed connection and outbox event atomically. Implement connection metadata, access-token retrieval, refresh-on-demand, per-connection refresh serialization across concurrent requests/processes, token cache if justified, invalid_grant/reconnect state, revocation and key rotation. **Never** accept raw Google refresh tokens from consumer APIs.

**Gate:** Two independent deployments cannot access each other's connections; concurrent refresh cannot lose a rotated token; restart/restore retains valid grants; invalid grant consistently becomes `reauthorization_required`; missing encryption keys fail closed; no provider refresh token appears in API response, callback or log.

### P5 — Durable signed callback and recovery

**Work:** Rework `internal/delivery` to send reference-only signed callbacks from durable outbox. Define retry/backoff/jitter, bounded attempt history, idempotency, statuses, transaction polling, callback misconfiguration handling, and safe browser return. Signed event body must not contain bearer tokens. Old synchronous direct token delivery is removed from the new contract.

**Gate:** Kill/restart the process between successful Google code exchange and callback delivery: broker retains connection, retries event, avoids repeating provider exchange, and polling reports recoverable status. Duplicate delivery is safe. A different deployment cannot query the transaction.

### P6 — Security/operations and release validation

**Work:** Add GitHub Actions, `go test ./...`, `go test -race ./...`, `go vet ./...`, reproducible Go build and migration/restore tests. Perform a threat-model pass focusing on shared provider credential blast radius, cross-deployment ownership, callback and SSRF abuse, provider token leakage, revocation and log/backup safety. Update `.env.example`, Docker/Stackport instructions and operator runbooks. Validate Google production branding/verification and the selected Calendar scope separately from code correctness.

**Gate:** Full automated tests green; credential/keyring backup and isolated restore exercised; two-deployment mock Google E2E green; at least one controlled real Google consent/refresh smoke test passes against a disposable eligible profile; no open high-risk findings. Produce a release checklist with explicit external prerequisites.

### P7 — Web Admin v2 integration (last; separate workstream)

**Work:** Expose product, deployment, provider application, credential rotation, readiness and connection status to the planned **Bun + Hono + Vite React** MW Web Admin. Authn for administrators may use MW Identity and scoped tokens. Build only after backend contracts and tests are stable; use typed DTOs and one-time secret forms, strong step-up for destructive operations and CSRF/cookie protections.

**Gate:** Admin UI does not own or duplicate broker domain state. Identity login credentials or OIDC clients cannot create/change MW OAuth application credentials except through an explicitly authorized *operator admin action*. Consumer broker flows never depend on admin UI or Identity.

---

## 5. Mandatory tests and adversarial cases

Use existing `internal/api/google_e2e_test.go`, `internal/appauth`, `internal/googlecred`, `internal/refresh`, `internal/store/sqlite` and `internal/delivery` tests as starting points, but rewrite expectations for v1.2 contracts.

| Category | Required cases |
|---|---|
| Shared upstream client | 100 deployments use one CMapp provider application; no 100 duplicated Google credentials |
| Ownership isolation | Deployment A's MW token cannot access B's transaction, connection, token, callback config or audit |
| Product/provider assignment | Wrong product or unassigned provider application rejected; disabled provider fails closed |
| Redirect/callback | Exact allowlists; no wildcard or attacker URLs; no redirects carrying signed/token-bearing bodies |
| Credential pinning | Rotate after redirect, exchange and refresh with original client version; disabled client fails clearly |
| PKCE/state | Single-use state, expiry, concurrent callbacks, replay, swap/mix-up protection |
| Token auth | Explicit narrow scopes, wrong client, revoked secret, 900s TTL, revocation mid-TTL, flood limits |
| Vault | AEAD tamper, wrong AAD/deployment, key-version rotation, missing key, restore, no secret logs |
| Refresh | Google success, replacement/no replacement refresh token, concurrent rotation, 429, 5xx, timeout, invalid_grant |
| Delivery | Atomic outbox, crash recovery, idempotent signed event, retries, dead-letter/operator visibility |
| Disconnect | Local deletion and access denial; document and test upstream revocation behavior for shared Google client |
| Identity independence | Identity offline or OIDC client deleted: all consumer broker flows keep working |
| CMapp example | Two mock clinics with different local users, one provider profile, independent connection refs and sync token access |

**Data security:** Test raw HTTP access/error/log output for absence of Google refresh tokens, Google client secrets and MW client secrets. Provider access tokens are returned **only** through authenticated server-to-server token retrieval, never callbacks/redirects/browser APIs.

---

## 6. Existing code to retain, replace or retire

| Code area on `feat/1.1` | Action |
|---|---|
| `internal/appauth/{service,store}.go` and `internal/store/sqlite/application_auth.go` | **Retain** hashed auth/rotation/token TTL; **change** owner from project to deployment and require scopes |
| `internal/googlecred/`, `internal/secretbox/` | **Retain** encryption/keyring/versioning; **change** Google credential ownership to provider application; add refresh-token vault keyring |
| `internal/oauth/service.go`, `callback.go`, transactions | **Retain** PKCE, state, credential pinning; **change** deployment and provider profile resolution, durable connection persistence |
| `internal/providers/google/client.go` | **Retain** Google authorization/refresh HTTP logic, guarded outbound calls |
| `internal/refresh/service.go`, `internal/api/app_refresh.go` | **Replace API contract** consumer-supplied refresh token with connection-based internal refresh service |
| `internal/delivery/signed.go` | **Retain** signed callback design; **change** event to reference-only and use persistent outbox |
| `internal/api/{app_token,public_oauth,admin_credentials,router}.go` | Update auth scopes, deployment ownership, provider app administration and routes |
| `migrations/010..013` | Inspect deployed migration assumptions; introduce forward schema or explicit fresh-install strategy |
| `internal/federation/` | **Leave intact**, optional admin-only Identity introspection; do not reuse for consumer clients |
| `README.md`, `docs/v1.1-credentials-and-refresh.md`, old v1 API reference | Replace old descriptions with v1.2 authority; keep historical v1/v1.1 docs visibly labeled historical |
| `mw-plane-control/mw-bff` / legacy web admin | **Out of scope**; do not modify; implement against new Bun/Hono UI last |

---

## 7. Constraints, trade-offs and explicit non-goals

1. The shared Google application creates a real upstream **blast radius** and may impose provider-side consent, quota, verification and refresh-token constraints. Do not promise that deployment isolation implies isolation of Google grants, branding or quota.
2. A refresh token is tied to its issuing Google client. Retiring a credential must not auto-migrate connections to the newest credential ID; reauthorize if necessary.
3. Google's documented live refresh-token limit is **100 per Google account per OAuth client ID**, not 100 deployments. Repeated authorizations with one account require lifecycle/reuse tests.
4. Google External/Testing applications can issue refresh tokens expiring after seven days for nonbasic scopes. Production/test Google Cloud projects should be separate.
5. All new provider scopes and consent branding must be accurate and approved as required. CMapp is one software product with many deployments, not a way to impersonate each clinic on Google consent.
6. Avoid premature multi-provider abstractions, dynamic client registration, automatic Identity client linking, end-user account ownership, userinfo data harvesting, calendar sync logic or public browser SDK in v1.2.
7. If existing v1.0/production consumers are present, decide their migration explicitly. Do not automatically overwrite or delete live SQLite/keyring data. v1.1 branch implementation is not itself a released compatibility obligation.
8. Do not promise all provider access tokens are intrinsically narrowed to the requested scopes; validate required scopes but report the token's actual Google scope set.

---

## 8. Definition of done (backend release gate)

- [ ] `docs/purpose-and-boundaries.md` exists, is linked from README, and states **problem + CMapp 100 deployments + Identity distinction** unambiguously.
- [ ] `docs/api-v1.2.md` is frozen and reflects actual wire requests, errors and ownership checks.
- [ ] One CMapp product can register 100 independent deployments assigned to a single broker-owned Google Production profile.
- [ ] Every deployment has independently revocable MW OAuth credentials and distinct callback/return allowlists.
- [ ] Google OAuth code exchange uses the centrally registered MW redirect and the pinned provider credential version.
- [ ] Provider refresh tokens are encrypted at rest in MW OAuth; no consumer stores/submits them under the new contract.
- [ ] Short-lived Google access tokens are returned only to authorized deployment backends for deployment-owned connections.
- [ ] Signed callback delivery is reference-only, durable, recoverable and idempotent.
- [ ] Provider connection metadata, disconnect and reauthorization lifecycle works and is documented.
- [ ] MW Identity OIDC clients have **zero lifecycle/runtime effect** on broker clients, tokens and Google integrations.
- [ ] Security, isolation, race, migration, backup/restore and real Google smoke-test results are recorded and green.
- [ ] Legacy v1.1 documents do not mislead current API consumers.
- [ ] Backend can be used and administered without the new Web Admin; Web Admin integration is a separately tracked final phase.

## 9. Agent instructions for the first implementation pass

1. Create `feat/1.2` from `feat/1.1`; leave `main` unchanged and preserve the historical v1.1 branch.
2. Commit **documentation and contract freeze first** (`docs/purpose-and-boundaries.md`, README mission paragraph, `docs/api-v1.2.md`); flag any decisions in section 1.4 that require approval rather than silently making a conflicting choice.
3. Inspect each repository file listed in section 6, identify interfaces to retain/refactor/delete, and write a minimal migration map.
4. Implement P1–P5 in focused commits with tests for each. Avoid introducing MW Identity or Web Admin dependencies.
5. Run existing and new tests after each phase; perform an adversarial code review with special attention to tenant isolation, signed callbacks, token vault safety and Google shared-client behavior.
6. Update docs alongside code. Preserve clean module ownership, small understandable Go services and lean comments for non-obvious security decisions.
7. Prepare a PR showing exact behavior changes, schema contract, risk assessment, test results, and deferred admin integration. Do not assert a successful real-Google test without actually performing it.

## References

- [MW OAuth v1.1 branch](https://github.com/vtmattedi/mwoauthservice/tree/feat/1.1)
- [CMapp Google integration](https://github.com/vtmattedi/CMAPP/blob/main/backend/app/Services/GoogleCalendarConnectionService.php)
- [CMapp provider configuration](https://github.com/vtmattedi/CMAPP/blob/main/backend/config/google_calendar.php)
- [Google OAuth 2.0](https://developers.google.com/identity/protocols/oauth2)
- [Google OAuth brand and production/testing rules](https://developers.google.com/identity/verification/authentication-policy-compliance)
- [OAuth 2.0 Security BCP, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)
