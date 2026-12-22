# MW OAuth — Purpose, Scope, and Boundaries

**Status:** Proposed product contract for MW OAuth v1.2  
**Owner:** MW OAuth  
**Applies to:** All broker APIs, provider configurations, products, and deployments  
**Not an MW Identity design document.**

## 1. What problem are we solving?

MattediWorks operates software products with many independent installations. Each installation may need permission to use external APIs such as Google Calendar on behalf of its own users. Without a broker, every deployment must configure an external OAuth application, register callback URLs, handle secrets, implement consent and renewal, and manage provider-specific behavior.

**MW OAuth exists to centralize that external-provider integration infrastructure without centralizing the consuming product's business data or user accounts.**

Representative use case: **CMapp** can be installed separately for 100 clinics. The 100 installations represent **one product** with a common, accurately disclosed OAuth brand (for example, “CMapp by MattediWorks”), but **100 mutually isolated deployment identities and connection namespaces**. Each installation should obtain MW OAuth deployment credentials; none should need its own Google Cloud OAuth client merely to connect Google Calendar.

### Success means

1. A product owner configures and, where required, verifies a Google OAuth provider application **once** for the product's production brand.
2. Many deployments can use that provider application through a single MW OAuth redirect endpoint.
3. Every deployment independently authenticates, manages only its own connections, and receives only the provider access tokens it is authorized to use.
4. The broker safely holds upstream client secrets **and provider refresh tokens**; consumers hold only their own MW credentials and opaque connection references (plus short-lived provider access tokens when requested).
5. New provider integrations can be added without making every consumer implement provider-specific OAuth exchange/refresh logic.
6. A deployment can be revoked or deleted without granting access to another deployment; shared upstream Google credentials do not imply shared data or connection ownership.

## 2. What MW OAuth is, and is not

**MW OAuth is:** an external-provider authorization and token broker for backend applications. It owns provider applications/credentials, broker application credentials, authorization transactions, provider connection records and encrypted provider refresh tokens, token renewal, provider-specific error translation, and integration-policy enforcement.

**MW OAuth is not:** a human Identity Provider, an MW user directory, SSO, user registration, password/passkey recovery, an OIDC login service for consumer applications, a customer-management database, or a Google Calendar synchronization engine. It does not own appointment data, the user's identity in CMapp, or CMapp's mapping between users and calendar IDs.

## 3. Exact distinction from MW Identity

| Topic | MW Identity | MW OAuth |
|---|---|---|
| Human login / SSO | **Owns** | Does not implement |
| OIDC applications / OAuth clients for login | **Owns** | Does not read or synchronize |
| MW human account credentials and sessions | **Owns** | Does not store |
| `iss`, `sub`, `email_verified`, auth assurance | **Owns** | No dependency in consumer flows |
| Backend credentials for external integrations | Does not own | **Owns**, per deployment |
| Google OAuth web client / consent configuration | Does not own | **Owns** via provider application |
| Provider grants / Google refresh tokens | Does not own | **Owns** via provider connections |
| Google access-token renewal | Does not own | **Owns** |
| Consumer's local user and domain records | Neither | Neither |

**Non-negotiable isolation invariant:** Creating, updating, disabling, rotating, or deleting an **MW Identity OIDC client** MUST have **zero effect** on MW OAuth products, deployment credentials, provider applications, connections, access tokens, or Google renewal. There is no shared client registry, no shared client ID, no provisioning bridge, and no Identity foreign key in the broker's consumer model.

**Optional administrative integration:** MW OAuth may accept MW Identity-issued, properly scoped *operator* access tokens on administrative endpoints, using Identity introspection, or support local administration. This is strictly an administration trust boundary. It does not authorize broker consumer operations, and loss of Identity availability must not interrupt issuing MW OAuth machine tokens, provider authorization callbacks, or provider access-token retrieval/renewal.

For example, CMapp may or may not use MW Identity for staff login. Either way, the CMapp deployment authenticates to MW OAuth with its **own MW OAuth client credentials**. The staff member's Google connection is an MW OAuth connection owned by that deployment; the mapping from this connection to the staff user remains in CMapp.

## 4. Domain vocabulary

- **Product:** A logical software product with a consistent external-provider brand and policy, e.g. `CMapp`. It may have many deployments.
- **Deployment:** One independent installed instance of a product, e.g. `cmapp/clinic-a/production`. It owns its MW OAuth client credential versions, allowed callback/return URLs, and connections. A deployment is not an MW Identity OAuth client.
- **Provider application:** A broker-owned external OAuth application configuration, e.g. `CMapp Google Production`. Holds Google Cloud client ID, encrypted secret, brand/environment metadata, and credential versions. May be assigned to many deployments within eligible product/brand boundaries.
- **Provider credential version:** One Google OAuth client-secret/client-ID version used for a particular authorization and future refresh. Pin it at transaction creation; do not silently switch existing grants to another client ID.
- **Authorization transaction:** One-time state/PKCE, originating deployment, callback and return routing, requested scopes, and pinned provider credential; it expires and must not be replayed.
- **Provider connection:** A specific authorized external-provider grant owned by exactly one deployment, referenced by an opaque `connection_ref`, with actual granted scopes, status and encrypted refresh-token material.
- **MW OAuth application token:** Short-lived broker bearer token issued to a deployment through MW OAuth client credentials, scoped to broker APIs. Never interchangeable with an Identity-issued token or a Google-issued access token.

**Provider application sharing is a configuration decision, not a tenant-sharing decision.** Sharing a Google OAuth client does not permit access across deployment boundaries.

## 5. Operating example: 100 CMapp clinics

```text
Google Cloud project: CMapp Production
  OAuth branding: CMapp by MattediWorks
  Google OAuth web client: one centrally managed production client
                    |
                    v
MW OAuth
  Provider application: cmapp-google-production
  Product: CMapp (allowed Google scopes/policies)
    Deployment: clinic-a-prod -> MW Client A -> Connection refs A.*
    Deployment: clinic-b-prod -> MW Client B -> Connection refs B.*
    ...
    Deployment: clinic-100-prod -> MW Client 100 -> Connection refs 100.*
                    |
                    v
Each CMapp installation
  Own database, users, permissions, calendar mapping and sync jobs
  Own backend MW OAuth credentials (not Google client credentials)
```

Google sends every authorization to MW OAuth's **single registered upstream redirect URI**, not to each clinic's domain. MW OAuth correlates the request to the originating deployment using one-time transaction state, then delivers a signed, *non-secret* connection notification to that deployment's exact-allowlisted callback. The consuming application verifies the notification and binds the connection reference to its locally authenticated user.

## 6. Boundaries and non-goals for v1.2

- Google is the only provider implemented initially; don't build speculative universal adapters.
- This service does not replace MW Identity or introduce a shared account registry.
- No direct browser access to MW OAuth machine credentials, refresh tokens or provider access-token endpoints.
- No Google Calendar domain/business logic or user/calendar mappings in MW OAuth.
- No automatic sharing or merging of connections between deployments even when the same Google account and upstream client are involved.
- Bring-your-own Google client is an *optional later capability*; a normal CMapp deployment MUST NOT need it.
- Admin UI rewrite (Bun/Hono/Vite React) is a **later integration**; backend development must be testable through APIs and local admin without new Web Admin.
- Provider consent-screen branding and Google verification requirements still apply. Shared clients are appropriate for the same truthful product identity, not a mechanism to disguise unrelated brands or data use.

## 7. Provider-specific limitations and operational risks

- Maintain separate Google Cloud projects for production and testing in accordance with Google guidance; do not reuse a testing project for production deployments.
- Google refresh tokens are bound to the issuing OAuth client. The 100-token limit is **per Google account and OAuth client ID**, not a 100-deployment limit; repeated authorizations by the same account can invalidate older tokens.
- Revoking a Google grant upstream can have **shared-client effects**. A deployment's normal disconnect removes/invalidates its broker-held connection locally; upstream revocation must be a separate, explicitly designed operation with documented consequences.
- All product installations under one provider application inherit shared upstream availability, provider-level quotas, brand and verification constraints. Expose dedicated profiles when isolation is justified.
- Scope requests and branding must accurately describe the product and comply with Google's consent/verification requirements.

## 8. Why not direct integration with Google?

Direct integration remains possible for a single deployment, but it would multiply provider configuration, secret handling, callback registration and token-renewal logic across every installation of the same product. MW OAuth deliberately trades a more sensitive central credential-vault responsibility for consistent integration, operational control, auditable isolation, and reusable product-level OAuth branding.

**Design priority:** shared provider configuration + isolated deployments + centralized refresh-token custody, with explicit security boundaries. Do not simplify the broker into a per-deployment Google client-secret repository.

## 9. Documentation ownership and change control

This document states the **product purpose and architecture boundary**. Changes that alter upstream credential ownership, deployment isolation, token custody, MW Identity independence, or the CMapp 100-deployment use case require updating this document **before** changing the API contract or schema. `plan.md` defines implementation phases; API reference defines precise wire formats and error codes. None should contradict the others.

## References

- [CMapp source repository](https://github.com/vtmattedi/CMAPP) — current Google Calendar integration and per-installation configuration.
- [MW OAuth `feat/1.1`](https://github.com/vtmattedi/mwoauthservice/tree/feat/1.1) — initial application-token, Google credential and refresh implementation.
- [Google OAuth 2.0 documentation](https://developers.google.com/identity/protocols/oauth2) — refresh-token behavior and limits.
- [Google OAuth branding and verification requirements](https://developers.google.com/identity/verification/authentication-policy-compliance) — truthful branding and production/testing separation.
- [RFC 9700 OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700) — PKCE, redirect, state and token security.
