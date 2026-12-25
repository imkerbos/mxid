# Architecture

Reading order: start with the [README architecture diagram](../README.md#architecture), then come here for the deeper breakdown of why each layer exists and where to extend it.

## Process layout

MXID is one Go binary serving:

- Backend REST API at `/api/v1/{console,portal,openapi}/...`
- Public bootstrap endpoint at `/api/v1/system/bootstrap` (pre-auth)
- Protocol gateway at `/protocol/{oidc,saml,cas,jwt}/...`
- Static console + portal SPAs (mounted in production builds)

The SPAs are independent pnpm workspaces (`web/apps/{console,portal}`) sharing a third workspace (`web/packages/shared`) for API client, i18n, and UI primitives.

## Layered packages

```
app/                         real entrypoint: app.Run() + adapter glue (~1300 LOC god-file, intentional per
                             project memory — importable so the EE module can reuse it)
cmd/server/                  thin main() shim that calls app.Run()
internal/
├── bootstrap/               viper config, gorm wiring, migrations, snowflake IDs, router (+/readyz), logger
├── domain/                  one package per business capability
│   ├── user/                local accounts, MFA, password history
│   ├── tenant/              the single default tenant record (see "Tenant column" below)
│   ├── app/                 SP registration + protocol_config + access policy
│   ├── authn/               login orchestration, captcha, MFA challenge, login policy, global logout seam
│   ├── passkey/             WebAuthn passkeys: second factor for login MFA and step-up (go-webauthn)
│   ├── audit/               tamper-proof audit chain (capture plugin → chainer → anchors, see below)
│   ├── setting/             hot-reload runtime config (the central knob)
│   ├── consent/             OIDC scope consent grants
│   ├── appaccess/           per-app allow/deny rules
│   ├── approle/             per-app role bindings
│   ├── access/              JIT privileged access (eligibility → request → approval → binding)
│   ├── conditionalaccess/   conditional-access policies (EE runtime-gated)
│   ├── auditalert/          turns selected audit events into outbound alerts (outbox-backed, cooled down)
│   ├── offboarding/         leaver workflow: L1 SSO cut / L3 review checklist / L2 deprovision seam
│   ├── provisioning/        per-app outbound-provisioning config (SCIM connector config; connector is EE)
│   ├── oidckey/             provider-level OIDC signing keyset with active/passive rotation
│   ├── resourceserver/      RFC 8707 resource registry (the `aud` of resource-bound access tokens) and its scopes
│   ├── platformconfig/      pre-tenant config: license token, install fingerprint (see below)
│   ├── dashboard/           console dashboard aggregate queries
│   ├── apitoken/            headless API tokens
│   ├── org/                 org tree (departments)
│   ├── group/               static + dynamic user groups
│   ├── permission/          role-based authz primitive
│   └── upload/              binary asset store (icons / logos → mxid_upload, bytea, ≤2 MB)
├── protocol/                stateless protocol handlers
│   ├── oidcop/              OIDC provider built on zitadel/oidc v3 (authorize, token, userinfo,
│   │                        introspect, revoke, jwks, discovery)
│   ├── oidclogout/          OIDC RP-initiated end_session + back-channel logout dispatch
│   ├── saml/                metadata, sso (POST + redirect bindings), slo, per-user SessionIndexStore
│   ├── cas/                 login, validate, serviceValidate, p3/serviceValidate, proxy, logout
│   └── resolver/            AppResolver / IdentityResolver / SessionResolver interfaces — protocols
│                            read domain state without importing domain packages
├── gateway/                 HTTP boundary
│   ├── console/             admin REST surface (CRUD over domain)
│   └── portal/              end-user REST + SSO bounce + magic-link / SMS / password-reset
├── middleware/              cors, csrf, security headers, request-id, structured logger,
│                            rate-limit, feature gate (RequireFeature), tenant override
└── outbox/                  transactional outbox: durable at-least-once side-effect delivery
pkg/                         ~30 reusable libs; the load-bearing ones:
├── safehttp/                SSRF-guarded HTTP client — MANDATORY for all outbound requests
├── saferedirect/            fail-closed validators for return_to / RelayState / CAS service URLs
├── tenantscope/             gorm plugin: automatic fail-closed tenant row scoping
├── tenantctx/               effective tenant_id from gin.Context
├── authz/                   role + scope check primitives (authz.Require / authz.Protect)
├── externalidp/             external-IdP login framework: IdP CRUD, OAuth state, login / bind / link
│                            flows; connectors register into its DefaultRegistry
│   └── oidc/                generic OIDC upstream connector (free, both editions)
├── dlock/                   Postgres advisory-lock leader election for single-writer jobs
├── ratelimit/               Redis-backed brute-force limiter keyed by (purpose, identifier)
├── secure/                  wrapper types that suppress secrets in String()/encoding
├── resourceid/              resource-identifier and resource-token-lifetime rules shared by the
│                            registry, the app validator and the OIDC engine
├── crypto/                  AES-GCM, bcrypt, HMAC, Ed25519 helpers
├── errcode/                 single registry: domain sentinel → (HTTP status, stable numeric code)
├── dberr/                   persistence error sentinels (not-found etc.) without gorm imports
├── response/                API envelope + MapError / InternalError conventions
├── auditctx/                request-scoped actor identity carried via context for audit writes
├── auditsink/               off-host audit mirror (RFC 5424 syslog); NEVER blocks the audit write
├── mask/                    PII redaction helpers for API responses
├── ssoflow/                 one-time SSO login-confirmation tokens
├── metrics/                 Prometheus RED metrics + /metrics handler
├── geoip/                   IP → city/country for the audit pipeline
├── event/                   in-process pub-sub bus (at-most-once — see outbox)
├── session/                 redis-backed session manager
├── urlswap/                 canonical-URL resolution (admin setting → defaults → request-host swap)
├── mailer/ sms/ snowflake/  SMTP + templates, SMS senders, globally unique IDs
├── updatecheck/ version/    release update check, build-time identity
└── ee/                      license verification, feature gate, EE registry seam (see Editions)
```

Note: the external-IdP **framework** (`pkg/externalidp`) ships in CE: `app` imports it and it mounts
its routes through `registry.RegisterInit`. It sits under `pkg/` because the EE module, a separate Go
module, registers its Lark and Teams connectors (`mxid-ee/features/externalidp/providers`) into
`externalidp.DefaultRegistry`. CE registers one connector, `pkg/externalidp/oidc`, which `app` also
imports, so both editions carry it.

- **Per-type license flag.** A connector registers with `Register` (free) or `RegisterLicensed`
  (needs the `external_idp` feature); `Registry.RequiresLicense` answers from that, so no list of
  type names exists anywhere else. `Service.requireTypeLicense` is the one rule: creating an IdP
  of a licensed type, or enabling one, without the feature returns `ErrLicenseRequired`, which the
  admin handlers send as the same 403 / `NumEEFeatureRequired` the `RequireFeature` middleware
  does. Login, bind, disable and delete never check it, so an IdP set up under a lapsed license
  keeps working. `GET /external-idps/type-info` lists each type with `requires_license`.
- **Connector state.** `Authorize` may return a few bounded key/values
  (`AuthorizeResponse.ConnectorState`); `Service.start` stores them inside the same single-use
  Redis state entry, written once after `Authorize`, and `FinishLogin` hands them back in
  `CallbackRequest.ConnectorState`. The OIDC connector keeps its nonce and PKCE verifier there,
  never in the browser.
- **Generic OIDC connector.** Authorization code + PKCE S256 + nonce. Discovery is fetched by the
  connector (issuer must match the configured one exactly), the ID token is verified with
  zitadel/oidc's `rp` verifier against the discovered `jwks_uri` with an RS256 / ES256 allow-list,
  and userinfo, when discovered, must name the same `sub`. All calls go through `safehttp`; bodies
  read through the connector's client fail past 1 MiB (the token response is instead truncated at
  1 MiB by oauth2 and fails to parse). Discovery and the key set are cached in-process per IdP row
  and config hash for 10 minutes; a failed discovery is remembered for 15 seconds so an
  unreachable OP is not called on every click. `iat` may run up to 60 s ahead. The identity's
  `ExternalID` is `<first 32 hex of sha256(issuer)>:<sub>`, so a binding belongs to one issuer;
  a `sub` longer than the column allows (223 bytes) fails the login rather than being truncated.
  An email reaches the identity only when the same source (ID token, else userinfo) marks it
  verified, unless the IdP sets `trust_unverified_email`.
- **Public lists** (`ListPublic`) skip rows whose type this binary has no connector for.

### Why this shape

- **Domain packages own their model + service + repository**. They expose narrow interfaces. Gateways import domain services; domain packages never import gateways.
- **Protocol handlers are stateless** and read state through `resolver` interfaces. Adding a new protocol (e.g. WS-Federation) means a new `internal/protocol/wsfed/` package and a few adapter functions wired in `app/run.go`.
- **Setting domain is the runtime config bus**. Every operationally-adjustable knob lives here. Handlers read settings via per-tenant accessors. Admin UI is a CRUD over the same shape. No restart required for any operational change.
- **`pkg/` is for libraries that don't know about MXID's business model**. Anything in `pkg/` could theoretically be open-sourced as a separate dependency.
- **`upload` domain keeps binary assets in the database** (`mxid_upload`, `bytea`). Served with `ETag` + `Cache-Control: immutable` so browsers get one-hit caching without a CDN. The side-effect: the backend carries zero local file state → no PVC needed on Kubernetes, no asset loss on container restart, and all replicas are consistent.

## Data flow — OIDC authorization code

```
Browser                Portal SPA            MXID backend                  External SP
   │                       │                       │                            │
   │  click "Login w/MXID" │                       │                            │
   ├──────────────────────────────────────────────────────────────────────────► │
   │                       │                       │                            │
   │ ◄────302 to /protocol/oidc/authorize?...─────────────────────────────────┤
   │                       │                       │                            │
   ├─/protocol/oidc/authorize─────────────────────►│                            │
   │                       │                       │                            │
   │ ◄─302 to /login?return_to=...─────────────────┤  (no session)              │
   │                       │                       │                            │
   ├─GET /login───────────►│                       │                            │
   │                       │                       │                            │
   ├─POST /api/v1/portal/auth/login ─────────────► │  authn.engine: pwd + MFA  │
   │                       │                       │                            │
   │ ◄────── 200 (cookie set) ─────────────────────│                            │
   │                       │                       │                            │
   ├─window.location.replace(return_to)─►          │                            │
   │                       │                       │                            │
   ├─/protocol/oidc/authorize (with cookie)──────► │  consent + access check    │
   │                       │                       │                            │
   │ ◄─302 to SP's redirect_uri?code=…─────────────│                            │
   │                       │                       │                            │
   ├─SP redirect_uri?code=…──────────────────────────────────────────────────► │
   │                       │                       │                            │
   │                       │                       │ ◄─POST /protocol/oidc/token (server-side)
   │                       │                       ├──────►id_token + access_token
   │                       │                       │                            │
   │ ◄─SP's "logged in" page──────────────────────────────────────────────────│
```

CAS and SAML follow the same general shape with protocol-specific details.

## OIDC engine

Since v1.2.0 the OIDC provider is `github.com/zitadel/oidc/v3` — the sole engine (the
self-built provider was deleted). `internal/protocol/oidcop` wraps it with MXID storage,
discovery filtering, and rate limiting. Capability posture (OAuth 2.1 alignment):

- `response_type=code` only — implicit and hybrid flows are removed, and the discovery
  document is filtered so they are never advertised.
- Refresh tokens require the `offline_access` scope.
- Discovery is also served at the host-root path-insertion URLs of RFC 8414 and
  OIDC Discovery (`/.well-known/{oauth-authorization-server,openid-configuration}/protocol/oidc`)
  and at `/protocol/oidc/.well-known/oauth-authorization-server`
  (`oidcop.MountWellKnown`). Each is rewritten onto the mounted discovery chain, so the
  issuer still comes from settings and the implicit-flow filter still applies; the
  global CORS middleware skips these prefixes and the protocol CORS answers instead.
- Authorization responses carry `iss` (RFC 9207) and discovery says so
  (`authorization_response_iss_parameter_supported`). zitadel's own opt-in support
  stays off — it does not reach the login bridge, and both together would put `iss`
  twice in a fragment — so `oidcop` adds it: an op HTTP interceptor on `/authorize` and `/authorize/callback`
  decorates the redirect (query or fragment, wherever the response parameters are) and
  serves the form_post page itself, whose op template drops unknown fields; the login
  bridge's declined-consent response gets it the same way. The value is the issuer op
  put on the request context, so it equals discovery's and never follows the Host.
- OAuth Client ID Metadata Documents: an OIDC app whose client_id is an https URL is a
  client registered by metadata document. `oidcop.ClientMetadataResolver` fetches the
  document through `safehttp` (no redirects, 5 KB), validates it and caches it in Redis
  per `Cache-Control`; `ClientStore` takes redirect URIs, auth method and keys from it and
  everything else (access policy, resource allowlist, consent) from the app. Only a URL an
  administrator registered is fetched: the console verifies it through the same resolver
  before `app.Service.Create` stores the app (`app.ClientMetadataVerifier`, wired in
  `run.go`, which also refuses the issuer and resource identifiers as client_id).
- `client_secret_jwt` is unsupported by design: client secrets are stored bcrypt-hashed,
  so the raw secret needed to HMAC a JWT never exists server-side. Use `private_key_jwt`
  for asymmetric client authentication.

### The redirect_uri allow-list has one source

`mxid_app.redirect_uris`, the column — surfaced as `resolver.AppConfig.RedirectURIs` and
returned by `oidcClient.RedirectURIs()`. A `redirect_uris` key inside `protocol_config` is
dead weight from before v1.2.0: nothing writes it (the console and the onboarding
templates both target the column) and nothing reads it. The two can disagree, and reading
the wrong one yields a confident but wrong answer to "what callbacks does this app accept?"
— a question asked exactly when it matters most. Pinned by `redirect_source_test.go`.

Where a logout may land is a separate list: the app's `logout_url` plus the optional `post_logout_redirect_uris` array in `protocol_config` (at most 20 absolute http(s) URLs, exact match).

### CORS on the protocol endpoints

`oidcop.CORS` owns the `/protocol/` subtree; the global middleware
(`middleware.CORS`) skips that prefix via `SkipPrefixes`. Two separate questions
were being answered by one deployment-wide origin list: which sites may call
MXID's own cookie-authenticated SPAs, and which may complete an OIDC exchange.

The protocol answer comes from the registered applications —
`AppResolver.ListBrowserOrigins` derives it from their redirect URIs, cached for
a minute — so adding a relying party needs no change to MXID's configuration. It
never sets `Access-Control-Allow-Credentials`: these endpoints authenticate with
a code, a client secret or a bearer token, never the session cookie.

zitadel/oidc's own CORS is disabled (`op.WithCORSOptions(&cors.Options{})`). Its
default is `AllowOriginFunc` returning true for every origin *with*
`AllowCredentials`, which is credentialed cross-origin access from anywhere.

### Token-endpoint observability

`WithTokenObserver` (gin middleware, above `Mount`'s `StripPrefix`) makes a refused token
exchange attributable: it stamps `oidc_client_id` / `oidc_error` onto the request logger's
optional fields and publishes `event.OIDCGrantRejected`, plus
`event.OIDCGrantRejectedBurst` once per window when one client crosses ten rejections in
five minutes.

It exists because neither half was available before. zitadel logs protocol rejections
through `authorizer.Logger()` — a `*slog.Logger` with no request context — so the lines
carried no client, no IP and no request id; and because the console's alert webhook
dispatches off audit event types, a rejection produced nothing it could match. A client
secret being probed therefore left nothing to alert on, and nothing afterwards that said
which client it was.

Two deliberate choices: publishing goes through the event bus rather than a direct audit
write, because this is the protocol *rejection* path and the usual "audit failure aborts
the write" posture would turn a correct 400 into a 500; and the burst count is keyed per
`client_id`, because the alert dispatcher suppresses by tenant + event type, so one noisy
relying party would otherwise bury the alert for a different client being probed.

### Resource indicators (RFC 8707)

A client may ask for an access token bound to one registered resource server — an MCP
gateway, typically — by sending `resource` on `/authorize`, `/token` (code) and `/token`
(refresh). zitadel/oidc's request decoder drops unknown parameters, so
`withResourceIndicator` (wrapping the provider inside `Mount`) reads them first — query
plus urlencoded body, body capped at 64 KiB and restored — and puts them in the context
for storage.

Which client may target which resource is the client's `resource_server_ids` allowlist in
its `protocol_config` (ids, not identifiers: a rename cannot re-target it). The registry
row holds the identifier, the tenant and the enabled flag. `Storage.CreateAuthRequest`
grants the resource onto the auth request; `CreateAccessToken` /
`CreateAccessAndRefreshTokens` re-run every check — allowlist, row enabled, same tenant,
identifier not equal to any client_id, user active, user still allowed on the app —
because any of them can change between authorize and a refresh weeks later. A refresh
cannot switch resource, and cannot add one to a grant that had none. Every refusal is
`invalid_target` with one fixed description; the reason goes to
`event.OIDCResourceDenied`. An app with an empty allowlist ignores `resource` entirely.

Identifiers compare with scheme and host case-insensitive and the path exact
(`resourceid.Equal`; RFC 3986 §6.2.2.1, and the MCP spec asks servers to accept an
uppercase scheme and host). Registration stores the lowercased form
(`resourceid.Canonical`), uniqueness and the client_id collision check run on that stored
form, and the token's `aud` is always the stored identifier, never the client's spelling.

With `jwt_access_token` on, the token is a JWT whose `aud` is the identifier and whose
private claims come from `ClaimsStore.AccessTokenClaims` — strict (any lookup failure
refuses the token rather than issuing one without `groups`), with mapper output applied
first and every reserved key (`token_use`, `jti`, `groups`, `app_roles`, registered
claims) deleted before MXID writes its own. `token_use: "access"` plus `jti` and the
absence of `azp` are how a gateway tells it from an id_token signed by the same key and
possibly carrying the same `aud`; the id_token path therefore strips `token_use` / `jti`
from mapper output for every app. Lifetime is `resource_access_token_lifetime` (60–600 s,
default 300); an out-of-range stored value refuses issuance instead of being clamped, and
the id_token lifetime is capped to it. A client with an allowlist is always held to PKCE
with S256 (`oidcClient.PKCERequired`), whatever its `pkce_required` key says.

`idp_initiated` is ignored for a resource-bound request: the portal's confirmation page
is where the user sees which resource the app will reach on their behalf.

A resource server may declare scopes (`mxid_oidc_resource_server_scope`, names unique per
tenant because consent is recorded per app and scope name). op asks
`IsScopeAllowed(scope)` without the request's `resource`, so for a client with an
allowlist it admits any well-formed scope-token, and `CreateAuthRequest` narrows the list
(`narrowScopes`) to the configured scopes plus those the granted resource declares. At
every issuance `resourceForToken` narrows again against the registry as it is now and
hands the declared set to the request (`resourceScopeCarrier`, never persisted);
`GetPrivateClaimsFromRequest` writes the intersection as the `scope` claim and refuses a
resource-bound token whose scopes were not checked in that request. The refresh token keeps
its recorded scopes, so a scope removed and declared again is issued again, like a
disabled resource. `client_credentials` uses the strict `allowsConfiguredScope`, having no
authorization step to narrow at. With nothing declared there is no `scope` claim.

#### Token exchange (RFC 8693)

`Storage` implements `op.TokenExchangeStorage` (`token_exchange.go`), which is what makes
zitadel route the grant and list it in discovery. zitadel authenticates the client
(HTTP Basic only, in its exchange handler) and parses the subject token before any of our
code runs, and its defaults are much wider than the one case served — a gateway
(`token_exchange_enabled`) trading a user's resource-bound JWT for one bound to an
upstream — so `ValidateTokenExchangeRequest` refuses the rest: refresh / id / opaque
subject tokens, actor tokens, any requested type but access_token. The subject must be a
token we still hold in Redis (not revoked, not expired, not itself exchanged), bound to a
resource in the actor's `exchange_subject_resource_ids`; its original client must still
exist and hold that resource, and the user must still be active and allowed on that client.
The target is `audience` — zitadel signs `aud` from that parameter, so naming the target
there is the only way the signed `aud` and the checked target are the same value, and for
the same reason it must be the registered spelling, not merely an equivalent one
(`target_not_registered_form`) — and
goes through `checkResource` for the actor like any other grant (including the user's
access to the actor app). Scope names are unique per tenant, so no scope can be shared by
the two resources: the actor's `exchange_scope_map` (subject scope → target scopes) is the
only path. Available = the map's targets for each scope the subject token holds and its
resource still declares, kept while the target still declares them; scope = requested ⊆
available (all of it when none is requested). Saving the map checks both sides against the
registry; the per-exchange re-check makes a later withdrawal simply stop mapping.
Lifetime = min(actor's resource lifetime, subject's remaining). The JWT carries
`act: {sub: actor}` and only identity claims (`groups`, `preferred_username`,
`tenant_code`): the actor app's `app_roles` and mapper output describe the user in that
app and are dropped. The record carries `Actor` and `SubjectTokenID`. The actor must also
be configured `client_secret_basic` at runtime, not only at save.

The decision is taken once and handed to the later calls (`CreateAccessToken`,
`GetPrivateClaimsFromTokenExchangeRequest`) through a per-request holder that
`withTokenExchangeState` puts on the context; they refuse when it is absent or does not
match the request. The same wrapper turns away an access-token subject that is not
JWT-shaped, and any actor token, before zitadel sees them: v3.47.9 dereferences nil claims
when given one of our opaque access tokens there. It reads the form through the calls
zitadel makes (`FormValue` for `grant_type`, `r.Form` for the rest, multipart included), and
refuses an exchange whose form fails to parse or repeats a token field, so no request can be
read one way by the screen and another by the parser.

### Emergency credential containment

`app.Service.EmergencyRevoke` (console → app → credentials) rotates the `client_secret`
and then drops every token the IdP holds for that client, via the `app.TokenRevoker` seam
that `wireOIDCOP` fills with `oidcop.Storage.RevokeAllForClient`. The domain service does
not reach into Redis itself; the dependency points inward.

Order is rotate-then-revoke: revoking first leaves a window in which a holder of the old
secret presents a refresh token and mints a fresh pair, because the refresh grant
re-authenticates the client on every call. A failed revoke does not roll the rotation
back — the rotation is the half that stops the leaked credential.

`RevokeAllForClient` needs a reverse index (`oidc:clientusers:<client_id>`, written by
`indexAdd` with the refresh-token TTL): the per-`(user, client)` sets cannot be enumerated
by client without a Redis `SCAN` over a keyspace shared with sessions and tickets, on a
live instance, at the moment containment is most urgent. Access tokens already issued are
self-contained JWTs and stay valid until they expire — nothing at the IdP can shorten
that.

## Settings domain — the hot-reload bus

Operational config is split into typed groups:

| Group | Reads | Writes (UI) |
|-------|-------|-------------|
| `MailSMTP` | `pkg/mailer` per send | Settings → SMTP |
| `MailTemplates` | `pkg/mailer` template render | Settings → Mail Templates |
| `SecurityPolicy` | `authn.engine` for lockout, `user.Service` for password rules, `session.Manager` for TTL | Settings → Security |
| `LoginMethods` | portal login UI + authn.engine method gate | Settings → Login methods |
| `Branding` | portal /bootstrap → SPA applies primary color, title, custom CSS | Settings → Branding |
| `Localization` | portal /bootstrap → i18n default + tz | Settings → Localization |
| `ProtocolDefaults` | `app.Service.Create` applies on new apps | Settings → Protocol defaults |
| `SMS` | `pkg/sms` per send | Settings → SMS |
| `AuditPolicy` | retention cron + alert dispatch | Settings → Audit |
| `ExternalURLs` | every protocol handler via `urlswap.Resolve`; IdP callback / post-login redirect URLs resolved at runtime from this setting (no env required) | Settings → External URLs |

Sensitive fields (SMTP password, SMS secret) are AES-encrypted with the master KEK (`MXID_CRYPTO_KEY_ENCRYPTION_KEY`) at write time, decrypted on read. The encryption pipeline is in `setting.Service` — adding a new sensitive field requires only registering it in `sensitiveFields`.

## Platform-level config — physical isolation from tenant settings

Certain records must be read **before** a tenant context is known — most notably the license token and the installation fingerprint (`install_uuid`). These live in a dedicated table `mxid_platform_config` (domain `platformconfig`) rather than in the tenant-scoped `mxid_setting` table. The reason is structural: the GORM `tenantscope` plugin is fail-closed by design; if a query runs without a tenant scope it silently returns no rows instead of the intended row. Placing license / fingerprint data in `mxid_setting` would cause them to be invisible at startup time and during login (before any tenant is resolved), leading to silent fallback values and install-fingerprint drift across restarts.

`mxid_platform_config` is **not** partitioned by `tenant_id`. Reads require no scope and are safe at any lifecycle phase.

## Tenant column — schema artefact, not a product capability

MXID is **permanently single-tenant** in both CE and EE. `pkg/ee/license/features.go`
deliberately excludes `FeatureMultiTenant` from `ImplementedFeatures` (and a test asserts no
license ever grants it). The `tenant_id` column and the default tenant row (`id=1`, created on
first migration) are foundational schema artefacts kept for row-scoping discipline — the
`tenantscope` GORM plugin enforces per-row scoping defensively, so any query missing a scope
fails closed (returns nothing) instead of leaking rows.

That fail-closed default caused a category of silent bugs in the `setting` domain — functions like `getRaw` called before or outside a request context (startup, login flow, scheduled tasks) produced empty rows and fell back to defaults. The fix is applied in `setting.getRaw`: when the GORM context carries no tenant scope, the function injects one explicitly using the tenant ID supplied to the call. Queries that already carry a scope (including `cross-tenant` / `system` scopes) are left untouched.

## URL resolution

Every protocol handler resolves URLs via `pkg/urlswap.Resolve(provider, defaults, reqHost)`:

1. If the admin set `ExternalURLs.IssuerURL` / `PortalURL` / `ConsoleURL` in settings, those win.
2. Else fall back to `bootstrap.Config.Server.{IssuerURL,PortalURL,ConsoleURL}`.
3. If the resolved host is `localhost` / `127.0.0.1` AND the inbound request hit a different host (LAN IP, override domain), the host is swapped to the inbound host (port preserved).

This means dev / LAN testing works without admin intervention, while prod canonical URLs are honored verbatim.

## SPA architecture

`web/packages/shared` is the cross-app library:

- `api/` — axios clients per domain (one file per resource).
- `i18n/` — i18next + 16 namespace bundle in `locales/{zh-CN,en-US}.ts`.
- `hooks/` — React hooks (`useAuthStore`, `useBootstrap`, `useTranslation` re-export).
- `ui/` — `Toaster`, `IconPicker`, `AppIcon`.
- `utils/` — `cn`, `formatDate` (locale + tz aware), `statusLabel` (i18n-aware), `parseUserAgent`.

Each SPA imports from `@mxid/shared/...` paths. Tailwind v4 needs an `@source` directive in each app's `index.css` to scan shared package files; without it, classes used only in `Toaster` etc. are tree-shaken out.

## Logout — global teardown + downstream Single Logout

Logout is a cross-surface operation. A single logout request — from console, portal, or a
protocol `end_session` / SLO endpoint — first destroys **all** local state for the user:

1. Console admin session (Redis key)
2. Portal end-user session (Redis key)
3. Active protocol tickets (OIDC refresh tokens, CAS ticket-granting tickets, SAML assertions in flight)

Since v1.7.1 a portal/console logout also fans **Single Logout out to every downstream SP the
user is signed into** — not only when logout arrives through a protocol endpoint:

- Each protocol keeps a per-user app index: the SAML `SessionIndexStore` and the CAS service
  registry both answer `AppsForUser`, and OIDC tracks RPs with back-channel logout configured.
- `authn.Handler.SetGlobalLogout` is the seam: `app/run.go` wires a fan-out function that the
  logout handler invokes **before** local teardown, so downstream notification uses still-valid
  session context.
- Dispatch is best-effort on detached goroutines (OIDC Back-Channel Logout, SAML SLO,
  CAS SLO POSTs) — a slow or dead SP never delays the user's logout response.

## Tamper-proof audit

`internal/domain/audit` implements an evidence-grade pipeline, not just a log table:

1. **Capture** — a GORM plugin snapshots the row *before* a write and records the delta.
   If capture fails, the business write is aborted (`cb.AddError`) — no unaudited mutation.
2. **Staging** — captured events land in `mxid_audit_pending`.
3. **Chaining** — a single-writer chainer (leader-elected via `pkg/dlock`, key
   `KeyAuditChainer`) assigns contiguous sequence numbers and computes
   `HMAC-SHA256(key, seq ‖ prev_hash ‖ canonical_json)` over a frozen canonical payload
   (`MXID_CRYPTO_AUDIT_CHAIN_KEY`; startup fails on a missing/garbage key).
4. **Append-only storage** — entries go to `mxid_audit_entry`, protected by a DB trigger
   (migration 000050) that unconditionally rejects UPDATE/DELETE; `mxid_audit_chain_head`
   tracks each chain tip.
5. **Anchoring** — an anchorer periodically seals the un-anchored tail into a SHA-256 Merkle
   root and signs the (tenant, class, from_seq, to_seq, root) range with Ed25519, recording it
   in `mxid_audit_anchor`. A multi-key anchor registry supports key rotation.

   An anchor serves two purposes, and only one of them is on by default:

   - **Checkpoint (always).** ~375 bytes summarising a range, which is what makes that range
     verifiable — and eventually archivable — without walking the chain from genesis.
   - **External witness (opt-in, `audit.anchor_sink_path`).** Mirroring the signed root
     outside the database is what would catch an operator holding database write access
     rewriting history, since they cannot also rewrite a copy they do not control.

   The witness is **off by default** because the guarantee is real only when the sink is both
   outside the database's blast radius and shared by every replica. Anchors are written by
   whichever replica holds the leader lock, so a per-pod volume scatters them across ordinals
   and makes verification fail depending on which pod runs it — operational failure in place
   of assurance. Turn it on only against a genuinely shared, append-only location.
6. **Verification** — operator subcommands on the server binary: `verify-audit` (walk every
   chain head in place), `audit-export` (build a third-party-verifiable bundle), and
   `verify-export` (offline verification needing only the bundle + trusted public key).

   The binary carries one more, unrelated to audit: `admin reset-password`, the break-glass
   path for a forgotten administrator password with no second super-admin to reset it. It
   goes through the same service method the console uses — so the password policy, the reuse
   history and the session revocation all still apply — forces a change at first sign-in, and
   records the actor as `cli` so an out-of-band reset is distinguishable from a console one.
   Subcommands live on the server binary rather than a separate tool because the situations
   they exist for are the ones where nothing can be built or copied in first.

### Retention on an append-only ledger

`mxid_audit_entry` is append-only and was, by construction, unprunable: with
verification able to start only at seq 1 against the genesis hash, a missing row
was indistinguishable from a deleted one. Removing anything made the chain
unverifiable, so nothing was ever removed and the table grew without bound —
roughly 150k entries a day at 50k business writes, since one interactive login
produces three to five.

A **checkpoint** (`mxid_audit_checkpoint`) removes that constraint. It states,
under Ed25519 signature, that entries up to `pruned_through_seq` existed and
hashed to `prev_hash` — precisely what verification needs to resume mid-chain.
`verify-audit` loads it automatically, so a pruned chain verifies from its floor
instead of reporting a gap, and the pruned range remains attested by its anchor
long after the entries are gone.

Pruning is bounded by two rules:

- **Never past the anchor line.** An anchor is the durable attestation that a
  range existed and what it hashed to; pruning beyond it would destroy entries
  nothing has ever committed to.
- **Never past the caller's cutoff**, so retention policy stays a decision for
  the operator rather than something the mechanism invents.

The checkpoint is written before the entries are deleted, in one transaction. A
crash between them leaves a claimed floor with the entries still present, which
verifies clean; the opposite order would leave an unverifiable chain.

The append-only trigger now distinguishes the two operations rather than
refusing both. **UPDATE is still refused unconditionally** — rewriting history
has no legitimate caller. DELETE passes only when a transaction-local setting
(`mxid.audit_prune`) is on, which cannot leak beyond the transaction that sets
it. This is not a defence against someone with direct database access, who could
set it themselves or drop the trigger; its job is unchanged, which is to stop
the application, an ORM mistake, or a careless operator from destroying
evidence. The alternative — dropping the trigger for the duration of a prune —
would open a window in which the guarantee does not hold at all.

### What the audit chain does and does not prove

Stating this plainly matters more than the machinery, because the layers defend
against different attackers and only some of them are on by default.

| Attacker | Defended by | On by default |
|---|---|---|
| Application bug or careless operator deleting rows | append-only DB trigger (migration 000050) | ✅ |
| Someone who obtains the database (dump, SQL injection, stolen backup) and edits history | HMAC hash chain — recomputing it requires `MXID_CRYPTO_AUDIT_CHAIN_KEY`, which lives in the environment, not the database | ✅ |
| An operator with **both** database write access **and** the chain key, rewriting history end to end | external anchor sink — they cannot also rewrite a copy held outside the database | ❌ opt-in |

So in the default configuration MXID detects tampering by anyone who does not
hold the chain key, and blocks deletion outright. It does **not** claim to prove
that a fully privileged operator did not rewrite history — that requires an
external sink, and a sink is only worth enabling when it genuinely lives outside
the database's trust domain.

Deployments that must make the stronger claim (an external audit obligation, a
contractual tamper-evidence commitment) should enable the sink against shared,
append-only storage, or export signed bundles regularly with `audit-export` —
`verify-export` checks a bundle offline with nothing but the public key, and it
accepts a non-genesis starting sequence, so an exported range stands on its own.

### Partition lifecycle

`mxid_audit_log` is RANGE-partitioned by month. Declarative partitioning is only
half a design on its own: PostgreSQL creates the parent and the first
partitions, then rejects every INSERT once the ranges run out — a hard
`no partition of relation found for row`, which the best-effort audit writer
turns into a silent loss. `pkg/pgpartition` owns the missing half and is driven
by a leader-elected hourly worker (`KeyAuditPartitions`):

- **Rolling pre-creation** keeps the current month plus three ahead provisioned,
  so a wedged scheduler has a quarter of slack before it matters.
- **A DEFAULT backstop** guarantees a write is never lost when pre-creation has
  failed. It is a backstop, not a landing zone: once rows for month M sit in
  DEFAULT, PostgreSQL refuses to create M's partition until they are moved out
  (`Manager.Adopt`, a deliberate manual operation — it holds ACCESS EXCLUSIVE on
  the parent). So `mxid_partition_default_rows > 0` is an alarm for a state that
  blocks its own repair, not a curiosity.
- **Retention drops partitions** rather than deleting rows, which is the reason
  to partition in the first place. Measured on PostgreSQL 15 over 500k rows:
  `DELETE` 169ms with 82MB still resident as dead tuples, `DROP` 5.8ms with the
  space returned. Only wholly-expired partitions are dropped — one straddling
  the cutoff still holds in-policy rows — so the remainder is still deleted by
  row, and retention is effectively granular to a month.

Failure is otherwise invisible here, so the pipeline is instrumented:
`mxid_audit_write_failed_total` (labelled `no_partition` when the table has run
past its ranges, which is structural rather than transient),
`mxid_partitions_ahead`, `mxid_partition_default_rows`,
`mxid_partitions_dropped_total`.

### Retention floor

Retention is editable at runtime in the console, which means anyone with
`settings.manage` could shorten it — a way to destroy evidence that leaves no
evidence. `audit.min_retention_days` (default 180) is a floor the console cannot
write below, and `Service.AuditPolicy` clamps a stored value up to it when the
purge reads the policy. Clamping on read rather than trusting the stored number
matters because a sub-floor value can only come from a deployment that predates
the floor, a floor raised after the fact, or a hand-edited row — and in all three
the floor is the safer reading. It can only ever retain MORE than was asked for.

### Off-host mirror and alerting

The chain proves nobody rewrote history. It says nothing about someone with
database access dropping the table, and that is what an off-host copy survives.

`pkg/auditsink` mirrors every persisted record to a syslog collector (RFC 5424
over UDP / TCP / TCP+TLS), hooked into `createLog` after the write succeeds. The
load-bearing property is that **it never blocks**: forwarding runs on a path
synchronous with every write API in the product, so a collector that stops
reading must not be able to stall the service. The queue is bounded and overflow
is dropped and counted (`mxid_audit_forward_total{result="dropped"}`), never
waited on — the record is still in the database, so what a stalled collector
costs is the mirror's completeness, not availability.

`internal/domain/auditalert` is the other half: events named in
`alert_on_event_types` are POSTed to the configured webhook. Delivery rides the
transactional **outbox**, not a goroutine, because an alert about a security
event is exactly what must not be lost to a restart; and it goes through
`pkg/safehttp`, because an administrator-supplied URL is otherwise an SSRF
primitive. A Redis cooldown collapses repeats of one event type for five minutes
and reports the suppressed count on the next alert — ten thousand failed logins
is one incident, and a channel that floods gets muted, which is the same as not
having one.

Configuration is split deliberately: the collector address is boot-time config
(where the audit stream points is itself a security control, and an
administrator who can silently redirect it into a black hole has undone the
reason for having it), while the alert webhook is a runtime setting.

## Login history and conditional access

Two tables, one feeding the other. `mxid_login_record` holds one row per login attempt — who,
when, from where, success or failure, and which *stage* ("password", "mfa", or "login" for a
federated sign-in, which has no separate factor steps). `mxid_known_device` holds the devices a
user has been seen on, keyed by an opaque id in a long-lived httpOnly cookie.

`internal/domain/conditionalaccess` reads both to derive three signals — new country, impossible
travel, unseen device — and `Evaluate` maps (policy, signals) to a verdict. The function is pure;
every lookup lives in adapters, so the security-critical decision is trivially testable.

**Both login paths must write both tables, and for a long only one did.** The password engine
records its own attempts; a federated sign-in bypasses that engine entirely, so a user who only
ever signed in through an external directory had an empty history, no remembered device, and
therefore no baseline for any of the three signals. The external-IdP handlers now call
`RecordLoginFunc` and `AssessLoginRiskFunc` (see *Named cross-module seams*) on **both** the portal
and the admin-console callbacks — the console half was missed first time round, which left the
account with the most privilege leaving the least trace.

The federated path shares the local path's device cookie rather than minting its own; CE exports
`authn.ReadOrMintDeviceID` and `authn.SetDeviceCookie` for exactly that reason. A unit test cannot
see this — it takes one browser signing in both ways and observing the same device id in both
rows.

**What conditional access does NOT do: force a second factor.** It never has, on any path. The
local handler discards the verdict (`_, _ = h.ca.Assess(...)`), and it only reaches that call when
the user holds *no* factor — a user who holds one was already challenged by the engine and never
enters the branch. So the feature today is "record a risky sign-in that cannot be challenged, and
accumulate device history". Wiring enforcement is a separate decision with a visible first-day
cost: device history starts empty, so enabling the unseen-device rule challenges everyone at once,
including users who have no factor to be challenged with.

Device history accumulates whether or not the policy is enabled, so the signals mean something on
the day an administrator turns it on rather than starting from zero then.

## Credential bootstrap and forced password change

Migration 000009 seeds an `admin` account with a password written in plaintext
in that migration's first line, in this public repository. Nothing changed it,
warned about it, or forced it to be changed, so every production install started
with a super-admin credential any reader of the source already had.

`bootstrap.SecureSeededAdmin` runs before the router accepts a request. In
release mode, an account still carrying that exact bcrypt hash either takes the
password from `MXID_BOOTSTRAP_ADMIN_PASSWORD` or is **locked**. Locking rather
than merely gating is the point: a gated session can still reach the
change-password endpoint, so anyone who knew the published password could have
signed in and set a new one — an account takeover, not a blocked login. The hash
equality test is what keeps this safe to run repeatedly and against an existing
install: bcrypt salts, so it matches the seeded row and nothing else, including
another account that happens to use the same weak password. Debug builds are
untouched, because the seeded password is what the README, the demo seed and the
smoke tests are built around.

Deliberately **not** generated-and-logged: the logger redacts any field whose key
looks like a credential (`internal/bootstrap/logger.go`), so a generated password
would reach the operator as `***`, and defeating that filter to ship a secret
into the log pipeline is the wrong trade.

`must_change_pwd` is the second half. It was written by every administrative
password reset and documented as forcing a change at next sign-in; the only thing
that read it was a badge on the console user-detail page, so the reset's promise
was never kept. The flag is now decided in `session.Manager.Create` — the single
session-creation chokepoint, mirroring `EnrollDecider` — so password, SMS,
magic-link and external-IdP logins are all covered rather than each handler
having to remember. `authn.PwdGateMiddleware` then blocks the session from
everything except `/security/password`, and self-heals once the database says
nothing is owed.

The forced change comes seconds after a sign-in that spent the only TOTP code
the user has. So `/security/password` takes a recent sign-in of any kind in place
of the step-up while the change is owed (the debt is read again there, not taken
from the session), and still demands the old password. A voluntary change gets no
such exception. Wrong old passwords draw on the step-up's rate limiter.

## Passkeys (WebAuthn)

`internal/domain/passkey` stores one row per credential in `mxid_user_passkey` and runs the
ceremonies through `github.com/go-webauthn/webauthn`. A passkey is a second factor next to TOTP:
it answers the login MFA step (`/auth/mfa/webauthn/*`), step-up (`/auth/step-up/webauthn/*`) and
the parked steps of a portal external-IdP login (`/auth/external/{mfa,link}/webauthn/*`).
Passwordless login is not built; registration asks for a discoverable credential and stores the
UV flag so it can be added without re-enrolling anyone. Ships ungated in CE.

- **One "has MFA".** `authn.Engine.HasMFA` is TOTP *or* at least one passkey, and every caller
  (enrol gate, enrol decider, step-up middleware, conditional access, JIT) reads it. The engine
  reaches the domain only through the `authn.PasskeyVerifier` seam, so `authn` never imports
  WebAuthn types (`passkey` imports `authn`, not the reverse).
- **Relying party from settings only.** The RP ID is the host of the effective portal URL
  (`ExternalURLs.PortalURL`, falling back to boot config), or the optional
  `security.mfa.passkey_rp_id` override, which must be that host or a parent domain of it and not
  a public suffix; saving a portal URL the stored override no longer fits is refused. Origins are
  serialized as the browser sends them (A-label host, default port dropped). It is never derived from `Host` / `X-Forwarded-*`. Each namespace accepts exactly one origin: the
  portal origin for portal ceremonies, the console origin for console ones, and only when the
  console host lies within the RP ID. https only, except `http://localhost`. When nothing
  resolves, every passkey operation refuses and the list endpoint reports `available: false`.
- **Ceremony state.** A begin call stores the library's `SessionData` in Redis under
  `mxid:passkey:ceremony:<32-byte random token>` for 5 minutes, with the ceremony kind, namespace,
  user id, RP ID and a SHA-256 of its binding: the session id (registration, step-up) or the MFA
  challenge token (login). Finish takes it with `GETDEL`, so it is single use whatever the
  outcome, and refuses unless every bound value matches what the server already knows. The user
  is never read from a request body. The library's session expiry is enforced as a second clock.
  A binding holds one live ceremony per kind: a new begin deletes the previous one.
- **Login MFA.** Begin reads the MFA challenge without consuming it (the user may still type a
  TOTP code); finish consumes it exactly like `/auth/mfa/verify`. A refused assertion counts on
  the same MFA rate limiter and leaves the same `login.failed` trail as a wrong code; success goes
  through the same completion path, cookies and `login_factor` stamp as TOTP.
- **Federated login.** `pkg/externalidp` cannot import the engine, so the capability crosses as
  `registry.InitContext.FederatedPasskey` (`MFAMethods`, `LinkOffered`, `Begin`, `Finish`); nil
  means passkeys are not offered there and the TOTP routes are unchanged. The two parked steps
  have ceremony kinds of their own (`ext_mfa`, `ext_link`), bound to the parked token, so neither
  can finish the other, the local MFA step or a step-up. The account is always the parked one.
  A refused assertion is what a wrong code is on these routes: the parked token is kept for a
  retry inside its TTL and the failure counts on the shared MFA limiter, which is what bounds
  guessing. This differs from the local login, whose challenge a failure spends.
- **Identity link is no oracle.** The caller has proved nothing about the matched account, so
  `LinkOffered` takes no account and the link ceremony is discoverable: begin reads no credential
  and lists none, and finish requires the asserted user handle to be the matched account's. The
  cost is that a non-discoverable security key cannot be used for linking.
- **Counter.** A sign count that does not advance (library `CloneWarning`) is refused, and the
  update is conditional on the stored counter, so two assertions with the same counter cannot both
  land. Authenticators that always report 0 keep working.
- **Handle and cap.** `mxid_user_passkey_handle` holds one WebAuthn user handle per user (primary
  key `user_id`), so concurrent first registrations converge on one handle. The insert that
  enforces the ten-per-user cap counts under a write on that row, which serialises a user's
  concurrent registrations on PostgreSQL and SQLite alike.
- **Other factors.** On an account holding any factor, enrolling another and changing the password
  need a fresh factor-proved step-up (for the password, TOTP accounts may still send their code).
  Backup codes are minted against a proof made for that request: a TOTP code every time, or, with
  only passkeys, a factor proof at most 60 seconds old. They go only with the last factor,
  whichever is removed last, are only issued while one is held (`40338`), and any left from
  before the account had a factor are deleted when it enrols its first. Should any remain, the
  engine refuses a backup code from an account that holds no factor, and leaves it unspent.
- **Changing factors.** `authn/factor_gate.go` holds the two gates TOTP and passkeys share.
  Removing any factor needs a fresh step-up. Enrolling a *first* one needs a fresh (password)
  step-up too, except for an account with neither factor nor password, which has nothing to step
  up with. A session under the mandatory-enrolment gate is not exempt, but there the login itself
  (password, external IdP, magic link or SMS code) counts (see *The step-up (sudo) window*). Setting a first password on an account that
  holds a factor needs a factor-proved step-up as well. No enrolment stamps the session fresh: it proves nothing about who
  holds the account. A first enrolment also clears the stamp of the user's other sessions.
- **Pending TOTP is not a factor.** An unverified `mxid_user_mfa` row keeps the hash of the
  session that created it and an expiry (10 minutes) in `config`. Only `ActivateTOTP`, from that
  session and in time, accepts it; `VerifyTOTP`, behind login, step-up and the federated steps,
  reads verified rows only. Registering a passkey deletes the pending row.
- **Self-service and admin.** `/security/mfa/passkeys` (both namespaces) lists, registers, renames
  and deletes. Console admins
  list and delete under `user.read` / `user.mfa.manage` plus the target guard; aimed at the caller's
  own account, the admin factor-delete and password-reset routes ask for the self-service step-up
  whatever the MFA mode (`RequireFreshStepUpOnSelf`). Register, rename and
  delete publish `mfa.enabled` / `mfa.updated` / `mfa.disabled` with `type: webauthn`; no key
  material is logged or returned.

## JIT privileged access

`internal/domain/access` implements request-based temporary elevation (rule-based, no vaulted
accounts). Flow: admin defines an **eligibility** (which role/group, max duration, approver
scope) → user files a **request** with justification → an approver **approves** under
separation-of-duties (self-approval is a hard error), per-eligibility approver scoping, and an
optional step-up MFA requirement (default on) → approval creates a **time-bound binding** →
an **expiry sweeper** (leader-elected, `KeyAccessSweeper`) revokes lapsed bindings → a
**CompositeTerminator** then forces downstream logout per app protocol: OIDC back-channel
logout, SAML IdP-initiated SLO, or CAS SLO (best-effort). All routes are gated behind the
EE `conditional_access` feature via `middleware.RequireFeature`.

## Offboarding & durable delivery

Revoking a departing user's access is tiered by how much MXID controls the
target (`internal/domain/offboarding`):

- **L1 — SSO cut (CE).** One admin action disables the account (which also makes
  the OIDC refresh grant reject the user) and kills every session across the
  console / portal / protocol namespaces, then back-channel-logs-out the apps the
  user is signed into. This revokes access to every app reached through MXID SSO,
  with no downstream credentials.
- **L3 — review checklist (CE).** Records the user's app footprint as a console
  review panel so an admin can confirm cleanup for apps that also hold local
  accounts, and (optionally) fires a signed webhook to the customer's IT/HR/ITSM
  system.
- **L2 — downstream deprovision (EE).** For an app with provisioning enabled, an
  EE-only SCIM 2.0 connector (`mxid-ee/features/scim`, license-gated `scim`)
  deactivates the downstream account (`PATCH active=false`). The per-app config
  schema (`internal/domain/provisioning`) is CE; only the connector is EE.

Side effects that must survive a crash (the offboarding webhook, the SCIM
deprovision) ride a **transactional outbox** (`internal/outbox`, `mxid_outbox`):
producers `EnqueueTx` in the same DB transaction as the state change, and a
worker claims due rows with `FOR UPDATE SKIP LOCKED` (replica-safe, no leader
election needed), dispatches by kind, and backs off / dead-letters on failure.
The in-memory event bus is at-most-once, so security actions never ride it.

## High availability

The binary is replica-safe; nothing assumes a single instance:

- **Single-writer jobs** run under Postgres advisory-lock leader election
  (`pkg/dlock.RunAsLeader`): audit chainer, audit anchorer, audit retention, dynamic-group
  reconcile, API-token purge, JIT expiry sweeper. Non-leaders idle until failover.
- **Cross-pod cache invalidation**: settings changes publish on a Redis pub/sub channel so
  every replica drops its cached copy immediately.
- **Migrations** run via golang-migrate at startup; its Postgres driver holds an advisory
  lock, so concurrently booting replicas don't race.
- **Outbox** claims with `FOR UPDATE SKIP LOCKED`, so any replica may host the worker.
- **`/readyz`** for readiness probes; SIGTERM triggers graceful HTTP shutdown and stops the
  background workers via a shared context.
- **Every goroutine is started through `pkg/safego`** (or `App.SpawnWorker`, which wraps it and
  registers with the shutdown WaitGroup). An unrecovered panic in ANY goroutine terminates the
  process, so a defect whose blast radius should be one background job takes every login down
  instead — and when the trigger is persisted data it survives the restart, which is
  CrashLoopBackOff rather than an incident. A panic now costs the one job and is logged with its
  stack; recovering is not a substitute for fixing it, it decides whether the fix happens during
  an outage. A guard test rejects a new bare `go func`, because nine of these were written by
  people who knew the rule.

## Error contract

`pkg/errcode` is the single registry mapping domain sentinel errors to `(HTTP status, stable
numeric business code)` pairs. Handlers end error paths with `response.MapError(c, err)`, which
unwraps to the registered sentinel; unregistered errors become a 500 via
`response.InternalError`, which logs the real cause server-side and never leaks it to the
client. The frontend localizes known numeric codes in `extractMessage` — one toast per error.

Every numeric code is declared once in `pkg/errcode/catalog.go`, classified as **Generic** or
**Localized**. The distinction is load-bearing: for a Localized code the SPA *discards* the
server message and renders a fixed translated sentence keyed on the number
(`toast.tsx` `LOCALIZED_CODES`), so reusing one for an unrelated error shows the user the wrong
sentence. Generic codes are meant to be shared — the number says "rejected", the message says
why. Call sites pass named constants, never literals.

Guards in `pkg/errcode` enforce this: no bare numeric literal at a `response.*` call, every
referenced constant catalogued, no Localized code carrying two different messages, and the
Localized set identical on both sides of the wire. That last one is why the frontend's
`LOCALIZED_CODES` cannot drift from the Go catalog without failing a test.

## Invariants enforced by tests

Several rules here cannot be expressed in the type system and had already been broken once each,
so they are asserted by tests rather than documented and hoped for:

| Rule | Enforced by |
|---|---|
| No unscoped raw SQL against a tenant-scoped table | `pkg/tenantscope/raw_guard_test.go` |
| No unscoped `.Table()` lookup (the plugin keys off the model type, so an anonymous scan struct escapes it) | `pkg/tenantscope/table_guard_test.go` |
| Every business code catalogued; Localized codes unique and in step with the SPA | `pkg/errcode/catalog_guard_test.go` |
| Every dependency-wiring struct in `app` covered by `exhaustruct` | `app/wiring_test.go` |
| A `<Field required>` label carries no asterisk of its own (the primitive draws it) | `scripts/verify-i18n-markers.mjs` |
| Package `app`'s exhaustruct list has no stale entries | `app/wiring_test.go` |
| Session revocation covers every namespace and survives a cancelled publisher context | `app/session_revocation_test.go` |
| A brute-force lockout does NOT revoke sessions (revoking would be a denial of service) | `app/session_revocation_test.go` |
| Locking or disabling an account ends its sessions and is audited, whichever console route does it | `app/user_status_revocation_test.go` |
| An account's status is written only in listed places, each of which reports the change or needs not to | `internal/domain/user/status_writers_guard_test.go` |
| Audit retention cannot be shortened past the deployment's floor | `internal/domain/setting/audit_retention_floor_test.go` |
| Audit forwarding never blocks the audit write | `pkg/auditsink/sink_test.go` |
| An alert storm is collapsed rather than delivered once per event | `internal/domain/auditalert/dispatcher_test.go` |
| A release deployment never serves with the seeded administrator password | `internal/bootstrap/admin_credential_test.go` |
| A session owing a password change reaches nothing but the change-password route | `internal/domain/authn/password_gate_test.go` |
| No goroutine is started without a recover (an unrecovered panic terminates the process) | `pkg/safego/no_bare_goroutines_test.go` |
| A flag an administrator set to its zero value survives being stored (GORM drops a zero-valued field that carries a `default` tag, so the column default silently wins) | `pkg/externalidp/auto_create_persist_test.go`, `internal/domain/app/first_party_persist_test.go`, `internal/domain/user/login_record_persist_test.go` |
| Every seam the external-IdP handlers need is actually passed to them at registration (each is nil-checked, so a missing one is absent at runtime with nothing failing) | `pkg/externalidp/register_wiring_test.go` |
| Every error response carries a traceId (no hand-written body) | `pkg/response/no_bypass_test.go` |
| No handler answers `204 No Content` — an empty body can't carry the `{code,message,data}` envelope, so the SPA's success interceptor reads `data.code` off nothing, sees `undefined`, and reports the write as failed even though it succeeded | `internal/httpguard/no_204_test.go` |
| Every event with an audit allow-list is actually subscribed to | `internal/domain/audit/subscription_coverage_test.go` |
| Every subscribed event has an explicit allow-list (the fallback schema makes an omission invisible — it keeps the row and drops the fields it does not name) | `internal/domain/audit/subscription_coverage_test.go` |
| A token-endpoint rejection names its client and reason, and a SUCCESSFUL exchange puts no token anywhere observable | `internal/protocol/oidcop/tokenobs_test.go` |
| The OIDC redirect_uri allow-list comes from the `redirect_uris` column, never from a `redirect_uris` key inside `protocol_config` | `internal/protocol/oidcop/redirect_source_test.go` |
| The protocol endpoints' CORS reflects only registered origins and never sets `Allow-Credentials`; the global middleware does not answer their preflights | `internal/protocol/oidcop/cors_test.go`, `internal/middleware/cors_skip_test.go` |
| Emergency credential containment rotates the secret BEFORE revoking tokens, and a failed revoke does not roll the rotation back | `internal/domain/app/emergency_revoke_test.go` |
| No allow-listed audit field is silently removed by the sensitive-key filter | `internal/domain/audit/schema_honesty_test.go` |
| A snowflake id survives the trip to the client with every digit intact | `internal/domain/audit/id_precision_test.go` |
| The dynamic-group sweeper writes no audit entries (an operator-triggered sync does) | `internal/domain/group/sweeper_audit_test.go` |
| A LIKE value typed by a user is matched literally, not as a wildcard | `pkg/dberr/like_test.go`, `internal/domain/group/rule_like_escape_test.go` |
| A dynamic-group rule value cannot be empty (a blank one matches nearly everyone) | `internal/domain/group/rule_empty_value_test.go` |
| A group code is usable by the systems that receive it in a claim | `internal/domain/group/code_test.go` |
| `errcode.Lookup` returns the most specific bound sentinel, not a random match | `pkg/errcode/lookup_specificity_test.go` |
| Declining an SSO login confirmation ends the flow rather than reopening the confirm page | `internal/protocol/oidcop/bridge_deny_test.go` |
| Every write route on `/users/:id` in the user domain refuses a target with more permissions than the caller (the routes are enumerated, so a new one without the check fails) | `internal/domain/user/target_guard_routes_test.go` |
| Putting a user into a group or org is checked like granting the roles bound there (add, batch add, rule recompute, org move, with every org above), and a rule-driven group never gains a role nor a role-carrying group a rule | `pkg/authz/grant_guard_test.go`, `internal/domain/{group,org}/carried_role_guard_test.go`, `internal/domain/permission/referent_guard_test.go`, `app/carried_grants_test.go` (PostgreSQL) |
| A resource-bound token is re-checked at exchange and refresh; a refresh cannot switch or add a resource; a claim mapper cannot write `token_use` / `jti` / `azp` or the identity claims of a JWT access token | `internal/protocol/oidcop/resource_test.go` |
| An app's resource allowlist names only resource servers of its own tenant, and a shared app holds none | `internal/domain/resourceserver/service_test.go`, `internal/domain/app/oidc_resource_config_test.go` |
| A resource-bound token's `scope` claim holds only scopes the resource declares at issuance, and a token whose scopes were not checked in that request is refused | `internal/protocol/oidcop/resource_scope_test.go` |
| Token exchange issues only for an enabled actor, from a live, unexchanged, resource-bound JWT of an allowed resource, to an allowed target; no later step mints or signs without that decision; a target scope comes only through `exchange_scope_map` from a held, still-declared subject scope. Test fixtures may not declare one scope name on two resources of a tenant (the database cannot) | `internal/protocol/oidcop/token_exchange_test.go`, `resource_test.go` |

Each guard was verified by reintroducing the defect it exists to catch. Two of them were wrong on
the first attempt and passed against the broken code — a line-window scan that found a neighbour's
tenant predicate, and a message-bucketing check that collapsed two distinct `err.Error()` sites
into one. Both are now statement-scoped and site-keyed respectively.

## Subject strategy — one setting per protocol

Each app decides what identifier MXID writes into the protocol response
(`mxid_app.subject_strategy`: `username`, `username_suffixed`, `email`, `persistent_id`, or
`pairwise` for OIDC only). The default for a *new* app comes from the tenant's protocol defaults,
and that default is per protocol because the value lands somewhere with a different audience:

| Protocol | Lands in | Default | Why |
|---|---|---|---|
| OIDC | `sub` | `persistent_id` | A machine identifier. Must be opaque and must survive a rename, or every RP loses track of a renamed user. |
| SAML | NameID | `username` | The account name the SP creates. |
| CAS | `cas:user` | `username` | Same — JumpServer, Redmine and Zabbix key local accounts off it, so an opaque id produces accounts named after a snowflake. |

A shared app (`tenant_id IS NULL`) may not use bare `username`: two tenants' `alice` would
collide downstream, so `Create` upgrades it to `username_suffixed`.

## App roles in protocol responses

`approle` resolves a user's effective roles for an app once, two ways. OIDC (`app_roles`) and CAS
emit role **codes** (`ResolveCodes`). SAML emits `ResolveSAMLValues`: a role's optional
`saml_value` where set, its code otherwise. The split exists because some SPs need a structured
value the 64-character code cannot hold — AWS IAM reads `<role ARN>,<provider ARN>` pairs — and
that value must not leak into OIDC claims. Both lists share one query (`resolveForUser`), so
binding rules, JIT ordering and the default-role fallback cannot drift between protocols.

A SAML app can also add fixed attributes (`static_attributes`). Their names may not repeat an
attribute the app already sends; the rule is checked on save against the effective config and
re-applied when the assertion is built, so a later mapping change drops a colliding entry instead
of sending two attributes of one name.

## Form-fill SSO (SWA) seam

CE ships the `form` application protocol type and its descriptor schema (login URL + field
selectors, stored in the app's `protocol_config`); the portal launch path reads it like any
other protocol. Everything credential-bearing is EE: the encrypted credential vault, extension
token binding, and step-up-gated reveal endpoints live in `mxid-ee/features/formfill`
(license feature `form_fill`, registered through the `RegisterInit` DI seam). The companion
MV3 browser extension is a separate open-source repo
([mxid-extension](https://github.com/imkerbos/mxid-extension)) whose Record mode pushes the
descriptor back to the server — see the README for the user-facing flow.

### The step-up (sudo) window

Reveal and pairing are gated on a *fresh* step-up, and freshness is a stamp on the session
(`MFAVerifiedAt`) — which means it is **per session namespace**. Both namespaces therefore
have their own `POST /auth/step-up`; verifying in the console does nothing for a portal-side
gate, and vice versa. `GET /auth/step-up` reports which proof this account will be challenged
for, because the challenge is not always MFA:

| Account has | Challenge | Why |
|---|---|---|
| a verified TOTP factor | `totp` | Strongest proof, and the only one accepted — an enrolled account must not be able to downgrade its second factor to the password a phisher may already hold. |
| no factor, a local password | `password` | GitHub/Google sudo-mode model. Demanding MFA from an account that has none made every gated action permanently unreachable, which is a worse outcome than a password re-prompt. |
| neither (external IdP, no password) | `none` → `mfa_enroll_required` | Nothing to verify against; enrollment is the only way forward. |

The window counts an answered step-up prompt, never the sign-in. The stamp records its proof
(`StepUpProof`): `password` and `factor` come from a prompt, `login_password`, `login_federated`,
`login_magic_link`, `login_sms` and `login_factor` from a sign-in. `Session.StepUpFresh` is a
whitelist of the first two. A password proof counts only while the account
holds no factor, so a window opened before the first factor is void after it. A stamp without a
kind (a session older than the field) reads as `password`: a factor holder verifies once more. A sign-in that ended with a second factor, whatever its first
step, stamps `login_factor`; it is worth only a forced password change (see *Credential bootstrap and
forced password change*), and does not enrol a first factor, since that account holds one. A local
password login stamps `login_password`: it is accepted only for that and for enrolling the *first* factor
while the MFA policy requires one, so forced enrolment does not ask again for the password just
typed. A federated login that cleared no second factor stamps `login_federated`, a
portal magic-link login `login_magic_link` and an SMS-code login `login_sms`, all on the same terms:
the account may have a local password its owner does not know. A failed policy lookup reads as "not
required", and the user is prompted. A session derived through `/auth/sso` copies the source's stamp, time and kind.

Who asks for it, beyond reveal and pairing:

- **The console middleware** (`authn.StepUpMiddleware`) gates the high-risk routes for callers the
  MFA mode covers. `alwaysStepUpRoutes` is the short exception, gated in every mode: role
  membership, role permissions, the MFA settings and an admin password reset. Its check is the
  self-service one (`StepUpDeps.AlwaysFresh`), so an account without a factor answers with its
  password, and a zero window means the self-service default (10 minutes) rather than "never fresh".
- **Changing one's own email or phone**, on either `/profile` or through `PUT /users/:id` aimed at
  oneself, but only when the value differs from the stored one: both are ways back into the account.

A passwordless portal login (magic link, SMS code) proves one factor. The handlers hand over to
`Engine.ChallengeSecondFactor`, which mints the challenge a password login gets, and open a session
themselves only when it reports that the account holds no factor; a failed lookup refuses the login.
It first refuses a locked or disabled account with the password login's codes (`40304` / `40303`), and
every login that waited for a second factor reads the status again before its session is created. The
link or code stays spent on a refusal: kept alive it would report the account's status on demand.
The magic-link callback passes the challenge to the login page in the URL fragment.

A failed challenge answers **403, never 401**: the session is still valid, and both SPAs treat
any 401 as "session died" and bounce to the login screen. The same rule governs the form-fill
step-up / pairing refusals (`40133` / `40137`). The portal's `/step-up` page is what the
extension deep-links to when its window has lapsed; it re-stamps the session and the
extension's poll fills the form without a reload.

## Extending — add a new external IdP connector

The framework is `pkg/externalidp`; a connector is a separate package. Generic OIDC is
`pkg/externalidp/oidc`; Lark and Teams live in `mxid-ee/features/externalidp/providers/`.

1. Implement `externalidp.Provider` and a `Factory` that builds it from the IdP row's config.
2. Register it from the connector's `init()` with `externalidp.DefaultRegistry.Register(type, factory)`
   for a free type or `RegisterLicensed(type, factory)` for one that needs the `external_idp`
   feature; list any secret config keys for the type in `sensitiveConfigKeys` (`pkg/externalidp/service.go`).
3. Add UI: the IdP CRUD page (`web/apps/console/src/pages/idps`) picks up the new `type` from the API automatically; add an icon + label only if you want them branded.

## Extending — add a new protocol

1. New package under `internal/protocol/<name>/`.
2. Implement handler, route registration, and ticket / token store as needed.
3. Add `<name>.Register(...)` call in `app/run.go`, alongside CAS / SAML / OIDC.
4. Add a row to `app.Protocol` constants + `ProtocolDefaults` setting + UI dropdown.

## Editions & licensing (CE / EE)

Open-core, single source of truth, no fork. The server entrypoint lives in the
importable package `github.com/imkerbos/mxid/app` (`app.Run()`); `cmd/server` is
a thin `main` that calls it. The EE distribution (`github.com/imkerbos/mxid-ee`,
private) is its own module that imports `app`, blank-imports its feature
packages, and runs the same `app.Run()`.

- **`pkg/ee/license`** — verifies an Ed25519-signed token against an embedded
  public key (the private key lives only in the `license-authority` repo). Holds
  the process-wide `Current()` Manager; CE by default, EE when a valid license is
  loaded from the License setting (DB-persisted, console-activated, hot-reloaded).
  Offline + product-bound; expiry reverts to CE (EE features off, no user cap)
  with existing data grandfathered.
- **`pkg/ee/registry`** — the extension seam. EE feature packages call
  `registry.RegisterConsole(...)` / `registry.RegisterInit(...)` from `init()`;
  `app.Run` invokes the registered mounters. CE imports no EE package, so EE code is
  *absent* from the CE binary; the external-IdP framework (`pkg/externalidp`) is
  CE code that uses the same `RegisterInit` seam.
- **Two gating tiers**:
  - *Runtime-gated* (`middleware.RequireFeature` → `license.Current().Has(feature)`):
    `branding`, `conditional_access`. The code and DB schema ship in the CE binary
    (the schema is foundational / grandfathered); the capability is locked behind
    a license check at the HTTP layer and unlocked when a valid EE license is
    present.
  - *Code-separated*: `scim`, `form_fill` exist **only** in the
    private `mxid-ee` module and in `garble`-obfuscated EE images, registered at
    startup via `pkg/ee/registry` (`RegisterConsole` for route mounting,
    `RegisterInit` / `InitContext` for the DI seam). The CE binary contains none
    of their code; their routes return 404 on CE. For `external_idp` only the
    connectors are EE: the framework, its routes and the generic OIDC connector
    ship in CE; the Lark / Feishu and Teams connectors are licensed per type. Further keys (`webauthn`,
    `sms`, `advanced_stepup`, `multi_tenant`) are reserved in the catalog but
    never grant — SMS OTP and step-up MFA actually ship in CE, ungated.
    `ImplementedFeatures` in `pkg/ee/license` is the single source of truth.
- **Feature advertisement** (`/api/v1/system/info`): the endpoint reports only
  the features actually registered in the running binary. CE binaries do not list
  `external_idp` (no licensed connector is registered there; generic OIDC needs no key). EE binaries list it because
  the connector package's `init()` calls `registry.MarkFeature`. This prevents clients from relying on a feature
  that the current binary cannot serve.

### Named cross-module seams

`registry.InitContext` (`pkg/ee/registry/seam.go`) carries the handful of CE-domain decisions an
EE feature needs but cannot import directly (internal packages, separate Go module). Most of its
fields are narrow one-off hooks; five are architecturally significant enough to call out by name:

- **`ExternalLoginFunc`** — resolves an external identity to a local user on an ordinary
  external-IdP login (find the linked user, or auto-provision one). Implemented by the CE user
  domain.
- **`BindIdentityFunc`** — links an already-authenticated external identity to the CE user that
  is already signed in: self-service account *linking*, as opposed to `ExternalLoginFunc`'s
  *login*. Implemented by the CE user domain, over the same three-way occupancy rule login uses —
  identity unclaimed → create the binding; held by a live user → reject; held by a *deleted* user
  → take it over and record a high-risk audit event, because the caller has just proven control of
  the identity via OAuth and the previous owner no longer exists to contest it. The takeover event
  rides on `event.UserUpdated` with `action=identity_taken_over` and `previous_user_id`; the audit
  detail allow-list must keep naming those, since the callback route is a public GET that the
  `api.*` catch-all does not cover, making this event the only record.
  The CE side also re-checks the *caller* on every call: the bind is refused unless `in.UserID`
  still loads as a live user in `in.TenantID`. Session revocation on delete is best-effort and
  detached, so a soft-deleted account can still hold a working cookie, and neither the external-IdP handler
  (which takes the user id from Redis state and the tenant from the IdP row) nor anything else on
  the request path re-reads `deleted_at`.

  **Why linking lives in CE, not EE.** Deciding who may claim an external identity is a security
  decision, and it has to live in auditable open code rather than a `garble -tiny`-obfuscated EE
  binary. The alternative considered and rejected was letting an administrator type an
  `external_id` by hand to (re-)create a binding: anyone holding `user.identity.manage` could then
  graft a colleague's external account onto an account they control, and step-up plus audit only
  tell you about it afterwards. `ExternalLoginFunc` already put this class of decision in CE for
  login; `BindIdentityFunc` mirrors it for self-service binding.
- **`ExternalLinkRequired`** (a seam *value*, not a func) — the login-time counterpart to
  `BindIdentityFunc`. When an external identity authenticates, holds no binding, and an existing
  local account carries the same username, `ExternalLoginFunc` returns this instead of
  auto-provisioning a second account. The external-IdP portal handler parks the pending identity in Redis
  (`mxid:extidp:link:`, 10-minute TTL, single-use) and bounces the browser to the login page with
  `?ext_link=<token>`; the link completes only after a TOTP code belonging to the *matched* account
  verifies.

  **A federated login belongs to one browser.** The callback address and the parked token are URLs,
  so either can be sent to someone. `start` (portal, console, and starting a bind) sets a random
  secret in an HttpOnly, SameSite=Lax cookie scoped to that IdP's callback path, and the OAuth state
  entry stores its SHA-256. `FinishLogin` compares them before the code exchange: without the
  cookie the answer is that of an unknown state, the code is not exchanged and the entry stays for
  the browser it belongs to. The cookie name carries a digest of the state, so two tabs do not
  collide. The precondition is that an attacker cannot set cookies for the cookie domain: with
  `cookie_domain` configured, whoever controls a sibling subdomain can plant their own secret in the
  victim's browser. A start on an alias host the cookie does not cover fails at the callback the first
  time; retrying on the canonical host works. From that verified callback the parked steps chain on:
  parking a link (or an MFA step, `?ext_mfa=`) also sets a random secret in an HttpOnly cookie
  scoped to that step's routes, and the entry stores its SHA-256. Without the cookie every route
  answers as for an unknown token and leaves the entry in place (`browser_binding.go`).

  **The match is a hint; the TOTP code is the authorization.** This is what makes it safe to key
  off an attribute the IdP reports: anyone who can set that attribute at the IdP can reach the
  prompt, and the prompt is all they get. The account id comes from the parked entry and never from the
  request — that field is the whole vulnerability if it is ever honoured, and
  `TestIdentityLink_RequestCannotChooseTheAccount` exists to keep it that way.

  Matching is on **username, case-insensitively**, never email. Email looks like the obvious key
  and is the wrong one: two directories in the same migration routinely sit on different mail
  domains, so the same person is `someone@old.example` in one and `someone@new.example` in the
  other, and an email match finds nobody precisely when the migration needs it most. The username
  survives that, and the three objections to using it have each been answered rather than argued
  with:

  - a provider reports a username with its domain attached (Microsoft sends a
    `userPrincipalName`), so `linkMatchName` reduces whatever the IdP calls a username to its bare
    form before comparing. Provisioning uses the same reduction, so an account created one way is
    findable by a match made the other.
  - casing differs between directories and between one sign-in and the next, so the lookup folds
    case (`FindByUsernameFold`).
  - `UNIQUE(tenant_id, username)` was case-sensitive, which would have let `alice` and `Alice` be
    two people and made a case-folded match ambiguous by construction. Migration `000070` replaced
    it with a unique index on `lower(username)` (`000071` scoped it to live rows, as the plain
    username, email and phone indexes beside it already were).

  Two accounts matching, or a matched account that already signs in through the *same* provider,
  both refuse (`ErrExternalLinkAmbiguous`) rather than pick a side.

  Detection runs **before** the `auto_create` decision, deliberately: otherwise turning
  auto-provisioning off — the safe setting during a provider migration — would also block every
  user, pushing an operator toward the unsafe one.

  Bindings written this way audit as `action=identity_linked_at_login` rather than
  `identity_bound` (`BindIdentityInput.LinkedAtLogin`). The row in `mxid_user_identity` is
  identical either way, so the action is the only place the difference between "a signed-in person
  added a login method" and "an unauthenticated caller proved ownership with a code" survives.
- **`RecordLoginFunc`** — appends a sign-in to the login history (`mxid_login_record`). The table
  is written by the CE password engine, which a federated sign-in never reaches, so without this
  seam a user who only ever signs in through an external directory had no history at all — and
  conditional access reads the same table, so it had no baseline for them either. The CE adapter
  delegates to the *same* recorder the local path uses rather than mapping the row a second time:
  two independent mappings of one row are two things to keep in step, and the history is only
  useful to risk assessment if both paths agree on its shape. `AuthType` carries the provider
  ("lark", "teams"), not a generic "external", because the local path writes "local" there and an
  operator has to be able to tell which directory a person actually used. Best-effort by contract:
  the implementation logs and swallows its own failures, and a sign-in is never refused because a
  history row could not be written.
- **`AssessLoginRiskFunc`** — runs conditional access over a completed federated sign-in and
  remembers the device it came from. It takes the gin context rather than plain values, which is
  the point of the seam: the device-cookie semantics (name, max-age, SameSite, httpOnly) stay in
  one place in CE. A second cookie name on this path would give federated users a permanently
  empty device history, so every sign-in of theirs would read as an unseen device — a signal that
  is always on is the same as no signal. `secondFactorCleared` says whether the login already
  passed an interactive TOTP challenge, which decides whether a risk signal is treated as
  mitigated or recorded.

  **The verdict is deliberately discarded**, exactly as the local login path discards it. See
  *Conditional access* below: it has never forced a second factor anywhere, and making federated
  logins the first place it does is a decision to take on its own, not a side effect of giving it
  data.
- **`OptionalSessionMiddlewareFunc`** — builds gin middleware that resolves a session cookie when
  one is present and does nothing otherwise (it never rejects). Wraps CE's
  `internal/domain/authn.OptionalAuthMiddleware`. The external-IdP callback route serves two
  different callers on the same URL: an anonymous visitor signing in, and an already-signed-in
  user completing a self-service bind — only the second needs to know who is calling, and
  `pkg/externalidp` does not import `internal/domain/authn`. Hence the seam, mounted on the single
  callback route rather than a whole route group.

User-facing matrix, activation, and limits: [EDITIONS.md](EDITIONS.md).

## Things deliberately not done

- **Multi-tenancy** — permanently out of scope, in CE *and* EE. The tenant column
  stays as a schema artefact only (see "Tenant column" above).
- **Federation across MXID instances** — no IdP-to-IdP brokering between MXID deployments.
- **Passwordless passkey login** — passkeys are a second factor only (`webauthn` is a reserved
  EE catalog key no license check reads).
- **SCIM inbound provisioning** — MXID is not a SCIM *service provider* (no inbound
  create/update of MXID users via SCIM). Outbound SCIM 2.0 *deprovisioning* exists
  for offboarding (L2, EE) — see above.
- **DPoP / OAuth 2.1 strict token binding** — the token endpoint stays on Bearer.
- **JIT user provisioning from external IdP** — exists per-IdP but not configurable through UI.
