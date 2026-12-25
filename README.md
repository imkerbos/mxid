<div align="center">

# MXID

**Open-source, multi-protocol Identity & Access Management (IAM / SSO) platform**

One login portal, one admin console, one protocol gateway — speak **OIDC**,
**SAML 2.0** and **CAS 3.0** so every app plugs into a single identity layer,
and serve as the **OAuth authorization server for MCP gateways** (RFC 8707 / RFC 8414).

[![License](https://img.shields.io/badge/Core-AGPL_v3.0-blue.svg)](LICENSE)
[![Enterprise](https://img.shields.io/badge/Enterprise-Commercial-8A2BE2.svg)](docs/EDITIONS.md)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)](https://react.dev)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Redis](https://img.shields.io/badge/Redis-7+-DC382D?logo=redis&logoColor=white)](https://redis.io)
<br/>
[![Release](https://img.shields.io/github/v/release/imkerbos/mxid?include_prereleases&sort=semver)](https://github.com/imkerbos/mxid/releases)
[![Stars](https://img.shields.io/github/stars/imkerbos/mxid?style=flat&logo=github)](https://github.com/imkerbos/mxid/stargazers)
[![Issues](https://img.shields.io/github/issues/imkerbos/mxid)](https://github.com/imkerbos/mxid/issues)
[![Last commit](https://img.shields.io/github/last-commit/imkerbos/mxid)](https://github.com/imkerbos/mxid/commits)

**English** · [简体中文](README_ZH.md)

<sub>Canonical repository: **[imkerbos/mxid](https://github.com/imkerbos/mxid)** — file issues and pull requests here.
Also mirrored to [matrixplusio/mxid](https://github.com/matrixplusio/mxid); both hold the same code.</sub>

</div>

---

MXID is a self-hosted, single-tenant IAM platform built for commercial-grade
deployments — multi-language and benchmarked against Keycloak / Auth0 / Okta /
TopIAM. It ships as **open core**: a fully usable Community Edition under AGPL,
plus an Enterprise Edition that unlocks the Lark (Feishu) and Teams login
connectors, white-label branding and more via a signed license.

> **v1.19.0** — latest stable release. See the [releases](https://github.com/imkerbos/mxid/releases) for the changelog. :tada:

<div align="center">

![MXID portal — one launcher for every app, across OIDC / SAML / CAS / form-fill](docs/screenshots/portal-apps.png)

<br>

![Console dashboard — user, app and authentication health at a glance](docs/screenshots/console-dashboard-en.png)

<br>

![Application management — OIDC, SAML and CAS apps side by side, with protocol, status and environment on every card](docs/screenshots/console-apps-en.png)

</div>

## Highlights

- **Protocols out of the box** — OpenID Connect 1.0 (on OAuth 2.0; PKCE, Refresh, RP-Initiated Logout), SAML 2.0 (IdP/SP-initiated, SLO), CAS 3.0. Per-app claim/attribute mappers, SAML/CAS group attribute dispatch.
- **MCP gateway authorization** — MXID acts as the authorization server for MCP (Model Context Protocol) gateways. OAuth 2.0 resource indicators (RFC 8707) bind each access token to one gateway route as a short-lived JWT (60–600 s), and RFC 8414 metadata lets MCP clients that discover through the gateway connect without manual setup. Clients must be pre-registered (no dynamic client registration). See [docs/integrations/mcp-gateway.md](docs/integrations/mcp-gateway.md).
- **Authentication** — password policy (strength, history, lockout, captcha), TOTP MFA + recovery codes, passkeys (WebAuthn) as a second factor, magic-link, SMS OTP, step-up MFA (sudo mode) for high-risk actions, email as a login identifier, external IdP login — generic OpenID Connect in every edition, Lark (Feishu) / Teams in Enterprise — with dual login (IdP or local password).
- **Identity & access** — users, organizations, groups, RBAC; per-app access policies (batch-assignable) and per-app roles propagated as claims; app template marketplace.
- **Global Single-Logout** — logging out of the portal or console fans out to every downstream SP.
- **JIT privileged access (Enterprise)** — time-bound role/app grants: request → approval (SoD + step-up) → auto-expiry, with downstream session termination across OIDC / SAML / CAS.
- **Offboarding** — one-click access cutoff (disable + kill sessions + back-channel logout), an app-footprint review checklist, and a signed HMAC webhook.
- **Form-fill SSO (SWA)** — onboard legacy web apps that only have a username/password form. MXID vaults the downstream credential and a hardened MV3 browser extension auto-fills + submits the app's own login. Per-user or shared credentials, capture-to-configure, step-up-gated + token-bound reveal (Enterprise).
- **Runtime, not rebuild** — SMTP, security policy, branding, login methods, protocol defaults and URLs are all admin-editable at runtime through the console.
- **Tamper-proof audit** — HMAC hash-chain + Merkle roots + Ed25519 anchors; offline third-party verification via the `verify-audit` / `audit-export` / `verify-export` CLI.
- **Operations** — audit log with retention + alert webhook, API tokens for `/openapi/v1` (currently `GET /me` only), Prometheus `/metrics`, admin-configurable per-user rate limits, GeoIP, transactional outbox for durable webhook/provisioning delivery, i18n (Chinese + English), dark mode, brand asset upload (Enterprise branding).
- **Production-ready delivery** — single-binary backend + containerized edge; tag-driven multi-arch images; Ed25519-signed offline licensing.
- **Stateless backend / Kubernetes-ready** — icons and brand logos are stored as `bytea` in PostgreSQL (≤ 2 MB, strong ETag cache); no local disk state, no PVC required. Every replica serves the same assets immediately after startup. HA multi-replica: leader election, cross-pod cache sync, `/readyz`, graceful shutdown.
- **Honest capability advertisement** — `/system/info` reports only the features present in the running binary: runtime-gated features (`branding`, `conditional_access` — code ships in CE, unlocked by license) are distinguished from code-separated EE features (`scim`, `form_fill`, absent from the CE binary; for `external_idp` the framework and the generic OIDC connector ship in CE, the Lark (Feishu) and Teams connectors only in EE, so a CE binary has no licensed connector and does not list it).

## Architecture

```
                       ┌────────────────────────────────┐
                       │            End User             │
                       └───────────────┬────────────────┘
                                       ▼
                       ┌────────────────────────────────┐
                       │   Portal SPA (Vite + React)     │
                       │   /login  /consent  /apps       │
                       └───────────────┬────────────────┘
                                       │ session cookie
        ┌──────────────────────────────▼─────────────────────────────┐
        │                    MXID Backend (Go)                        │
        │  ┌────────────────┐ ┌───────────────┐ ┌──────────────────┐ │
        │  │ Protocol GW    │ │ AuthN Engine  │ │ Settings Domain  │ │
        │  │ OIDC/SAML/CAS  │ │ password+TOTP │ │ hot-reload (SMTP │ │
        │  │                │ │ +external IdP │ │ branding/policy) │ │
        │  └───────┬────────┘ └───────┬───────┘ └──────────────────┘ │
        │          └────────┬─────────┘                              │
        │          ┌────────▼─────────┐  ┌──────────────────┐        │
        │          │ Identity Resolver│  │ Access / Roles   │        │
        │          │ user/group/org   │  │ per-app policy   │        │
        │          └────────┬─────────┘  └────────┬─────────┘        │
        │     ┌─────────────▼─────────────────────▼────────────┐     │
        │     │  Console SPA (admin) — /users /apps /orgs       │     │
        │     └─────────────────────────────────────────────────┘    │
        └──────────────────────────────┬─────────────────────────────┘
                  ┌────────────────────┼────────────────────┐
                  ▼                    ▼                    ▼
        ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
        │   PostgreSQL     │ │      Redis       │ │   SMTP / SMS     │
        │ tenants/users/   │ │ sessions/        │ │   provider       │
        │ apps/audit ...   │ │ tickets/events   │ │                  │
        └──────────────────┘ └──────────────────┘ └──────────────────┘
                  ▲
                  └─────────── External SPs: Grafana · JumpServer · Jira · Harbor · …
```

Go backend (Gin + GORM + Redis + Snowflake IDs). React 19 + Vite + TypeScript +
Tailwind (pnpm workspaces: `console`, `portal`, `shared`). PostgreSQL primary
store; Redis for sessions / tickets / TOTP rate-limit / event SSE.

## Quick start (development)

```bash
git clone https://github.com/imkerbos/mxid.git
cd mxid
cp .env.example .env
make dev-up                 # postgres + redis + backend + console + portal, hot-reload
make seed-demo              # optional: demo org, groups, users and app access
```

Dev runs behind a dev nginx on **port 3500** (hot-reload, not for production):

| Surface | URL |
|---------|-----|
| Portal (end users) | <http://localhost:3500/> |
| Console (admin) | <http://localhost:3500/admin/> — `admin` / `admin123` **(development only)** |
| API | <http://localhost:3500/api/v1/...> |
| OIDC discovery | <http://localhost:3500/protocol/oidc/.well-known/openid-configuration> |

> **That password does not exist in production.** It is seeded by a migration
> whose first line writes it in plaintext, in this public repository, so a
> release build refuses to serve with it: set `MXID_BOOTSTRAP_ADMIN_PASSWORD`
> before the first start and the account takes that password, or leave it unset
> and the account is locked at startup. Either way a password change is demanded
> at first sign-in. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

**Production** is a different path: pull the released images and run behind nginx
on **80 / 443** (TLS), via `docker compose`. Paths are identical — only the host
and ports change:

```bash
make prod-docker-up         # production compose (released images, TLS-ready)
```

The backend is fully stateless — brand assets live in the database, so
horizontal scaling and Kubernetes deployments need no shared volume.
See **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**. For the deeper
design see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Editions

MXID is **open core**. The Community Edition is free and fully usable; the
Enterprise Edition unlocks additional features via an Ed25519-signed offline
license, activated in the console (no restart). Full details, architecture,
activation and limits: **[docs/EDITIONS.md](docs/EDITIONS.md)**.

### Function List

| Feature | Community Edition | Enterprise Edition |
|---------|:---:|:---:|
| **Protocols** | | |
| OpenID Connect 1.0 / OAuth 2.0 (PKCE / Refresh / RP-Initiated Logout) | ✅ | ✅ |
| SAML 2.0 (IdP/SP-initiated, SLO) | ✅ | ✅ |
| CAS 3.0 | ✅ | ✅ |
| OAuth 2.0 Resource Indicators (RFC 8707) — short-lived JWT access tokens for MCP gateways | ✅ | ✅ |
| **Authentication** | | |
| Password login + policy (strength / history / lockout / captcha) | ✅ | ✅ |
| TOTP MFA + recovery codes | ✅ | ✅ |
| Passkeys (WebAuthn) as a second factor and for step-up (passwordless passkey sign-in not yet available) | ✅ | ✅ |
| Magic-link (passwordless) | ✅ | ✅ |
| External IdP login — generic OpenID Connect (any provider with discovery) | ✅ | ✅ |
| External IdP connectors — Lark (Feishu) / Teams | ❌ | ✅ |
| SMS OTP login | ✅ | ✅ |
| Step-up MFA (sudo mode) | ✅ | ✅ |
| Conditional / risk-based access — risk signals (new country, impossible travel, unseen device) recorded for password sign-ins that complete without a second factor and for federated sign-ins; gates JIT privileged access (self-service time-bound elevation with approvals). Signals are recorded and audited, **not yet used to force a second factor** | ❌ | ✅ |
| Login history — every sign-in recorded with its method, including federated ones, filed under the provider rather than a generic "external" | ✅ | ✅ |
| **Identity & Access** | | |
| Users | ✅ unlimited | ✅ unlimited |
| Organizations / Groups | ✅ | ✅ |
| RBAC (roles + permissions) | ✅ | ✅ |
| SCIM 2.0 outbound deprovision (offboarding) | ❌ | ✅ |
| **Applications & SSO** | | |
| App registration (OIDC / SAML / CAS) | ✅ unlimited | ✅ unlimited |
| Per-app access policy (user / group / org / role) | ✅ | ✅ |
| Per-app roles → claims | ✅ | ✅ |
| API tokens — bearer auth for `/openapi/v1` (currently `GET /me` only) | ✅ | ✅ |
| Form-fill SSO (SWA) — browser-extension auto-login for password-only web apps | ❌ | ✅ |
| **Operations** | | |
| Audit log + retention + alert webhook | ✅ | ✅ |
| SMTP email + templates | ✅ | ✅ |
| i18n (Chinese / English) | ✅ | ✅ |
| Branding / white-label (logo, colors, login page) | ❌ | ✅ |

> On license expiry Enterprise features switch off until renewal — logins keep
> working, existing data is untouched, and there is no user limit.

## Integrations (battle-tested)

The console ships built-in integration guides at `/admin/docs`:

| App | Protocol | Status |
|-----|----------|--------|
| Grafana | OIDC | ✅ `groups` claim → `role_attribute_path` |
| JumpServer v4 | CAS 3.0 | ✅ user auto-create, attribute sync |
| Harbor / Gitea / Jira / Confluence / Jenkins / AWS / Lark / generic OIDC upstream | OIDC / SAML / CAS | see `/admin/docs` |
| MCP gateway (agentgateway) + MCP client (OAuth 2.1) | OIDC + RFC 8707 | ✅ end-to-end tested; see [mcp-gateway.md](docs/integrations/mcp-gateway.md) |

## Form-fill SSO (browser extension)

Not every internal system speaks OIDC / SAML / CAS. For legacy web apps that only
have a username + password form, MXID ships **form-fill SSO** (a.k.a. SWA — Secure
Web Authentication): the downstream credential is vaulted in MXID and the **MXID
Login** browser extension types it into the app's *own* login form. MXID never
talks to the app, and the password never leaves the browser at fill time.

![Auto-fill in action — the extension fills and submits the app's login form](docs/screenshots/formfill-autofill.png)

**How it works**

1. An admin registers the app with protocol **Form-fill** — login URL + field
   selectors, or let the extension **record** a real login and generate them.
2. The user installs the **MXID Login** extension (Chrome / Edge, Manifest V3).
   Intranet deployments push it via enterprise policy + a self-hosted CRX — no
   Chrome Web Store required.
3. Credentials are stored **per-user** (each user vaults their own) or **shared**
   (an admin sets one for everyone) — the two modes coexist per app.
4. Opening the app's login page → the extension reveals the credential and
   auto-fills + submits. Reveal is gated by the portal session **+ a token-bound
   per-install secret + step-up MFA + the app's access policy**, and every reveal
   is audited.

<p align="center"><img src="docs/screenshots/extension-popup.png" width="340" alt="MXID Login extension popup — per-app fill status and one-click record"></p>

**One-step setup** — the extension's *Record login* captures the field selectors
**and** stores the credential in a single pass, so a user onboards an app by
logging into it once. Users who'd rather not vault a password simply skip it: the
app degrades to a plain launcher and they type the password manually.

Architecture: [form-fill seam](docs/ARCHITECTURE.md). Original design records:
[form-fill design](docs/archive/FORM-FILL-SSO-DESIGN.md) ·
[security spec](docs/archive/FORM-FILL-SSO-B0-SECURITY-SPEC.md).

## Project layout

```
mxid/
├── cmd/server/        # thin main → app.Run() (CE entrypoint)
├── app/               # server wiring (importable; EE reuses via app.Run)
├── internal/
│   ├── bootstrap/     # config, router, app shell
│   ├── domain/        # user / app / tenant / org / group / permission / authn / audit / setting / ...
│   ├── protocol/      # oidcop / oidclogout / saml / cas / resolver
│   ├── gateway/       # console (admin REST) + portal (end-user REST)
│   ├── middleware/    # cors, logger, request-id, feature gate
│   └── outbox/        # transactional outbox (durable webhook / provisioning delivery)
├── pkg/
│   └── ee/            # license (Ed25519 verify) + registry (EE extension seam)
├── migrations/        # SQL
├── web/               # console + portal + shared (React, pnpm workspaces)
├── deploy/            # compose / dockerfile / nginx
└── docs/              # DEPLOYMENT / EDITIONS / ARCHITECTURE
```

## Star history

[![Star History Chart](https://api.star-history.com/svg?repos=imkerbos/mxid,matrixplusio/mxid&type=Date)](https://star-history.com/#imkerbos/mxid&matrixplusio/mxid&Date)

## Contributing

- [CONTRIBUTING.md](CONTRIBUTING.md) — dev setup, branch + commit conventions, lint/test pipeline.
- [SECURITY.md](SECURITY.md) — vulnerability reporting.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Bugs / features: [GitHub Issues](https://github.com/imkerbos/mxid/issues).

## License

Copyright © 2026 **MatrixPlus**. MXID is **open core**:

- **Community Edition** (this repository) — **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)). Running a modified MXID as a network service requires publishing your modifications under the same license.
- **Enterprise Edition** — the `mxid-ee` distribution and EE-gated features are governed by a **commercial license** ([LICENSE.EE](LICENSE.EE)). See [docs/EDITIONS.md](docs/EDITIONS.md).
