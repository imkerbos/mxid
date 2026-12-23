# Editions — Community (CE) vs Enterprise (EE)

MXID ships as an open-core product. **Community Edition (CE)** is the default and
fully usable on its own. **Enterprise Edition (EE)** unlocks additional features
with a signed license.

## Feature matrix

| Capability | CE | EE |
|------------|:--:|:--:|
| Password login, sessions, TOTP MFA | ✅ | ✅ |
| Passkeys (WebAuthn) as a second factor and for step-up — passwordless passkey sign-in is not available yet | ✅ | ✅ |
| OIDC / SAML / CAS protocols | ✅ | ✅ |
| Users / orgs / groups, RBAC | ✅ | ✅ |
| SMTP email, basic audit | ✅ | ✅ |
| SMS OTP login | ✅ | ✅ |
| Step-up MFA (sudo mode for high-risk operations) | ✅ | ✅ |
| **Single-tenant** (one identity domain per deployment) | ✅ | ✅ |
| **External IdP login — generic OIDC** (any OpenID Connect provider with discovery) | ✅ | ✅ |
| **External IdP connectors — Lark / Feishu, Teams** | ❌ | ✅ |
| **Branding / white-label** (logo, colors, login page) | ❌ | ✅ |
| **Conditional access** (risk signals: new country, impossible travel, unseen device — recorded and audited for password sign-ins that complete without a second factor and for federated sign-ins; **not yet used to force a second factor**) | ❌ | ✅ |
| **JIT privileged access** (eligibility → request → approval → time-boxed elevation; gated via `conditional_access`) | ❌ | ✅ |
| **SCIM outbound deprovisioning** (offboarding L2 connector) | ❌ | ✅ |
| **Form-fill SSO (SWA)** — browser-extension auto-login for password-only web apps | ❌ | ✅ |

**Feature keys sold today** (every valid EE license grants exactly these —
see `ImplementedFeatures` in `pkg/ee/license/features.go`): `branding`,
`conditional_access`, `external_idp`, `scim`, `form_fill`.

**Reserved catalog keys** — accepted in a license payload for forward
compatibility but with **no shipping code; they never grant anything**:
`webauthn`, `sms`, `advanced_stepup`, `multi_tenant`. Two clarifications:

- `webauthn` / `sms` / `advanced_stepup` being reserved does **not** mean the
  capability is missing — passkeys as a second factor, SMS OTP login and
  step-up MFA ship in **CE**, ungated. The reserved keys exist only for a
  possible future *advanced* EE tier.
- `multi_tenant` is a permanently reserved key that is never granted: the
  product is **single-tenant by design in both editions**, and multi-tenancy is
  not a roadmap item.

### CE capabilities

- **App template marketplace** (CE): create apps from built-in onboarding
  presets (Feishu, DingTalk, WeCom, GitLab, Grafana, Jenkins, Jira,
  Confluence, JumpServer). Templates are declarative and contain no secrets;
  template-created apps run the same validation as hand-filled ones.
- **SMS OTP login** and **step-up MFA** (sudo mode for high-risk operations) —
  both ship ungated in CE (the `sms` / `advanced_stepup` license keys are
  reserved and unrelated to these).
- **Passkeys (WebAuthn) as a second factor** — sign-in MFA step, step-up, and
  self-service / administrator management ship ungated in CE (the `webauthn`
  license key is reserved and unrelated to this). Passwordless passkey sign-in
  is not available yet.
- **Offboarding L1/L3**: on user disable/delete, kill sessions and revoke
  downstream SSO access (L1) plus notification/webhook fan-out (L3). The L2
  SCIM deprovision connector is EE (`scim`).
- **Transactional outbox** for durable event delivery (offboarding domain).
- **Tamper-proof audit chain**: hash-chained audit log with Merkle anchoring,
  plus third-party verifiable export (`export` + `verify`).
- **Per-app provisioning config UI** (offboarding actions per application).
- **Batch access policies** (bulk assignment of app access).
- **Rate limiting** (login and portal API, console-configurable).
- **Dashboard** and Prometheus **`/metrics`** endpoint.

## How editions are built (architecture)

Three repositories, single source of truth, no fork:

```
github.com/imkerbos/mxid            public   CE product + app.Run() + pkg/ee/{license,registry}
github.com/imkerbos/mxid-ee         private  EE features; wraps app.Run(), garble-obfuscated
github.com/imkerbos/license-authority  private  per-product Ed25519 signing keys + issuance
```

Two layers of EE gating:

1. **Runtime-gated** (`branding`, `conditional_access`): the code
   lives in the CE binary — these features rely on foundational schema that CE
   already contains (and grandfathers on expiry). `middleware.RequireFeature` /
   `license.Current().Has()` returns 403 / locks the UI unless the license grants
   the feature. Expiry switches the feature off; existing data is grandfathered
   (see §Expiry below).
2. **Code-separated** (`external_idp`, `scim`, `form_fill`): the EE implementation lives ONLY
   in the private `mxid-ee` repo. EE feature packages register into `pkg/ee/registry`
   from their `init()`; the CE binary imports none, so their code is *physically
   absent* from it — there is nothing to patch out. The EE binary is built with
   `garble` (symbol + control-flow obfuscation) as a further anti-tamper measure.
   For `external_idp` the split is finer: the framework (`pkg/externalidp` — IdP
   configuration, upstream login, account binding) and the generic OIDC
   connector ship in CE and need no license. The Lark / Feishu and Teams
   connector types ship only in EE and need the `external_idp` license feature:
   each connector type is registered as free or licensed, and creating or
   enabling an IdP of a licensed type without the feature is refused (403).

The license signature is the hard control: it is verified against an embedded
Ed25519 **public** key, so an operator cannot forge or edit a license. The
private signing key lives only in `license-authority`.

## Running CE

CE images are public on GHCR:

```
ghcr.io/imkerbos/mxid       # backend
ghcr.io/imkerbos/mxid-web   # nginx + SPAs (shared by both editions)
```

`.env` (see [DEPLOYMENT.md](DEPLOYMENT.md)) with `MXID_TAG` set, then
`docker compose up -d`. No license in the DB → CE.

## Running EE

The EE backend is a separate, **private** image (`ghcr.io/imkerbos/mxid-ee`,
garble-obfuscated). The web image is shared with CE. Select it via the EE
compose overlay in `.env`:

```ini
# external DB:
COMPOSE_FILE=deploy/compose/docker-compose.yml:deploy/compose/docker-compose.ee.yml
# self-contained (containerized Postgres + Redis):
# COMPOSE_FILE=deploy/compose/docker-compose.yml:deploy/compose/docker-compose.standalone.yml:deploy/compose/docker-compose.ee.yml

MXID_TAG=v1.18.2
```

```bash
docker login ghcr.io            # EE image is private — needs a read:packages token
docker compose pull
docker compose up -d
```

Then activate the license in the console (see below). The EE *image* and the
*license* are independent: the image provides the code-separated features; the
license unlocks them at runtime.

> **CE image + EE license** unlocks the *runtime-gated* features
> (`branding` / `conditional_access`), but NOT the
> code-separated ones. `scim` and `form_fill` do not exist in the CE binary at
> all; accessing them returns 404. The external-IdP routes do exist in CE, with
> the generic OIDC connector only; the Lark / Feishu and Teams connectors are not
> in the CE binary. EE customers run `mxid-ee`.

> **Switching CE → EE** means pulling the `mxid-ee` image. The license is stored
> in the database and survives the image swap untouched — no re-activation needed.

## Activation

A license is an Ed25519-signed token issued by `license-authority`:

```bash
# in the license-authority repo
go run ./cmd/sign -product mxid \
  -customer "Acme Corp" -features all -exp 2027-01-01 -max-users 500
```

Activate in the **console** — Settings → License: paste the token and save. It's
verified, stored in the database, and the edition flips immediately (hot-reload,
no restart). Being DB-persisted, it survives image swaps and restarts — pull a
new image, it reads the same license. There is no env/file activation.

The console License page shows the resolved edition, customer, expiry, days
left, and unlocked features. Only the token is editable; everything else is
derived from the verified signature.

A token that does not verify — malformed, forged, for another product, expired
past its grace period, or bound to another installation — is **refused, and the
license already in place is kept**. Saving with the field empty also keeps it.
To go back to Community Edition, use **Remove license** on the same page.

`GET /api/v1/system/info` exposes `edition` + `features`. The `features` list
reflects only what the running binary actually contains: code-separated features
(`external_idp`, `scim`, `form_fill`) appear only when the **EE binary** is
running, because their registration happens in `pkg/ee/registry` at `init()` time
— if the code is absent, the feature is never registered and never listed. For
`external_idp` it is the EE connector package that registers the key, so a CE
binary — framework and generic OIDC present, no licensed connector — does not
list it.
Activating an EE license on the CE image does *not* cause `external_idp` to
appear in `/system/info`.

The frontend gates EE UI on these fields (e.g. the branding page is locked with
an upsell banner in CE). The console Identity Providers page is not gated: it is
in every edition, reads each connector type's license requirement from
`GET /api/v1/console/external-idps/type-info`, and marks a licensed type
*Enterprise* and unselectable unless `features` includes `external_idp`. That is
a UX hint only; the server refuses the create or enable regardless.

### Install binding (anti-reuse)

A license is **portable by default** — it runs on any installation. To stop one
token being reused across many deployments, issue an **install-bound** license:

- Each install has a fingerprint = `HMAC(macKey, install_uuid | postgres
  system_identifier)` — bound to the DB cluster, derived offline. It's shown on
  the console License page (Settings → License).
- The operator gives that fingerprint to the vendor, who signs a bound token:
  `cmd/sign -install <fingerprint>`.
- A bound token only verifies on its installation; on any other it fails with
  state `mismatch` and the instance runs as CE. Copying the token + a DB dump to
  a different cluster changes `system_identifier`, so the fingerprint no longer
  matches.

## Limits & enforcement

| Resource | CE | EE |
|----------|----|----|
| Users | unlimited | unlimited, unless the license sets `max_users` |
| Apps / orgs / groups / roles / API tokens | unlimited | unlimited |
| Audit retention | unlimited (default 365d, console-configurable) | unlimited |
| SMS OTP · step-up MFA · passkeys as a second factor | ✅ | ✅ |
| External IdP via generic OIDC | ✅ | ✅ |
| Lark / Feishu and Teams IdP connectors · branding · conditional access (incl. JIT privileged access) · SCIM deprovisioning · form-fill SSO | ❌ | ✅ |

| Control | Source | Enforced |
|---------|--------|----------|
| Feature set | signed `features[]` | route gates + UI + (code-separated) absence from the CE binary |
| Expiry | signed `exp` + grace (`grace_days`, default 30, at most 90) | checked on every request, so it takes effect without a restart; past expiry and grace → reverts to CE: EE features off, no user cap (see below) |
| Signing key | signed `kid` | selects one of the vendor keys compiled into the binary; an unknown `kid` is rejected. Absent = the original key |
| License kind | signed `kind` | `trial` or commercial. Same features; a trial-only signing key cannot issue a commercial license |
| Product binding | signed `product` | a license for another product is rejected |
| User cap | signed `max_users`, only while the license is active | create and restore blocked at the cap; existing rows grandfathered. If the user count cannot be read, the operation is refused. CE and a lapsed license have no cap |

### Expiry — grace period, then graceful downgrade

From 30 days before expiry the console License page warns, and again more
loudly from 7 days. After the expiry date the license enters its **grace
period** (30 days unless the token says otherwise): everything Enterprise keeps
working, and the License page counts down to the end of grace.

Expiry and grace are evaluated against the clock on every request. Nothing has
to be restarted or re-saved for either to take effect, and all replicas change
over at the same moment.

Once grace has run out the license does **not** delete anything or break
logins. The instance reverts to **CE**: Enterprise features switch off, and
existing data is grandfathered:

- Logins / SSO / token issuance keep working — unaffected.
- No user limit: CE does not cap users, and the lapsed license's `max_users` no
  longer applies. An EE license that sets `max_users` is enforced only while it
  is active.
- External IdPs configured under EE keep functioning, including signing in and
  binding through them, and can still be disabled or deleted; you can't create
  a new Lark / Feishu or Teams IdP or enable a disabled one. Generic OIDC IdPs
  are not licensed and are unaffected.
  Applied branding stays; you can't edit it.

Renew by pasting a fresh token in the console — the features return instantly.
Offline by design: no online revocation; bound risk with `-exp` + renewal.

## Issuing licenses (vendor)

See the `license-authority` repo: `cmd/keygen` (one key pair per product, public
half embedded in the product), `cmd/sign` (issue a token), `products/<id>.yaml`
(feature catalog), `customers/` (issuance records). Private keys never leave the
authority repo / secrets manager.

## License

Community Edition is AGPL-3.0 ([LICENSE](../LICENSE)). The Enterprise Edition
(`mxid-ee` + EE-gated features) is governed by a commercial license
([LICENSE.EE](../LICENSE.EE)). Copyright © 2026 MatrixPlus.
