import axios from 'axios'
import { client } from './client'
import type { ApiResponse } from '../types'
import type { AssertionCredentialJSON, PasskeyBegin, RequestOptionsJSON } from '../utils/webauthn'

// Unauthenticated clients for the login pages' external-IdP list/start. No
// session exists yet, so these can't go through the auth-gated `client`
// (/api/v1/console) or portalClient (/api/v1/portal). Both portal + console
// use a dedicated `-public` group. IDs come back as strings, so plain axios
// is safe (no json-bigint needed).
const consolePublicRoot = axios.create({ baseURL: '/api/v1/console-public' })
const portalPublicRoot = axios.create({ baseURL: '/api/v1/portal-public' })

// ExternalIDP — admin shape with full config + status + auto_create flags.
export interface ExternalIDP {
  id: string
  tenant_id: string
  type: string
  name: string
  code: string
  icon: string | null
  description: string | null
  config: Record<string, unknown>
  // secret_set reports, per secret config key, whether a value is stored. The
  // secret itself is never returned (pkg/externalidp Mask).
  secret_set?: Record<string, boolean>
  status: number
  auto_create: boolean
  default_org_id: string | null
  sort_order: number
  created_at: string
  updated_at: string
}

// ExternalIDPTypeInfo — one registered provider type and whether creating or
// enabling an IdP of it needs the external_idp license feature.
export interface ExternalIDPTypeInfo {
  type: string
  requires_license: boolean
}

// ExternalIDPCallbackURLs — the redirect URIs to register with the upstream
// provider, as the server builds them for its login flows. `placeholder`
// stands for the IdP code in both templates (fillCallbackURL).
export interface ExternalIDPCallbackURLs {
  console: string
  portal: string
  placeholder: string
}

// PublicIDP — what the portal login page fetches. Identical shape except
// `config` is intentionally blank so secrets never reach the browser.
export type PublicIDP = ExternalIDP

// ExternalLinkPreview — the masked account an identity link is about to touch.
export interface ExternalLinkPreview {
  username: string
  email: string
  provider: string
  // Whether this address takes passkeys at all. It says nothing about the
  // matched account.
  passkey?: boolean
}

export interface FederatedPasskeyFinish {
  token: string
  ceremony: string
  credential: AssertionCredentialJSON
}

export const externalIdpApi = {
  // Console (admin)
  list: () => client.get<ApiResponse<ExternalIDP[]>>('/external-idps').then(r => r.data.data),
  types: () => client.get<ApiResponse<string[]>>('/external-idps/types').then(r => r.data.data),
  typeInfo: () =>
    client.get<ApiResponse<ExternalIDPTypeInfo[]>>('/external-idps/type-info').then(r => r.data.data),
  callbackURLs: () =>
    client.get<ApiResponse<ExternalIDPCallbackURLs>>('/external-idps/callback-urls').then(r => r.data.data),
  get: (id: string) => client.get<ApiResponse<ExternalIDP>>(`/external-idps/${id}`).then(r => r.data.data),
  create: (data: Record<string, unknown>) =>
    client.post<ApiResponse<ExternalIDP>>('/external-idps', data).then(r => r.data.data),
  update: (id: string, data: Record<string, unknown>) =>
    client.put<ApiResponse<ExternalIDP>>(`/external-idps/${id}`, data).then(r => r.data.data),
  delete: (id: string) =>
    client.delete<ApiResponse<null>>(`/external-idps/${id}`).then(r => r.data),

  // Portal (public) — list enabled IdPs for the login page.
  // tenant: optional tenant code; backend filters the list to that tenant's
  // IdPs only. Used by multi-tenant portals where each enterprise sees
  // only its own social login buttons.
  listPublic: (tenant?: string) =>
    portalPublicRoot
      .get<ApiResponse<PublicIDP[]>>('/auth/external', { params: tenant ? { tenant } : undefined })
      .then(r => r.data.data),
  // startURL returns the absolute redirect URL the browser should hit to
  // begin the OAuth dance. The backend issues a 302 from this endpoint, so
  // setting window.location.href is the simplest way to trigger it.
  //
  // tenant: optional code. Sent through to the callback so the
  // post-login session lands in the right tenant.
  startURL: (code: string, returnTo?: string, tenant?: string) => {
    const params = new URLSearchParams()
    if (returnTo) params.set('return_to', returnTo)
    if (tenant) params.set('tenant', tenant)
    const qs = params.toString()
    return `/api/v1/portal-public/auth/external/${encodeURIComponent(code)}/start${qs ? `?${qs}` : ''}`
  },

  // Portal (public) — complete a federated login that MFA policy parked pending
  // a TOTP challenge. The callback redirected the browser to the login page with
  // ?ext_mfa=<token>; the user enters their code and this finishes the login,
  // setting the session cookies. Returns where to send the browser next.
  verifyMFA: (data: { token: string; code: string }) =>
    portalPublicRoot
      .post<ApiResponse<{ redirect: string }>>('/auth/external/mfa/verify', data)
      .then(r => r.data.data),

  // What the parked MFA step can be answered with, as login's mfa_methods.
  mfaOptions: (token: string) =>
    portalPublicRoot
      .get<ApiResponse<{ mfa_methods: string[] }>>('/auth/external/mfa/options', { params: { token } })
      .then(r => r.data.data),

  // Passkey answers to the parked MFA and identity-link steps. Begin does not
  // consume the token, and neither does a refused finish: like a wrong code,
  // it can be retried within the token's TTL.
  mfaPasskeyBegin: (token: string) =>
    portalPublicRoot
      .post<ApiResponse<PasskeyBegin<RequestOptionsJSON>>>('/auth/external/mfa/webauthn/begin', { token })
      .then(r => r.data.data),
  mfaPasskeyFinish: (data: FederatedPasskeyFinish) =>
    portalPublicRoot
      .post<ApiResponse<{ redirect: string }>>('/auth/external/mfa/webauthn/finish', data)
      .then(r => r.data.data),
  linkPasskeyBegin: (token: string) =>
    portalPublicRoot
      .post<ApiResponse<PasskeyBegin<RequestOptionsJSON>>>('/auth/external/link/webauthn/begin', { token })
      .then(r => r.data.data),
  linkPasskeyFinish: (data: FederatedPasskeyFinish) =>
    portalPublicRoot
      .post<ApiResponse<{ redirect: string }>>('/auth/external/link/webauthn/finish', data)
      .then(r => r.data.data),

  // Portal (public) — the identity-link pair. A federated sign-in whose
  // external identity has no binding, but whose email matches an existing
  // account, lands on the login page with ?ext_link=<token> instead of a new
  // account being created.
  //
  // linkPreview says WHICH account, as masked hints: enough for its owner to
  // recognise, not enough for anyone else to learn one. Deliberately not in
  // the redirect URL — even masked, that lands in browser history and access
  // logs.
  linkPreview: (token: string) =>
    portalPublicRoot
      .get<ApiResponse<ExternalLinkPreview>>(
        '/auth/external/link/preview',
        { params: { token } },
      )
      .then(r => r.data.data),

  // verifyLink proves ownership of that account with its TOTP code and only
  // then writes the binding. The code is the authorization — the email match
  // merely produced the prompt — so a wrong code changes nothing and is
  // retryable within the token's TTL.
  verifyLink: (data: { token: string; code: string }) =>
    portalPublicRoot
      .post<ApiResponse<{ redirect: string }>>('/auth/external/link/verify', data)
      .then(r => r.data.data),

  // Console (public) — same shape as the portal variants but the OAuth dance
  // lands a console session (admin-gated server-side). Used by the console
  // login page to offer "sign in with Lark" to admins.
  consoleListPublic: (tenant?: string) =>
    consolePublicRoot
      .get<ApiResponse<PublicIDP[]>>('/auth/external', { params: tenant ? { tenant } : undefined })
      .then(r => r.data.data),
  consoleStartURL: (code: string, returnTo?: string, tenant?: string) => {
    const params = new URLSearchParams()
    if (returnTo) params.set('return_to', returnTo)
    if (tenant) params.set('tenant', tenant)
    const qs = params.toString()
    return `/api/v1/console-public/auth/external/${encodeURIComponent(code)}/start${qs ? `?${qs}` : ''}`
  },
}
