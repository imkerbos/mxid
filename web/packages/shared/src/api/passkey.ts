import type { AxiosInstance } from 'axios'
import { client, portalClient } from './client'
import type { ApiResponse, LoginResponse } from '../types'
import type {
  AssertionCredentialJSON,
  CreationOptionsJSON,
  PasskeyBegin,
  RegistrationCredentialJSON,
  RequestOptionsJSON,
} from '../utils/webauthn'

// Passkey (WebAuthn) routes. The same set is mounted under both session
// namespaces, so each group is built per client: the portal client for the
// portal session, the console client for the console session.

// PasskeyView is the server's DTO. It carries no credential id, public key or
// user handle by construction.
type UID = string | number

export interface PasskeyView {
  id: string
  name: string
  created_at: string
  last_used_at: string | null
  // backup_eligible: the credential can be synced across devices;
  // backup_state: it currently is.
  backup_state: boolean
  backup_eligible: boolean
  transports: string[]
}

export interface PasskeyList {
  // false when no relying party resolves for this surface: registration and
  // use are refused here.
  available: boolean
  limit: number
  items: PasskeyView[]
}

function forClient(c: AxiosInstance) {
  return {
    // Login MFA step. No session yet: the login challenge identifies the user.
    mfaBegin: (challenge: string) =>
      c
        .post<ApiResponse<PasskeyBegin<RequestOptionsJSON>>>('/auth/mfa/webauthn/begin', { challenge })
        .then((r) => r.data.data),
    mfaFinish: (data: { challenge: string; ceremony: string; credential: AssertionCredentialJSON; remember?: boolean }) =>
      c.post<ApiResponse<LoginResponse>>('/auth/mfa/webauthn/finish', data).then((r) => r.data.data),

    // Step-up. skipAuthEvent for the same reason as the code path: a transient
    // 401 here must not bounce the whole app to the login page.
    stepUpBegin: () =>
      c
        .post<ApiResponse<PasskeyBegin<RequestOptionsJSON>>>('/auth/step-up/webauthn/begin', {}, { skipAuthEvent: true })
        .then((r) => r.data.data),
    stepUpFinish: (data: { ceremony: string; credential: AssertionCredentialJSON }) =>
      c
        .post<ApiResponse<null>>('/auth/step-up/webauthn/finish', data, { skipAuthEvent: true })
        .then((r) => r.data),

    // Self-service management of the signed-in user's own passkeys.
    list: () => c.get<ApiResponse<PasskeyList>>('/security/mfa/passkeys').then((r) => r.data.data),
    registerBegin: () =>
      c
        .post<ApiResponse<PasskeyBegin<CreationOptionsJSON>>>('/security/mfa/passkeys/register/begin', {})
        .then((r) => r.data.data),
    registerFinish: (data: { ceremony: string; name?: string; credential: RegistrationCredentialJSON }) =>
      c.post<ApiResponse<PasskeyView>>('/security/mfa/passkeys/register/finish', data).then((r) => r.data.data),
    rename: (id: string, name: string) =>
      c.patch<ApiResponse<PasskeyView>>(`/security/mfa/passkeys/${encodeURIComponent(id)}`, { name }).then((r) => r.data.data),
    remove: (id: string) =>
      c
        .delete<ApiResponse<{ deleted: boolean }>>(`/security/mfa/passkeys/${encodeURIComponent(id)}`)
        .then((r) => r.data),
  }
}

// PasskeyClient is the per-surface half of passkeyApi, for shared components
// that are told which session they act on.
export type PasskeyClient = ReturnType<typeof forClient>

export const passkeyApi = {
  portal: forClient(portalClient),
  console: forClient(client),
  // Console administration of another user's passkeys.
  adminList: (userId: UID) =>
    client.get<ApiResponse<PasskeyView[]>>(`/users/${userId}/passkeys`).then((r) => r.data.data),
  adminRemove: (userId: UID, passkeyId: string) =>
    client
      .delete<ApiResponse<{ deleted: boolean }>>(`/users/${userId}/passkeys/${encodeURIComponent(passkeyId)}`)
      .then((r) => r.data),
}
