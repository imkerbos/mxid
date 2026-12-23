// WebAuthn (passkey) glue between the server's JSON and the browser API.
//
// The server speaks the W3C JSON forms with every binary field as base64url
// without padding (the shape go-webauthn emits and parses). The browser API
// wants ArrayBuffers in and hands ArrayBuffers back. The static helpers that
// do this conversion natively (PublicKeyCredential.parseCreationOptionsFromJSON
// and credential.toJSON()) are missing from browsers still in support, so the
// conversion is done here, by hand, for exactly the fields the server uses.
//
// Nothing in this file is a security boundary: the server verifies the
// challenge, origin, RP ID and signature. These helpers only move bytes.

/* ──────────────── base64url ──────────────── */

const B64URL_RE = /^[A-Za-z0-9_-]*$/

// base64urlEncode encodes bytes as base64url with no padding.
export function base64urlEncode(input: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

// base64urlDecode decodes base64url (padding tolerated, not required). It
// throws on characters outside the URL alphabet and on a length no base64
// string can have, rather than letting atob guess.
export function base64urlDecode(input: string): ArrayBuffer {
  if (typeof input !== 'string') throw new TypeError('base64url: not a string')
  const s = input.replace(/=+$/, '')
  if (!B64URL_RE.test(s) || s.length % 4 === 1) throw new TypeError('base64url: invalid input')
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

/* ──────────────── Server JSON shapes ──────────────── */

export interface CredentialDescriptorJSON {
  type: 'public-key'
  id: string
  transports?: string[]
}

export interface CreationOptionsJSON {
  publicKey: {
    rp: { name: string; id?: string }
    user: { id: string; name: string; displayName: string }
    challenge: string
    pubKeyCredParams: { type: 'public-key'; alg: number }[]
    timeout?: number
    excludeCredentials?: CredentialDescriptorJSON[]
    authenticatorSelection?: Record<string, unknown>
    attestation?: string
    extensions?: Record<string, unknown>
    [k: string]: unknown
  }
}

export interface RequestOptionsJSON {
  publicKey: {
    challenge: string
    timeout?: number
    rpId?: string
    allowCredentials?: CredentialDescriptorJSON[]
    userVerification?: string
    extensions?: Record<string, unknown>
    [k: string]: unknown
  }
}

// A ceremony start as every begin route returns it.
export interface PasskeyBegin<O> {
  ceremony: string
  options: O
}

export interface RegistrationCredentialJSON {
  id: string
  rawId: string
  type: 'public-key'
  response: { clientDataJSON: string; attestationObject: string; transports?: string[] }
  authenticatorAttachment?: string
  clientExtensionResults?: Record<string, unknown>
}

export interface AssertionCredentialJSON {
  id: string
  rawId: string
  type: 'public-key'
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string }
  authenticatorAttachment?: string
  clientExtensionResults?: Record<string, unknown>
}

/* ──────────────── JSON → browser options ──────────────── */

function descriptors(list: CredentialDescriptorJSON[] | undefined): PublicKeyCredentialDescriptor[] | undefined {
  if (!list) return undefined
  return list.map((d) => ({
    type: d.type,
    id: base64urlDecode(d.id),
    ...(d.transports ? { transports: d.transports as AuthenticatorTransport[] } : {}),
  }))
}

// toCreationOptions turns the register/begin options into what
// navigator.credentials.create({ publicKey }) takes. Unknown members are
// passed through untouched; only the binary ones are decoded.
export function toCreationOptions(json: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  const pk = json?.publicKey
  if (!pk || typeof pk.challenge !== 'string' || !pk.user || typeof pk.user.id !== 'string') {
    throw new TypeError('webauthn: malformed creation options')
  }
  const out = {
    ...pk,
    challenge: base64urlDecode(pk.challenge),
    user: { ...pk.user, id: base64urlDecode(pk.user.id) },
  } as unknown as PublicKeyCredentialCreationOptions
  const exclude = descriptors(pk.excludeCredentials)
  if (exclude) out.excludeCredentials = exclude
  return out
}

// toRequestOptions turns a login / step-up begin's options into what
// navigator.credentials.get({ publicKey }) takes.
export function toRequestOptions(json: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const pk = json?.publicKey
  if (!pk || typeof pk.challenge !== 'string') {
    throw new TypeError('webauthn: malformed request options')
  }
  const out = { ...pk, challenge: base64urlDecode(pk.challenge) } as unknown as PublicKeyCredentialRequestOptions
  const allow = descriptors(pk.allowCredentials)
  if (allow) out.allowCredentials = allow
  return out
}

/* ──────────────── browser credential → JSON ──────────────── */

// The structural slice of PublicKeyCredential these serialisers read. Typed
// this way so tests can hand in plain objects.
interface CredentialLike {
  id: string
  rawId: ArrayBuffer
  type: string
  authenticatorAttachment?: string | null
  getClientExtensionResults?: () => unknown
}

export interface RegistrationCredentialLike extends CredentialLike {
  response: {
    clientDataJSON: ArrayBuffer
    attestationObject: ArrayBuffer
    getTransports?: () => string[]
  }
}

export interface AssertionCredentialLike extends CredentialLike {
  response: {
    clientDataJSON: ArrayBuffer
    authenticatorData: ArrayBuffer
    signature: ArrayBuffer
    userHandle?: ArrayBuffer | null
  }
}

function common(cred: CredentialLike) {
  const out: {
    id: string
    rawId: string
    type: 'public-key'
    authenticatorAttachment?: string
    clientExtensionResults?: Record<string, unknown>
  } = { id: cred.id, rawId: base64urlEncode(cred.rawId), type: 'public-key' }
  if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment
  const ext = cred.getClientExtensionResults?.()
  if (ext && typeof ext === 'object') out.clientExtensionResults = ext as Record<string, unknown>
  return out
}

export function registrationToJSON(cred: RegistrationCredentialLike): RegistrationCredentialJSON {
  const r = cred.response
  const response: RegistrationCredentialJSON['response'] = {
    clientDataJSON: base64urlEncode(r.clientDataJSON),
    attestationObject: base64urlEncode(r.attestationObject),
  }
  // getTransports is absent from some older engines; transports are optional.
  const transports = typeof r.getTransports === 'function' ? r.getTransports() : undefined
  if (transports && transports.length) response.transports = transports
  return { ...common(cred), response }
}

export function assertionToJSON(cred: AssertionCredentialLike): AssertionCredentialJSON {
  const r = cred.response
  const response: AssertionCredentialJSON['response'] = {
    clientDataJSON: base64urlEncode(r.clientDataJSON),
    authenticatorData: base64urlEncode(r.authenticatorData),
    signature: base64urlEncode(r.signature),
  }
  // userHandle is null for a non-discoverable credential; leave it out then.
  if (r.userHandle && r.userHandle.byteLength > 0) response.userHandle = base64urlEncode(r.userHandle)
  return { ...common(cred), response }
}

/* ──────────────── browser call + error kinds ──────────────── */

// Stable failure kinds the pages branch on. 'cancelled' covers the user
// dismissing the prompt and the prompt timing out: the browser reports both as
// NotAllowedError on purpose and the two cannot be told apart.
export type WebAuthnErrorKind = 'unsupported' | 'cancelled' | 'already_registered' | 'security' | 'other'

export class WebAuthnError extends Error {
  kind: WebAuthnErrorKind
  constructor(kind: WebAuthnErrorKind, message?: string) {
    super(message ?? `webauthn: ${kind}`)
    this.name = 'WebAuthnError'
    this.kind = kind
  }
}

export function isWebAuthnError(err: unknown): err is WebAuthnError {
  return err instanceof WebAuthnError
}

// classifyWebAuthnError maps a DOMException from create()/get() to a kind.
export function classifyWebAuthnError(err: unknown): WebAuthnErrorKind {
  const name = (err as { name?: unknown })?.name
  switch (name) {
    case 'NotAllowedError':
    case 'AbortError':
      return 'cancelled'
    case 'InvalidStateError':
      return 'already_registered'
    case 'SecurityError':
      return 'security'
    case 'NotSupportedError':
      return 'unsupported'
    default:
      return 'other'
  }
}

// webAuthnSupported feature-detects the browser API.
export function webAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    !!navigator.credentials &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  )
}

// createPasskey runs the registration prompt and returns the JSON the
// register/finish route takes. Throws WebAuthnError.
export async function createPasskey(options: CreationOptionsJSON): Promise<RegistrationCredentialJSON> {
  if (!webAuthnSupported()) throw new WebAuthnError('unsupported')
  let publicKey: PublicKeyCredentialCreationOptions
  try {
    publicKey = toCreationOptions(options)
  } catch {
    throw new WebAuthnError('other', 'webauthn: malformed creation options')
  }
  let cred: Credential | null
  try {
    cred = await navigator.credentials.create({ publicKey })
  } catch (e) {
    throw new WebAuthnError(classifyWebAuthnError(e))
  }
  if (!cred) throw new WebAuthnError('cancelled')
  return registrationToJSON(cred as unknown as RegistrationCredentialLike)
}

// getPasskeyAssertion runs the sign-in prompt and returns the JSON the
// mfa / step-up finish routes take. Throws WebAuthnError.
export async function getPasskeyAssertion(options: RequestOptionsJSON): Promise<AssertionCredentialJSON> {
  if (!webAuthnSupported()) throw new WebAuthnError('unsupported')
  let publicKey: PublicKeyCredentialRequestOptions
  try {
    publicKey = toRequestOptions(options)
  } catch {
    throw new WebAuthnError('other', 'webauthn: malformed request options')
  }
  let cred: Credential | null
  try {
    cred = await navigator.credentials.get({ publicKey })
  } catch (e) {
    throw new WebAuthnError(classifyWebAuthnError(e))
  }
  if (!cred) throw new WebAuthnError('cancelled')
  return assertionToJSON(cred as unknown as AssertionCredentialLike)
}

// webAuthnErrorKey is the i18n key for a browser-side failure. Server
// failures go through extractMessage instead.
export function webAuthnErrorKey(kind: WebAuthnErrorKind): string {
  switch (kind) {
    case 'unsupported':
      return 'passkey.err.unsupported'
    case 'cancelled':
      return 'passkey.err.cancelled'
    case 'already_registered':
      return 'passkey.err.alreadyRegistered'
    case 'security':
      return 'passkey.err.security'
    default:
      return 'passkey.err.other'
  }
}
