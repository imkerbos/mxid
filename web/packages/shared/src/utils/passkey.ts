import type { WebAuthnErrorKind } from './webauthn'

// Pure decisions behind the passkey and second-factor screens, kept out of the
// components so they can be tested. The server enforces all of it; these only
// pick what to show.

// PasskeyBlock is why a passkey cannot be added right now.
export type PasskeyBlock = 'unavailable' | 'unsupported' | 'limit'

// passkeyBlock reports what stops this user from adding a passkey, or null
// when nothing does. The server's `available` comes first: someone on an
// unavailable host gains nothing from switching browsers.
export function passkeyBlock(
  list: { available: boolean; limit: number; items: unknown[] },
  supported: boolean,
): PasskeyBlock | null {
  if (!list.available) return 'unavailable'
  if (!supported) return 'unsupported'
  if (list.limit > 0 && list.items.length >= list.limit) return 'limit'
  return null
}

const PASSKEY_BLOCK_KEYS: Record<PasskeyBlock, string> = {
  unavailable: 'passkey.unavailable',
  unsupported: 'passkey.unsupported',
  limit: 'passkey.limitReached',
}

export function passkeyBlockKey(block: PasskeyBlock): string {
  return PASSKEY_BLOCK_KEYS[block]
}

// SecondFactor is whether the account holds any second factor. 'unknown'
// while (or because) the passkey list has not loaded: neither warn about a
// missing factor nor enable what needs one on a guess.
export type SecondFactor = 'yes' | 'no' | 'unknown'

export function secondFactor(totpActive: boolean, passkeyCount: number | null): SecondFactor {
  if (totpActive) return 'yes'
  if (passkeyCount === null) return 'unknown'
  return passkeyCount > 0 ? 'yes' : 'no'
}

// LoginFactorStep is which second-factor step the login page is on: the local
// password login's, a parked federated login's, or an identity link's.
export type LoginFactorStep = 'local' | 'ext_mfa' | 'ext_link'

export interface LoginFactorChoice {
  // the server accepts a passkey for this step
  passkeyOffered: boolean
  // and this browser can produce one
  passkeyUsable: boolean
  // the code input takes a backup code only (the account has no TOTP to offer)
  backupOnly: boolean
}

// loginFactorChoice decides what a login second-factor step offers.
//
// `methods` is the server's mfa_methods; null means it did not say, which is
// the TOTP step the page always had. The link step never gets methods: which
// factors the matched account holds is not told to someone who has proved
// nothing yet, so there it is only "this address takes passkeys".
export function loginFactorChoice(
  step: LoginFactorStep,
  methods: string[] | null,
  linkPasskey: boolean,
  supported: boolean,
): LoginFactorChoice {
  if (step === 'ext_link') {
    return { passkeyOffered: linkPasskey, passkeyUsable: linkPasskey && supported, backupOnly: false }
  }
  const passkeyOffered = !!methods?.includes('webauthn')
  return {
    passkeyOffered,
    passkeyUsable: passkeyOffered && supported,
    backupOnly: methods !== null && !methods.includes('totp'),
  }
}

// linkPasskeyErrorKey words a browser-side failure on the link step. The
// browser is asked for any passkey it has for this site, so "there is none
// here" and "yours is on a key that cannot be looked up" both come back as the
// error a cancelled prompt gives. Saying only "cancelled" would leave the
// holder of such a key retrying something that can never work.
export function linkPasskeyErrorKey(kind: WebAuthnErrorKind): string | null {
  return kind === 'cancelled' ? 'passkey.link.none' : null
}
