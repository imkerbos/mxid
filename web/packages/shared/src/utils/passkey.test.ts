import { describe, expect, it } from 'vitest'

import { linkPasskeyErrorKey, loginFactorChoice, passkeyBlock, passkeyBlockKey, secondFactor } from './passkey'

describe('passkeyBlock', () => {
  const list = (over: Partial<{ available: boolean; limit: number; items: unknown[] }> = {}) => ({
    available: true,
    limit: 2,
    items: [],
    ...over,
  })

  it('lets an available, supported, under-limit account add one', () => {
    expect(passkeyBlock(list(), true)).toBeNull()
    expect(passkeyBlock(list({ items: [1] }), true)).toBeNull()
  })

  it('names the reason, the unavailable address before the browser', () => {
    expect(passkeyBlock(list({ available: false }), false)).toBe('unavailable')
    expect(passkeyBlock(list(), false)).toBe('unsupported')
    expect(passkeyBlock(list({ items: [1, 2] }), true)).toBe('limit')
  })

  it('has a sentence for every reason', () => {
    expect(passkeyBlockKey('unavailable')).toBe('passkey.unavailable')
    expect(passkeyBlockKey('unsupported')).toBe('passkey.unsupported')
    expect(passkeyBlockKey('limit')).toBe('passkey.limitReached')
  })
})

describe('secondFactor', () => {
  it('counts a passkey as a factor', () => {
    expect(secondFactor(false, 1)).toBe('yes')
    expect(secondFactor(true, 0)).toBe('yes')
    expect(secondFactor(false, 0)).toBe('no')
  })

  it('does not guess while the passkey list is unknown', () => {
    expect(secondFactor(false, null)).toBe('unknown')
    expect(secondFactor(true, null)).toBe('yes')
  })
})

describe('loginFactorChoice', () => {
  it('is the plain TOTP step when the server named no methods', () => {
    for (const step of ['local', 'ext_mfa'] as const) {
      expect(loginFactorChoice(step, null, true, true)).toEqual({
        passkeyOffered: false,
        passkeyUsable: false,
        backupOnly: false,
      })
    }
  })

  it('treats a parked federated login like the local one', () => {
    for (const step of ['local', 'ext_mfa'] as const) {
      expect(loginFactorChoice(step, ['totp'], false, true)).toEqual({
        passkeyOffered: false, passkeyUsable: false, backupOnly: false,
      })
      expect(loginFactorChoice(step, ['totp', 'webauthn'], false, true)).toEqual({
        passkeyOffered: true, passkeyUsable: true, backupOnly: false,
      })
      expect(loginFactorChoice(step, ['webauthn'], false, true)).toEqual({
        passkeyOffered: true, passkeyUsable: true, backupOnly: true,
      })
    }
  })

  it('falls back to a backup code when the browser or the address cannot do passkeys', () => {
    expect(loginFactorChoice('ext_mfa', ['webauthn'], false, false)).toEqual({
      passkeyOffered: true, passkeyUsable: false, backupOnly: true,
    })
    expect(loginFactorChoice('ext_mfa', [], false, true)).toEqual({
      passkeyOffered: false, passkeyUsable: false, backupOnly: true,
    })
  })

  it('offers a passkey on the link step by address only, always next to the code input', () => {
    expect(loginFactorChoice('ext_link', null, true, true)).toEqual({
      passkeyOffered: true, passkeyUsable: true, backupOnly: false,
    })
    expect(loginFactorChoice('ext_link', null, true, false).passkeyUsable).toBe(false)
    expect(loginFactorChoice('ext_link', ['webauthn'], false, true)).toEqual({
      passkeyOffered: false, passkeyUsable: false, backupOnly: false,
    })
  })
})

describe('linkPasskeyErrorKey', () => {
  it('does not call a missing passkey a cancelled prompt', () => {
    expect(linkPasskeyErrorKey('cancelled')).toBe('passkey.link.none')
  })

  it('leaves the other failures to the usual sentences', () => {
    for (const k of ['unsupported', 'already_registered', 'security', 'other'] as const) {
      expect(linkPasskeyErrorKey(k)).toBeNull()
    }
  })
})
