import { describe, expect, it } from 'vitest'
import { buildMfaHandoffPath, parseMfaHandoff } from './mfaHandoff'

const hashOf = (path: string) => path.slice(path.indexOf('#'))

describe('mfa handoff fragment', () => {
  it('round-trips the challenge and the methods', () => {
    const path = buildMfaHandoffPath('ab+c/=', ['totp', 'webauthn'])
    expect(path.startsWith('/login#')).toBe(true)
    expect(parseMfaHandoff(hashOf(path))).toEqual({ challenge: 'ab+c/=', methods: ['totp', 'webauthn'] })
  })

  it('reads what the magic-link callback writes', () => {
    // Go url.Values.Encode: sorted keys, the comma escaped.
    expect(parseMfaHandoff('#methods=&mfa=tok')).toEqual({ challenge: 'tok', methods: [] })
    expect(parseMfaHandoff('#methods=totp%2Cwebauthn&mfa=tok')).toEqual({
      challenge: 'tok',
      methods: ['totp', 'webauthn'],
    })
  })

  it('tells "not said" from "none"', () => {
    expect(parseMfaHandoff('#mfa=tok')?.methods).toBeNull()
  })

  it('is absent without a challenge', () => {
    expect(parseMfaHandoff('')).toBeNull()
    expect(parseMfaHandoff('#methods=totp')).toBeNull()
    expect(parseMfaHandoff('#section')).toBeNull()
  })
})
