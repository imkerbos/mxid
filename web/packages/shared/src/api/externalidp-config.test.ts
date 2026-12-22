// The oidc connector decodes config into a Go struct with `scopes []string`
// and `trust_unverified_email bool`. The form used to submit every value as a
// string, which that struct refuses outright, and read arrays back as their
// JSON text. These pin the wire types in both directions.

import { describe, expect, it } from 'vitest'

import {
  decodeIdpConfig,
  encodeIdpConfig,
  fillCallbackURL,
  idpRowState,
  isFieldRequired,
  isHttpsIssuer,
  isTypeLocked,
  isValidIdpCode,
  oidcIssuerInvalid,
  type IdpConfigFieldSpec,
} from './externalidp-config'

const OIDC: IdpConfigFieldSpec[] = [
  { key: 'issuer', kind: 'text' },
  { key: 'client_id', kind: 'text' },
  { key: 'client_secret', kind: 'secret' },
  { key: 'scopes', kind: 'list' },
  { key: 'username_claim', kind: 'text' },
  { key: 'trust_unverified_email', kind: 'bool' },
]

describe('encodeIdpConfig', () => {
  it('sends scopes as an array and the flag as a boolean', () => {
    const out = encodeIdpConfig(OIDC, {
      issuer: ' https://op.example/ ',
      client_id: 'abc',
      client_secret: 's3cret',
      scopes: '  openid  profile\temail ',
      username_claim: 'email',
      trust_unverified_email: true,
    })
    expect(out).toEqual({
      issuer: 'https://op.example/',
      client_id: 'abc',
      client_secret: 's3cret',
      scopes: ['openid', 'profile', 'email'],
      username_claim: 'email',
      trust_unverified_email: true,
    })
  })

  it('leaves out empty optionals and an empty secret, keeps false', () => {
    const out = encodeIdpConfig(OIDC, {
      issuer: 'https://op.example',
      client_id: 'abc',
      client_secret: '',
      scopes: '   ',
      username_claim: '',
      trust_unverified_email: false,
    })
    expect(out).toEqual({ issuer: 'https://op.example', client_id: 'abc', trust_unverified_email: false })
    expect('client_secret' in out).toBe(false)
    expect('scopes' in out).toBe(false)
  })

  it('sends a secret exactly as typed', () => {
    const out = encodeIdpConfig(OIDC, { client_secret: ' a b ' })
    expect(out.client_secret).toBe(' a b ')
  })

  it('carries undeclared keys through, and declared keys win', () => {
    const out = encodeIdpConfig(OIDC, { issuer: 'https://op.example' }, { prompt: 'login', issuer: 'https://old.example' })
    expect(out.prompt).toBe('login')
    expect(out.issuer).toBe('https://op.example')
  })
})

describe('decodeIdpConfig', () => {
  it('reads arrays and booleans back into form values', () => {
    const { values, extra } = decodeIdpConfig(OIDC, {
      issuer: 'https://op.example',
      client_id: 'abc',
      scopes: ['openid', 'email'],
      trust_unverified_email: true,
      prompt: 'login',
    })
    expect(values).toEqual({
      issuer: 'https://op.example',
      client_id: 'abc',
      client_secret: '',
      scopes: 'openid email',
      username_claim: '',
      trust_unverified_email: true,
    })
    expect(extra).toEqual({ prompt: 'login' })
  })

  it('reads only a JSON true as on', () => {
    for (const v of ['false', 'true', 1, 'yes', null, undefined, {}]) {
      expect(decodeIdpConfig(OIDC, { trust_unverified_email: v }).values.trust_unverified_email).toBe(false)
    }
    expect(decodeIdpConfig(OIDC, { trust_unverified_email: true }).values.trust_unverified_email).toBe(true)
  })

  it('keeps a legacy string-shaped scope value as typed', () => {
    expect(decodeIdpConfig(OIDC, { scopes: 'openid email' }).values.scopes).toBe('openid email')
  })

  it('drops non-string entries from a scope array', () => {
    expect(decodeIdpConfig(OIDC, { scopes: ['openid', 3, null, 'email', { a: 1 }] }).values.scopes).toBe('openid email')
  })

  it('never fills a secret field, even if a value came back', () => {
    const { values } = decodeIdpConfig(OIDC, { client_secret: 'leaked' })
    expect(values.client_secret).toBe('')
  })

  it('round-trips without changing the JSON types', () => {
    const stored = {
      issuer: 'https://op.example',
      client_id: 'abc',
      scopes: ['openid', 'profile'],
      username_claim: 'sub',
      trust_unverified_email: false,
    }
    const { values, extra } = decodeIdpConfig(OIDC, stored)
    expect(encodeIdpConfig(OIDC, values, extra)).toEqual(stored)
  })
})

describe('isHttpsIssuer', () => {
  it.each([
    ['https://op.example', true],
    ['https://op.example/realms/x/', true],
    ['http://op.example', false],
    ['op.example', false],
    ['https://', false],
    ['https://op.example/?a=1', false],
    ['https://op.example/#f', false],
    ['https://user@op.example', false],
  ])('%s → %s', (raw, want) => {
    expect(isHttpsIssuer(raw)).toBe(want)
  })
})

describe('oidcIssuerInvalid', () => {
  it('flags a malformed oidc issuer only', () => {
    expect(oidcIssuerInvalid('oidc', 'http://op.example')).toBe(true)
    expect(oidcIssuerInvalid('oidc', ' https://op.example ')).toBe(false)
    expect(oidcIssuerInvalid('oidc', '   ')).toBe(false)
    expect(oidcIssuerInvalid('teams', 'http://op.example')).toBe(false)
  })
})

describe('isTypeLocked', () => {
  it('locks a licensed type only without the feature', () => {
    expect(isTypeLocked({ requires_license: true }, false)).toBe(true)
    expect(isTypeLocked({ requires_license: true }, true)).toBe(false)
    expect(isTypeLocked({ requires_license: false }, false)).toBe(false)
    expect(isTypeLocked({ requires_license: false }, true)).toBe(false)
  })
})

describe('idpRowState', () => {
  const registered = new Set(['oidc'])
  it('leaves a supported row fully usable', () => {
    expect(idpRowState('oidc', false, registered)).toEqual({ unsupported: false, toggleDisabled: false, editDisabled: false })
    expect(idpRowState('oidc', true, registered)).toEqual({ unsupported: false, toggleDisabled: false, editDisabled: false })
  })
  it('blocks enabling and editing an unsupported row, but not disabling it', () => {
    expect(idpRowState('lark', false, registered)).toEqual({ unsupported: true, toggleDisabled: true, editDisabled: true })
    expect(idpRowState('lark', true, registered)).toEqual({ unsupported: true, toggleDisabled: false, editDisabled: true })
  })
})

describe('isFieldRequired', () => {
  const secret = { key: 'client_secret', kind: 'secret' as const, required: true }
  const text = { key: 'client_id', kind: 'text' as const, required: true }
  const optional = { key: 'scopes', kind: 'list' as const }
  it('requires every required field on create', () => {
    expect(isFieldRequired(secret, null)).toBe(true)
    expect(isFieldRequired(text, null)).toBe(true)
    expect(isFieldRequired(optional, null)).toBe(false)
  })
  it('on edit, requires a secret only when none is stored', () => {
    expect(isFieldRequired(secret, { secret_set: { client_secret: true } })).toBe(false)
    expect(isFieldRequired(secret, { secret_set: { client_secret: false } })).toBe(true)
    expect(isFieldRequired(secret, {})).toBe(true)
    expect(isFieldRequired(text, { secret_set: {} })).toBe(false)
    expect(isFieldRequired(optional, {})).toBe(false)
  })
})

// The console used to assemble the callback from window.location.origin, which
// is not what the login sends when the console is served from another origin.
// It now fills the server's template; the result must be byte-identical to the
// server's redirect_uri, which inserts the code verbatim.
describe('fillCallbackURL', () => {
  const T = 'https://id.example.com/api/v1/portal-public/auth/external/{code}/callback'

  it('substitutes the code into the server template', () => {
    expect(fillCallbackURL(T, '{code}', 'corp-sso')).toBe(
      'https://id.example.com/api/v1/portal-public/auth/external/corp-sso/callback',
    )
  })

  it('does not encode the code, matching the server', () => {
    expect(fillCallbackURL(T, '{code}', 'a b')).toBe(
      'https://id.example.com/api/v1/portal-public/auth/external/a b/callback',
    )
  })

  it('replaces only the code segment, the last occurrence', () => {
    expect(fillCallbackURL('https://x.example.com/{code}/api/v1/console-public/auth/external/{code}/callback', '{code}', 'k')).toBe(
      'https://x.example.com/{code}/api/v1/console-public/auth/external/k/callback',
    )
  })

  it('returns null rather than a guessed address', () => {
    expect(fillCallbackURL(T, '{code}', '')).toBeNull()
    expect(fillCallbackURL('', '{code}', 'corp')).toBeNull()
    expect(fillCallbackURL(T, '', 'corp')).toBeNull()
    expect(fillCallbackURL('https://id.example.com/callback', '{code}', 'corp')).toBeNull()
  })
})

// Same cases as TestValidateIDPCode in pkg/externalidp/code_test.go.
describe('isValidIdpCode', () => {
  it.each(['a', '0', 'lark', 'corp-sso', 'corp_sso', 'feishu2', '9a-b_c', 'a'.repeat(64)])('accepts %j', (c) => {
    expect(isValidIdpCode(c)).toBe(true)
  })
  it.each([
    '', 'a/b', 'a?b', 'a#b', 'a b', ' a', 'a ', '{code}', 'Lark', 'LARK',
    '-lead', '_lead', 'a'.repeat(65), 'a.b', 'a%2Fb', '飞书', 'a\nb',
  ])('rejects %j', (c) => {
    expect(isValidIdpCode(c)).toBe(false)
  })
})
