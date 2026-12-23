import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  assertionToJSON,
  base64urlDecode,
  base64urlEncode,
  classifyWebAuthnError,
  createPasskey,
  getPasskeyAssertion,
  registrationToJSON,
  toCreationOptions,
  toRequestOptions,
  WebAuthnError,
  webAuthnSupported,
} from './webauthn'

const bytes = (...b: number[]) => new Uint8Array(b).buffer
const arr = (buf: ArrayBuffer | BufferSource) =>
  Array.from(buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array((buf as ArrayBufferView).buffer))

describe('base64url', () => {
  it('encodes without padding in the URL alphabet', () => {
    // 0xfb 0xff → "+/8=" in standard base64.
    expect(base64urlEncode(bytes(0xfb, 0xff))).toBe('-_8')
    expect(base64urlEncode(bytes(0x66))).toBe('Zg')
    expect(base64urlEncode(bytes())).toBe('')
  })

  it('encodes a view over part of a buffer, not the whole buffer', () => {
    const view = new Uint8Array([1, 2, 3, 4]).subarray(1, 3)
    expect(base64urlEncode(view)).toBe(base64urlEncode(bytes(2, 3)))
  })

  it('round-trips every byte value', () => {
    const all = new Uint8Array(256).map((_, i) => i)
    for (let n = 0; n <= 5; n++) {
      const slice = all.slice(0, 256 - n).buffer
      expect(arr(base64urlDecode(base64urlEncode(slice)))).toEqual(arr(slice))
    }
  })

  it('accepts padded input', () => {
    expect(arr(base64urlDecode('Zg=='))).toEqual([0x66])
  })

  it('rejects characters outside the URL alphabet and impossible lengths', () => {
    expect(() => base64urlDecode('+/8')).toThrow()
    expect(() => base64urlDecode('ab c')).toThrow()
    expect(() => base64urlDecode('abcde')).toThrow() // length % 4 === 1
    expect(() => base64urlDecode(42 as unknown as string)).toThrow()
  })
})

describe('toCreationOptions', () => {
  const json = {
    publicKey: {
      rp: { name: 'MXID', id: 'example.test' },
      user: { name: 'alice', displayName: 'Alice', id: base64urlEncode(bytes(9, 9, 9)) },
      challenge: base64urlEncode(bytes(1, 2, 3)),
      pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
      timeout: 60000,
      excludeCredentials: [{ type: 'public-key' as const, id: base64urlEncode(bytes(7)), transports: ['internal'] }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      attestation: 'none',
    },
  }

  it('decodes challenge, user.id and excludeCredentials ids, passing the rest through', () => {
    const o = toCreationOptions(json)
    expect(arr(o.challenge)).toEqual([1, 2, 3])
    expect(arr(o.user.id)).toEqual([9, 9, 9])
    expect(o.user.name).toBe('alice')
    expect(o.user.displayName).toBe('Alice')
    expect(arr(o.excludeCredentials![0].id)).toEqual([7])
    expect(o.excludeCredentials![0].transports).toEqual(['internal'])
    expect(o.rp).toEqual({ name: 'MXID', id: 'example.test' })
    expect(o.timeout).toBe(60000)
    expect(o.attestation).toBe('none')
    expect(o.authenticatorSelection).toEqual({ residentKey: 'preferred', userVerification: 'preferred' })
  })

  it('does not mutate its input', () => {
    toCreationOptions(json)
    expect(typeof json.publicKey.challenge).toBe('string')
    expect(typeof json.publicKey.user.id).toBe('string')
  })

  it('rejects a body without publicKey or with an invalid challenge', () => {
    expect(() => toCreationOptions({} as never)).toThrow()
    expect(() =>
      toCreationOptions({ publicKey: { ...json.publicKey, challenge: 'not base64!' } }),
    ).toThrow()
  })
})

describe('toRequestOptions', () => {
  it('decodes challenge and allowCredentials ids', () => {
    const o = toRequestOptions({
      publicKey: {
        challenge: base64urlEncode(bytes(5, 6)),
        timeout: 60000,
        rpId: 'example.test',
        allowCredentials: [
          { type: 'public-key', id: base64urlEncode(bytes(1)), transports: ['hybrid', 'internal'] },
          { type: 'public-key', id: base64urlEncode(bytes(2)) },
        ],
        userVerification: 'preferred',
      },
    })
    expect(arr(o.challenge)).toEqual([5, 6])
    expect(o.rpId).toBe('example.test')
    expect(o.userVerification).toBe('preferred')
    expect(o.allowCredentials!.map((c) => arr(c.id))).toEqual([[1], [2]])
    expect(o.allowCredentials![0].transports).toEqual(['hybrid', 'internal'])
    expect('transports' in o.allowCredentials![1]).toBe(false)
  })

  it('leaves allowCredentials absent when the server sent none', () => {
    const o = toRequestOptions({ publicKey: { challenge: 'AQ' } })
    expect(o.allowCredentials).toBeUndefined()
  })
})

describe('registrationToJSON', () => {
  it('encodes the binary fields and carries transports and attachment', () => {
    const j = registrationToJSON({
      id: 'AQI',
      rawId: bytes(1, 2),
      type: 'public-key',
      authenticatorAttachment: 'platform',
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
      response: {
        clientDataJSON: bytes(0x7b, 0x7d),
        attestationObject: bytes(0xa0),
        getTransports: () => ['internal', 'hybrid'],
      },
    })
    expect(j).toEqual({
      id: 'AQI',
      rawId: 'AQI',
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: { credProps: { rk: true } },
      response: { clientDataJSON: 'e30', attestationObject: 'oA', transports: ['internal', 'hybrid'] },
    })
  })

  it('omits transports and attachment when the browser gives none', () => {
    const j = registrationToJSON({
      id: 'AQ',
      rawId: bytes(1),
      type: 'public-key',
      authenticatorAttachment: null,
      response: { clientDataJSON: bytes(1), attestationObject: bytes(2) },
    })
    expect(j.response.transports).toBeUndefined()
    expect(j.authenticatorAttachment).toBeUndefined()
    expect(j.clientExtensionResults).toBeUndefined()
  })
})

describe('assertionToJSON', () => {
  it('encodes every response field', () => {
    const j = assertionToJSON({
      id: 'AQ',
      rawId: bytes(1),
      type: 'public-key',
      response: {
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: bytes(4),
      },
    })
    expect(j).toEqual({
      id: 'AQ',
      rawId: 'AQ',
      type: 'public-key',
      response: { clientDataJSON: 'AQ', authenticatorData: 'Ag', signature: 'Aw', userHandle: 'BA' },
    })
  })

  it('omits a null userHandle', () => {
    const j = assertionToJSON({
      id: 'AQ',
      rawId: bytes(1),
      type: 'public-key',
      response: { clientDataJSON: bytes(1), authenticatorData: bytes(2), signature: bytes(3), userHandle: null },
    })
    expect('userHandle' in j.response).toBe(false)
  })
})

describe('classifyWebAuthnError', () => {
  const dom = (name: string) => Object.assign(new Error(name), { name })
  it('maps DOMException names to stable kinds', () => {
    expect(classifyWebAuthnError(dom('NotAllowedError'))).toBe('cancelled')
    expect(classifyWebAuthnError(dom('AbortError'))).toBe('cancelled')
    expect(classifyWebAuthnError(dom('InvalidStateError'))).toBe('already_registered')
    expect(classifyWebAuthnError(dom('SecurityError'))).toBe('security')
    expect(classifyWebAuthnError(dom('NotSupportedError'))).toBe('unsupported')
    expect(classifyWebAuthnError(dom('UnknownError'))).toBe('other')
    expect(classifyWebAuthnError(undefined)).toBe('other')
  })
})

describe('browser wrapper without WebAuthn', () => {
  // vitest runs in node here: there is no window, so the API is absent.
  it('reports unsupported instead of throwing a TypeError', async () => {
    expect(webAuthnSupported()).toBe(false)
    await expect(getPasskeyAssertion({ publicKey: { challenge: 'AQ' } })).rejects.toMatchObject({
      kind: 'unsupported',
    })
    await expect(createPasskey({} as never)).rejects.toBeInstanceOf(WebAuthnError)
  })
})

describe('browser wrapper with a stubbed WebAuthn API', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  function stub(get: () => Promise<unknown>, create: () => Promise<unknown>) {
    const calls: { get: unknown[]; create: unknown[] } = { get: [], create: [] }
    vi.stubGlobal('window', { PublicKeyCredential: function PublicKeyCredential() {} })
    vi.stubGlobal('navigator', {
      credentials: {
        get: (arg: unknown) => {
          calls.get.push(arg)
          return get()
        },
        create: (arg: unknown) => {
          calls.create.push(arg)
          return create()
        },
      },
    })
    return calls
  }

  const dom = (name: string) => Object.assign(new Error(name), { name })

  it('passes decoded options to get() and serialises the assertion', async () => {
    const calls = stub(
      async () => ({
        id: 'AQ',
        rawId: bytes(1),
        type: 'public-key',
        response: { clientDataJSON: bytes(1), authenticatorData: bytes(2), signature: bytes(3), userHandle: null },
      }),
      async () => null,
    )
    expect(webAuthnSupported()).toBe(true)
    const j = await getPasskeyAssertion({ publicKey: { challenge: 'BQY' } })
    expect(j.response.signature).toBe('Aw')
    const arg = calls.get[0] as { publicKey: PublicKeyCredentialRequestOptions }
    expect(arr(arg.publicKey.challenge)).toEqual([5, 6])
  })

  it('maps a cancelled prompt to cancelled', async () => {
    stub(
      async () => {
        throw dom('NotAllowedError')
      },
      async () => {
        throw dom('InvalidStateError')
      },
    )
    await expect(getPasskeyAssertion({ publicKey: { challenge: 'AQ' } })).rejects.toMatchObject({ kind: 'cancelled' })
    await expect(
      createPasskey({
        publicKey: {
          rp: { name: 'x' },
          user: { id: 'AQ', name: 'a', displayName: 'a' },
          challenge: 'AQ',
          pubKeyCredParams: [],
        },
      }),
    ).rejects.toMatchObject({ kind: 'already_registered' })
  })

  it('treats a null credential as cancelled', async () => {
    stub(async () => null, async () => null)
    await expect(getPasskeyAssertion({ publicKey: { challenge: 'AQ' } })).rejects.toMatchObject({ kind: 'cancelled' })
  })

  it('reports malformed server options without calling the browser', async () => {
    const calls = stub(async () => null, async () => null)
    await expect(getPasskeyAssertion({ publicKey: { challenge: '!!' } })).rejects.toMatchObject({ kind: 'other' })
    expect(calls.get).toHaveLength(0)
  })
})
