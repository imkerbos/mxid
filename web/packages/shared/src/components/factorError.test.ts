import { describe, expect, it } from 'vitest'

import { ApiError, CODE_STEP_UP_REQUIRED } from '../api/client'
import { WebAuthnError } from '../utils/webauthn'
import { factorErrorMessage } from './factorError'

const t = (k: string) => k

describe('factorErrorMessage', () => {
  it('words a browser failure by its kind', () => {
    expect(factorErrorMessage(new WebAuthnError('cancelled'), t)).toBe('passkey.err.cancelled')
  })

  // The interceptor rejects with the raw axios error when the prompt is
  // closed, and with an ApiError when the single retry is refused.
  it('says the identity check was not completed, in both error shapes', () => {
    expect(
      factorErrorMessage({ code: 'ERR_BAD_REQUEST', response: { data: { code: CODE_STEP_UP_REQUIRED } } }, t),
    ).toBe('stepup.notConfirmed')
    expect(factorErrorMessage(new ApiError(CODE_STEP_UP_REQUIRED, 'step-up mfa required'), t)).toBe('stepup.notConfirmed')
  })

  it('passes other refusals through', () => {
    expect(factorErrorMessage(new ApiError(40000, 'invalid code'), t)).toBe('invalid code')
  })
})
