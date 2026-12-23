import { describe, expect, it } from 'vitest'

import { ApiError, CODE_STEP_UP_FAILED } from '../api/client'
import { stepUpFailure, webauthnStepUpView } from './stepUpPrompt'

const t = (k: string) => k

describe('stepUpFailure', () => {
  const refused = new ApiError(CODE_STEP_UP_FAILED, 'step-up verification failed')

  it.each([
    ['password', 'stepup.wrongPassword'],
    ['totp', 'stepup.wrongCode'],
    [null, 'stepup.wrongCode'],
    ['webauthn', 'stepup.wrongBackupCode'],
  ] as const)('names the proof the prompt asked for: %s', (method, title) => {
    expect(stepUpFailure(refused, method, t)).toEqual({ title, detail: 'stepup.stillSignedIn' })
  })

  it('reads the code off a raw axios error too', () => {
    const raw = { code: 'ERR_BAD_REQUEST', response: { data: { code: CODE_STEP_UP_FAILED } } }
    expect(stepUpFailure(raw, 'password', t).title).toBe('stepup.wrongPassword')
  })

  it('keeps the message of every other refusal', () => {
    expect(stepUpFailure(new ApiError(42901, 'mfa rate limited'), 'password', t)).toEqual({
      title: 'stepup.failed',
      detail: 'mfa rate limited',
    })
  })
})

describe('webauthnStepUpView', () => {
  it.each([
    // passkey usable, backup_codes, backup field, dead end
    [true, true, true, false],
    [true, false, false, false],
    [false, true, true, false],
    [false, false, false, true],
    // An older server does not send the field.
    [true, undefined, true, false],
    [false, undefined, true, false],
  ])('passkey %s, backup_codes %s', (passkey, codes, backupField, deadEnd) => {
    expect(webauthnStepUpView(passkey, codes)).toEqual({ backupField, deadEnd })
  })
})
