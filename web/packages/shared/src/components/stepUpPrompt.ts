import type { StepUpMethod, StepUpMethodInfo } from '../api/auth'
import { apiErrorCode, CODE_STEP_UP_FAILED } from '../api/client'
import { extractMessage } from '../ui/toast'

// stepUpFailure words a refused step-up proof as one toast (title + detail).
//
// The server answers one code whatever the proof was, so the sentence comes
// from the input the prompt was showing. null is a prompt whose probe has not
// landed, which shows the TOTP input.
export function stepUpFailure(
  err: unknown,
  method: StepUpMethod | null,
  t: (key: string) => string,
): { title: string; detail: string } {
  if (apiErrorCode(err) !== CODE_STEP_UP_FAILED) {
    return { title: t('stepup.failed'), detail: extractMessage(err) }
  }
  const title =
    method === 'password'
      ? t('stepup.wrongPassword')
      : method === 'webauthn'
        ? t('stepup.wrongBackupCode')
        : t('stepup.wrongCode')
  return { title, detail: t('stepup.stillSignedIn') }
}

// webauthnStepUpView decides what a prompt with method 'webauthn' can offer.
// passkeyUsable is the server's flag AND browser support; deadEnd means there
// is nothing to answer with, so the prompt must say so instead of being empty.
export function webauthnStepUpView(
  passkeyUsable: boolean,
  backupCodes: StepUpMethodInfo['backup_codes'],
): { backupField: boolean; deadEnd: boolean } {
  const backupField = backupCodes !== false
  return { backupField, deadEnd: !backupField && !passkeyUsable }
}
