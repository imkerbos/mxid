import { apiErrorCode, CODE_STEP_UP_REQUIRED } from '../api/client'
import { extractMessage } from '../ui/toast'
import { isWebAuthnError, webAuthnErrorKey } from '../utils/webauthn'

// factorErrorMessage words a failed second-factor write (enrol, delete).
//
// A step_up_required that reaches the caller means the prompt was already
// shown and closed without an answer: the client retries by itself after a
// successful one. The server's own text for it is an English instruction to
// do what the user just declined.
export function factorErrorMessage(err: unknown, t: (key: string) => string, fallback?: string): string {
  if (isWebAuthnError(err)) return t(webAuthnErrorKey(err.kind))
  if (apiErrorCode(err) === CODE_STEP_UP_REQUIRED) return t('stepup.notConfirmed')
  return extractMessage(err, fallback)
}
