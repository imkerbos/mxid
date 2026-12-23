import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { authApi, passkeyApi, useTranslation, getPasskeyAssertion, isWebAuthnError, webAuthnErrorKey, webAuthnSupported, stepUpFailure, webauthnStepUpView, type StepUpMethod } from '@mxid/shared'
import { Button, Field, Input } from '@mxid/shared/ui'
import { toast, extractMessage } from '@mxid/shared/ui/toast'
import { Eye, EyeOff, Fingerprint, Loader2 } from 'lucide-react'

/**
 * StepUpPrompt — the portal's sudo-window challenge, shared by the global
 * step-up modal and the standalone /step-up page.
 *
 * The challenge is whatever the ACCOUNT can answer, resolved from the server
 * (GET /auth/step-up) rather than assumed:
 *
 *  - 'totp'     — an authenticator is enrolled. Six digits, auto-submitted.
 *  - 'password' — no factor enrolled, so we re-ask for the login password.
 *    Without this branch every step-up-gated action (form-fill reveal, revoking
 *    a connected extension) was permanently unreachable for accounts that never
 *    enrolled MFA — the prompt demanded a code they had no way to produce.
 *  - 'webauthn' — the only factor is a passkey. The passkey button is the
 *    answer; the code input takes a backup code only, and is left out when the
 *    server says there is none.
 *  - 'none'     — external-IdP account with neither. Nothing to verify against,
 *    so we point them at enrollment instead of showing a dead input.
 *
 * When the server says `passkey: true`, a "use a passkey" button is offered in
 * addition to whatever the method's own input is.
 */
export default function StepUpPrompt({
  onVerified,
  onCancel,
}: {
  onVerified: () => void
  onCancel?: () => void
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [method, setMethod] = useState<StepUpMethod | null>(null)
  const [passkey, setPasskey] = useState(false)
  const [backupCodes, setBackupCodes] = useState<boolean | undefined>()
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [showPwd, setShowPwd] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    let alive = true
    authApi
      .portalStepUpMethod()
      .then((r) => {
        if (!alive) return
        setMethod(r.method)
        setPasskey(!!r.passkey && webAuthnSupported())
        setBackupCodes(r.backup_codes)
      })
      // A failed probe must not strand the user on a spinner: fall back to the
      // strongest challenge and let the server refuse it if that was wrong.
      .catch(() => alive && setMethod('totp'))
    return () => {
      alive = false
    }
  }, [])

  // A backup code is 8 characters, shown as XXXX-XXXX; the server strips the
  // hyphen and spaces itself.
  const backupReady = code.replace(/[-\s]/g, '').length === 8
  const codeReady = method === 'totp' ? code.length === 6 : method === 'webauthn' ? backupReady : password.length > 0

  const submit = async () => {
    if (submitting || !method) return
    const proof = method === 'totp' || method === 'webauthn' ? { code } : { password }
    if (!codeReady) return
    setSubmitting(true)
    try {
      await authApi.portalStepUp(proof)
      toast.success(t('stepup.success'))
      setCode('')
      setPassword('')
      setShowPwd(false)
      onVerified()
    } catch (e) {
      // A refused proof is no use for the retry, and must not stay on screen.
      setCode('')
      setPassword('')
      setShowPwd(false)
      const { title, detail } = stepUpFailure(e, method, t)
      toast.error(title, detail)
    } finally {
      setSubmitting(false)
    }
  }

  const usePasskey = async () => {
    if (submitting) return
    setSubmitting(true)
    try {
      const begin = await passkeyApi.portal.stepUpBegin()
      const credential = await getPasskeyAssertion(begin.options)
      await passkeyApi.portal.stepUpFinish({ ceremony: begin.ceremony, credential })
      toast.success(t('stepup.success'))
      setCode('')
      setPassword('')
      setShowPwd(false)
      onVerified()
    } catch (e) {
      toast.error(t('stepup.failed'), isWebAuthnError(e) ? t(webAuthnErrorKey(e.kind)) : extractMessage(e))
    } finally {
      setSubmitting(false)
    }
  }

  // Auto-submit once six digits are in — a TOTP code has no other length, so an
  // extra click buys nothing. Password never auto-submits (any length is valid).
  useEffect(() => {
    if (method === 'totp' && code.length === 6 && !submitting) submit()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [code, method])

  if (!method) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader2 className="h-5 w-5 animate-spin text-primary" />
      </div>
    )
  }

  const webauthn = webauthnStepUpView(passkey, backupCodes)

  if (method === 'webauthn' && webauthn.deadEnd) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">{t('stepup.passkeyUnusable')}</p>
        {onCancel && (
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={onCancel}>
              {t('common.cancel')}
            </Button>
          </div>
        )}
      </div>
    )
  }

  if (method === 'none') {
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">{t('stepup.noMethod')}</p>
        <div className="flex justify-end gap-2">
          {onCancel && (
            <Button variant="secondary" onClick={onCancel}>
              {t('common.cancel')}
            </Button>
          )}
          <Button onClick={() => navigate('/security')}>{t('stepup.setUpMfa')}</Button>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted">
        {method === 'webauthn'
          ? passkey
            ? t('passkey.stepup.hint')
            : t('passkey.login.backupOnlyHint')
          : method === 'totp'
            ? t('stepup.hint')
            : t('stepup.passwordHint')}
      </p>
      {passkey && (
        <Button
          className="w-full"
          variant={method === 'webauthn' ? 'primary' : 'secondary'}
          icon={<Fingerprint className="h-4 w-4" />}
          onClick={usePasskey}
          disabled={submitting}
        >
          {t('passkey.stepup.use')}
        </Button>
      )}
      {method === 'webauthn' ? (
        webauthn.backupField && <Field label={passkey ? t('passkey.stepup.backupLabel') : t('passkey.login.backupLabel')}>
          <Input
            autoFocus={!passkey}
            autoComplete="one-time-code"
            maxLength={9}
            placeholder={t('passkey.login.backupPlaceholder')}
            value={code}
            onChange={(e) => setCode(e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g, ''))}
            onKeyDown={(e) => e.key === 'Enter' && submit()}
          />
        </Field>
      ) : method === 'totp' ? (
        <>
        {passkey && <p className="text-xs text-muted">{t('passkey.stepup.orCode')}</p>}
        <Input
          autoFocus={!passkey}
          inputMode="numeric"
          maxLength={6}
          placeholder="000000"
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
          onKeyDown={(e) => e.key === 'Enter' && submit()}
        />
        </>
      ) : (
        <Field label={t('stepup.passwordLabel')}>
          <div className="relative">
            <Input
              autoFocus
              aria-label={t('stepup.passwordLabel')}
              type={showPwd ? 'text' : 'password'}
              autoComplete="current-password"
              className="pr-10"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && submit()}
            />
            <button
              type="button"
              aria-label={showPwd ? t('stepup.hidePassword') : t('stepup.showPassword')}
              onClick={() => setShowPwd(!showPwd)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-faint hover:text-muted"
            >
              {showPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </Field>
      )}
      <div className="flex justify-end gap-2">
        {onCancel && (
          <Button variant="secondary" onClick={onCancel} disabled={submitting}>
            {t('common.cancel')}
          </Button>
        )}
        {(method !== 'webauthn' || webauthn.backupField) && (
          <Button
            onClick={submit}
            loading={submitting}
            disabled={!codeReady}
          >
            {t('stepup.verify')}
          </Button>
        )}
      </div>
    </div>
  )
}
