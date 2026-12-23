import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { authApi, passkeyApi, setStepUpHandler, useTranslation, getPasskeyAssertion, isWebAuthnError, webAuthnErrorKey, webAuthnSupported, stepUpFailure, webauthnStepUpView, type StepUpMethod } from '@mxid/shared'
import { Eye, EyeOff, Fingerprint } from 'lucide-react'
import { Modal, Input, Button, Field } from './ui'
import { toast, extractMessage } from './ui/toast'

// StepUpModal owns the global step-up MFA flow. On mount it registers a handler
// the API client invokes whenever a high-risk operation returns
// step_up_required: the handler opens this modal and resolves once the user
// passes MFA, at which point the client transparently replays the original
// request. It also listens for mfa-enroll-required and routes the user to set
// up MFA when policy demands it but they have no factor.
export default function StepUpModal() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [showPwd, setShowPwd] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  // What the session can answer with, probed each time the prompt opens.
  // Until the probe lands (or if it fails) the prompt is the TOTP one it has
  // always been; a 'webauthn' or 'password' account or passkey: true changes it.
  const [method, setMethod] = useState<StepUpMethod | null>(null)
  const [passkey, setPasskey] = useState(false)
  const [backupCodes, setBackupCodes] = useState<boolean | undefined>()
  const pending = useRef<{ resolve: () => void; reject: () => void } | null>(null)
  // Guards the enrollment notice against firing once per failed request.
  const enrollAnnounced = useRef(false)

  useEffect(() => {
    setStepUpHandler(
      () =>
        new Promise<void>((resolve, reject) => {
          pending.current = { resolve, reject }
          setCode('')
          setPassword('')
          setMethod(null)
          setPasskey(false)
          setBackupCodes(undefined)
          setOpen(true)
          authApi
            .stepUpMethod()
            .then((r) => {
              setMethod(r.method)
              setPasskey(!!r.passkey && webAuthnSupported())
              setBackupCodes(r.backup_codes)
            })
            .catch(() => {
              /* keep the TOTP prompt; the server refuses a wrong proof */
            })
        }),
    )
    return () => setStepUpHandler(null)
  }, [])

  useEffect(() => {
    const onEnroll = () => {
      // Every in-flight request on the page raises this event, and a console
      // screen fires a dozen. Announce it once and route once: a user under an
      // enforce-MFA policy with no factor was otherwise buried under a stack of
      // identical toasts covering the very page they had been sent to, which
      // reads as "the product is broken" rather than "bind a factor".
      if (enrollAnnounced.current) return
      enrollAnnounced.current = true
      toast.error(t('stepup.enrollRequired'))
      navigate('/account')
      // Let it announce again if they are still stuck a while later, but not
      // once per request.
      window.setTimeout(() => {
        enrollAnnounced.current = false
      }, 10_000)
    }
    window.addEventListener('mxid:mfa-enroll-required', onEnroll)
    return () => window.removeEventListener('mxid:mfa-enroll-required', onEnroll)
  }, [navigate, t])

  // settle resolves (ok) or rejects (cancel) the pending client promise so the
  // interceptor either replays the original request or surfaces the 403.
  const settle = (ok: boolean) => {
    setOpen(false)
    setPassword('')
    setShowPwd(false)
    const p = pending.current
    pending.current = null
    if (!p) return
    if (ok) p.resolve()
    else p.reject()
  }

  // A passkey-only account's code input takes a backup code (XXXX-XXXX).
  const backupOnly = method === 'webauthn'
  const webauthn = webauthnStepUpView(passkey, backupCodes)
  const deadEnd = backupOnly && webauthn.deadEnd
  const hasInput = !backupOnly || webauthn.backupField
  // An account with no factor yet proves itself with its password. Enrolling a
  // first factor asks for exactly that.
  const byPassword = method === 'password'
  const codeReady = byPassword
    ? password.length > 0
    : backupOnly
      ? code.replace(/[-\s]/g, '').length === 8
      : code.length === 6

  const submit = async () => {
    if (!codeReady) return
    setSubmitting(true)
    try {
      await authApi.stepUp(byPassword ? { password } : { code })
      toast.success(t('stepup.success'))
      settle(true)
    } catch (e) {
      // A refused password is not kept in state either.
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
      const begin = await passkeyApi.console.stepUpBegin()
      const credential = await getPasskeyAssertion(begin.options)
      await passkeyApi.console.stepUpFinish({ ceremony: begin.ceremony, credential })
      toast.success(t('stepup.success'))
      settle(true)
    } catch (e) {
      toast.error(t('stepup.failed'), isWebAuthnError(e) ? t(webAuthnErrorKey(e.kind)) : extractMessage(e))
    } finally {
      setSubmitting(false)
    }
  }

  // Auto-submit once 6 digits are entered (TOTP has no other length) — no extra
  // "verify" click needed. Only while the prompt is open and not mid-submit.
  // Never for a backup code, which has no auto-submit length to wait for.
  useEffect(() => {
    if (open && !backupOnly && !byPassword && code.length === 6 && !submitting) submit()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [code, open])

  return (
    <Modal open={open} title={t('stepup.title')} onClose={() => settle(false)} size="sm" elevated>
      <div className="space-y-4">
        <p className="text-sm text-muted">
          {deadEnd ? t('stepup.passkeyUnusable') : backupOnly ? (passkey ? t('passkey.stepup.hint') : t('passkey.login.backupOnlyHint')) : byPassword ? t('stepup.passwordHint') : t('stepup.hint')}
        </p>
        {passkey && (
          <Button
            className="w-full"
            variant={backupOnly ? 'primary' : 'secondary'}
            icon={<Fingerprint className="h-4 w-4" />}
            onClick={usePasskey}
            disabled={submitting}
          >
            {t('passkey.stepup.use')}
          </Button>
        )}
        {byPassword ? (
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
        ) : backupOnly ? (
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
        ) : (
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
        )}
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={() => settle(false)} disabled={submitting}>
            {t('common.cancel')}
          </Button>
          {hasInput && (
            <Button onClick={submit} loading={submitting} disabled={!codeReady}>
              {t('stepup.verify')}
            </Button>
          )}
        </div>
      </div>
    </Modal>
  )
}
