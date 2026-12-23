import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { authApi, passkeyApi, setStepUpHandler, useTranslation, getPasskeyAssertion, isWebAuthnError, webAuthnErrorKey, webAuthnSupported, type StepUpMethod } from '@mxid/shared'
import { Fingerprint } from 'lucide-react'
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
  const [submitting, setSubmitting] = useState(false)
  // What the session can answer with, probed each time the prompt opens.
  // Until the probe lands (or if it fails) the prompt is the TOTP one it has
  // always been; a 'webauthn' or 'password' account or passkey: true changes it.
  const [method, setMethod] = useState<StepUpMethod | null>(null)
  const [passkey, setPasskey] = useState(false)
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
          setOpen(true)
          authApi
            .stepUpMethod()
            .then((r) => {
              setMethod(r.method)
              setPasskey(!!r.passkey && webAuthnSupported())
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
    const p = pending.current
    pending.current = null
    if (!p) return
    if (ok) p.resolve()
    else p.reject()
  }

  // A passkey-only account's code input takes a backup code (XXXX-XXXX).
  const backupOnly = method === 'webauthn'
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
      toast.error(t('stepup.failed'), extractMessage(e))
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
          {backupOnly ? (passkey ? t('passkey.stepup.hint') : t('passkey.login.backupOnlyHint')) : byPassword ? t('stepup.passwordHint') : t('stepup.hint')}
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
            <Input
              autoFocus
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && submit()}
            />
          </Field>
        ) : backupOnly ? (
          <Field label={passkey ? t('passkey.stepup.backupLabel') : t('passkey.login.backupLabel')}>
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
          <Button onClick={submit} loading={submitting} disabled={!codeReady}>
            {t('stepup.verify')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
