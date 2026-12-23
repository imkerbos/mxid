import { useEffect, useState, type FormEvent } from 'react'
import { ShieldCheck, Loader2, Copy, LogOut, Fingerprint, Smartphone, ArrowLeft } from 'lucide-react'
import type { PasskeyClient, PasskeyList } from '../api/passkey'
import { useAuthStore } from '../hooks/use-auth-store'
import { useTranslation } from '../i18n'
import { toast } from '../ui/toast'
import { passkeyBlock, passkeyBlockKey } from '../utils/passkey'
import { webAuthnSupported } from '../utils/webauthn'
import { factorErrorMessage } from './factorError'
import { registerPasskey } from './registerPasskey'

/**
 * ForceMfaEnroll — full-screen blocking gate shown when the backend enroll gate
 * reports the tenant's MFA policy requires this user to hold a factor and they
 * have none (HTTP 403, code 40331). Until they bind one every other route and
 * API returns that same 403, so this renders INSTEAD of the app rather than
 * alongside it — a half-broken page full of failed requests tells the user
 * nothing about what is being asked of them.
 *
 * Shared between console and portal because the demand is identical on both,
 * and because the console is where it matters most: the seeded administrator
 * account ships flagged for a password change, and on the console changing a
 * password is itself a high-risk operation requiring MFA. With no enrollment
 * screen the console showed that administrator a password form which answered
 * every submission with "mfa enrollment required" and offered no way to enrol —
 * a locked-out administrator with nobody left to unlock the account.
 *
 * Rendered BEFORE the forced-password-change screen, since MFA is the
 * prerequisite of the two.
 *
 * Either factor meets the policy, so the user picks one first. TOTP setup only
 * starts once it is picked: starting it writes an unverified secret, which
 * would stay behind on the account of someone who chose a passkey.
 */
export default function ForceMfaEnroll({
  setupTOTP,
  verifyTOTP,
  passkeys,
  logout,
  toQRDataURL,
  onEnrolled,
  toLogin,
}: {
  /** Starts enrollment; returns the shared secret and its otpauth:// URL. */
  setupTOTP: () => Promise<{ secret: string; qr_url: string }>
  /** Confirms the six-digit code, binding the factor. */
  verifyTOTP: (code: string) => Promise<unknown>
  /** Passkey routes of the session being enrolled (passkeyApi.portal / .console). */
  passkeys: PasskeyClient
  /** Best-effort server-side logout. */
  logout: () => Promise<unknown>
  /**
   * Renders an otpauth:// URL to a PNG data URL. Passed in because `qrcode`
   * is an application dependency, not one of this package's.
   */
  toQRDataURL: (url: string) => Promise<string>
  /** Where to go once the factor is bound (the app's landing route). */
  onEnrolled: () => void
  /** Send the browser to the sign-in screen. */
  toLogin: () => void
}) {
  const { t } = useTranslation()
  const setMfaEnrollRequired = useAuthStore((s) => s.setMfaEnrollRequired)
  const clear = useAuthStore((s) => s.clear)

  const [method, setMethod] = useState<'choose' | 'totp'>('choose')
  const [passkeyList, setPasskeyList] = useState<PasskeyList | null>(null)
  const [passkeyLoadFailed, setPasskeyLoadFailed] = useState(false)
  const [registering, setRegistering] = useState(false)
  const [secret, setSecret] = useState('')
  const [qrDataURL, setQrDataURL] = useState('')
  const [qrUrl, setQrUrl] = useState('')
  const [code, setCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [verifying, setVerifying] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    let alive = true
    passkeys
      .list()
      .then((l) => alive && setPasskeyList(l))
      .catch(() => alive && setPasskeyLoadFailed(true))
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const chooseTOTP = async () => {
    setMethod('totp')
    setErr('')
    setCode('')
    setQrDataURL('')
    setLoading(true)
    try {
      const { secret, qr_url } = await setupTOTP()
      setSecret(secret)
      setQrUrl(qr_url)
      // A failed QR render is not fatal: manual entry still works.
      setQrDataURL(await toQRDataURL(qr_url).catch(() => ''))
    } catch (e) {
      setErr(factorErrorMessage(e, t, t('common.failed')))
    } finally {
      setLoading(false)
    }
  }

  // Either factor ends the obligation the same way: the server clears the
  // session's flag on its next request, and the app goes on from here.
  const finish = () => {
    setMfaEnrollRequired(false)
    onEnrolled()
  }

  const choosePasskey = async () => {
    if (registering) return
    setRegistering(true)
    try {
      await registerPasskey(passkeys)
      toast.success(t('passkey.added'))
      finish()
    } catch (e) {
      toast.error(t('passkey.addFailed'), factorErrorMessage(e, t))
    } finally {
      setRegistering(false)
    }
  }

  // Why the passkey option is missing, when it is.
  const block = passkeyList ? passkeyBlock(passkeyList, webAuthnSupported()) : null
  const passkeyNote = passkeyLoadFailed
    ? t('passkey.loadFailed')
    : block
      ? t(passkeyBlockKey(block), { limit: passkeyList?.limit })
      : ''

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (code.length !== 6) return
    setVerifying(true)
    try {
      await verifyTOTP(code)
      toast.success(t('account.mfa.enabled'), t('account.mfa.enabledHint'))
      finish()
    } catch (e) {
      toast.error(t('account.mfa.verifyFailed'), factorErrorMessage(e, t, t('common.failed')))
    } finally {
      setVerifying(false)
    }
  }

  const copySecret = () => {
    navigator.clipboard
      .writeText(secret)
      .then(() => toast.success(t('account.mfa.copySuccess'), t('account.mfa.copyHint')))
      .catch(() => toast.error(t('account.mfa.copyFail')))
  }

  const signOut = () => {
    // Best-effort server logout; clear locally and bounce regardless — the
    // escape hatch must work even if the call fails.
    logout().catch(() => {})
    clear()
    toLogin()
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas p-4">
      <div className="w-full max-w-md rounded-2xl border border-border bg-surface p-6 shadow-xl">
        <div className="mb-4 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-primary/10 text-primary">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-ink">{t('account.mfa.forceTitle')}</h1>
            <p className="text-sm text-muted">{t('account.mfa.forceSubtitle')}</p>
          </div>
        </div>

        {method === 'choose' ? (
          <div className="space-y-3">
            <button
              type="button"
              onClick={chooseTOTP}
              disabled={registering}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-60"
            >
              <Smartphone className="h-4 w-4" />
              {t('account.mfa.forceUseTotp')}
            </button>
            {passkeyList && !block && (
              <button
                type="button"
                onClick={choosePasskey}
                disabled={registering}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-border px-4 py-2.5 text-sm font-medium text-ink hover:bg-surface-muted disabled:opacity-60"
              >
                {registering ? <Loader2 className="h-4 w-4 animate-spin" /> : <Fingerprint className="h-4 w-4" />}
                {t('account.mfa.forceUsePasskey')}
              </button>
            )}
            {passkeyNote && <p className="text-xs text-muted">{passkeyNote}</p>}
          </div>
        ) : loading ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="h-6 w-6 animate-spin text-primary" />
          </div>
        ) : err ? (
          <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-600">{err}</p>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <p className="text-xs text-muted">{t('account.mfa.enrollHint')}</p>
            <div className="flex justify-center rounded-xl border border-border bg-surface-muted p-3">
              {qrDataURL ? (
                <img src={qrDataURL} alt="TOTP QR" className="h-44 w-44" />
              ) : (
                <a
                  href={qrUrl}
                  className="break-all text-xs text-primary underline"
                  target="_blank"
                  rel="noreferrer noopener"
                >
                  {qrUrl}
                </a>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-muted">
                {t('account.mfa.secretManual')}
              </label>
              <div className="flex items-center gap-2">
                <input
                  readOnly
                  value={secret}
                  className="flex-1 rounded-lg border border-border bg-surface-muted px-3 py-2 font-mono text-xs text-ink"
                />
                <button
                  type="button"
                  onClick={copySecret}
                  className="rounded-lg border border-border px-3 py-2 text-xs hover:bg-surface-muted"
                  title={t('account.mfa.copyTitle')}
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-muted">
                {t('account.mfa.verifyCode')}
              </label>
              <input
                autoFocus
                inputMode="numeric"
                pattern="[0-9]*"
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="000000"
                className="w-full rounded-lg border border-border px-3 py-2 text-center font-mono text-lg tracking-[0.3em] text-ink outline-none focus:border-primary focus:ring-2 focus:ring-primary/20"
              />
            </div>
            <button
              type="submit"
              disabled={verifying || code.length !== 6}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-60"
            >
              {verifying && <Loader2 className="h-4 w-4 animate-spin" />}
              {t('account.mfa.forceEnableBtn')}
            </button>
          </form>
        )}

        {method === 'totp' && (
          <button
            type="button"
            onClick={() => setMethod('choose')}
            disabled={loading || verifying}
            className="mt-4 inline-flex w-full items-center justify-center gap-1.5 text-xs text-muted hover:text-ink disabled:opacity-60"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {t('account.mfa.forceOtherMethod')}
          </button>
        )}

        <button
          onClick={signOut}
          className="mt-4 inline-flex w-full items-center justify-center gap-1.5 text-xs text-faint hover:text-ink"
        >
          <LogOut className="h-3.5 w-3.5" />
          {t('nav.logout')}
        </button>
      </div>
    </div>
  )
}
