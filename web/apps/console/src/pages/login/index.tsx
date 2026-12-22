import { useState, useEffect, useCallback } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { motion } from 'framer-motion'
import { authApi, externalIdpApi, ExternalIdpButtons, useAuthStore, useBootstrap, useTranslation, safeReturnPath, apiErrorCode, apiRetryAfter, CAPTCHA_LENGTH, CODE_CAPTCHA_REQUIRED, CODE_CAPTCHA_INVALID, CODE_UNAUTHENTICATED, CODE_INVALID_MFA_CODE, CODE_ACCOUNT_LOCKED, CODE_ACCOUNT_DISABLED, CODE_ACCESS_DENIED, CODE_TOO_MANY_ATTEMPTS } from '@mxid/shared'
import { Checkbox } from '@mxid/shared/ui'
import { extractMessage } from '@mxid/shared/ui/toast'
import type { PublicIDP } from '@mxid/shared'
import { Eye, EyeOff, Loader2, RefreshCw } from 'lucide-react'
import logo from '../../assets/logo.png'

// loginErrorMessage maps the backend error code to a specific, localized
// message so the user knows whether it was the captcha or the credentials —
// not a bare "Request failed with status code 400".
//
// Every refusal the sign-in endpoint can return needs a case here. The default
// branch prints the server's message verbatim, which is English: a Chinese user
// whose account was locked read "account is locked", and one who was asked for
// a captcha for the first time was told they had typed it wrong.
function loginErrorMessage(err: unknown, t: (k: string) => string): string {
  const e = err as { message?: string; response?: { data?: { message?: string } } }
  const code = apiErrorCode(err)
  switch (code) {
    // Demanded vs mistyped are different sentences: the first time a captcha is
    // asked for, the box has only just appeared and holds nothing to be wrong.
    case CODE_CAPTCHA_REQUIRED:
      return t('login.captchaRequired')
    case CODE_CAPTCHA_INVALID:
      return t('login.invalidCaptcha')
    case CODE_UNAUTHENTICATED:
      return t('login.invalidCredentials')
    case CODE_INVALID_MFA_CODE:
      return t('login.invalidMfaCode')
    case CODE_ACCOUNT_LOCKED:
      return t('login.accountLocked')
    case CODE_ACCOUNT_DISABLED:
      return t('login.accountDisabled')
    case CODE_ACCESS_DENIED:
      return t('login.passwordExpired')
    case CODE_TOO_MANY_ATTEMPTS:
      return t('login.tooManyAttempts')
    default:
      return extractMessage(e, t('login.failedRetry'))
  }
}

export default function LoginPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const { setUser } = useAuthStore()
  const bootstrap = useBootstrap()
  const passwordEnabled = bootstrap.login_methods.password
  const { t } = useTranslation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [captchaId, setCaptchaId] = useState('')
  const [captchaImage, setCaptchaImage] = useState('')
  const [captchaCode, setCaptchaCode] = useState('')
  // Progressive captcha: hidden until the backend demands it, matching
  // the server's "captcha only after N failed attempts" policy.
  const [captchaRequired, setCaptchaRequired] = useState(false)
  const [remember, setRemember] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  // The failure sentence to show in place of the image; '' while none.
  const [captchaFailed, setCaptchaFailed] = useState('')

  // MFA challenge state — set when /auth/login returns mfa_required.
  const [mfaChallenge, setMfaChallenge] = useState('')
  const [mfaCode, setMfaCode] = useState('')

  // External IdPs (admin SSO). The OAuth dance lands a console session but is
  // admin-gated server-side; the built-in admin is rejected and must use the
  // password form. Empty array = no buttons rendered.
  const [idps, setIdps] = useState<PublicIDP[]>([])
  useEffect(() => {
    externalIdpApi.consoleListPublic().then(setIdps).catch(() => {})
  }, [])

  // Bounced here by an expired session rather than by signing out. Say so —
  // the page otherwise appears for no reason, with whatever was being typed
  // gone and nothing to explain it.
  useEffect(() => {
    if ((location.state as { reason?: string })?.reason === 'session-expired') {
      setError(t('login.sessionExpired'))
    }
  }, [location.state, t])

  useEffect(() => {
    const p = new URLSearchParams(window.location.search)
    if (p.get('err') === 'external') {
      // Surface why an external-IdP login bounced back. The backend sends a
      // slug from a closed set (console_handler.go, consoleFailureSlug); map
      // the known ones and show the generic sentence for anything else. Never
      // render the parameter itself: a crafted link would put its text here.
      const reason = p.get('reason') || ''
      const friendly: Record<string, string> = {
        console_not_authorized: t('login.externalNoConsoleAccess'),
        builtin_local_only: t('login.externalBuiltinLocalOnly'),
        external_user_deleted: t('errors.externalUserDeleted'),
        link_ambiguous: t('errors.linkAmbiguous'),
        // Reasons older backends sent verbatim.
        'not authorized for console': t('login.externalNoConsoleAccess'),
        'builtin account must use local login': t('login.externalBuiltinLocalOnly'),
      }
      setError(Object.hasOwn(friendly, reason) ? friendly[reason] : t('login.externalFailed'))
    }
  }, [t])

  const loadCaptcha = useCallback(async () => {
    setCaptchaFailed('')
    try {
      const data = await authApi.captcha()
      setCaptchaId(data.captcha_id)
      setCaptchaImage(data.captcha_image)
      setCaptchaCode('')
    } catch (err) {
      // Swallowing this left the box reading "loading…" forever. The captcha is
      // only ever fetched because the backend has made it mandatory, so a
      // failure here means the user cannot log in at all — and had no way to
      // tell that from a slow network.
      setCaptchaImage('')
      // 429 is the per-IP issuance limit. Say when it lifts: "tap to retry"
      // only invited more taps that could not succeed before then.
      if (apiErrorCode(err) === CODE_TOO_MANY_ATTEMPTS) {
        const secs = apiRetryAfter(err)
        setCaptchaFailed(secs
          ? t('login.captchaTooMany', { minutes: Math.max(1, Math.ceil(secs / 60)) })
          : t('login.captchaTooManyLater'))
      } else {
        setCaptchaFailed(t('login.captchaLoadFailed'))
      }
    }
  }, [t])

  // No captcha on mount — progressive: it loads only when the backend says it's
  // required (see handleSubmit's captcha-code handling below).

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!username || !password) {
      setError(t('login.enterUserPwd'))
      return
    }
    if (captchaRequired && !captchaCode) {
      setError(t('login.enterCaptcha'))
      return
    }

    setLoading(true)
    setError('')

    try {
      const resp = await authApi.login({ username, password, captcha_id: captchaId, captcha_code: captchaCode, remember })
      if (resp?.mfa_required && resp.challenge) {
        setMfaChallenge(resp.challenge)
        setMfaCode('')
        setError('')
        return
      }
      const user = await authApi.me()
      setUser(user)
      navigate(safeReturnPath((location.state as { from?: string })?.from, '/dashboard'), { replace: true })
    } catch (err: unknown) {
      setError(loginErrorMessage(err, t))
      // Backend demands a captcha or rejected the one supplied → reveal + load.
      const code = apiErrorCode(err)
      if (code === CODE_CAPTCHA_REQUIRED || code === CODE_CAPTCHA_INVALID) setCaptchaRequired(true)
      if (captchaRequired || code === CODE_CAPTCHA_REQUIRED || code === CODE_CAPTCHA_INVALID) loadCaptcha()
    } finally {
      setLoading(false)
    }
  }

  const handleVerifyMfa = async (e?: React.FormEvent) => {
    e?.preventDefault()
    if (mfaCode.length !== 6) return
    setLoading(true)
    setError('')
    try {
      await authApi.consoleVerifyMFA({ challenge: mfaChallenge, code: mfaCode, remember })
      const user = await authApi.me()
      setUser(user)
      navigate(safeReturnPath((location.state as { from?: string })?.from, '/dashboard'), { replace: true })
    } catch (err: unknown) {
      // Challenge is single-use; on failure, restart from password.
      setError(loginErrorMessage(err, t))
      setMfaChallenge('')
      setMfaCode('')
      setPassword('')
      loadCaptcha()
    } finally {
      setLoading(false)
    }
  }

  // Auto-submit once 6 digits are entered — a TOTP code has no other length, so
  // there's nothing to review; save the user the extra click. Guarded on
  // !loading so it fires once per entry.
  useEffect(() => {
    if (mfaChallenge && mfaCode.length === 6 && !loading) handleVerifyMfa()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mfaCode])

  const cancelMfa = () => {
    setMfaChallenge('')
    setMfaCode('')
    setError('')
    loadCaptcha()
  }

  return (
    <div className="flex min-h-screen">
      {/* Left — Logo */}
      <div className="hidden lg:flex lg:w-1/2 items-center justify-center" style={{ backgroundColor: '#FAFAF7' }}>
        <motion.div
          initial={{ opacity: 0, scale: 0.96 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5 }}
          className="flex items-center justify-center"
        >
          <img src={bootstrap.branding.logo_url || logo} alt={bootstrap.branding.product_name || 'MXID'} className="w-[520px] max-w-[80%] h-auto" />
        </motion.div>
      </div>

      {/* Right — Login Form */}
      <div className="flex w-full lg:w-1/2 items-center justify-center px-6" style={{ backgroundColor: '#1E2433' }}>
        <motion.div
          initial={{ opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.4 }}
          className="w-full max-w-sm"
        >
          {/* Mobile logo */}
          <div className="mb-8 text-center lg:hidden">
            <img src={bootstrap.branding.logo_url || logo} alt={bootstrap.branding.product_name || 'MXID'} className="mx-auto h-14 w-auto" />
          </div>

          <div className="mb-8">
            <h2 className="text-3xl font-semibold tracking-tight text-white">
              {mfaChallenge ? t('login.mfa') : (bootstrap.branding.login_page_title || t('login.welcomeConsole'))}
            </h2>
            <p className="mt-2 text-sm text-white/55">
              {mfaChallenge ? t('login.mfaHint') : t('login.subtitleConsole')}
            </p>
          </div>

          {mfaChallenge ? (
            <form onSubmit={handleVerifyMfa} className="space-y-5">
              <div>
                <label className="mb-1.5 block text-sm font-medium text-white/90">
{t('account.mfa.verifyCode')}
                </label>
                <input
                  autoFocus
                  inputMode="numeric"
                  pattern="[0-9]*"
                  maxLength={6}
                  value={mfaCode}
                  onChange={(e) =>
                    setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                  }
                  placeholder="••••••"
                  className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-4 py-2.5 text-center text-lg font-mono tracking-widest text-white placeholder:text-white/40 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                />
              </div>
              {error && (
                <motion.div
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300"
                >
                  {error}
                </motion.div>
              )}
              <button
                type="submit"
                disabled={loading || mfaCode.length !== 6}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                {loading ? t('login.mfaSubmitting') : t('login.mfaSubmit')}
              </button>
              <button
                type="button"
                onClick={cancelMfa}
                className="block w-full text-center text-xs text-white/55 hover:text-white"
              >
{t('login.mfaBack')}
              </button>
            </form>
          ) : passwordEnabled ? (
          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
{t('login.username')}
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-4 py-2.5 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                placeholder={t('login.placeholderUsername')}
                autoComplete="username"
                autoFocus
              />
            </div>

            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
{t('login.password')}
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-4 py-2.5 pr-10 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                  placeholder={t('login.placeholderPassword')}
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-white/60 hover:text-white"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {captchaRequired && (
            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
                {t('login.captcha')}
              </label>
              <div className="flex items-center gap-3">
                <input
                  type="text"
                  value={captchaCode}
                  onChange={(e) => setCaptchaCode(e.target.value)}
                  className="flex-1 rounded-lg border border-white/25 bg-surface/[0.08] px-4 py-2.5 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                  placeholder={t('login.captchaPlaceholder')}
                  maxLength={CAPTCHA_LENGTH}
                  autoComplete="off"
                />
                <div className="flex items-center gap-1.5">
                  {captchaImage ? (
                    <img
                      src={captchaImage}
                      alt={t('login.captcha')}
                      className="h-[42px] w-[120px] cursor-pointer rounded-lg border border-white/25 bg-surface"
                      onClick={loadCaptcha}
                      title={t('login.captchaClickRefresh')}
                    />
                  ) : (
                    <button
                      type="button"
                      onClick={loadCaptcha}
                      className="flex h-[42px] w-[120px] cursor-pointer items-center justify-center rounded-lg border border-white/25 bg-surface/[0.08] px-1 text-center text-[10px] leading-tight text-white/60"
                    >
                      {captchaFailed || t('login.captchaLoading')}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={loadCaptcha}
                    className="rounded-lg p-2 text-white/60 transition-colors hover:bg-surface/10 hover:text-white"
                    title={t('login.refreshCaptcha')}
                  >
                    <RefreshCw className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
            )}

            {/* Shared primitive, not a bare input: the sign-in page is where a
                mismatched control is most visible. className only recolors the
                label for the dark hero background. */}
            <Checkbox
              checked={remember}
              onChange={setRemember}
              label={t('login.rememberMe')}
              className="select-none text-white/80"
            />

            {error && (
              <motion.div
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
                className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300"
              >
                {error}
              </motion.div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-primary-hover disabled:opacity-60"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? t('login.submitting') : t('login.submit')}
            </button>
          </form>
          ) : (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-3 text-sm text-amber-200">
{t('login.passwordDisabled')}
            </div>
          )}

          {!mfaChallenge && (
            <ExternalIdpButtons
              idps={idps}
              hrefFor={(idp) => externalIdpApi.consoleStartURL(idp.code)}
              dividerLabel={t('login.socialDivider')}
            />
          )}

          {bootstrap.branding.login_footer_html ? (
            // Admin-controlled (super_admin, EE-gated) — same trust level as custom_css.
            <div
              className="mt-8 text-center text-xs text-white/55"
              dangerouslySetInnerHTML={{ __html: bootstrap.branding.login_footer_html }}
            />
          ) : (
            <p className="mt-8 text-center text-xs text-white/55">
              {bootstrap.branding.product_name || 'MXID'} Identity Platform
            </p>
          )}
        </motion.div>
      </div>
    </div>
  )
}



// hot reload test
// watch test 1779482430
// fsevents test 1779482526
// real watch test 1779482552
// debug test 1779482627
// fswatch hot reload 1779482918
// direct fswatch test
