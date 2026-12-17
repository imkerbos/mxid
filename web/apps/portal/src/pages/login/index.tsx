import { useState, useEffect, useCallback, useMemo, type FormEvent } from 'react'
import { useNavigate, useLocation, useSearchParams, Link } from 'react-router-dom'
import { motion } from 'framer-motion'
import { authApi, externalIdpApi, ExternalIdpButtons, useAuthStore, useBootstrap, useTranslation, safeReturnPath, apiErrorCode, apiRetryAfter, CAPTCHA_LENGTH, CODE_CAPTCHA_REQUIRED, CODE_CAPTCHA_INVALID, CODE_UNAUTHENTICATED, CODE_INVALID_MFA_CODE, CODE_ACCOUNT_LOCKED, CODE_ACCOUNT_DISABLED, CODE_ACCESS_DENIED, CODE_TOO_MANY_ATTEMPTS } from '@mxid/shared'
import { Checkbox } from '@mxid/shared/ui'
import { extractMessage } from '@mxid/shared/ui/toast'
import type { PublicIDP } from '@mxid/shared'
import { Eye, EyeOff, Loader2, RefreshCw } from 'lucide-react'
import { resumeSSOIfAny } from '../../lib/sso'
import { externalAuthReasonKey } from '../../lib/externalAuthReason'
import logo from '../../assets/logo.png'

// loginErrorMessage maps the backend error code to a specific, localized
// message so the user sees whether the captcha or the credentials were wrong,
// not a bare "Request failed with status code 400".
//
// The account-state branches were bare numbers here, which is exactly how a
// backend renumber goes unnoticed: "locked" moved off the generic 40301 onto
// its own 40304, and a literal would have silently started falling through to
// the server's English sentence.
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
    case CODE_ACCESS_DENIED:
      return t('login.passwordExpired')
    case CODE_ACCOUNT_DISABLED:
      return t('login.accountDisabled')
    case CODE_TOO_MANY_ATTEMPTS:
      return t('login.tooManyAttempts')
    default:
      return extractMessage(e, t('login.failedRetry'))
  }
}

export default function LoginPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams, setSearchParams] = useSearchParams()
  // Multi-tenant: URL ?tenant=<code> routes the login to that tenant. Used
  // by enterprises that share a single portal host (e.g. mxid.io/?tenant=matrixplus).
  const tenantCode = useMemo(() => searchParams.get('tenant') ?? '', [searchParams])
  const { setUser } = useAuthStore()
  // Live admin-controlled toggle: when disabled, swap form for a notice
  // so the user doesn't waste time typing into a dead form.
  const bootstrap = useBootstrap()
  const passwordEnabled = bootstrap.login_methods.password
  const idpFirst = bootstrap.login_methods.external_idp_first
  const magicLinkEnabled = bootstrap.login_methods.email_magic_link
  const smsEnabled = bootstrap.login_methods.sms_otp
  const { t } = useTranslation()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPwd, setShowPwd] = useState(false)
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

  // MFA challenge state. Populated when /auth/login returns mfa_required.
  // Clearing the challenge returns the UI to the password step.
  const [mfaChallenge, setMfaChallenge] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  // External-IdP MFA: when a federated login (Lark, ...) is gated by a "force
  // MFA" policy, the callback bounces back here with ?ext_mfa=<token>. Present ⇒
  // show the SAME TOTP step, but finish via the external verify endpoint instead
  // of the local password-login challenge.
  const [extMfaToken, setExtMfaToken] = useState(() => searchParams.get('ext_mfa') || '')
  // External-IdP identity link: the federated identity authenticated fine but
  // has no binding, and an existing account carries the same email — the shape
  // of a provider migration. The callback bounces back with ?ext_link=<token>
  // rather than creating a second account. Same TOTP step as above, because
  // the TOTP code is what proves the person holds that existing account; the
  // email match only decided which account to ask about.
  const [extLinkToken, setExtLinkToken] = useState(() => searchParams.get('ext_link') || '')
  const [linkHint, setLinkHint] = useState<{ username: string; email: string; provider: string } | null>(null)
  const showMfa = !!mfaChallenge || !!extMfaToken || !!extLinkToken

  // Masked hints for the link prompt, fetched rather than read from the URL.
  useEffect(() => {
    if (!extLinkToken) return
    externalIdpApi
      .linkPreview(extLinkToken)
      .then(setLinkHint)
      // An expired token leaves the hint empty; the TOTP submit below reports
      // it properly. Showing a scary banner for an expired link would say
      // nothing useful about what to do next.
      .catch(() => setLinkHint(null))
  }, [extLinkToken])

  // External IdPs (social login). Empty array = no buttons rendered.
  // Filtered to the current tenant when ?tenant= is set.
  const [idps, setIdps] = useState<PublicIDP[]>([])
  useEffect(() => {
    externalIdpApi.listPublic(tenantCode || undefined).then(setIdps).catch(() => {})
  }, [tenantCode])

  // Bounced here by an expired session rather than by signing out. Say so —
  // the page otherwise appears for no reason, with whatever was being typed
  // gone and nothing to explain it.
  useEffect(() => {
    if ((location.state as { reason?: string })?.reason === 'session-expired') {
      setError(t('login.sessionExpired'))
    }
  }, [location.state, t])

  // External-IdP failure landing here unauthenticated: normally this is an
  // ordinary federated-login failure, but it is also where an identity-BIND
  // round-trip lands if the caller's portal session did not survive the trip
  // (App.tsx's RedirectIfAuth forwards the still-authenticated case to the
  // security page instead — see its comment). reason is a stable backend slug
  // (see externalAuthReason.ts) — never render it raw; anything this map
  // doesn't recognize (including the bind-specific guard slugs, which read
  // oddly outside the security page) falls back to the existing generic
  // third-party-login-failed message.
  useEffect(() => {
    const p = new URLSearchParams(window.location.search)
    if (p.get('err') === 'external') {
      const reason = p.get('reason') || ''
      const key = externalAuthReasonKey(reason)
      setError(key ? t(key) : t('login.externalFailed'))
      return
    }
    // No error param, but the backend's "left for the IdP" marker is still set:
    // the browser went to the provider and came back here without a callback.
    // The callback clears the cookie on every exit, so a leftover means the trip
    // never completed — the provider's own page failed and the user pressed back
    // (Lark served a bare 502 from its accounts host; we never see that request,
    // so nothing else can tell them what happened). Clear it so the notice shows
    // once, not on every later visit.
    if (document.cookie.split('; ').some((c) => c.startsWith('mxid_ext_pending='))) {
      document.cookie = 'mxid_ext_pending=; Max-Age=0; path=/'
      setError(t('login.externalIncomplete'))
    }
  }, [t])

  const loadCaptcha = useCallback(async () => {
    setCaptchaFailed('')
    try {
      const data = await authApi.portalCaptcha()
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

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) return
    if (captchaRequired && !captchaCode) {
      setError(t('login.enterCaptcha'))
      return
    }

    setLoading(true)
    setError('')

    try {
      const resp = await authApi.portalLogin({
        username: username.trim(),
        password,
        captcha_id: captchaId,
        captcha_code: captchaCode,
        remember,
        tenant: tenantCode || undefined,
      })
      // Server short-circuits before setting cookies when MFA is on. Swap
      // the UI into "enter TOTP code" mode and stash the opaque challenge.
      if (resp?.mfa_required && resp.challenge) {
        setMfaChallenge(resp.challenge)
        setMfaCode('')
        setError('')
        return
      }
      const user = await authApi.portalMe()
      setUser(user)
      if (resumeSSOIfAny(searchParams)) return
      const from = safeReturnPath((location.state as { from?: string })?.from, '/apps')
      navigate(from, { replace: true })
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

  const handleVerifyMfa = async (e?: FormEvent) => {
    e?.preventDefault()
    if (mfaCode.length !== 6) return
    setLoading(true)
    setError('')
    try {
      // External-IdP challenge: finish the parked federated login. The verify
      // response sets the session cookies and returns where to send the browser
      // (may be an SSO resume URL captured when the login started).
      if (extLinkToken) {
        // Proving ownership of the matched account AND binding the new identity
        // to it, in one step: the response sets the session cookies.
        const res = await externalIdpApi.verifyLink({ token: extLinkToken, code: mfaCode })
        window.location.assign(res?.redirect || '/apps')
        return
      }
      if (extMfaToken) {
        const res = await externalIdpApi.verifyMFA({ token: extMfaToken, code: mfaCode })
        window.location.assign(res?.redirect || '/apps')
        return
      }
      await authApi.portalVerifyMFA({
        challenge: mfaChallenge,
        code: mfaCode,
        remember,
      })
      const user = await authApi.portalMe()
      setUser(user)
      if (resumeSSOIfAny(searchParams)) return
      const from = safeReturnPath((location.state as { from?: string })?.from, '/apps')
      navigate(from, { replace: true })
    } catch (err: unknown) {
      setError(loginErrorMessage(err, t))
      if (extMfaToken || extLinkToken) {
        // External verify keeps the pending token on a wrong code (retryable
        // within the TTL, rate-limited) — just clear the code to re-enter.
        setMfaCode('')
      } else {
        // Local verify consumes the challenge on any attempt — a wrong code
        // means restarting from the password step.
        setMfaChallenge('')
        setMfaCode('')
        setPassword('')
        loadCaptcha()
      }
    } finally {
      setLoading(false)
    }
  }

  // Auto-submit once 6 digits are entered — a TOTP code has no other length, so
  // there's nothing to review; save the user the extra click.
  useEffect(() => {
    if (showMfa && mfaCode.length === 6 && !loading) handleVerifyMfa()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mfaCode])

  const cancelMfa = () => {
    setMfaChallenge('')
    setMfaCode('')
    setError('')
    if (extMfaToken || extLinkToken) {
      // Drop the parked federated login and strip the token from the URL so a
      // refresh doesn't drop straight back into the MFA step. The parked entry
      // itself is left to expire: deleting it here would need an endpoint that
      // takes a token and destroys state, which is a worse thing to expose
      // than a ten-minute TTL.
      setExtMfaToken('')
      setExtLinkToken('')
      setLinkHint(null)
      searchParams.delete('ext_mfa')
      searchParams.delete('ext_link')
      setSearchParams(searchParams, { replace: true })
    } else {
      loadCaptcha()
    }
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
      <div className="flex w-full lg:w-1/2 items-center justify-center px-6" style={{ backgroundColor: '#0F1B3D' }}>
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
              {/* The link step reuses the TOTP input but is not a two-step
                  verification: titling it that way tells the person nothing
                  about the account change they are approving. */}
              {extLinkToken
                ? t('login.linkIdentity.title')
                : showMfa
                  ? t('login.mfa')
                  : (bootstrap.branding.login_page_title || t('login.welcomePortal'))}
            </h2>
            <p className="mt-2 text-sm text-white/55">
              {extLinkToken
                ? t('login.linkIdentity.subtitle')
                : showMfa
                  ? t('login.mfaHint')
                  : t('login.subtitlePortal')}
            </p>
          </div>

          {!showMfa && idpFirst && (
            <ExternalIdpButtons
              idps={idps}
              hrefFor={(idp) => externalIdpApi.startURL(idp.code, undefined, tenantCode || undefined)}
              dividerLabel={t('login.socialDivider')}
            />
          )}

          {showMfa ? (
            <form onSubmit={handleVerifyMfa} className="flex flex-col gap-4">
              {/* Why the code is being asked for. Without this the step reads
                  as an ordinary MFA prompt, and the person has no idea an
                  account link is about to happen — or which account. */}
              {extLinkToken && (
                <div className="rounded-lg border border-white/20 bg-surface/[0.08] px-3 py-2.5 text-sm text-white/80">
                  <p>{t('login.linkIdentity.intro')}</p>
                  {linkHint && (
                    // The one thing the person has to recognise, so it is the
                    // most readable line here rather than the faintest. It was
                    // the other way round first, and the masked address — the
                    // whole point of the prompt — read as a footnote.
                    <p className="mt-2 font-mono text-sm font-medium tracking-wide text-white">
                      {/* The username first: it is what the match was made on.
                          The email can sit on a different mail domain from the
                          one this person signs in with, so leading with it
                          would show them something they may not recognise. */}
                      {linkHint.username || linkHint.email}
                    </p>
                  )}
                  <p className="mt-2 text-xs text-white/55">{t('login.linkIdentity.proof')}</p>
                </div>
              )}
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
                  className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-3 py-2.5 text-center text-lg font-mono tracking-widest text-white placeholder:text-white/40 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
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
                className="text-center text-xs text-white/55 hover:text-white"
              >
{t('login.mfaBack')}
              </button>
            </form>
          ) : passwordEnabled ? (
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
{t('login.username')}
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={t('login.placeholderUsername')}
                autoComplete="username"
                autoFocus
                className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-3 py-2.5 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
{t('login.password')}
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t('login.placeholderPassword')}
                  autoComplete="current-password"
                  className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-3 py-2.5 pr-10 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                />
                <button
                  type="button"
                  onClick={() => setShowPwd(!showPwd)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-white/60 hover:text-white"
                >
                  {showPwd ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            {captchaRequired && (
            <div>
              <label className="mb-1.5 block text-sm font-medium text-white/90">
                {t('login.captcha')}
              </label>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={captchaCode}
                  onChange={(e) => setCaptchaCode(e.target.value)}
                  placeholder={t('login.captchaPlaceholder')}
                  maxLength={CAPTCHA_LENGTH}
                  autoComplete="off"
                  className="flex-1 rounded-lg border border-white/25 bg-surface/[0.08] px-3 py-2.5 text-sm text-white placeholder:text-white/50 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                />
                <div className="flex items-center gap-1">
                  {captchaImage ? (
                    <img
                      src={captchaImage}
                      alt={t('login.captcha')}
                      className="h-[38px] w-[100px] cursor-pointer rounded-lg border border-white/25 bg-surface"
                      onClick={loadCaptcha}
                      title={t('login.captchaClickRefresh')}
                    />
                  ) : (
                    <button
                      type="button"
                      onClick={loadCaptcha}
                      className="flex h-[38px] w-[100px] cursor-pointer items-center justify-center rounded-lg border border-white/25 bg-surface/[0.08] px-1 text-center text-[10px] leading-tight text-white/60"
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
                    <RefreshCw className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
            )}

            <div className="flex items-center justify-between">
              {/* Shared primitive, not a bare input: the sign-in page is where a
                  mismatched control is most visible. className only recolors the
                  label for the dark hero background. */}
              <Checkbox
                checked={remember}
                onChange={setRemember}
                label={t('login.rememberMe')}
                className="select-none text-white/80"
              />
              <Link to="/password/forgot" className="text-sm text-white/70 hover:text-white">
                {t('login.forgotPassword')}
              </Link>
            </div>
            {(magicLinkEnabled || smsEnabled) && (
              <div className="flex items-center justify-center gap-4 text-xs">
                {magicLinkEnabled && (
                  <Link to="/login/magic-link" className="text-white/55 hover:text-white">
                    {t('login.magicLink.entry')}
                  </Link>
                )}
                {smsEnabled && (
                  <Link to="/login/sms" className="text-white/55 hover:text-white">
                    {t('login.sms.entry')}
                  </Link>
                )}
              </div>
            )}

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
              disabled={loading || !username.trim() || !password}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? t('login.submitting') : t('login.submit')}
            </button>
          </form>
          ) : (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-3 text-sm text-amber-200">
{t('login.passwordDisabledHint')}
            </div>
          )}

          {!showMfa && !idpFirst && (
            <ExternalIdpButtons
              idps={idps}
              hrefFor={(idp) => externalIdpApi.startURL(idp.code, undefined, tenantCode || undefined)}
              dividerLabel={t('login.socialDivider')}
            />
          )}

          {bootstrap.branding.login_footer_html ? (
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
