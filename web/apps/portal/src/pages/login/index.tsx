import { useState, useEffect, useCallback, useMemo, type FormEvent } from 'react'
import { useNavigate, useLocation, useSearchParams, Link } from 'react-router-dom'
import { motion } from 'framer-motion'
import { authApi, externalIdpApi, passkeyApi, getPasskeyAssertion, isWebAuthnError, webAuthnErrorKey, webAuthnSupported, loginFactorChoice, linkPasskeyErrorKey, parseMfaHandoff, ExternalIdpButtons, useAuthStore, useBootstrap, useTranslation, safeReturnPath, apiErrorCode, apiRetryAfter, CAPTCHA_LENGTH, CODE_CAPTCHA_REQUIRED, CODE_CAPTCHA_INVALID, CODE_UNAUTHENTICATED, CODE_INVALID_MFA_CODE, CODE_ACCOUNT_LOCKED, CODE_ACCOUNT_DISABLED, CODE_ACCESS_DENIED, CODE_TOO_MANY_ATTEMPTS, CODE_PASSKEY_UNAVAILABLE } from '@mxid/shared'
import { Checkbox } from '@mxid/shared/ui'
import { extractMessage } from '@mxid/shared/ui/toast'
import type { ExternalLinkPreview, LoginFactorStep, PublicIDP } from '@mxid/shared'
import { Eye, EyeOff, Fingerprint, Loader2, RefreshCw } from 'lucide-react'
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

// passkeyLoginErrorMessage words a failed passkey answer to the MFA step. A
// refused assertion comes back as the same 40102 a wrong code gets, which
// loginErrorMessage would call an "incorrect verification code"; and the
// expired-challenge refusal shares 40004 with a mistyped captcha.
//
// What to do next differs by step: a local login has spent its challenge and
// starts over, a parked federated step can be answered again.
function passkeyLoginErrorMessage(err: unknown, step: LoginFactorStep, t: (k: string) => string): string {
  if (isWebAuthnError(err)) {
    return t((step === 'ext_link' && linkPasskeyErrorKey(err.kind)) || webAuthnErrorKey(err.kind))
  }
  switch (apiErrorCode(err)) {
    case CODE_INVALID_MFA_CODE:
      if (step === 'ext_link') return t('passkey.link.refused')
      return t(step === 'ext_mfa' ? 'passkey.login.failedRetry' : 'passkey.login.failed')
    case CODE_CAPTCHA_INVALID:
      return t('passkey.login.expired')
    case CODE_PASSKEY_UNAVAILABLE:
      return t('passkey.unavailable')
    default:
      return loginErrorMessage(err, t)
  }
}

// A backup code is 8 characters, shown as XXXX-XXXX; the server strips the
// hyphen and spaces itself.
const backupCodeReady = (code: string) => code.replace(/[-\s]/g, '').length === 8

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

  // MFA challenge state. Populated when /auth/login returns mfa_required, or
  // from the URL fragment by a magic-link / SMS login that owes its second
  // factor. Clearing the challenge returns the UI to the password step.
  const [handoff] = useState(() => parseMfaHandoff(location.hash))
  const [mfaChallenge, setMfaChallenge] = useState(handoff?.challenge ?? '')
  const [mfaCode, setMfaCode] = useState('')
  // What the MFA step can be answered with (mfa_methods, from the login answer
  // or, for a parked federated login, from its options endpoint). null
  // = the server did not say, which is the TOTP step this page always had.
  // [] = a passkey-only account where passkeys are unavailable: a backup code
  // is the only way through.
  const [mfaMethods, setMfaMethods] = useState<string[] | null>(handoff?.methods ?? null)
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
  const [linkHint, setLinkHint] = useState<ExternalLinkPreview | null>(null)
  const showMfa = !!mfaChallenge || !!extMfaToken || !!extLinkToken

  // The challenge is single-use: out of the address bar, so a reload or a
  // copied link does not reopen a step that can no longer be answered.
  useEffect(() => {
    if (!handoff || !location.hash) return
    navigate({ pathname: location.pathname, search: location.search }, { replace: true, state: location.state })
  }, [handoff, location, navigate])

  // What the parked federated MFA step takes. Until it answers, or if it
  // fails, this is the TOTP step it always was; an expired token is reported
  // by the submit.
  useEffect(() => {
    if (!extMfaToken) return
    let alive = true
    externalIdpApi
      .mfaOptions(extMfaToken)
      .then((o) => alive && setMfaMethods(o.mfa_methods ?? null))
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [extMfaToken])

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
        setMfaMethods(resp.mfa_methods ?? null)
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

  // Same precedence as handleVerifyMfa: link, then parked MFA, then local.
  const factorStep: LoginFactorStep = extLinkToken ? 'ext_link' : extMfaToken ? 'ext_mfa' : 'local'
  const { passkeyOffered, passkeyUsable, backupOnly } = loginFactorChoice(
    factorStep,
    mfaMethods,
    !!linkHint?.passkey,
    webAuthnSupported(),
  )
  const mfaCodeReady = backupOnly ? backupCodeReady(mfaCode) : mfaCode.length === 6

  // Back to the password step: the challenge is single-use and gone.
  const restartLogin = (message: string) => {
    setError(message)
    setMfaChallenge('')
    setMfaMethods(null)
    setMfaCode('')
    setPassword('')
    loadCaptcha()
  }

  // Passkey answer to a parked federated step. The token outlives a cancelled
  // prompt and a refused passkey, as it does a wrong code, so every failure
  // stays on this step.
  const handleExternalPasskey = async () => {
    setLoading(true)
    setError('')
    try {
      const link = factorStep === 'ext_link'
      const token = link ? extLinkToken : extMfaToken
      const begin = await (link ? externalIdpApi.linkPasskeyBegin(token) : externalIdpApi.mfaPasskeyBegin(token))
      const credential = await getPasskeyAssertion(begin.options)
      const proof = { token, ceremony: begin.ceremony, credential }
      const res = await (link ? externalIdpApi.linkPasskeyFinish(proof) : externalIdpApi.mfaPasskeyFinish(proof))
      window.location.assign(res?.redirect || '/apps')
    } catch (err) {
      setError(passkeyLoginErrorMessage(err, factorStep, t))
    } finally {
      setLoading(false)
    }
  }

  const handlePasskeyMfa = async () => {
    if (loading || !passkeyUsable) return
    if (factorStep !== 'local') return handleExternalPasskey()
    setLoading(true)
    setError('')
    try {
      let begin
      try {
        // Begin reads the challenge without consuming it.
        begin = await passkeyApi.portal.mfaBegin(mfaChallenge)
      } catch (err) {
        // An expired challenge cannot be answered any more; anything else
        // (rate limit, unavailable) leaves the code input as the way on.
        if (apiErrorCode(err) === CODE_CAPTCHA_INVALID) restartLogin(passkeyLoginErrorMessage(err, 'local', t))
        else setError(passkeyLoginErrorMessage(err, 'local', t))
        return
      }
      let credential
      try {
        credential = await getPasskeyAssertion(begin.options)
      } catch (err) {
        // Cancelled or failed in the browser: finish was never called and the
        // challenge is untouched, so stay on this step.
        setError(passkeyLoginErrorMessage(err, 'local', t))
        return
      }
      try {
        await passkeyApi.portal.mfaFinish({ challenge: mfaChallenge, ceremony: begin.ceremony, credential, remember })
      } catch (err) {
        // Finish consumes the challenge before it verifies anything, as the
        // code path does: any failure means restarting from the password.
        restartLogin(passkeyLoginErrorMessage(err, 'local', t))
        return
      }
      const user = await authApi.portalMe()
      setUser(user)
      if (resumeSSOIfAny(searchParams)) return
      const from = safeReturnPath((location.state as { from?: string })?.from, '/apps')
      navigate(from, { replace: true })
    } catch (err: unknown) {
      setError(loginErrorMessage(err, t))
    } finally {
      setLoading(false)
    }
  }

  const handleVerifyMfa = async (e?: FormEvent) => {
    e?.preventDefault()
    if (!mfaCodeReady) return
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
        setMfaMethods(null)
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
    if (showMfa && !backupOnly && mfaCode.length === 6 && !loading) handleVerifyMfa()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mfaCode])

  const cancelMfa = () => {
    setMfaChallenge('')
    setMfaMethods(null)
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

  // The MFA step's subtitle. The TOTP sentence stays for every account that
  // has TOTP; the others are told what they can actually answer with.
  const mfaStepHint = () => {
    if (!backupOnly) return t('login.mfaHint')
    if (passkeyUsable) return t('passkey.login.hint')
    if (passkeyOffered) return t('passkey.login.unsupportedHint')
    return t('passkey.login.backupOnlyHint')
  }

  const passkeyButton = (primary: boolean) => (
    <button
      type="button"
      onClick={handlePasskeyMfa}
      disabled={loading}
      className={
        primary
          ? 'flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50'
          : 'flex w-full items-center justify-center gap-2 rounded-lg border border-white/25 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-surface/10 disabled:cursor-not-allowed disabled:opacity-50'
      }
    >
      <Fingerprint className="h-4 w-4" />
      {t('passkey.login.use')}
    </button>
  )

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
                  ? mfaStepHint()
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
              {/* Passkey-only account: the passkey leads, the code input
                  below is the backup-code fallback. */}
              {backupOnly && passkeyUsable && (
                <>
                  {passkeyButton(true)}
                  <p className="text-center text-xs text-white/55">{t('passkey.login.orCode')}</p>
                </>
              )}
              {backupOnly ? (
                <div>
                  <label className="mb-1.5 block text-sm font-medium text-white/90">
                    {t('passkey.login.backupLabel')}
                  </label>
                  <input
                    autoFocus={!passkeyUsable}
                    autoComplete="one-time-code"
                    maxLength={9}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g, ''))}
                    placeholder={t('passkey.login.backupPlaceholder')}
                    className="w-full rounded-lg border border-white/25 bg-surface/[0.08] px-3 py-2.5 text-center text-lg font-mono tracking-widest text-white placeholder:text-white/40 outline-none transition-colors focus:border-white/60 focus:bg-surface/[0.12]"
                  />
                </div>
              ) : (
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
                disabled={loading || !mfaCodeReady}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                {loading ? t('login.mfaSubmitting') : t('login.mfaSubmit')}
              </button>
              {/* TOTP and a passkey: the code input stays first, as it was. */}
              {!backupOnly && passkeyUsable && passkeyButton(false)}
              {extLinkToken && passkeyUsable && (
                <p className="text-xs text-white/55">{t('passkey.link.hint')}</p>
              )}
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
            <div className="flex flex-col gap-4">
              {/* A failed magic-link / SMS second step lands here too. */}
              {error && (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
                  {error}
                </div>
              )}
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-3 text-sm text-amber-200">
{t('login.passwordDisabledHint')}
              </div>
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
