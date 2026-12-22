// Toast — global success/error/info notifications.
//
// Why local to console (not @mxid/shared): toasts need framer-motion + a
// portal root from the app shell. Both console and portal can adopt this
// later; for now console is where save flows live and need feedback.
//
// Usage:
//   import { toast } from '@/components/ui/toast'
//   toast.success('保存成功')
//   toast.error('保存失败：网络错误')
//
// Mount <Toaster /> ONCE near the app root (already done in MainLayout).

import { CheckCircle2, XCircle, Info, AlertTriangle, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import i18next from 'i18next'
import {
  CODE_EE_FEATURE_REQUIRED,
  CODE_EXTERNAL_ID_TAKEN,
  CODE_IDENTITY_ALREADY_BOUND,
  CODE_EXTERNAL_USER_DELETED,
  CODE_IDENTITY_OWNER_DELETED,
  CODE_LINK_NEEDS_MFA_FACTOR,
} from '../api/client'
import { cn } from '../utils'

type ToastKind = 'success' | 'error' | 'info' | 'warning'

interface ToastItem {
  id: number
  kind: ToastKind
  message: string
  detail?: string
}

// Tiny pub-sub. No external state lib needed — Toaster subscribes,
// `toast.*` helpers publish.
let nextId = 1
type Listener = (items: ToastItem[]) => void
let items: ToastItem[] = []
const listeners = new Set<Listener>()

function emit() {
  for (const l of listeners) l(items)
}

function push(kind: ToastKind, message: string, detail?: string) {
  const id = nextId++
  const safe = message && String(message).trim() ? message : kind === 'success' ? 'OK' : kind.toUpperCase()
  items = [...items, { id, kind, message: safe, detail }]
  emit()
  // 5s for success/info, 7s for error/warning so users have time to
  // notice the toast in a busy admin UI.
  const ttl = kind === 'error' || kind === 'warning' ? 7000 : 5000
  window.setTimeout(() => dismiss(id), ttl)
}

function dismiss(id: number) {
  items = items.filter((t) => t.id !== id)
  emit()
}

export const toast = {
  success: (msg: string, detail?: string) => push('success', msg, detail),
  error: (msg: string, detail?: string) => push('error', msg, detail),
  info: (msg: string, detail?: string) => push('info', msg, detail),
  warning: (msg: string, detail?: string) => push('warning', msg, detail),
}

// Backend codes with a dedicated localized message (the API text is only a
// fallback). Keep in sync with api/client.ts CODE_* constants.
const LOCALIZED_CODES: Record<number, string> = {
  40003: 'errors.totpCodeReused', // TOTP code already consumed this window — wait for the next
  40010: 'errors.appNoLoginURL', // form-fill app has no login URL yet — configure via the extension
  40005: 'errors.passwordReused', // new-password matches a recent one (user.codePasswordReused)
  40007: 'errors.totpRequired', // change-password step-up: TOTP enrolled but code missing
  40012: 'errors.selfApproval', // JIT approve: separation of duties — can't approve own request
  40013: 'errors.approverNotEligible', // JIT approve: not in the eligibility's approver_subject
  [CODE_EE_FEATURE_REQUIRED]: 'errors.eeFeatureRequired',
  40334: 'errors.stepUpFailed', // step-up answered wrongly (TOTP, backup code, or password)
  40906: 'errors.codeExists', // an operator-chosen `code` is already taken
  // Password policy — one code per rule. The server used to assemble the
  // sentence itself and it came out half English half Chinese ("password does
  // not meet complexity policy: 密码至少需要 8 位"), wrong for either reader.
  40025: 'errors.pwdTooShort', // {{detail}} = the minimum the policy demands
  40026: 'errors.pwdNeedUpper',
  40027: 'errors.pwdNeedLower',
  40028: 'errors.pwdNeedDigit',
  40029: 'errors.pwdNeedSpecial',
  // Identity-rebind conflicts (console's admin restore, the portal bind button's
  // own JSON errors). NumExternalIDTaken needs its own sentence — the account is
  // held by someone else, not just "already bound" — so an admin restoring a
  // stale binding doesn't read it as their own mistake.
  [CODE_EXTERNAL_ID_TAKEN]: 'errors.externalIDTaken',
  [CODE_IDENTITY_ALREADY_BOUND]: 'errors.identityAlreadyBound',
  [CODE_EXTERNAL_USER_DELETED]: 'errors.externalUserDeleted',
  // Admin-facing sibling of externalUserDeleted: the restore was refused
  // because the binding's OWNER is deleted, and the console can fix that.
  [CODE_IDENTITY_OWNER_DELETED]: 'errors.identityOwnerDeleted',
  // The person is mid-login and cannot act on this alone: enrolling a factor
  // needs a session, and a session is what they were trying to get. The
  // sentence points at an administrator instead of inviting a retry.
  [CODE_LINK_NEEDS_MFA_FACTOR]: 'errors.linkNeedsMFAFactor',
  // OIDC app settings: resource servers, token exchange, client metadata
  // documents. One code per refusal; {{detail}} carries a range or limit the
  // sentence cannot know, or the metadata verifier's own reason.
  40041: 'errors.appResourceAllowlist',
  40042: 'errors.appResourceLifetime',
  40043: 'errors.appJWTAccessToken',
  40044: 'errors.appReservedClaim',
  40045: 'errors.appResourceNeedsJWT',
  40046: 'errors.appExchangeSubjects',
  40047: 'errors.appTokenExchangeFlag',
  40048: 'errors.appTokenExchangeNeeds',
  40049: 'errors.appExchangeScopeMap',
  40050: 'errors.appCIMDNeedsNative',
  40051: 'errors.appCIMDDisabled',
  40052: 'errors.appClientIDTaken',
  40053: 'errors.appCIMDRejected',
  // SAML app settings.
  40054: 'errors.appSAMLRelayState',
  40055: 'errors.appSAMLSessionTTL',
  40056: 'errors.appSAMLStaticAttributes',
  40057: 'errors.appSAMLMetadataFetch',
  40058: 'errors.appSAMLEncryptNeedsCert',
  // Saving a license token that does not verify. The stored license is kept.
  40059: 'errors.licenseInvalid',
  40060: 'errors.licenseExpired',
  40061: 'errors.licenseMismatch',
}

// extractMessage pulls a human-readable error message from an axios / ApiError
// failure. Known codes are localized; otherwise the backend message is used.
export function extractMessage(err: unknown, fallback?: string): string {
  const fb = fallback ?? i18next.t('common.operationFailed')
  const e = err as {
    code?: number | string
    traceId?: string
    detail?: string
    response?: { data?: { code?: number; message?: string; traceId?: string; detail?: string } }
    message?: string
  }
  // ApiError carries a numeric `.code`; a raw axios error's `.code` is a string
  // (e.g. "ERR_BAD_REQUEST") and the backend code lives in response.data.code.
  const code = (typeof e?.code === 'number' ? e.code : undefined) ?? e?.response?.data?.code
  if (code && LOCALIZED_CODES[code]) {
    // `detail` is the one piece a localized sentence sometimes cannot supply
    // itself — a policy minimum, a limit — so it is offered for interpolation.
    // Keys that take no parameter simply ignore it.
    const detail = e?.detail ?? e?.response?.data?.detail
    return i18next.t(LOCALIZED_CODES[code], { detail })
  }
  // A 500 says nothing useful on purpose — the cause is only in the server log.
  // What the user CAN do is quote the request id, so say that instead of
  // repeating axios' "Request failed with status code 500", which told them
  // neither what went wrong nor what to do about it.
  const traceId = e?.traceId ?? e?.response?.data?.traceId
  if (code === 50001 || (typeof code === 'number' && code <= -500)) {
    return traceId
      ? i18next.t('errors.serverErrorWithTrace', { traceId })
      : i18next.t('errors.serverError')
  }
  return e?.response?.data?.message ?? e?.message ?? fb
}

/* ──────────────── Toaster (mounts at app root) ──────────────── */

// Semantic tokens (not raw bg-emerald-50 etc): the Toaster mounts outside
// <main> so the dark-mode literal-remap shim doesn't reach it — literals would
// render as light cards in dark mode. Token utilities are theme-aware.
const KIND_STYLE: Record<ToastKind, { icon: typeof CheckCircle2; box: string; iconCls: string }> = {
  success: { icon: CheckCircle2, box: 'border-success/30 bg-success/10', iconCls: 'text-success' },
  error:   { icon: XCircle,      box: 'border-danger/30 bg-danger/10',   iconCls: 'text-danger'  },
  info:    { icon: Info,         box: 'border-primary/30 bg-primary/10', iconCls: 'text-primary' },
  warning: { icon: AlertTriangle,box: 'border-warning/30 bg-warning/10', iconCls: 'text-warning' },
}

export function Toaster() {
  const [list, setList] = useState<ToastItem[]>(items)
  useEffect(() => {
    listeners.add(setList)
    return () => {
      listeners.delete(setList)
    }
  }, [])

  return (
    // aria-live so screen readers announce toasts. Errors are assertive
    // (interrupt), the rest polite — set per-toast via role below.
    <div
      aria-live="polite"
      aria-atomic="false"
      className="pointer-events-none fixed left-1/2 top-6 z-[9999] flex w-[420px] max-w-[90vw] -translate-x-1/2 flex-col gap-2"
    >
      {list.map((t) => {
        const { icon: Icon, box, iconCls } = KIND_STYLE[t.kind]
        return (
          <div
            key={t.id}
            role={t.kind === 'error' ? 'alert' : 'status'}
            className={cn('pointer-events-auto flex items-start gap-3 rounded-lg border-2 px-5 py-4 shadow-xl', box)}
          >
            <Icon className={cn('mt-0.5 h-6 w-6 shrink-0', iconCls)} />
            <div className="min-w-0 flex-1">
              <p className="text-[15px] font-semibold text-ink">{t.message}</p>
              {t.detail && <p className="mt-1 text-sm text-muted">{t.detail}</p>}
            </div>
            <button
              type="button"
              aria-label={i18next.t('common.dismiss')}
              onClick={() => dismiss(t.id)}
              className="shrink-0 rounded p-0.5 text-faint hover:bg-surface-muted hover:text-muted"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
