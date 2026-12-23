import { useCallback, useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { motion } from 'framer-motion'
import {
  ArrowLeft,
  Fingerprint,
  KeyRound,
  Loader2,
  Lock,
  LockOpen,
  LogOut,
  Mail,
  Phone,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Unlink,
  User as UserIcon,
  UserX,
} from 'lucide-react'
import {
  userApi,
  passkeyApi,
  groupApi,
  orgApi,
  formatDate,
  statusColor,
  statusLabel,
  cn,
  useTranslation,
  useTabParam,
  UserStatus,
} from '@mxid/shared'
import type {
  User,
  UserDetail,
  UserMFA,
  PasskeyView,
  UserIdentity,
  UserLoginRecord,
  UserSession,
  EffectiveRole,
  Group,
  UserOrgInfo,
  PaginatedData,
} from '@mxid/shared'
import PageHeader from '../../components/layout/PageHeader'
import { Field, pageMotion, Button, Checkbox, ConfirmDialog, Input, Select, AvatarUpload, avatarTexts } from '../../components/ui'
import { toast, extractMessage } from '../../components/ui/toast'

type Tab = 'basic' | 'detail' | 'orgs' | 'groups' | 'roles' | 'identities' | 'mfa' | 'sessions' | 'history'

const TAB_VALUES = ['basic', 'detail', 'orgs', 'groups', 'roles', 'identities', 'mfa', 'sessions', 'history'] as const

const TAB_KEYS: { key: Tab; i18nKey: string }[] = [
  { key: 'basic', i18nKey: 'users.detail.tabs.basic' },
  { key: 'detail', i18nKey: 'users.detail.tabs.detail' },
  { key: 'orgs', i18nKey: 'users.detail.tabs.orgs' },
  { key: 'groups', i18nKey: 'users.detail.tabs.groups' },
  { key: 'roles', i18nKey: 'users.detail.tabs.roles' },
  { key: 'identities', i18nKey: 'users.detail.tabs.identities' },
  { key: 'mfa', i18nKey: 'users.detail.tabs.mfa' },
  { key: 'sessions', i18nKey: 'users.detail.tabs.sessions' },
  { key: 'history', i18nKey: 'users.detail.tabs.history' },
]

const STATUS_VALUES = [
  { value: UserStatus.Active, i18nKey: 'users.detail.status.active' },
  { value: UserStatus.Locked, i18nKey: 'users.detail.status.locked' },
  { value: UserStatus.Disabled, i18nKey: 'users.detail.status.disabled' },
  { value: UserStatus.Pending, i18nKey: 'users.detail.status.pending' },
]

const GENDER_VALUES = [
  { value: 0, i18nKey: 'users.detail.gender.unset' },
  { value: 1, i18nKey: 'users.detail.gender.male' },
  { value: 2, i18nKey: 'users.detail.gender.female' },
]

export default function UserDetailPage() {
  // Keep id as string — snowflake int64 IDs exceed JS Number safe range;
  // Number(id) would round the trailing few digits and make every API
  // call 404 against the real DB row.
  const { t } = useTranslation()
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const userID = id ?? ''

  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useTabParam<Tab>('tab', 'basic', TAB_VALUES)

  const loadUser = useCallback(async () => {
    if (!userID) return
    setLoading(true)
    try {
      const u = await userApi.getById(userID)
      setUser(u)
    } catch {
      // ignore
    } finally {
      setLoading(false)
    }
  }, [userID])

  useEffect(() => {
    if (userID) loadUser()
  }, [userID, loadUser])

  if (!userID || !/^\d+$/.test(userID)) {
    return <div className="p-8 text-sm text-muted">{t('users.detail.invalidUserId')}</div>
  }

  return (
    <motion.div {...pageMotion}>
      <PageHeader
        title={t('users.detail.title')}
        description={user ? `${user.display_name || user.username}` : t('users.detail.loading')}
        actions={
          <button
            onClick={() => navigate('/users')}
            className="inline-flex items-center gap-2 rounded-lg border border-border px-3 py-1.5 text-sm text-muted hover:bg-surface-muted"
          >
            <ArrowLeft className="h-4 w-4" />
            {t('users.detail.backToList')}
          </button>
        }
      />

      {/* User header card */}
      <div className="mb-4 rounded-xl border border-border bg-surface p-6 shadow-sm">
        {loading || !user ? (
          <div className="flex h-24 items-center justify-center text-sm text-faint">
            <Loader2 className="mr-2 h-4 w-4 animate-spin" />
            {t('users.detail.loading')}
          </div>
        ) : (
          <div className="flex items-start gap-4">
            {user.avatar ? (
              <img src={user.avatar} alt={user.username} className="h-16 w-16 rounded-full object-cover" />
            ) : (
              <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded-full bg-primary/10 text-2xl font-semibold text-primary">
                {(user.display_name || user.username).charAt(0).toUpperCase()}
              </div>
            )}
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="text-lg font-semibold text-ink">
                  {user.display_name || user.username}
                </h2>
                <span className={cn('rounded-full px-2 py-0.5 text-xs font-medium', statusColor(user.status))}>
                  {statusLabel(user.status)}
                </span>
                {user.must_change_pwd && (
                  <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-700">
                    {t('users.detail.mustResetPassword')}
                  </span>
                )}
                {user.has_password === false && (
                  <span className="rounded-full bg-sky-100 px-2 py-0.5 text-xs font-medium text-sky-700">
                    {t('users.detail.noLocalPassword')}
                  </span>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-4 text-sm text-muted">
                <span className="inline-flex items-center gap-1">
                  <UserIcon className="h-3.5 w-3.5" />
                  {user.username}
                </span>
                {user.email && (
                  <span className="inline-flex items-center gap-1">
                    <Mail className="h-3.5 w-3.5" />
                    {user.email}
                  </span>
                )}
                {user.phone && (
                  <span className="inline-flex items-center gap-1">
                    <Phone className="h-3.5 w-3.5" />
                    {user.phone}
                  </span>
                )}
              </div>
              <p className="mt-2 text-xs text-faint">
                {t('users.detail.createdAt', { date: formatDate(user.created_at) })}
                {user.last_login_at && t('users.detail.lastLoginAt', { date: formatDate(user.last_login_at) })}
                {user.last_login_ip && t('users.detail.lastLoginIp', { ip: user.last_login_ip })}
              </p>
            </div>
            <div className="flex flex-col items-end gap-2">
              <ResetPasswordButton userID={userID} hasPassword={user.has_password} onDone={loadUser} />
              {user.status === UserStatus.Locked ? (
                <UnlockButton userID={userID} onDone={loadUser} />
              ) : (
                <LockButton userID={userID} onDone={loadUser} />
              )}
              {user.status !== UserStatus.Disabled && (
                <OffboardButton userID={userID} username={user.username} onDone={loadUser} />
              )}
            </div>
          </div>
        )}
      </div>

      {/* Tabs */}
      <div className="rounded-xl border border-border bg-surface shadow-sm">
        <nav className="flex border-b border-border">
          {TAB_KEYS.map((item) => (
            <button
              key={item.key}
              onClick={() => setTab(item.key)}
              className={cn(
                'border-b-2 px-4 py-3 text-sm font-medium transition-colors',
                tab === item.key
                  ? 'border-primary text-primary'
                  : 'border-transparent text-muted hover:text-ink',
              )}
            >
              {t(item.i18nKey)}
            </button>
          ))}
        </nav>

        <div className="p-6">
          {tab === 'basic' && user && <BasicTab user={user} onSaved={loadUser} />}
          {tab === 'detail' && user && <DetailTab userID={userID} />}
          {tab === 'orgs' && user && <OrgsTab userID={userID} />}
          {tab === 'groups' && user && <GroupsTab userID={userID} />}
          {tab === 'roles' && user && <RolesTab userID={userID} />}
          {tab === 'identities' && user && <IdentitiesTab userID={userID} />}
          {tab === 'mfa' && user && <MFATab userID={userID} />}
          {tab === 'sessions' && user && <SessionsTab userID={userID} />}
          {tab === 'history' && user && <HistoryTab userID={userID} />}
        </div>
      </div>
    </motion.div>
  )
}

/* ─────────────────────────── Reset password ─────────────────────────── */

function ResetPasswordButton({
  userID,
  hasPassword,
  onDone,
}: {
  userID: string
  hasPassword?: boolean
  onDone: () => void
}) {
  const { t } = useTranslation()
  // For external-IdP accounts with no local password, this dialog sets the
  // first one (enabling username+password login alongside the IdP) rather than
  // resetting an existing credential — relabel accordingly.
  const isSet = hasPassword === false
  const [open, setOpen] = useState(false)
  const [pwd, setPwd] = useState('')
  const [mustChange, setMustChange] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const [pwdError, setPwdError] = useState('')

  const submit = async () => {
    // No `required` and no `minLength` on the input, so a short password was
    // rejected here without a word — the admin saw the dialog sit there and had
    // no way to know six characters was the bar.
    if (pwd.length < 6) {
      setPwdError(t(pwd ? 'common.validation.tooShort' : 'common.validation.required', { n: 6 }))
      return
    }
    setPwdError('')
    setSubmitting(true)
    try {
      await userApi.resetPassword(userID, pwd, mustChange)
      setOpen(false)
      setPwd('')
      onDone()
      toast.success(t('users.detail.resetPwd.success'))
    } catch (e) {
      toast.error(t('users.detail.resetPwd.failed'), extractMessage(e))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <button
        onClick={() => { setPwdError(''); setOpen(true) }}
        className="inline-flex items-center gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-sm font-medium text-amber-700 hover:bg-amber-100"
      >
        <KeyRound className="h-4 w-4" />
        {isSet ? t('users.detail.resetPwd.setButton') : t('users.detail.resetPwd.button')}
      </button>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40">
          <div className="w-full max-w-md rounded-xl bg-surface p-6 shadow-xl">
            <h3 className="mb-4 text-lg font-semibold">
              {isSet ? t('users.detail.resetPwd.setTitle') : t('users.detail.resetPwd.title')}
            </h3>
            <div className="space-y-3">
              <Field label={t('users.detail.resetPwd.newPassword')} required error={pwdError}>
                <Input
                  type="password"
                  value={pwd}
                  onChange={(e) => {
                    setPwd(e.target.value)
                    setPwdError('')
                  }}
                  placeholder={t('users.detail.resetPwd.placeholder')}
                />
              </Field>
              <Checkbox
                checked={mustChange}
                onChange={setMustChange}
                label={t('users.detail.resetPwd.forceChange')}
              />
              <div className="flex justify-end gap-3 pt-2">
                <Button variant="secondary" onClick={() => { setOpen(false); setPwdError('') }}>
                  {t('users.detail.common.cancel')}
                </Button>
                <Button onClick={submit} loading={submitting} disabled={submitting || pwd.length < 6}>
                  {t('users.detail.resetPwd.submit')}
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

/* ─────────────────────────── Basic tab ──────────────────────────────── */

function BasicTab({ user, onSaved }: { user: User; onSaved: () => void }) {
  const { t } = useTranslation()
  const [form, setForm] = useState({
    display_name: user.display_name || '',
    email: user.email || '',
    phone: user.phone || '',
    avatar: user.avatar || '',
    status: user.status,
  })
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setForm({
      display_name: user.display_name || '',
      email: user.email || '',
      phone: user.phone || '',
      avatar: user.avatar || '',
      status: user.status,
    })
  }, [user])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      await userApi.update(user.id, {
        display_name: form.display_name || undefined,
        email: form.email || undefined,
        phone: form.phone || undefined,
        avatar: form.avatar || undefined,
        status: form.status,
      })
      onSaved()
      toast.success(t("common.success"))
    } catch (e) {
      toast.error(t("common.failed"), extractMessage(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={save} className="max-w-2xl space-y-4">
      <Field label={t('users.detail.basicForm.displayName')} hint={t('users.detail.basicForm.displayNameHint')}>
        <Input value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
      </Field>
      <Field label={t('users.detail.basicForm.email')} hint={t('users.detail.basicForm.emailHint')}>
        <Input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
      </Field>
      <Field label={t('users.detail.basicForm.phone')} hint={t('users.detail.basicForm.phoneHint')}>
        <Input value={form.phone} onChange={(e) => setForm({ ...form, phone: e.target.value })} />
      </Field>
      <Field label={t('users.detail.basicForm.avatar')} hint={t('users.detail.basicForm.avatarHint')}>
        <div className="flex items-center gap-4">
          <AvatarUpload
            value={form.avatar}
            onChange={(dataURL) => setForm((f) => ({ ...f, avatar: dataURL }))}
            size={64}
            texts={avatarTexts(t)}
            fallback={<span className="text-xl font-medium uppercase">{(form.display_name || user.username).charAt(0)}</span>}
          />
          {form.avatar && (
            <button type="button" onClick={() => setForm({ ...form, avatar: '' })} className="text-xs text-faint hover:text-danger">
              {t('common.remove')}
            </button>
          )}
        </div>
      </Field>
      <Field label={t('users.detail.basicForm.status')} hint={<><strong>{t('users.detail.status.active')}</strong>{t('users.detail.basicForm.statusHintActiveDesc')}<strong>{t('users.detail.status.locked')}</strong>{t('users.detail.basicForm.statusHintLockedDesc')}<strong>{t('users.detail.status.disabled')}</strong>{t('users.detail.basicForm.statusHintDisabledDesc')}<strong>{t('users.detail.status.pending')}</strong>{t('users.detail.basicForm.statusHintPendingDesc')}</>}>
        <Select value={form.status} onChange={(e) => setForm({ ...form, status: Number(e.target.value) })}>
          {STATUS_VALUES.map((s) => (
            <option key={s.value} value={s.value}>{t(s.i18nKey)}</option>
          ))}
        </Select>
      </Field>
      <div className="pt-2">
        <Button type="submit" loading={saving}>
          {t('users.detail.common.save')}
        </Button>
      </div>
    </form>
  )
}

/* ─────────────────────────── Detail tab ─────────────────────────────── */

function DetailTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [detail, setDetail] = useState<UserDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [form, setForm] = useState({
    gender: 0,
    birthday: '',
    address: '',
    employee_no: '',
    job_title: '',
    department: '',
  })

  useEffect(() => {
    let alive = true
    setLoading(true)
    userApi
      .getDetail(userID)
      .then((d) => {
        if (!alive) return
        setDetail(d)
        setForm({
          gender: d?.gender ?? 0,
          birthday: d?.birthday ?? '',
          address: d?.address ?? '',
          employee_no: d?.employee_no ?? '',
          job_title: d?.job_title ?? '',
          department: d?.department ?? '',
        })
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [userID])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const updated = await userApi.updateDetail(userID, {
        gender: form.gender,
        birthday: form.birthday,
        address: form.address,
        employee_no: form.employee_no,
        job_title: form.job_title,
        department: form.department,
      })
      setDetail(updated)
      toast.success(t("common.success"))
    } catch (e) {
      toast.error(t("common.failed"), extractMessage(e))
    } finally {
      setSaving(false)
    }
  }

  if (loading) {
    return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  }

  return (
    <form onSubmit={save} className="max-w-2xl space-y-4">
      <Field label={t('users.detail.profile.gender')} hint={t('users.detail.profile.genderHint')}>
        <Select value={form.gender} onChange={(e) => setForm({ ...form, gender: Number(e.target.value) })}>
          {GENDER_VALUES.map((g) => (
            <option key={g.value} value={g.value}>{t(g.i18nKey)}</option>
          ))}
        </Select>
      </Field>
      <Field label={t('users.detail.profile.birthday')} hint={t('users.detail.profile.birthdayHint')}>
        {/* Single date, not a range — RangePicker does not apply here. */}
        <Input type="date" value={form.birthday} onChange={(e) => setForm({ ...form, birthday: e.target.value })} />
      </Field>
      <Field label={t('users.detail.profile.department')} hint={t('users.detail.profile.departmentHint')}>
        <Input value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} placeholder={t('users.detail.profile.departmentPlaceholder')} />
      </Field>
      <Field label={t('users.detail.profile.jobTitle')} hint={t('users.detail.profile.jobTitleHint')}>
        <Input value={form.job_title} onChange={(e) => setForm({ ...form, job_title: e.target.value })} placeholder={t('users.detail.profile.jobTitlePlaceholder')} />
      </Field>
      <Field label={t('users.detail.profile.employeeNo')} hint={t('users.detail.profile.employeeNoHint')}>
        <Input value={form.employee_no} onChange={(e) => setForm({ ...form, employee_no: e.target.value })} />
      </Field>
      <Field label={t('users.detail.profile.address')} hint={t('users.detail.profile.addressHint')}>
        <textarea value={form.address} onChange={(e) => setForm({ ...form, address: e.target.value })} rows={2} className="w-full rounded-lg border border-border px-3 py-2 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20" />
      </Field>
      <div className="pt-2">
        <Button type="submit" loading={saving}>
          {t('users.detail.common.save')}
        </Button>
      </div>
      {detail && (
        <p className="text-xs text-faint">{t('users.detail.profile.lastUpdated', { date: formatDate(detail.birthday ? new Date().toISOString() : new Date().toISOString()) })}</p>
      )}
    </form>
  )
}

/* ─────────────────────────── Orgs tab ───────────────────────────────── */

function OrgsTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [orgs, setOrgs] = useState<UserOrgInfo[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let alive = true
    orgApi
      .listByUser(userID)
      .then((items) => alive && setOrgs(items ?? []))
      .catch(() => {})
      .finally(() => alive && setLoading(false))
    return () => {
      alive = false
    }
  }, [userID])

  if (loading) {
    return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  }
  if (orgs.length === 0) {
    return <div className="py-8 text-center text-sm text-faint">{t('users.detail.orgsTab.empty')}</div>
  }
  return (
    <div className="space-y-2">
      {orgs.map((o) => (
        <div key={o.org_id} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-ink">{o.name}</span>
              <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{o.code}</code>
              {o.is_primary && (
                <span className="rounded bg-primary/10 px-1.5 py-0.5 text-xs text-primary">{t('users.detail.orgsTab.primary')}</span>
              )}
            </div>
            <p className="mt-0.5 text-xs text-muted">{o.path}</p>
          </div>
        </div>
      ))}
    </div>
  )
}

/* ─────────────────────────── Groups tab ─────────────────────────────── */

function GroupsTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [groups, setGroups] = useState<Group[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let alive = true
    groupApi
      .listByUser(userID)
      .then((items) => alive && setGroups(items ?? []))
      .catch(() => {})
      .finally(() => alive && setLoading(false))
    return () => {
      alive = false
    }
  }, [userID])

  if (loading) {
    return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  }
  if (groups.length === 0) {
    return <div className="py-8 text-center text-sm text-faint">{t('users.detail.groupsTab.empty')}</div>
  }
  return (
    <div className="space-y-2">
      {groups.map((g) => (
        <div key={g.id} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-ink">{g.name}</span>
              <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{g.code}</code>
            </div>
            {g.description && <p className="mt-0.5 text-xs text-muted">{g.description}</p>}
          </div>
          <span className="text-xs text-faint">{t('users.detail.groupsTab.memberCount', { count: g.member_count })}</span>
        </div>
      ))}
    </div>
  )
}

/* ─────────────────────────── Identities tab ─────────────────────────── */

function IdentitiesTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<UserIdentity[]>([])
  const [deleted, setDeleted] = useState<UserIdentity[]>([])
  const [loading, setLoading] = useState(true)
  const [removingID, setRemovingID] = useState<string | null>(null)
  const [delIdentity, setDelIdentity] = useState<UserIdentity | null>(null)
  const [restoring, setRestoring] = useState<string | null>(null)
  const [restoreTarget, setRestoreTarget] = useState<UserIdentity | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [live, gone] = await Promise.all([
        userApi.listIdentities(userID),
        userApi.listDeletedIdentities(userID),
      ])
      setItems(live ?? [])
      setDeleted(gone ?? [])
    } finally {
      setLoading(false)
    }
  }, [userID])

  useEffect(() => {
    load()
  }, [load])

  const confirmUnbind = async () => {
    const it = delIdentity
    if (!it) return
    setDelIdentity(null)
    setRemovingID(it.id)
    try {
      await userApi.unbindIdentity(userID, it.id)
      toast.success(t('common.deleteSuccess'))
      await load()
    } catch (e) {
      toast.error(t('common.deleteFailed'), extractMessage(e))
    } finally {
      setRemovingID(null)
    }
  }

  const confirmRestore = async () => {
    const it = restoreTarget
    if (!it) return
    setRestoreTarget(null)
    setRestoring(it.id)
    try {
      await userApi.restoreIdentity(userID, it.id)
      toast.success(t('users.detail.identitiesTab.restoreSuccess'))
      await load()
    } catch (e) {
      toast.error(t('users.detail.identitiesTab.restoreFailed'), extractMessage(e))
    } finally {
      setRestoring(null)
    }
  }

  if (loading) {
    return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  }
  if (items.length === 0 && deleted.length === 0) {
    return <div className="py-8 text-center text-sm text-faint">{t('users.detail.identitiesTab.empty')}</div>
  }
  return (
    <div className="space-y-2">
      {items.map((it) => (
        <div key={it.id} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-ink">{it.provider_type}</span>
              <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{it.provider_id}</code>
            </div>
            <p className="mt-0.5 text-xs text-muted">
              {it.external_name ? `${it.external_name} · ` : ''}{it.external_id}
            </p>
            <p className="mt-0.5 text-xs text-faint">{t('users.detail.identitiesTab.boundAt', { date: formatDate(it.created_at) })}</p>
          </div>
          <button
            onClick={() => setDelIdentity(it)}
            disabled={removingID === it.id}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-faint hover:bg-danger/10 hover:text-danger disabled:opacity-50"
          >
            {removingID === it.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Unlink className="h-3.5 w-3.5" />}
            {t('users.detail.identitiesTab.unbind')}
          </button>
        </div>
      ))}

      {deleted.length > 0 && (
        <div className="mt-6">
          <h4 className="mb-2 text-xs font-medium uppercase tracking-wide text-faint">
            {t('users.detail.identitiesTab.unboundTitle')}
          </h4>
          <div className="space-y-2">
            {deleted.map((it) => (
              <div key={it.id} className="flex items-center justify-between rounded-lg border border-dashed border-border px-4 py-3 opacity-70">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-ink">{it.provider_type}</span>
                    <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{it.provider_id}</code>
                  </div>
                  <p className="mt-0.5 text-xs text-muted">
                    {it.external_name ? `${it.external_name} · ` : ''}{it.external_id}
                  </p>
                </div>
                <button
                  onClick={() => setRestoreTarget(it)}
                  disabled={restoring === it.id}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-faint hover:bg-surface-muted hover:text-ink disabled:opacity-50"
                >
                  {restoring === it.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5" />}
                  {t('users.detail.identitiesTab.restore')}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={!!delIdentity}
        title={t('users.detail.identitiesTab.confirmUnbind', { provider: delIdentity?.provider_type ?? '' })}
        loading={removingID === delIdentity?.id}
        onConfirm={confirmUnbind}
        onCancel={() => setDelIdentity(null)}
      />

      <ConfirmDialog
        open={!!restoreTarget}
        title={t('users.detail.identitiesTab.confirmRestore', { provider: restoreTarget?.provider_type ?? '' })}
        danger={false}
        loading={restoring === restoreTarget?.id}
        onConfirm={confirmRestore}
        onCancel={() => setRestoreTarget(null)}
      />
    </div>
  )
}

/* ─────────────────────────── MFA tab ────────────────────────────────── */

function MFATab({ userID }: { userID: string }) {
  // The factor list below only knows TOTP; without the passkey count it would
  // tell an administrator that a passkey-only user has no MFA at all.
  const [passkeyCount, setPasskeyCount] = useState(0)
  return (
    <div className="space-y-6">
      <MFAFactors userID={userID} hasPasskeys={passkeyCount > 0} />
      <UserPasskeys userID={userID} onCount={setPasskeyCount} />
    </div>
  )
}

// UserPasskeys lists the user's passkeys and lets an administrator delete one.
// The delete is step-up-gated server-side like the factor delete above; the
// shared client runs the step-up prompt and replays it.
function UserPasskeys({ userID, onCount }: { userID: string; onCount: (n: number) => void }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<PasskeyView[]>([])
  const [loading, setLoading] = useState(true)
  const [del, setDel] = useState<PasskeyView | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const list = (await passkeyApi.adminList(userID)) ?? []
      setItems(list)
      onCount(list.length)
    } catch {
      // A failed read shows the empty state; reads on this tab raise no toast.
      setItems([])
      onCount(0)
    } finally {
      setLoading(false)
    }
  }, [userID, onCount])

  useEffect(() => {
    load()
  }, [load])

  const confirmRemove = async () => {
    const pk = del
    if (!pk) return
    setDel(null)
    setRemoving(pk.id)
    try {
      await passkeyApi.adminRemove(userID, pk.id)
      toast.success(t('common.deleteSuccess'))
      await load()
    } catch (e) {
      toast.error(t('common.deleteFailed'), extractMessage(e))
    } finally {
      setRemoving(null)
    }
  }

  return (
    <div>
      <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-ink">
        <Fingerprint className="h-4 w-4 text-primary" />
        {t('passkey.admin.title')}
      </h3>
      {loading ? (
        <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
      ) : items.length === 0 ? (
        <div className="py-6 text-center text-sm text-faint">{t('passkey.admin.empty')}</div>
      ) : (
        <div className="space-y-2">
          {items.map((pk) => (
            <div key={pk.id} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
              <div className="flex min-w-0 items-center gap-3">
                <Fingerprint className="h-5 w-5 shrink-0 text-emerald-500" />
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-ink">{pk.name}</span>
                    <span className="rounded-full bg-surface-muted px-2 py-0.5 text-xs text-muted">
                      {pk.backup_state ? t('passkey.synced') : t('passkey.deviceBound')}
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-faint">
                    {t('passkey.createdAt', { date: formatDate(pk.created_at) })}
                    {' · '}
                    {pk.last_used_at
                      ? t('passkey.lastUsedAt', { date: formatDate(pk.last_used_at) })
                      : t('passkey.neverUsed')}
                  </p>
                </div>
              </div>
              <button
                onClick={() => setDel(pk)}
                disabled={removing === pk.id}
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-faint hover:bg-danger/10 hover:text-danger disabled:opacity-50"
              >
                {removing === pk.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                {t('users.detail.mfaTab.forceRemove')}
              </button>
            </div>
          ))}
        </div>
      )}
      <ConfirmDialog
        open={!!del}
        title={t('passkey.admin.removeConfirm', { name: del?.name ?? '' })}
        desc={t('passkey.admin.removeDesc')}
        loading={removing === del?.id}
        onConfirm={confirmRemove}
        onCancel={() => setDel(null)}
      />
    </div>
  )
}

function MFAFactors({ userID, hasPasskeys }: { userID: string; hasPasskeys: boolean }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<UserMFA[]>([])
  const [loading, setLoading] = useState(true)
  const [removing, setRemoving] = useState<string | null>(null)
  const [delMfa, setDelMfa] = useState<UserMFA | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const list = await userApi.listMFA(userID)
      setItems(list ?? [])
    } finally {
      setLoading(false)
    }
  }, [userID])

  useEffect(() => {
    load()
  }, [load])

  const confirmRemove = async () => {
    const m = delMfa
    if (!m) return
    setDelMfa(null)
    setRemoving(m.type)
    try {
      await userApi.deleteMFA(userID, m.type)
      toast.success(t('common.deleteSuccess'))
      await load()
    } catch (e) {
      toast.error(t('common.deleteFailed'), extractMessage(e))
    } finally {
      setRemoving(null)
    }
  }

  if (loading) {
    return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  }
  if (items.length === 0) {
    return (
      <div className="py-8 text-center text-sm text-faint">
        {t(hasPasskeys ? 'users.detail.mfaTab.emptyPasskeyOnly' : 'users.detail.mfaTab.empty')}
      </div>
    )
  }
  return (
    <div className="space-y-2">
      {items.map((m) => (
        <div key={m.type} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div className="flex items-center gap-3">
            <ShieldCheck className={cn('h-5 w-5', m.verified ? 'text-emerald-500' : 'text-faint')} />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium text-ink">{m.type.toUpperCase()}</span>
                {m.is_default && <span className="rounded-full bg-primary/10 px-2 py-0.5 text-xs text-primary">{t('users.detail.mfaTab.default')}</span>}
                {!m.verified && <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs text-amber-700">{t('users.detail.mfaTab.unverified')}</span>}
              </div>
              <p className="mt-0.5 text-xs text-faint">
                {t('users.detail.mfaTab.enrolledAt', { date: formatDate(m.created_at) })}
              </p>
            </div>
          </div>
          <button
            onClick={() => setDelMfa(m)}
            disabled={removing === m.type}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-faint hover:bg-danger/10 hover:text-danger disabled:opacity-50"
          >
            {removing === m.type ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
            {t('users.detail.mfaTab.forceRemove')}
          </button>
        </div>
      ))}

      <ConfirmDialog
        open={!!delMfa}
        title={t('users.detail.mfaTab.confirmRemove', { type: delMfa?.type.toUpperCase() ?? '' })}
        loading={removing === delMfa?.type}
        onConfirm={confirmRemove}
        onCancel={() => setDelMfa(null)}
      />
    </div>
  )
}

/* ─────────────────────────── Lock / Unlock ──────────────────────────── */

function LockButton({ userID, onDone }: { userID: string; onDone: () => void }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    if (!reason.trim()) return
    setBusy(true)
    try {
      await userApi.lock(userID, reason.trim())
      setOpen(false)
      setReason('')
      onDone()
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button
        onClick={() => setOpen(true)}
        className="inline-flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-sm font-medium text-red-700 hover:bg-red-100"
      >
        <Lock className="h-4 w-4" />
        {t('users.detail.lock.button')}
      </button>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40">
          <div className="w-full max-w-md rounded-xl bg-surface p-6 shadow-xl">
            <h3 className="mb-4 text-lg font-semibold">{t('users.detail.lock.title')}</h3>
            <div className="space-y-3">
              <Field label={t('users.detail.lock.reason')}>
                <textarea
                  rows={3}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder={t('users.detail.lock.reasonPlaceholder')}
                  className="w-full rounded-lg border border-border px-3 py-2 text-sm outline-none focus:border-primary focus:ring-2 focus:ring-primary/20"
                />
              </Field>
              <div className="flex justify-end gap-3 pt-2">
                <button onClick={() => setOpen(false)} className="rounded-lg border border-border px-4 py-2 text-sm hover:bg-surface-muted">{t('users.detail.common.cancel')}</button>
                <button
                  onClick={submit}
                  disabled={busy || !reason.trim()}
                  className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-60"
                >
                  {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                  {t('users.detail.lock.submit')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

function UnlockButton({ userID, onDone }: { userID: string; onDone: () => void }) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const doUnlock = async () => {
    setConfirming(false)
    setBusy(true)
    try {
      await userApi.unlock(userID)
      onDone()
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button
        onClick={() => setConfirming(true)}
        disabled={busy}
        className="inline-flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-sm font-medium text-emerald-700 hover:bg-emerald-100 disabled:opacity-60"
      >
        {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <LockOpen className="h-4 w-4" />}
        {t('users.detail.unlock.button')}
      </button>
      <ConfirmDialog
        open={confirming}
        title={t('users.detail.unlock.confirm')}
        danger={false}
        loading={busy}
        onConfirm={doUnlock}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}

/* ─────────────────────────── Offboard ───────────────────────────────── */

function OffboardButton({ userID, username, onDone }: { userID: string; username: string; onDone: () => void }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    setBusy(true)
    try {
      await userApi.offboard(userID)
      setOpen(false)
      toast.success(t('users.detail.offboard.success'))
      onDone()
    } catch (e) {
      toast.error(t('users.detail.offboard.failed'), extractMessage(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <button
        onClick={() => setOpen(true)}
        className="inline-flex items-center gap-2 rounded-lg border border-red-300 bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700"
      >
        <UserX className="h-4 w-4" />
        {t('users.detail.offboard.button')}
      </button>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40">
          <div className="w-full max-w-md rounded-xl bg-surface p-6 shadow-xl">
            <h3 className="mb-2 text-lg font-semibold">{t('users.detail.offboard.title')}</h3>
            <p className="mb-4 text-sm text-muted">{t('users.detail.offboard.confirm', { username })}</p>
            <div className="flex justify-end gap-3">
              <button onClick={() => setOpen(false)} className="rounded-lg border border-border px-4 py-2 text-sm hover:bg-surface-muted">{t('users.detail.common.cancel')}</button>
              <button
                onClick={submit}
                disabled={busy}
                className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-60"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                {t('users.detail.offboard.submit')}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

/* ─────────────────────────── Roles tab ──────────────────────────────── */

function RolesTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<EffectiveRole[]>([])
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    let alive = true
    userApi
      .listEffectiveRoles(userID)
      .then((list) => alive && setItems(list ?? []))
      .catch(() => {})
      .finally(() => alive && setLoading(false))
    return () => {
      alive = false
    }
  }, [userID])
  if (loading) return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  if (items.length === 0) return <div className="py-8 text-center text-sm text-faint">{t('users.detail.rolesTab.empty')}</div>
  return (
    <div className="space-y-2">
      {items.map((it, i) => (
        <div key={`${it.role.id}-${it.source}-${it.source_id}-${i}`} className="flex items-center justify-between rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-medium text-ink">{it.role.name}</span>
              <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{it.role.code}</code>
            </div>
            {it.role.description && <p className="mt-0.5 text-xs text-muted">{it.role.description}</p>}
          </div>
          <span
            className={cn(
              'rounded-full px-2 py-0.5 text-xs font-medium',
              it.source === 'direct'
                ? 'bg-primary/10 text-primary'
                : it.source === 'org'
                  ? 'bg-purple-100 text-purple-700'
                  : 'bg-amber-100 text-amber-700',
            )}
          >
            {it.source === 'direct'
              ? t('users.detail.rolesTab.direct')
              : it.source === 'org'
                ? t('users.detail.rolesTab.fromOrg', { id: it.source_id })
                : t('users.detail.rolesTab.fromGroup', { id: it.source_id })}
          </span>
        </div>
      ))}
    </div>
  )
}

/* ─────────────────────────── Sessions tab ───────────────────────────── */

function SessionsTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<UserSession[]>([])
  const [loading, setLoading] = useState(true)
  const [revoking, setRevoking] = useState<string | null>(null)
  const [revokingAll, setRevokingAll] = useState(false)
  const [delSession, setDelSession] = useState<UserSession | null>(null)
  const [showRevokeAll, setShowRevokeAll] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const list = await userApi.listSessions(userID)
      setItems(list ?? [])
    } finally {
      setLoading(false)
    }
  }, [userID])

  useEffect(() => {
    load()
  }, [load])

  const confirmRevokeOne = async () => {
    const s = delSession
    if (!s) return
    setDelSession(null)
    setRevoking(s.id)
    try {
      await userApi.revokeSession(userID, s.namespace, s.id)
      await load()
    } finally {
      setRevoking(null)
    }
  }

  const confirmRevokeAll = async () => {
    setShowRevokeAll(false)
    setRevokingAll(true)
    try {
      await userApi.revokeAllSessions(userID)
      await load()
    } finally {
      setRevokingAll(false)
    }
  }

  if (loading) return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  if (items.length === 0) return <div className="py-8 text-center text-sm text-faint">{t('users.detail.sessionsTab.empty')}</div>
  return (
    <div className="space-y-3">
      <div className="flex justify-end">
        <button
          onClick={() => setShowRevokeAll(true)}
          disabled={revokingAll}
          className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-sm font-medium text-red-700 hover:bg-red-100 disabled:opacity-60"
        >
          {revokingAll ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <LogOut className="h-3.5 w-3.5" />}
          {t('users.detail.sessionsTab.revokeAll')}
        </button>
      </div>
      {items.map((s) => (
        <div key={s.id} className="rounded-lg border border-border px-4 py-3 hover:bg-surface-muted">
          <div className="flex items-start justify-between">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <code className="rounded bg-surface-muted px-1.5 py-0.5 text-xs text-muted">{s.namespace.split(':').pop()}</code>
                <span className="text-sm text-ink">{s.ip}</span>
                {s.mfa_verified && <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-xs text-emerald-700">{t('users.detail.sessionsTab.mfaVerified')}</span>}
              </div>
              <p className="mt-1 truncate text-xs text-muted">{s.user_agent}</p>
              <p className="mt-0.5 text-xs text-faint">
                {t('users.detail.sessionsTab.meta', { loginAt: formatDate(s.created_at), lastActiveAt: formatDate(s.last_active_at), expiresAt: formatDate(s.expires_at) })}
              </p>
            </div>
            <button
              onClick={() => setDelSession(s)}
              disabled={revoking === s.id}
              className="ml-3 inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-faint hover:bg-danger/10 hover:text-danger disabled:opacity-50"
            >
              {revoking === s.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <LogOut className="h-3.5 w-3.5" />}
              {t('users.detail.sessionsTab.revoke')}
            </button>
          </div>
        </div>
      ))}

      <ConfirmDialog
        open={!!delSession}
        title={t('users.detail.sessionsTab.confirmRevokeOne', { namespace: delSession?.namespace ?? '' })}
        loading={revoking === delSession?.id}
        onConfirm={confirmRevokeOne}
        onCancel={() => setDelSession(null)}
      />
      <ConfirmDialog
        open={showRevokeAll}
        title={t('users.detail.sessionsTab.confirmRevokeAll')}
        loading={revokingAll}
        onConfirm={confirmRevokeAll}
        onCancel={() => setShowRevokeAll(false)}
      />
    </div>
  )
}

/* ─────────────────────────── History tab ────────────────────────────── */

function HistoryTab({ userID }: { userID: string }) {
  const { t } = useTranslation()
  const [data, setData] = useState<PaginatedData<UserLoginRecord>>({ items: [], total: 0, page: 1, page_size: 20 })
  const [loading, setLoading] = useState(true)
  const [page, setPage] = useState(1)

  useEffect(() => {
    let alive = true
    // setLoading inside the same async chain avoids the cascading
    // re-render the eslint rule flags when setState is called
    // synchronously in the effect body.
    userApi
      .listLoginHistory(userID, { page, page_size: 20 })
      .then((res) => {
        if (!alive) return
        setData(res)
        setLoading(false)
      })
      .catch(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [userID, page])

  const totalPages = Math.ceil(data.total / data.page_size) || 1

  if (loading) return <div className="py-8 text-center text-sm text-faint"><Loader2 className="mx-auto h-5 w-5 animate-spin" /></div>
  if (data.items.length === 0) return <div className="py-8 text-center text-sm text-faint">{t('users.detail.historyTab.empty')}</div>

  return (
    <div className="space-y-2">
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-border text-left text-xs font-medium uppercase tracking-wider text-muted">
              <th className="px-3 py-2">{t('users.detail.historyTab.colTime')}</th>
              <th className="px-3 py-2">{t('users.detail.historyTab.colResult')}</th>
              <th className="px-3 py-2">{t('users.detail.historyTab.colStage')}</th>
              <th className="px-3 py-2">{t('users.detail.historyTab.colType')}</th>
              <th className="px-3 py-2">{t('users.detail.historyTab.colIp')}</th>
              <th className="px-3 py-2">{t('users.detail.historyTab.colReason')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {data.items.map((r) => (
              <tr key={r.id}>
                <td className="whitespace-nowrap px-3 py-2 text-xs text-muted">{formatDate(r.created_at)}</td>
                <td className="px-3 py-2">
                  <span className={cn('rounded-full px-2 py-0.5 text-xs font-medium', r.success ? 'bg-emerald-100 text-emerald-700' : 'bg-red-100 text-red-700')}>
                    {r.success ? t('users.detail.historyTab.success') : t('users.detail.historyTab.failed')}
                  </span>
                </td>
                <td className="px-3 py-2 text-xs text-muted">{r.stage}</td>
                <td className="px-3 py-2 text-xs text-muted">{r.auth_type}</td>
                <td className="whitespace-nowrap px-3 py-2 text-xs text-muted">{r.ip || '-'}</td>
                <td className="px-3 py-2 text-xs text-muted">{r.reason || '-'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {totalPages > 1 && (
        <div className="flex items-center justify-between border-t border-border pt-3">
          <p className="text-sm text-muted">{t('users.detail.historyTab.pagingSummary', { total: data.total, page, pages: totalPages })}</p>
          <div className="flex gap-2">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
              className="rounded-lg border border-border px-3 py-1.5 text-sm disabled:opacity-40 hover:bg-surface-muted"
            >
              {t('users.detail.historyTab.prevPage')}
            </button>
            <button
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
              className="rounded-lg border border-border px-3 py-1.5 text-sm disabled:opacity-40 hover:bg-surface-muted"
            >
              {t('users.detail.historyTab.nextPage')}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
