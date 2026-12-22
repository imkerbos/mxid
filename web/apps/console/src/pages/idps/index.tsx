// External IdP / 身份源管理页。
//
// Admins configure upstream identity providers here: generic OpenID Connect
// (every edition) and the Enterprise connectors (Lark / Feishu, Teams). An
// enabled IdP whose type this build has a connector for shows up as a button
// on the login pages.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import { Plus, Pencil, Trash2, Plug, Power } from 'lucide-react'
import { externalIdpApi, decodeIdpConfig, encodeIdpConfig, oidcIssuerInvalid, isTypeLocked, idpRowState, isFieldRequired, fillCallbackURL, isValidIdpCode, useTranslation, useEdition, IdpStatus } from '@mxid/shared'
import type { ExternalIDP, ExternalIDPCallbackURLs, ExternalIDPTypeInfo, IdpConfigFieldKind, IdpConfigFormValue } from '@mxid/shared'
import PageHeader from '../../components/layout/PageHeader'
import { Field, Button, Checkbox, Input, Select, Tag, EmptyState, LoadingState, Card, ConfirmDialog, Modal, pageMotion } from '../../components/ui'
import { toast, extractMessage } from '../../components/ui/toast'

// Provider field schemas — what the config form renders per type. Keep this
// in lock-step with the Go provider configs (pkg/externalidp/oidc, and the EE
// connectors). `kind` decides the JSON type sent: the backend decodes into
// typed structs, so a scope list must be an array and a flag a boolean.
type Field = { key: string; kind: IdpConfigFieldKind; label: string; placeholder?: string; required?: boolean; hint?: string }

function useProviderFields(): Record<string, Field[]> {
  const { t } = useTranslation()
  return {
    oidc: [
      { key: 'issuer', kind: 'text', label: t('idps.providerFields.issuer'), placeholder: 'https://idp.example.com/', required: true, hint: t('idps.providerHints.oidcIssuer') },
      { key: 'client_id', kind: 'text', label: t('idps.providerFields.clientId'), required: true, hint: t('idps.providerHints.oidcClientId') },
      { key: 'client_secret', kind: 'secret', label: t('idps.providerFields.clientSecret'), required: true, hint: t('idps.providerHints.oidcClientSecret') },
      { key: 'scopes', kind: 'list', label: t('idps.providerFields.scopes'), placeholder: 'openid profile email', hint: t('idps.providerHints.oidcScopes') },
      { key: 'username_claim', kind: 'text', label: t('idps.providerFields.usernameClaim'), placeholder: 'preferred_username', hint: t('idps.providerHints.oidcUsernameClaim') },
      { key: 'trust_unverified_email', kind: 'bool', label: t('idps.providerFields.trustUnverifiedEmail'), hint: t('idps.providerHints.oidcTrustUnverifiedEmail') },
    ],
    lark: [
      { key: 'app_id', kind: 'text', label: t('idps.providerFields.appId'), placeholder: 'cli_xxxxxxxxxxxxxxxx', required: true, hint: t('idps.providerHints.larkAppId') },
      { key: 'app_secret', kind: 'secret', label: t('idps.providerFields.appSecret'), required: true, hint: t('idps.providerHints.larkAppSecret') },
    ],
    feishu: [
      { key: 'app_id', kind: 'text', label: t('idps.providerFields.appId'), placeholder: 'cli_xxxxxxxxxxxxxxxx', required: true, hint: t('idps.providerHints.feishuAppId') },
      { key: 'app_secret', kind: 'secret', label: t('idps.providerFields.appSecret'), required: true },
    ],
    teams: [
      { key: 'client_id', kind: 'text', label: t('idps.providerFields.clientIdApp'), required: true, hint: t('idps.providerHints.teamsClientId') },
      { key: 'client_secret', kind: 'secret', label: t('idps.providerFields.clientSecret'), required: true, hint: t('idps.providerHints.teamsClientSecret') },
      { key: 'tenant', kind: 'text', label: t('idps.providerFields.tenant'), placeholder: 'common', hint: t('idps.providerHints.teamsTenant') },
      { key: 'scopes', kind: 'list', label: t('idps.providerFields.scopes'), placeholder: 'openid profile email User.Read', hint: t('idps.providerHints.teamsScopes') },
    ],
  }
}

function useProviderLabel() {
  const { t } = useTranslation()
  const labels: Record<string, string> = {
    oidc: t('idps.providerLabels.oidc'),
    lark: t('idps.providerLabels.lark'),
    feishu: t('idps.providerLabels.feishu'),
    teams: t('idps.providerLabels.teams'),
  }
  return labels
}

// loadTypeInfo prefers /type-info. If it fails, fall back to the plain type
// list and treat every type as free: the backend still refuses a licensed type
// without the license (403, localized toast), so the fallback only costs the
// "Enterprise" marking, not the rule.
async function loadTypeInfo(): Promise<ExternalIDPTypeInfo[]> {
  try {
    return (await externalIdpApi.typeInfo()) ?? []
  } catch {
    const types = (await externalIdpApi.types()) ?? []
    return types.map((type) => ({ type, requires_license: false }))
  }
}

export default function IDPsPage() {
  const { t } = useTranslation()
  const PROVIDER_LABEL = useProviderLabel()
  const [items, setItems] = useState<ExternalIDP[]>([])
  const [types, setTypes] = useState<ExternalIDPTypeInfo[]>([])
  const [loading, setLoading] = useState(true)
  // A row whose type is not in the registry was made by a build with that
  // connector (e.g. a Lark row left by an Enterprise install, now running
  // Community Edition). It cannot sign anyone in and the login pages omit it.
  const registered = useMemo(() => new Set(types.map((ti) => ti.type)), [types])
  const [editing, setEditing] = useState<ExternalIDP | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [delTarget, setDelTarget] = useState<ExternalIDP | null>(null)
  const [deleting, setDeleting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [list, typeList] = await Promise.all([externalIdpApi.list(), loadTypeInfo()])
      setItems(list ?? [])
      setTypes(typeList)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const openCreate = () => {
    setEditing(null)
    setShowForm(true)
  }
  const openEdit = (idp: ExternalIDP) => {
    setEditing(idp)
    setShowForm(true)
  }
  const confirmRemove = async () => {
    if (!delTarget) return
    setDeleting(true)
    try {
      await externalIdpApi.delete(delTarget.id)
      toast.success(t('common.deleteSuccess'))
      setDelTarget(null)
      await load()
    } catch (e) {
      toast.error(t('common.deleteFailed'), extractMessage(e))
    } finally {
      setDeleting(false)
    }
  }
  // Only DISABLING is gated. Enabling is additive and reversible; disabling
  // stops every user who signs in through this IdP from logging in at all, and
  // nothing in the row conveys that blast radius.
  const [confirmDisable, setConfirmDisable] = useState<ExternalIDP | null>(null)

  const toggleStatus = async (idp: ExternalIDP) => {
    setConfirmDisable(null)
    try {
      await externalIdpApi.update(idp.id, { status: idp.status === IdpStatus.Enabled ? IdpStatus.Disabled : IdpStatus.Enabled })
      toast.success(t('common.saveSuccess'))
      await load()
    } catch (e) {
      toast.error(t('common.saveFailed'), extractMessage(e))
    }
  }

  return (
    <motion.div {...pageMotion}>
      <PageHeader
        title={t('idps.title')}
        description={t('idps.subtitle')}
        actions={
          <Button onClick={openCreate} icon={<Plus className="h-4 w-4" />}>
            {t('idps.addBtn')}
          </Button>
        }
      />

      <Card className="overflow-hidden hover:shadow-card">
        {loading ? (
          <LoadingState />
        ) : items.length === 0 ? (
          <EmptyState>{t('idps.empty')}</EmptyState>
        ) : (
          <div className="divide-y divide-border">
            {items.map((idp) => {
              const { unsupported, toggleDisabled, editDisabled } = idpRowState(idp.type, idp.status === IdpStatus.Enabled, registered)
              return (
              <div key={idp.id} className="flex items-center justify-between p-5 transition-colors hover:bg-surface-muted">
                <div className="flex min-w-0 items-center gap-4">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                    {idp.icon ? <img src={idp.icon} alt="" className="h-6 w-6" /> : <Plug className="h-5 w-5" />}
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-ink">{idp.name}</span>
                      <Tag variant="blue">{PROVIDER_LABEL[idp.type] ?? idp.type}</Tag>
                      {idp.status === IdpStatus.Enabled ? (
                        <Tag variant="green">{t('common.enabled')}</Tag>
                      ) : (
                        <Tag variant="gray">{t('common.disabled')}</Tag>
                      )}
                      {idp.auto_create && <Tag variant="amber">{t('idps.autoCreateTag')}</Tag>}
                      {unsupported && <Tag variant="red">{t('idps.unsupportedTag')}</Tag>}
                    </div>
                    <p className="mt-0.5 text-xs text-muted">
                      <code className="rounded bg-surface-muted px-1.5 py-0.5">{idp.code}</code>
                      {idp.description ? ` · ${idp.description}` : ''}
                    </p>
                    {unsupported && <p className="mt-0.5 text-xs text-danger">{t('idps.unsupportedHint')}</p>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant={idp.status === IdpStatus.Enabled ? 'secondary' : 'success'}
                    onClick={() => idp.status === IdpStatus.Enabled ? setConfirmDisable(idp) : toggleStatus(idp)}
                    disabled={toggleDisabled}
                    icon={<Power className="h-3.5 w-3.5" />}
                  >
                    {idp.status === IdpStatus.Enabled ? t('common.disable') : t('common.enable')}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => openEdit(idp)} disabled={editDisabled} icon={<Pencil className="h-3.5 w-3.5" />}>
                    {t('common.edit')}
                  </Button>
                  <Button size="sm" variant="danger" onClick={() => setDelTarget(idp)} icon={<Trash2 className="h-3.5 w-3.5" />}>
                    {t('common.delete')}
                  </Button>
                </div>
              </div>
              )
            })}
          </div>
        )}
      </Card>

      {showForm && (
        <IDPForm
          initial={editing}
          typeInfo={types}
          onCancel={() => setShowForm(false)}
          onSaved={async () => {
            setShowForm(false)
            await load()
          }}
        />
      )}

      <ConfirmDialog
        open={confirmDisable !== null}
        title={t('idps.disableConfirm', { name: confirmDisable?.name ?? '' })}
        desc={t('idps.disableConfirmDesc')}
        onConfirm={() => confirmDisable && toggleStatus(confirmDisable)}
        onCancel={() => setConfirmDisable(null)}
      />
      <ConfirmDialog
        open={!!delTarget}
        title={t('idps.confirmDelete', { name: delTarget?.name ?? '' })}
        desc={t('common.cantUndo')}
        loading={deleting}
        onConfirm={confirmRemove}
        onCancel={() => setDelTarget(null)}
      />
    </motion.div>
  )
}

/* ──────────────────────── form ──────────────────────── */

interface FormState {
  type: string
  name: string
  code: string
  description: string
  icon: string
  auto_create: boolean
  status: number
  sort_order: number
  config: Record<string, IdpConfigFormValue>
  // Stored config keys the form does not render; sent back unchanged.
  extraConfig: Record<string, unknown>
}

function emptyForm(type: string): FormState {
  return {
    type,
    name: '',
    code: '',
    description: '',
    icon: '',
    auto_create: true,
    status: 1,
    sort_order: 0,
    config: {},
    extraConfig: {},
  }
}

function IDPForm({
  initial,
  typeInfo,
  onCancel,
  onSaved,
}: {
  initial: ExternalIDP | null
  typeInfo: ExternalIDPTypeInfo[]
  onCancel: () => void
  onSaved: () => Promise<void> | void
}) {
  const { t } = useTranslation()
  const edition = useEdition()
  const PROVIDER_LABEL = useProviderLabel()
  const PROVIDER_FIELDS = useProviderFields()
  // A licensed connector type is offered only with the external_idp feature.
  // UX only: the backend refuses it without the license regardless.
  const licensed = edition.has('external_idp')
  const isLocked = (ti: ExternalIDPTypeInfo) => isTypeLocked(ti, licensed)
  // Type is immutable on edit, so the select shows just the row's own type —
  // even one this build has no connector for.
  const typeOptions: ExternalIDPTypeInfo[] = initial
    ? [typeInfo.find((ti) => ti.type === initial.type) ?? { type: initial.type, requires_license: false }]
    : typeInfo
  const anyLocked = !initial && typeInfo.some(isLocked)
  const [form, setForm] = useState<FormState>(() => {
    if (!initial) {
      const selectable = typeInfo.filter((ti) => !isLocked(ti))
      const first = selectable.find((ti) => ti.type === 'oidc') ?? selectable[0]
      return emptyForm(first?.type ?? '')
    }
    const decoded = decodeIdpConfig(PROVIDER_FIELDS[initial.type] ?? [], initial.config)
    return {
      type: initial.type,
      name: initial.name,
      code: initial.code,
      description: initial.description ?? '',
      icon: initial.icon ?? '',
      auto_create: initial.auto_create,
      status: initial.status,
      sort_order: initial.sort_order,
      config: decoded.values,
      extraConfig: decoded.extra,
    }
  })
  const [saving, setSaving] = useState(false)
  // The callback addresses come from the server, built by the same code that
  // builds the redirect_uri the login sends. No local fallback: an address
  // assembled from this page's origin is what admins registered when the
  // console was served elsewhere, and every login then failed.
  const [callbackURLs, setCallbackURLs] = useState<ExternalIDPCallbackURLs | null>(null)
  const [callbackLoadFailed, setCallbackLoadFailed] = useState(false)
  useEffect(() => {
    let cancelled = false
    externalIdpApi.callbackURLs().then(
      (v) => { if (!cancelled) setCallbackURLs(v) },
      () => { if (!cancelled) setCallbackLoadFailed(true) },
    )
    return () => { cancelled = true }
  }, [])
  const callbackRows = callbackURLs
    ? ([
        ['Console', fillCallbackURL(callbackURLs.console, callbackURLs.placeholder, form.code)],
        ['Portal', fillCallbackURL(callbackURLs.portal, callbackURLs.placeholder, form.code)],
      ] as const)
    : null
  const callbackUnavailable = callbackLoadFailed || (callbackRows !== null && callbackRows.some(([, url]) => url === null))

  const fields = PROVIDER_FIELDS[form.type] ?? []
  const textValue = (key: string) => {
    const v = form.config[key]
    return typeof v === 'string' ? v : ''
  }
  // Same shape check the oidc connector applies, shown inline before submit.
  const issuerError = oidcIssuerInvalid(form.type, textValue('issuer')) ? t('idps.fields.issuerInvalid') : undefined
  // Create only: the code is immutable, and a stored code that predates the
  // rule must stay editable. Empty is left to the required-field check.
  const codeError = !initial && form.code !== '' && !isValidIdpCode(form.code) ? t('idps.fields.codeInvalid') : undefined

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (issuerError || codeError) return

    const cfg = encodeIdpConfig(fields, form.config, form.extraConfig)

    setSaving(true)
    try {
      if (initial) {
        await externalIdpApi.update(initial.id, {
          name: form.name,
          description: form.description || undefined,
          icon: form.icon || undefined,
          config: cfg,
          status: form.status,
          auto_create: form.auto_create,
          sort_order: form.sort_order,
        })
      } else {
        await externalIdpApi.create({
          type: form.type,
          name: form.name,
          code: form.code,
          description: form.description || undefined,
          icon: form.icon || undefined,
          config: cfg,
          auto_create: form.auto_create,
          sort_order: form.sort_order,
        })
      }
      toast.success(t('common.saveSuccess'))
      await onSaved()
    } catch (e) {
      toast.error(t('common.saveFailed'), extractMessage(e, t('idps.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal open title={initial ? t('idps.editTitle') : t('idps.createTitle')} onClose={onCancel} size="xl">
        <form onSubmit={submit} className="space-y-4">
          <Field
            label={t('idps.fields.providerType')}
            hint={anyLocked ? `${t('idps.fields.providerTypeHint')} · ${t('idps.fields.licensedTypeHint')}` : t('idps.fields.providerTypeHint')}
          >
            {/* Select already carries the disabled styling, so the branch on `initial` goes away. */}
            <Select
              value={form.type}
              onChange={(e) => setForm({ ...form, type: e.target.value, config: {}, extraConfig: {} })}
              disabled={!!initial}
            >
              {typeOptions.map((ti) => (
                <option key={ti.type} value={ti.type} disabled={!initial && isLocked(ti)}>
                  {(PROVIDER_LABEL[ti.type] ?? ti.type) + (isLocked(ti) ? ` (${t('idps.eeBadge')})` : '')}
                </option>
              ))}
            </Select>
          </Field>

          <div className="grid grid-cols-2 gap-4">
            <Field label={t('idps.fields.nameRequired')} hint={t('idps.fields.nameHint')}>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            </Field>
            <Field label={initial ? t('idps.fields.codeImmutable') : t('idps.fields.codeRequired')} hint={t('idps.fields.codeHint')} error={codeError}>
              <Input
                value={form.code}
                onChange={(e) => setForm({ ...form, code: e.target.value })}
                disabled={!!initial}
                required={!initial}
              />
            </Field>
          </div>

          {/* No address for a code the server will refuse: it would only invite registering it upstream. */}
          {form.code && !codeError && (
            <Field label={t('idps.fields.callback')} hint={t('idps.fields.callbackHint')}>
              {callbackUnavailable ? (
                <p className="text-xs text-danger">{t('idps.fields.callbackLoadFailed')}</p>
              ) : !callbackRows ? (
                <p className="text-xs text-muted">{t('common.loading')}</p>
              ) : (
              <div className="space-y-1.5">
                {callbackRows.map(([label, url]) => url && (
                  <div key={label} className="flex items-center gap-2">
                    <span className="w-14 shrink-0 text-xs text-muted">{label}</span>
                    <code className="flex-1 truncate rounded bg-surface-muted px-2 py-1 text-xs text-ink">{url}</code>
                    <button
                      type="button"
                      onClick={() => { navigator.clipboard.writeText(url); toast.success(t('idps.fields.callbackCopied')) }}
                      className="shrink-0 rounded-lg border border-border px-2 py-1 text-xs text-muted hover:bg-surface-muted"
                    >
                      {t('idps.fields.copy')}
                    </button>
                  </div>
                ))}
              </div>
              )}
            </Field>
          )}

          <Field label={t('idps.fields.description')}>
            <Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          </Field>

          <Field label={t('idps.fields.iconUrl')}>
            <Input value={form.icon} onChange={(e) => setForm({ ...form, icon: e.target.value })} placeholder="https://..." />
          </Field>

          {/* Provider-specific config block */}
          {fields.length > 0 && (
            <div className="rounded-lg border border-border bg-surface-muted p-3">
              <p className="mb-3 text-xs font-medium text-muted">{t('idps.fields.credentials', { provider: PROVIDER_LABEL[form.type] ?? form.type })}</p>
              <div className="space-y-3">
                {fields.map((f) =>
                  f.kind === 'bool' ? (
                    <div key={f.key}>
                      <Checkbox
                        checked={form.config[f.key] === true}
                        onChange={(checked) => setForm({ ...form, config: { ...form.config, [f.key]: checked } })}
                        label={<span className="font-medium">{f.label}</span>}
                      />
                      {f.hint && <p className="mt-1 text-xs text-warning">{f.hint}</p>}
                    </div>
                  ) : (
                    <Field
                      key={f.key}
                      label={f.required ? `${f.label} *` : f.label}
                      hint={f.hint}
                      error={f.key === 'issuer' ? issuerError : undefined}
                    >
                      <Input
                        type={f.kind === 'secret' ? 'password' : 'text'}
                        // A stored secret is never sent back; leaving the box empty keeps it.
                        autoComplete={f.kind === 'secret' ? 'new-password' : undefined}
                        value={textValue(f.key)}
                        onChange={(e) => setForm({ ...form, config: { ...form.config, [f.key]: e.target.value } })}
                        placeholder={f.kind === 'secret' && initial?.secret_set?.[f.key] ? t('idps.fields.secretKept') : f.placeholder}
                        required={isFieldRequired(f, initial)}
                      />
                    </Field>
                  ),
                )}
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 gap-4">
            <Field label={t('idps.fields.enable')}>
              <Select value={form.status} onChange={(e) => setForm({ ...form, status: Number(e.target.value) })}>
                <option value={1}>{t('common.enable')}</option>
                <option value={2}>{t('common.disable')}</option>
              </Select>
            </Field>
            <Field label={t('idps.fields.sortOrder')} hint={t('idps.fields.sortOrderHint')}>
              <Input type="number" value={form.sort_order} onChange={(e) => setForm({ ...form, sort_order: Number(e.target.value) })} />
            </Field>
          </div>

          <Checkbox
            checked={form.auto_create}
            onChange={(checked) => setForm({ ...form, auto_create: checked })}
            className="items-start"
            label={
              <span>
                <span className="font-medium">{t('idps.fields.autoCreate')}</span>
                <span className="ml-1 text-xs text-muted">{t('idps.fields.autoCreateHint')}</span>
              </span>
            }
          />

          <div className="flex justify-end gap-3 pt-2">
            <Button type="button" variant="secondary" onClick={onCancel}>{t('common.cancel')}</Button>
            <Button type="submit" loading={saving} disabled={!form.type}>
              {initial ? t('common.save') : t('common.create')}
            </Button>
          </div>
        </form>
    </Modal>
  )
}

