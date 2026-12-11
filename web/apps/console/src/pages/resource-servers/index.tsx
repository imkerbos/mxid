// Resource server registry (RFC 8707). An app may request a token bound to one
// of these through its resource_server_ids allowlist; the token's aud is the
// identifier. The server re-validates everything here — this page only shapes
// the input.
import { useCallback, useEffect, useState } from 'react'
import { motion } from 'framer-motion'
import { Plus, Pencil, Trash2, Server, Power, Copy } from 'lucide-react'
import { resourceServerApi, useTranslation } from '@mxid/shared'
import type { ResourceServer } from '@mxid/shared'
import PageHeader from '../../components/layout/PageHeader'
import { Field, Button, Input, Tag, EmptyState, LoadingState, Card, ConfirmDialog, Modal, pageMotion } from '../../components/ui'
import { toast, extractMessage } from '../../components/ui/toast'

export default function ResourceServersPage() {
  const { t } = useTranslation()
  const [items, setItems] = useState<ResourceServer[]>([])
  const [loading, setLoading] = useState(true)
  const [editing, setEditing] = useState<ResourceServer | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [delTarget, setDelTarget] = useState<ResourceServer | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [confirmDisable, setConfirmDisable] = useState<ResourceServer | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setItems((await resourceServerApi.list()) ?? [])
    } catch (e) {
      toast.error(t('common.operationFailed'), extractMessage(e))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    load()
  }, [load])

  const confirmRemove = async () => {
    if (!delTarget) return
    setDeleting(true)
    try {
      await resourceServerApi.delete(delTarget.id)
      toast.success(t('common.deleteSuccess'))
      setDelTarget(null)
      await load()
    } catch (e) {
      toast.error(t('common.deleteFailed'), extractMessage(e))
    } finally {
      setDeleting(false)
    }
  }

  // Only disabling asks first: it stops issuance for every app that allows
  // this resource, and nothing in the row shows that.
  const toggle = async (rs: ResourceServer) => {
    setConfirmDisable(null)
    try {
      await resourceServerApi.update(rs.id, { enabled: !rs.enabled })
      toast.success(t('common.saveSuccess'))
      await load()
    } catch (e) {
      toast.error(t('common.saveFailed'), extractMessage(e))
    }
  }

  const copyID = (id: string) => {
    navigator.clipboard.writeText(id).then(
      () => toast.success(t('common.copied')),
      () => toast.error(t('common.operationFailed')),
    )
  }

  return (
    <motion.div {...pageMotion}>
      <PageHeader
        title={t('resourceServers.title')}
        description={t('resourceServers.subtitle')}
        actions={
          <Button onClick={() => { setEditing(null); setShowForm(true) }} icon={<Plus className="h-4 w-4" />}>
            {t('resourceServers.addBtn')}
          </Button>
        }
      />

      <Card className="overflow-hidden hover:shadow-card">
        {loading ? (
          <LoadingState />
        ) : items.length === 0 ? (
          <EmptyState>{t('resourceServers.empty')}</EmptyState>
        ) : (
          <div className="divide-y divide-border">
            {items.map((rs) => (
              <div key={rs.id} className="flex items-center justify-between gap-4 p-5 transition-colors hover:bg-surface-muted">
                <div className="flex min-w-0 items-center gap-4">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                    <Server className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-ink">{rs.name}</span>
                      {rs.enabled ? (
                        <Tag variant="green">{t('common.enabled')}</Tag>
                      ) : (
                        <Tag variant="gray">{t('common.disabled')}</Tag>
                      )}
                    </div>
                    <p className="mt-0.5 truncate text-xs text-muted">
                      <code className="rounded bg-surface-muted px-1.5 py-0.5">{rs.identifier}</code>
                      {rs.description ? ` · ${rs.description}` : ''}
                    </p>
                    <button
                      type="button"
                      onClick={() => copyID(rs.id)}
                      title={t('resourceServers.fields.idHint')}
                      className="mt-1 inline-flex items-center gap-1 text-xs text-muted hover:text-ink"
                    >
                      {t('resourceServers.fields.id')}: <code>{rs.id}</code>
                      <Copy className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    size="sm"
                    variant={rs.enabled ? 'secondary' : 'success'}
                    onClick={() => (rs.enabled ? setConfirmDisable(rs) : toggle(rs))}
                    icon={<Power className="h-3.5 w-3.5" />}
                  >
                    {rs.enabled ? t('common.disable') : t('common.enable')}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => { setEditing(rs); setShowForm(true) }} icon={<Pencil className="h-3.5 w-3.5" />}>
                    {t('common.edit')}
                  </Button>
                  <Button size="sm" variant="danger" onClick={() => setDelTarget(rs)} icon={<Trash2 className="h-3.5 w-3.5" />}>
                    {t('common.delete')}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {showForm && (
        <ResourceServerForm
          initial={editing}
          onCancel={() => setShowForm(false)}
          onSaved={async () => {
            setShowForm(false)
            await load()
          }}
        />
      )}

      <ConfirmDialog
        open={confirmDisable !== null}
        title={t('resourceServers.disableConfirm', { name: confirmDisable?.name ?? '' })}
        desc={t('resourceServers.disableConfirmDesc')}
        onConfirm={() => confirmDisable && toggle(confirmDisable)}
        onCancel={() => setConfirmDisable(null)}
      />
      <ConfirmDialog
        open={!!delTarget}
        title={t('resourceServers.confirmDelete', { name: delTarget?.name ?? '' })}
        desc={t('resourceServers.deleteDesc')}
        loading={deleting}
        onConfirm={confirmRemove}
        onCancel={() => setDelTarget(null)}
      />
    </motion.div>
  )
}

function ResourceServerForm({
  initial,
  onCancel,
  onSaved,
}: {
  initial: ResourceServer | null
  onCancel: () => void
  onSaved: () => Promise<void> | void
}) {
  const { t } = useTranslation()
  const [identifier, setIdentifier] = useState(initial?.identifier ?? '')
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [saving, setSaving] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      if (initial) {
        await resourceServerApi.update(initial.id, { name, description })
      } else {
        await resourceServerApi.create({ identifier: identifier.trim(), name, description })
      }
      toast.success(t('common.saveSuccess'))
      await onSaved()
    } catch (err) {
      toast.error(t('common.saveFailed'), extractMessage(err, t('resourceServers.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal open title={initial ? t('resourceServers.editTitle') : t('resourceServers.createTitle')} onClose={onCancel} size="lg">
      <form onSubmit={submit} className="space-y-4">
        <Field
          label={initial ? t('resourceServers.fields.identifierImmutable') : t('resourceServers.fields.identifier')}
          hint={t('resourceServers.fields.identifierHint')}
          required={!initial}
        >
          <Input
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            disabled={!!initial}
            required={!initial}
            maxLength={512}
            placeholder="https://mcp.example.com/"
          />
        </Field>
        <Field label={t('resourceServers.fields.name')} required>
          <Input value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} />
        </Field>
        <Field label={t('resourceServers.fields.description')}>
          <Input value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-3 pt-2">
          <Button type="button" variant="secondary" onClick={onCancel}>{t('common.cancel')}</Button>
          <Button type="submit" loading={saving}>
            {initial ? t('common.save') : t('common.create')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
