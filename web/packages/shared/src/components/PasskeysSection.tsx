import { useEffect, useState } from 'react'
import { Fingerprint, Loader2, Pencil, Trash2 } from 'lucide-react'
import type { PasskeyClient, PasskeyList, PasskeyView } from '../api/passkey'
import { useTranslation } from '../i18n'
import { Button, ConfirmDialog, Field, Input, Modal, Tag } from '../ui'
import { toast, extractMessage } from '../ui/toast'
import { formatDate } from '../utils'
import { passkeyBlock, passkeyBlockKey } from '../utils/passkey'
import { webAuthnSupported } from '../utils/webauthn'
import { factorErrorMessage } from './factorError'
import { registerPasskey } from './registerPasskey'

/**
 * PasskeysSection — the signed-in user's own passkeys: list, add, rename,
 * delete. Shared by the portal security page and the console account page;
 * `api` says which session it acts on.
 *
 * A step-up-required answer (40330) on add or delete is handled by the shared
 * axios client, as everywhere else: it opens the app's step-up prompt and
 * replays the request once verified.
 */
export default function PasskeysSection({
  api,
  onCount,
}: {
  api: PasskeyClient
  /** Reports how many passkeys the account holds, each time the list loads. */
  onCount?: (count: number) => void
}) {
  const { t } = useTranslation()
  const [data, setData] = useState<PasskeyList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [addOpen, setAddOpen] = useState(false)
  const [renaming, setRenaming] = useState<PasskeyView | null>(null)
  const [removing, setRemoving] = useState<PasskeyView | null>(null)
  const [removeBusy, setRemoveBusy] = useState(false)

  const fetchList = () => {
    setLoading(true)
    api
      .list()
      .then((d) => {
        setData(d)
        setError('')
        onCount?.(d.items.length)
      })
      .catch((e) => setError(extractMessage(e, t('passkey.loadFailed'))))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchList()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const items = data?.items ?? []
  const limit = data?.limit ?? 0
  // Why the add button is missing, when it is.
  const block = data ? passkeyBlock(data, webAuthnSupported()) : null

  const handleRemove = async () => {
    if (!removing) return
    setRemoveBusy(true)
    try {
      await api.remove(removing.id)
      toast.success(t('passkey.removed'))
      setRemoving(null)
      fetchList()
    } catch (e) {
      toast.error(t('passkey.removeFailed'), factorErrorMessage(e, t))
    } finally {
      setRemoveBusy(false)
    }
  }

  return (
    <div className="rounded-xl border border-border bg-surface p-6">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Fingerprint className="h-5 w-5 text-primary" />
          <h2 className="text-base font-semibold text-ink">{t('passkey.title')}</h2>
        </div>
        {data && (
          <div className="flex items-center gap-3">
            <span className="text-xs text-muted">{t('passkey.count', { count: items.length, limit })}</span>
            {!block && (
              <Button size="sm" onClick={() => setAddOpen(true)}>
                {t('passkey.add')}
              </Button>
            )}
          </div>
        )}
      </div>
      <p className="mb-3 text-xs text-muted">{t('passkey.intro')}</p>
      {loading && !data ? (
        <div className="flex items-center gap-2 py-4 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" />
          {t('common.loading')}
        </div>
      ) : error ? (
        <p className="text-sm text-red-500">{error}</p>
      ) : (
        <div className="space-y-3">
          {block && (
            <p className="rounded-lg bg-warning/10 px-3 py-2 text-xs text-warning">
              {t(passkeyBlockKey(block), { limit })}
            </p>
          )}
          {items.length === 0 ? (
            <div className="flex items-center gap-3 rounded-lg border border-dashed border-border bg-surface-muted/50 px-4 py-6 text-sm text-muted">
              <Fingerprint className="h-5 w-5 text-faint" />
              {t('passkey.empty')}
            </div>
          ) : (
            items.map((pk) => (
              <div
                key={pk.id}
                className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface px-4 py-3"
              >
                <div className="flex min-w-0 items-center gap-3">
                  <Fingerprint className="h-5 w-5 shrink-0 text-primary" />
                  <div className="min-w-0">
                    <p className="flex items-center gap-2 text-sm font-medium text-ink">
                      <span className="truncate">{pk.name}</span>
                      {pk.backup_state ? (
                        <span title={t('passkey.syncedHint')}>
                          <Tag variant="blue">{t('passkey.synced')}</Tag>
                        </span>
                      ) : (
                        <Tag variant="gray">{t('passkey.deviceBound')}</Tag>
                      )}
                    </p>
                    <p className="text-xs text-muted">
                      {t('passkey.createdAt', { date: formatDate(pk.created_at) })}
                      {' · '}
                      {pk.last_used_at
                        ? t('passkey.lastUsedAt', { date: formatDate(pk.last_used_at) })
                        : t('passkey.neverUsed')}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    onClick={() => setRenaming(pk)}
                    className="flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium text-muted transition-colors hover:bg-surface-muted hover:text-ink"
                  >
                    <Pencil className="h-3.5 w-3.5" /> {t('passkey.rename')}
                  </button>
                  <button
                    onClick={() => setRemoving(pk)}
                    className="flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium text-danger transition-colors hover:bg-danger/10"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> {t('passkey.remove')}
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {addOpen && (
        <AddPasskeyModal
          api={api}
          onClose={() => setAddOpen(false)}
          onAdded={() => {
            setAddOpen(false)
            fetchList()
          }}
        />
      )}
      {renaming && (
        <RenamePasskeyModal
          api={api}
          passkey={renaming}
          onClose={() => setRenaming(null)}
          onRenamed={() => {
            setRenaming(null)
            fetchList()
          }}
        />
      )}
      <ConfirmDialog
        open={!!removing}
        title={t('passkey.removeConfirm')}
        desc={t('passkey.removeDesc')}
        loading={removeBusy}
        onConfirm={handleRemove}
        onCancel={() => setRemoving(null)}
      />
    </div>
  )
}

function AddPasskeyModal({
  api,
  onClose,
  onAdded,
}: {
  api: PasskeyClient
  onClose: () => void
  onAdded: () => void
}) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    if (busy) return
    setBusy(true)
    try {
      // begin → browser prompt → finish. Begin is called from the click so the
      // browser prompt still has the user's gesture behind it.
      await registerPasskey(api, name)
      toast.success(t('passkey.added'))
      onAdded()
    } catch (e) {
      toast.error(t('passkey.addFailed'), factorErrorMessage(e, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open title={t('passkey.addTitle')} onClose={() => !busy && onClose()} size="sm">
      <div className="space-y-4">
        <p className="text-sm text-muted">{t('passkey.addHint')}</p>
        <Field label={t('passkey.nameLabel')} hint={t('passkey.nameHint')}>
          <Input
            autoFocus
            maxLength={64}
            value={name}
            placeholder={t('passkey.namePlaceholder')}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && submit()}
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </Button>
          <Button onClick={submit} loading={busy}>
            {t('passkey.create')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}

function RenamePasskeyModal({
  api,
  passkey,
  onClose,
  onRenamed,
}: {
  api: PasskeyClient
  passkey: PasskeyView
  onClose: () => void
  onRenamed: () => void
}) {
  const { t } = useTranslation()
  const [name, setName] = useState(passkey.name)
  const [busy, setBusy] = useState(false)
  const trimmed = name.trim()

  const submit = async () => {
    if (busy || !trimmed) return
    setBusy(true)
    try {
      await api.rename(passkey.id, trimmed)
      toast.success(t('passkey.renamed'))
      onRenamed()
    } catch (e) {
      toast.error(t('passkey.renameFailed'), extractMessage(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open title={t('passkey.renameTitle')} onClose={() => !busy && onClose()} size="sm">
      <div className="space-y-4">
        <Field label={t('passkey.nameLabel')}>
          <Input
            autoFocus
            maxLength={64}
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && submit()}
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </Button>
          <Button onClick={submit} loading={busy} disabled={!trimmed}>
            {t('common.save')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
