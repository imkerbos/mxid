import { useTranslation } from '@mxid/shared'

// ActorLabel names who did something in an audit row. Some events record only
// the user's id; showing it, marked apart from a name, keeps the row
// attributable. 0 is an id nobody has.
export default function ActorLabel({ name, id }: { name?: string | null; id?: string | null }) {
  const { t } = useTranslation()
  if (name) return <>{name}</>
  if (!id || String(id) === '0') return <>-</>
  return (
    <code className="text-xs text-faint" title={t('audit.actorIdHint')}>
      #{id}
    </code>
  )
}
