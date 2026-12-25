// changedFields returns the form fields the user edited, trimmed: those that
// differ from the value the form was loaded with. Moving a contact asks for a
// step-up and the server compares exactly, so sending a field back merely
// trimmed would ask for one, and rewrite it, over an edit nobody made.
export function changedFields<K extends string>(
  form: Record<K, string>,
  loaded: Partial<Record<NoInfer<K>, string | null>> | null,
): Partial<Record<K, string>> {
  const out: Partial<Record<K, string>> = {}
  for (const key of Object.keys(form) as K[]) {
    const was = loaded?.[key] ?? ''
    const now = form[key].trim()
    if (form[key] !== was && now !== was) out[key] = now
  }
  return out
}
