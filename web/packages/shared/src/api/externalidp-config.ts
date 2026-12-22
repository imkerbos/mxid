// Codec between an external IdP's config JSON and the console form.
//
// The backend decodes config into typed Go structs (pkg/externalidp/oidc
// Config, the EE connectors' configs): a scope list must arrive as a JSON
// array and a flag as a JSON boolean, or the whole config fails to parse. The
// form holds text inputs and checkboxes, so every field declares its kind and
// the conversion happens here, in one place the tests can reach.

export type IdpConfigFieldKind = 'text' | 'secret' | 'list' | 'bool'

export interface IdpConfigFieldSpec {
  key: string
  kind: IdpConfigFieldKind
}

export type IdpConfigFormValue = string | boolean

export interface DecodedIdpConfig {
  // One entry per declared field, typed for its input.
  values: Record<string, IdpConfigFormValue>
  // Keys the form does not render. Update replaces the stored config as a
  // whole, so these are carried back unchanged instead of being dropped.
  extra: Record<string, unknown>
}

// decodeIdpConfig turns a config as the admin API returns it into form values.
// Secret fields always start empty: the API strips them (reporting only
// secret_set), and an empty secret on save means "keep the stored one".
export function decodeIdpConfig(
  specs: IdpConfigFieldSpec[],
  config: Record<string, unknown> | null | undefined,
): DecodedIdpConfig {
  const cfg = config ?? {}
  const values: Record<string, IdpConfigFormValue> = {}
  const declared = new Set(specs.map((s) => s.key))
  for (const s of specs) {
    const v = cfg[s.key]
    switch (s.kind) {
      case 'secret':
        values[s.key] = ''
        break
      case 'bool':
        values[s.key] = v === true
        break
      case 'list':
        values[s.key] = Array.isArray(v)
          ? v.filter((x): x is string => typeof x === 'string').join(' ')
          : typeof v === 'string'
            ? v
            : ''
        break
      default:
        values[s.key] = typeof v === 'string' ? v : ''
    }
  }
  const extra: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(cfg)) {
    if (!declared.has(k)) extra[k] = v
  }
  return { values, extra }
}

// encodeIdpConfig builds the config JSON to submit. Empty optional values are
// left out so the backend applies its own default; an empty secret is left
// out so the backend keeps the stored one (pkg/externalidp preserveSecrets).
export function encodeIdpConfig(
  specs: IdpConfigFieldSpec[],
  values: Record<string, IdpConfigFormValue>,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  const declared = new Set(specs.map((s) => s.key))
  for (const [k, v] of Object.entries(extra)) {
    if (!declared.has(k)) out[k] = v
  }
  for (const s of specs) {
    const v = values[s.key]
    switch (s.kind) {
      case 'bool':
        out[s.key] = v === true
        break
      case 'secret':
        // Not trimmed: a secret is sent exactly as typed.
        if (typeof v === 'string' && v !== '') out[s.key] = v
        break
      case 'list': {
        const items = typeof v === 'string' ? v.split(/\s+/).filter(Boolean) : []
        if (items.length > 0) out[s.key] = items
        break
      }
      default: {
        const text = typeof v === 'string' ? v.trim() : ''
        if (text !== '') out[s.key] = text
      }
    }
  }
  return out
}

// isHttpsIssuer mirrors the shape the oidc connector accepts for an issuer:
// an https URL with a host and no userinfo, query or fragment. A UX check only;
// the server repeats it (pkg/externalidp/oidc validateIssuer).
export function isHttpsIssuer(raw: string): boolean {
  if (!raw.startsWith('https://') || /[?#]/.test(raw)) return false
  try {
    const u = new URL(raw)
    return u.protocol === 'https:' && u.hostname !== '' && u.username === '' && u.password === ''
  } catch {
    return false
  }
}

// oidcIssuerInvalid reports whether an oidc IdP's issuer as typed should be
// flagged before submit. Empty is left to the required-field check.
export function oidcIssuerInvalid(type: string, raw: string): boolean {
  const v = raw.trim()
  return type === 'oidc' && v !== '' && !isHttpsIssuer(v)
}

// isValidIdpCode mirrors idpCodePattern in pkg/externalidp/code.go: the code
// is a path segment of the callback address, so only lowercase letters, digits,
// `-` and `_`, starting with a letter or digit, at most 64. Not trimmed — the
// server does not trim either. UX only; the server rejects anything else.
export function isValidIdpCode(code: string): boolean {
  return /^[a-z0-9][a-z0-9_-]{0,63}$/.test(code)
}

// isTypeLocked: a licensed connector type is not offered without the
// external_idp feature. UX only — the backend refuses it regardless.
export function isTypeLocked(ti: { requires_license: boolean }, hasExternalIdpFeature: boolean): boolean {
  return ti.requires_license && !hasExternalIdpFeature
}

export interface IdpRowState {
  // The build has no connector for the row's type (not in /type-info).
  unsupported: boolean
  // Enabling such a row would only fail at sign-in; disabling stays possible.
  toggleDisabled: boolean
  // Saving such a row always fails provider validation, so the form is not offered.
  editDisabled: boolean
}

export function idpRowState(type: string, enabled: boolean, registered: ReadonlySet<string>): IdpRowState {
  const unsupported = !registered.has(type)
  return { unsupported, toggleDisabled: unsupported && !enabled, editDisabled: unsupported }
}

// isFieldRequired: a required field must be filled on create. On edit, a
// secret already stored need not be retyped (blank keeps it), one never set
// must be; other fields are not forced on edit, as before.
export function isFieldRequired(
  field: { key: string; kind: IdpConfigFieldKind; required?: boolean },
  initial: { secret_set?: Record<string, boolean> } | null,
): boolean {
  if (!field.required) return false
  if (!initial) return true
  if (field.kind === 'secret') return initial.secret_set?.[field.key] !== true
  return false
}

// fillCallbackURL substitutes an IdP code into a server-built callback-URL
// template. The server inserts the code verbatim, so the code is not encoded
// here either: the result must equal the redirect_uri the login sends. The
// last occurrence is replaced because the code segment follows the base URL.
// Returns null when there is nothing to show — an empty code, or a template
// without the placeholder — so the caller never displays a guessed address.
export function fillCallbackURL(template: string, placeholder: string, code: string): string | null {
  if (!template || !placeholder || !code) return null
  const at = template.lastIndexOf(placeholder)
  if (at < 0) return null
  return template.slice(0, at) + code + template.slice(at + placeholder.length)
}
