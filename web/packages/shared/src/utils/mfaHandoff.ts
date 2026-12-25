// A passwordless login (magic link, SMS code) that still owes its second factor
// hands the challenge to the login page's MFA step in the URL fragment, which
// reaches neither an access log nor a Referer. The server writes the same shape
// for the magic link: /login#mfa=<challenge>&methods=totp,webauthn

export interface MfaHandoff {
  challenge: string
  methods: string[] | null
}

export function buildMfaHandoffPath(challenge: string, methods?: string[] | null): string {
  const p = new URLSearchParams({ mfa: challenge, methods: (methods ?? []).join(',') })
  return `/login#${p.toString()}`
}

export function parseMfaHandoff(hash: string): MfaHandoff | null {
  const p = new URLSearchParams(hash.replace(/^#/, ''))
  const challenge = p.get('mfa')
  if (!challenge) return null
  const methods = p.get('methods')
  // Absent is "the server did not say"; empty is "no method but a backup code".
  return { challenge, methods: methods === null ? null : methods.split(',').filter(Boolean) }
}
