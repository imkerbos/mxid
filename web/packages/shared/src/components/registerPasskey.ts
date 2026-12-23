import type { PasskeyClient } from '../api/passkey'
import { createPasskey } from '../utils/webauthn'

// registerPasskey runs one registration: begin, browser prompt, finish. Call
// it from the click handler, so the browser prompt still has the user's
// gesture behind it. An empty name leaves the naming to the server.
export async function registerPasskey(api: PasskeyClient, name = ''): Promise<void> {
  const begin = await api.registerBegin()
  const credential = await createPasskey(begin.options)
  const trimmed = name.trim()
  await api.registerFinish({
    ceremony: begin.ceremony,
    credential,
    ...(trimmed ? { name: trimmed } : {}),
  })
}
