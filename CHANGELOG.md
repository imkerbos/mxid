# Changelog

All notable changes to MXID are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.19.0] — 2026-12-25

### Upgrading

- **Back up the database first**, and check that the backup can be restored. On
  its first start this release runs two migrations: one adds the tables for
  passkeys, the other makes the database refuse e-mail addresses that differ
  only in upper or lower case. The second one stops if such duplicates exist;
  the entry under Changed has the query that finds them.
- **Enterprise license: get the new license first, then upgrade, then activate
  it.** Only licenses signed with the current vendor key are accepted, as in
  1.18.3 to 1.18.7; those signed with the old key are not.
  - Coming from 1.18.2 or earlier: get a reissued license, upgrade, and activate
    it under Settings → License. Do not activate it before the upgrade: these
    versions cannot verify it and put it in place of the working one. Between
    the upgrade and the activation the installation runs as Community Edition;
    sign-ins and existing data are not affected.
  - Coming from 1.18.3 to 1.18.7 with a license that works: nothing to do.
- **Going back to an earlier release loses every passkey registered after the
  upgrade.** An earlier release does not start on the upgraded database, so
  changing the image is not enough. Stop the server, then either restore the
  backup, which also loses everything else written since, or revert this
  release's two migrations with its own migration files, down to version 74,
  which deletes the passkeys. Passwords, authenticator apps and backup codes are
  kept by the second way. The tool for it is the `migrate` command of
  golang-migrate with PostgreSQL support; this release uses v4.20.1. The server
  image does not contain that command, only the migration files, in
  `/app/migrations`; they are also in `migrations/` in the source of the v1.19.0
  tag. Run
  `migrate -path <migrations-dir> -database '<database-url>' goto 74`, then the
  same command with `version` in place of `goto 74`: it must print 74 before you
  start the earlier release.
- Read the entries marked **Upgrade note** below, and those of every release you
  skip.

### Security

- Adding someone to a user group or an organization that carries an
  administrator role now requires you to hold that role's permissions yourself,
  as assigning the role directly does. Before, being allowed to manage members
  was enough. This applies to adding members one by one or in bulk, to starting
  a sync of a dynamic group, and to moving an organization under one that
  carries a role; roles on the organizations above count too. Groups and
  organizations without a role are not affected. **Upgrade note:** an
  administrator who does this without holding the role's permissions is now
  refused; let a more privileged administrator do it.
- An administrator role can no longer be assigned to a dynamic group, whose
  members are set by a rule, and a group that carries a role can no longer be
  given a rule, whoever asks. Groups that already have both keep them; to change
  the rule of such a group, remove the role from it first. **Upgrade note:**
  look for such groups before upgrading: under Permissions in the console, open
  each role and look in its member list for groups, then check under Groups
  whether any of them is marked Dynamic. For each one found:
  1. Check its current members and decide who should have the role.
  2. Assign the role to those people directly, or to a static group you create
     for them.
  3. Remove the role from the dynamic group, in the role's member list. Members
     who were not covered in step 2 lose the role.
  4. If the group is still needed for other purposes, review its rule; it can be
     changed again now. The role cannot be put back on it.
- Restoring a deleted user, unbinding or restoring a user's external sign-in and
  editing a user's profile details are now refused when that user holds more
  permissions than you do, as resetting their password already was. This
  includes restoring a deleted super administrator, which only a super
  administrator can do. **Upgrade note:** this affects custom roles with
  `user.restore`, `user.identity.manage` or `user.update`, and the built-in user
  administrators.
- Taking a role away from someone now requires you to hold that role's
  permissions yourself, and only a super administrator can revoke super
  administrator. Before, being allowed to assign roles was enough to revoke any
  of them. A role member is now also only removed through the role it belongs to.
- Disabling or locking an account by editing the user, in the console or through
  `PUT /users/:id`, now ends the account's sessions at once and records the new
  status in the audit log, as the enable/disable and lock actions do. A lock made
  this way also counts among the locked users on the dashboard.

### Fixed

- The Identity Providers form showed callback URLs built from the address the
  console was opened on, and the in-app guides built them from the boot-time
  issuer, while sign-in sends the externally configured URL. When these
  differed, the address an administrator registered with the upstream provider
  never matched and every external sign-in failed. The form now shows the
  callback URLs the server actually sends (new read-only
  `GET /api/v1/console/external-idps/callback-urls`, `idp.read`), says so
  instead of guessing when they cannot be loaded, and the guides point to it.
- Creating an external identity provider accepted any code up to 64
  characters, although the code becomes a path segment of the callback
  address: a code with `/`, `?`, `#`, a space, braces or uppercase letters
  produced an address that was malformed or never matched. New codes must now
  be up to 64 lowercase letters, digits, `-` or `_`, starting with a letter or
  digit (the same rule as user-group codes); the server refuses anything else
  and the form says so before submitting. Existing providers keep their code
  and keep working. The code field's hint no longer shows a partial callback
  path, and the Chinese Lark / Feishu guide now matches the English one,
  including how a first sign-in links to an existing account.
- The Identity Providers form submitted connector settings as text: an empty
  Teams scopes field was sent as an empty string and the save was refused, and
  editing an IdP with a stored scope list read it back as JSON text and saved
  it as one malformed scope. Lists are now sent as arrays and switches as
  booleans, and settings the form does not show are sent back unchanged. A
  Teams IdP edited and saved before this fix may hold such a malformed scope
  (the old list wrapped in brackets as a single entry); it is not repaired
  automatically — re-enter the scopes in the form and save.
- A failed external sign-in to the console now shows a known message or a generic
  one. The redirect carries only a fixed reason code, and the cause is logged on
  the server.
- The validity of an Enterprise license is now checked on every request, on every
  replica. Before, it was decided once, when the license was loaded. **Upgrade
  note:** a license that expired more than 30 days ago and has been running as
  Enterprise since reverts to Community Edition on upgrade. Logins and existing
  data are unaffected.
- Saving a license token that does not verify replaced the working license
  with it: the instance dropped to Community Edition and the good token could
  not be recovered. Such a token is now refused with the reason (not valid,
  expired, or issued for a different installation) and the current license is
  kept.
- An external sign-in to the portal now asks for the second factor that policy
  requires also when the user's factors cannot be read.
- An external sign-in waiting for a second factor or an account link can now be
  completed only once.
- The address an external provider sends the browser back to, and the link that
  continues such a sign-in (second factor, or linking to an existing account), now
  work only in the browser that started the sign-in, on the portal and the console,
  and when attaching an external account to one's own profile. An external sign-in
  started on an alias host name that the cookie does not cover fails the first
  time; trying again on the canonical host works. **Upgrade note:** external
  sign-ins under way at the moment of the upgrade must be started again.
- Removing one's own second factors, or replacing one's own password, through the
  user administration page now asks for re-authentication whatever the MFA policy
  says, as the account page does (`403` / `40330`).
- A TOTP code entered again right after setting up the authenticator was
  reported as wrong, and counted towards the lockout, where a code confirms a
  password change or new backup codes. It now says to wait for the next one.
- The portal re-authentication prompt kept a refused password or code in the
  field, and the forced password-change screen showed every message twice.
- Setting a first password on an account that has a second factor but no password
  now asks for the second factor.
- The user limit of an Enterprise license now also counts when a deleted user is
  restored, and a new user is refused when the number of users cannot be read.
- The re-authentication prompts on the portal and the console now say what was
  wrong (password, verification code or backup code) instead of one generic
  sentence, and the password field has a show / hide button. An account whose
  only factor is a passkey and that has no backup codes left is no longer
  offered a backup-code field; if its passkey cannot be used there either, the
  prompt says so. `GET /auth/step-up` on both surfaces reports this as
  `backup_codes`.
- Removing a second factor that does not exist, from the user administration
  page's API or one's own security page, answered `500`. It now answers `404`
  / `40401`, after the permission and re-authentication checks.
- A magic-link or SMS-code sign-in now asks for the second factor the account
  holds, as a password sign-in does (TOTP, passkey or backup code). An account
  without a second factor signs in as before. **API note:** `POST
  /api/v1/portal-public/auth/sms/login` can now answer with `mfa_required`,
  `mfa_methods` and `challenge` and no session cookie, to be completed at `POST
  /api/v1/portal/auth/mfa/verify`.
- An SMS sign-in code now opens one session only.
- Changing one's own email or phone now asks to re-authenticate (`403` / `40330`)
  with the second factor, or with the password on an account without one, on the
  portal, on the console account page, and when administrators edit themselves in
  user administration. Saving other profile fields asks for nothing. An account
  with neither a second factor nor a password must enrol a factor first. The audit
  entry now names only the fields that changed. The profile forms send only the
  fields that were edited.
- Signing in with a second factor no longer counts as re-authentication. Only
  answering the prompt does, on the portal and the console; it is still asked once
  per window (`step_up_window_seconds`). A forced password change is the
  exception: it takes the sign-in just made together with the current password.
  **Upgrade note:** the first sensitive action after signing in now always asks,
  including pairing the browser extension and form fill in Enterprise Edition.
- Wrong current passwords on the change-password form now count towards the same
  limit as the re-authentication prompt (`429` / `42901`).
- Saving the display name or email on the console account page erased the
  account's phone number. `PUT /profile` now keeps a phone or email the request
  does not carry; an empty string still clears it.
- These five console routes now need re-authentication whatever the MFA policy
  says: adding a member to a role (`POST /roles/:id/members`), removing one
  (`DELETE /roles/:id/members/:mid`), setting a role's permissions
  (`PUT /roles/:id/permissions`), changing the MFA settings (`PUT /settings/mfa`)
  and resetting a user's password (`PUT /users/:id/password`). It takes the second
  factor, or the password on an account without one; signing in does not count.
  **Upgrade note:** scripts that drive these five routes with a session cookie must
  complete `POST /auth/step-up` first.
- Administrators can no longer lift the lockout on their own second factor
  (`403`), and lifting someone else's now follows the usual limit on administering
  more privileged accounts.
- Unlocking an account now follows the limit on administering more privileged
  accounts (`403`).
- A backup code left over on an account that no longer has a second factor is now
  refused like a wrong code, and not used up.

### Added

- Passkeys (WebAuthn) as a second factor, in Community Edition and ungated.
  Users add, rename and delete passkeys on the portal security page and the
  console account page (up to ten each; a synced passkey is marked as such),
  answer the sign-in MFA step and step-up prompts with one on the portal and
  the console, and fall back to a backup code where a passkey cannot be used.
  A passkey also answers the MFA step of a portal sign-in through an external
  IdP, where a backup code can now be typed too, and confirms ownership when
  an external identity is linked to an existing account. For linking, the
  passkey must be one the browser can find by itself (as synced and platform
  passkeys are): a security key that does not store passkeys cannot be used
  there, so enter a TOTP code or ask an administrator. Where policy requires
  a second factor, the enrolment screen offers a passkey next to TOTP. The
  console account page no longer warns about a missing factor when the
  account holds a passkey. Administrators see and
  delete a user's passkeys on the user's MFA tab. A new optional "Passkey
  relying party ID" under Settings → MFA widens the RP ID from the portal
  host to a parent domain of it. Passkeys are bound to the RP ID: changing the
  portal host, or changing or setting the RP ID, makes every registered
  passkey stop working; the MFA and external-URL settings forms warn before
  saving such a change, and a portal URL the stored RP ID no longer fits is
  refused. The RP ID may not be a public suffix (`com`, `co.uk`, `github.io`).
  On an account holding any second factor, enrolling another one and changing
  the password need a fresh step-up with a factor (to change the password, a
  TOTP account may still send its code). Regenerating backup codes needs a
  valid TOTP code every time, or, on an account with only passkeys, a passkey
  or backup-code verification made in the last 60 seconds. Removing TOTP keeps the backup
  codes while a passkey remains, and the user list and dashboard count a
  passkey as MFA. Adding a first factor asks an account with a password for it,
  unless policy requires the factor and the user has just signed in, whether
  with the password, through an external IdP, with a magic link or with an SMS
  code; no other action accepts the sign-in as a confirmation.
  Passwordless sign-in with a passkey is not available yet.
- Generic OpenID Connect upstream login in Community Edition: any provider
  that publishes OIDC discovery can be an external IdP of type `oidc`, with no
  license. Its configuration is the issuer (https), client ID and client
  secret, and optionally the scopes (`openid profile email` by default), the
  claim used as the username (`preferred_username` by default), and whether to
  accept an email address the provider has not marked verified (off by
  default: such an address is not used). Sign-in uses the authorization code
  flow with PKCE and a nonce; the ID token must be signed RS256 or ES256 by a
  key from the provider's published key set. A linked account is tied to the
  issuer as well as the provider's user id, so pointing an IdP at a different
  issuer never signs its users into accounts linked through the old one.
- The external IdP admin API reports, per connector type, whether it needs a
  license (`GET /api/v1/console/external-idps/type-info`).
- The console Identity Providers form has the generic OpenID Connect type:
  issuer, client ID and secret, scopes, username claim, and the unverified-email
  switch with a warning about what turning it on risks. The issuer is checked
  for an https URL before saving, and a stored client secret is kept when the
  field is left blank.
- The connector type list in the console still lists types that need a
  license, but without one shows them disabled and marked *Enterprise*. A
  listed IdP whose type the running build has no connector for is labelled as
  such and cannot be enabled or edited from the list; it can still be disabled
  or deleted.
- An in-console integration guide for signing in to MXID through a generic
  OpenID Connect provider (`/admin/docs`, English and Chinese).
- Licenses have a grace period after expiry: 30 days by default, during which
  Enterprise features keep working. The console License page shows the days
  left, warns from 30 days before expiry and again from 7, and counts down
  through the grace period.
- **Remove license** on the console License page returns the instance to
  Community Edition. Before, the only way was to save an invalid token.
- A license can name the vendor key that signed it, and can be marked as a trial.

### Changed

- The database now also refuses two accounts whose e-mail addresses differ only in
  upper or lower case. **Upgrade note:** the migration stops if such duplicates
  exist, so the server does not start. Look for them before upgrading: `SELECT
  tenant_id, array_agg(id) FROM mxid_user WHERE email IS NOT NULL AND deleted_at IS
  NULL GROUP BY tenant_id, lower(email) HAVING count(*) > 1`. If the migration has
  already stopped, no user data was changed and its error lists the user ids: leave
  each address on one user, run `UPDATE schema_migrations SET version = 75, dirty =
  false`, and start again.
- Licenses are verified with the current vendor key (key id `2026-12`) only, the
  one 1.18.3 introduced. **Upgrade note:** see Upgrading above for the order of
  steps when coming from 1.18.2 or earlier.
- Second factors are harder to change from a session left open or stolen.
  Disabling TOTP asks for re-authentication, as deleting a passkey does.
  Adding a first factor (TOTP or a passkey) asks an account that has a password
  for it, unless the session just gave it. On the enrolment screen that policy
  forces, the sign-in just made counts, whether by password, external IdP,
  magic link or SMS code, so it asks only when that sign-in is no longer
  recent. Adding any factor no longer counts as a
  re-authentication. Once an account holds a factor, an earlier password
  re-authentication no longer counts, and adding the first factor ends the
  re-authentication window of the user's other sessions. Sessions open during
  the upgrade verify their factor once more. An unfinished TOTP setup works
  only in the session that started it and for 10 minutes, is never accepted
  as a second factor, and is dropped when a passkey is registered; setups left
  unfinished before the upgrade must be started again. Adding a first factor
  deletes backup codes generated before the account had one. Backup
  codes can only be generated while the account holds a second factor; the
  console account page says so and disables the button. API clients get
  `403` / `40330` (step up, then retry) for the first two and `403` / `40338`
  for the last. The console re-authentication prompt now takes the password
  of an account that has no second factor.
- Community Edition no longer limits the number of users, and a lapsed
  Enterprise license is no longer capped either. An Enterprise license issued
  with `max_users` is still enforced while it is active.
- The external identity provider framework (IdP configuration, upstream login,
  account binding and linking) now ships in Community Edition, and the
  console's Identity Providers page is available in every edition. The Lark
  (Feishu) and Teams connectors remain Enterprise.
- The external IdP license is checked per connector type: creating, or
  enabling, a Lark (Feishu) or Teams IdP needs the `external_idp` feature;
  generic OIDC does not. As before, an IdP set up under a license that has
  lapsed keeps signing people in and can still be disabled or deleted.
- The login pages no longer list external IdPs whose type the running build
  has no connector for, such as Lark rows left by an Enterprise install when
  Community Edition is running; they would only fail. The admin list still
  shows them.

## [1.18.7] — 2026-12-24

### Security

- SAML sign-out requests sent by POST are now verified like those sent by
  redirect, when the app has a signing certificate. On both, the request must
  also name the app's own entity ID as its issuer, a redirect may carry each
  SAML parameter only once, and the server acts only on the values it verified.
  A request that fails is refused and changes nothing. **Upgrade note:** an SP
  whose app has a certificate on file and which sends sign-out requests by POST
  must sign them: an XML signature by that certificate, which must not have
  expired, with RSA-SHA256, a SHA-256 digest and exclusive canonicalization. If
  such an SP cannot sign, remove its certificate from the app — unless the app
  encrypts assertions, which needs it. For either method, check that the entity
  ID on file is exactly the one the SP sends. For every app, with or without a
  certificate, a message that is not a SAML sign-out request, or that cannot be
  read, is refused and changes nothing.
- Opening a CAS or SAML sign-out address now asks the user to confirm unless
  MXID can tell that the user, one of its own sites or the app asked for it. The
  user is signed out at once in these cases:
  - the browser reports a visible page load, not an image, a frame or a
    background request, that was typed, bookmarked or opened from outside the
    browser, or that comes from MXID or a site under the same parent domain;
  - the same kind of page load by a link on one of the app's registered
    addresses, while the app is enabled;
  - a SAML sign-out request with a valid signature that was issued within the
    last five minutes, carries a `NotOnOrAfter` that has not passed and, if it
    names a `Destination`, names this app's sign-out address under the configured
    issuer URL. Clocks may differ by up to two minutes.

  Otherwise a signed-in user sees a page with a button that signs them out;
  without a session there is nothing to confirm and the browser goes on as
  before. A page the browser only loads ahead of time (prefetch or prerender)
  signs nobody out. **Upgrade note:** users will now see the page when the app
  hides where the link came from (for example with
  `Referrer-Policy: no-referrer`), when the sign-out link is on a site that is
  not registered for the app, and always when MXID is served over plain HTTP or
  the browser is too old to say where a request comes from. Signing out through a
  hidden image, frame or script request no longer works, not even from MXID's own
  site, except with a signed SAML sign-out request that meets the conditions
  above; link to the address instead. For SAML, registering the SP's certificate
  and signing sign-out requests avoids the page, but only for requests that meet
  the conditions above: an SP that sends no `NotOnOrAfter`, whose clock is off by
  more than about two minutes, or which has an old sign-out address on file gets the
  page when its request does not come from one of the app's registered addresses.
  The server log then gives the reason.
- A return address (`service`, `RelayState`) longer than 4096 bytes is now
  ignored on CAS and SAML sign-out, as if none had been sent.
- SAML sign-in to an app with assertion encryption on is now refused when the
  app has no SP certificate that can encrypt, which takes one with an RSA key, or
  when the switch (`encrypt_assertion`) is stored as anything but `true` or
  `false`; in some cases the assertion used to be sent unencrypted. Saving such
  settings is refused as well. **Upgrade note:** such an app stops signing users
  in until its settings are corrected. Before upgrading, check that every app that
  encrypts assertions has a valid RSA certificate, and look for switches of the
  wrong type: `SELECT a.id, a.code, c.key, c.value FROM mxid_app a CROSS JOIN
  LATERAL jsonb_each(a.protocol_config) AS c WHERE a.deleted_at IS NULL AND
  a.protocol = 'saml' AND lower(c.key) = 'encrypt_assertion' AND
  jsonb_typeof(c.value) NOT IN ('boolean', 'null')`. To correct one, open the app
  in the console, choose whether to encrypt and save. The console shows a switch
  stored as text as off, whatever the text says, so check that the choice is the
  one you want before saving. If `c.key` is not spelled exactly
  `encrypt_assertion`, the console cannot save these settings: remove that one as
  the next entry describes, by sending it as `null` to `PATCH /apps/:id/config`.
- Saving an app now refuses a protocol setting whose name differs from a known one
  only in upper or lower case, such as `Encrypt_Assertion`: sign-in would use it,
  but the checks made on saving did not see it. **Upgrade note:** an app already
  holding such a setting keeps working as before, but its protocol settings cannot
  be changed until that one is removed: send it as `null` to
  `PATCH /apps/:id/config`, with the correctly named setting if it is needed. No
  known name has an upper-case letter in it.
- A SAML sign-out request is now refused, and the user stays signed in, when the
  server cannot look up the app or cannot read the app's SAML settings.
  **Upgrade note:** settings holding a value of the wrong type, such as text
  where a number belongs, are unreadable in this sense; saving the app with the
  value corrected fixes it.
- Saving a SAML app now refuses an SP certificate (`sp_cert`) that is not a valid
  certificate, whether or not assertions are encrypted. **Upgrade note:** an app
  already holding such a value must have it corrected or removed before its other
  SAML settings can be changed.
- SAML sign-in and sign-out requests are limited to 64 KB of XML, however they
  are compressed, and a document type declaration is refused wherever it stands.
- A SAML sign-out return address (`RelayState`) with a user name in front of the
  host is no longer followed; the portal opens instead.
- In release mode the usual forms of a localhost or loopback address are now
  refused as issuer, portal and console URL: the server does not start on such an
  issuer or `server.portal_url`, and the external URLs setting accepts none of the
  three. This catches configuration mistakes and does not recognise every way to
  write such an address. Each must be an absolute `http(s)` URL. The replacement
  of a localhost URL's host by the one in the request, meant for development, is
  now off in release mode.
  **Upgrade note:** a release deployment stops starting if its issuer or portal
  URL has no `http://` or `https://` in front, if it sets `MXID_SERVER_PORTAL_URL`
  to localhost, or if it never sets it and runs on the localhost value of
  `configs/config.yaml` (the production config is not loaded). Set the variable to
  the portal's public URL; the shipped Compose file and Helm chart already do. A
  localhost URL already saved in the console's external URLs setting does not stop
  the server, but is now used as it is: sign-in redirects lead to that localhost
  address, which browsers elsewhere cannot open, and SAML and CAS publish it as
  their address. Before upgrading, open the setting and enter the public URLs, or
  clear them to use the server configuration.
- Changing a user's e-mail address in the console now clears its verified mark,
  as changing one's own address in the portal does, so OIDC `email_verified` is
  true only for an address its holder confirmed. Changing only upper or lower
  case keeps the mark. Addresses changed in the console before this release are
  not re-examined.
- Signing out of an OIDC app now revokes that app's tokens for the user under
  every subject strategy. It reports an error when a lookup or deleting the
  tokens fails. When it cannot tell which user the `id_token_hint` was issued
  to, it revokes nothing, the browser goes on as usual, and only the server log
  says so, naming the app. JWT access tokens already handed to an app stay valid
  there until they expire. **Upgrade note:** this can happen for sign-ins made
  before the upgrade. In an app that identifies users by username, with or
  without the suffix, or by email, nothing is revoked when no refresh token of
  that sign-in is found, even if the user has none at all for the app; access
  tokens still out then work until they expire. The same can happen when the
  user's username or email, or the app's subject strategy, has changed since. If
  two accounts share the email an app identifies users by, signing out with such
  a sign-in fails until one of them is changed. The app's emergency revoke ends
  all its tokens at once, and also replaces its client secret.

### Fixed

- "Logins today" on the dashboard could disagree with the last day of the login
  trend when the server and the database ran in different time zones. Both now
  follow the time zone of the administrator's browser.
- Audit entries for issued OIDC tokens now carry the user as actor and the app as
  resource; both columns used to be empty. Tokens issued to an app on its own
  behalf still have no actor. Existing entries are unchanged. These entries hold
  no user name, so the audit page and the dashboard show the user ID, as they now
  do for any entry with an actor but no name.
- The dashboard's recent audit list no longer fills up with generic API entries,
  which the audit page already hides by default.
- Signing in to a CAS app whose service address has a query of its own
  (`?a=1&b=2`) lost everything after the first `&` on the way through the login
  page, so the sign-in failed or returned to the wrong address. The address now
  arrives intact.
- SAML sign-out ignored the SP's return address (`RelayState`) and opened the
  portal whenever the SP's entity ID differed from the app code, which is nearly
  always. It is now followed when the request names the app's own entity ID and
  the address is on the host of its registered sign-out or ACS URL.
- Restoring a deleted user whose username or phone number now belongs to another
  user answered `500`. It now says which one is taken (`409`), as for the e-mail
  address.
- Confirming an e-mail address or changing an avatar could undo a change made to
  the same account at the same moment, such as a new e-mail address or password.
  Both now write only their own fields.
- Editing a user in the console, or one's own profile in the portal, could undo
  a change made to the same user at the same moment, such as a new password or a
  disabled account, and could bring back an account that had just been deleted.
  Only the fields that were changed are written now.
- Signing out through OIDC without a return address opened the root of the
  server's own address; it now opens the configured portal. A
  `post_logout_redirect_uri` that is not registered for the client left the
  browser on a page of raw JSON; it now opens the portal, the user stays signed
  in, and the unregistered address is still never followed.
- The server log no longer contains full e-mail addresses when a magic link or
  password-reset mail cannot be sent. It names the user id, or a masked address
  when no account was resolved.

### Added

- The console dashboard now also shows live sessions, organizations, groups and
  identity sources; enabled accounts and apps unused for 30 days; access requests
  and offboardings waiting for an administrator; sign-ins by hour of day; sign-in
  failures by reason; second factors in use; change against the previous period;
  and a health panel with the license state, the next expiry of the OIDC signing
  key and SAML signing certificates, and whether outgoing mail is on. The accounts
  and source addresses with the most failed sign-ins appear only for
  administrators who may read the audit log. Dormant apps include SAML and CAS
  apps that people open from the app's side, because such sign-ins are not
  recorded; the card says how many those are. "Unused for 30 days" means enabled,
  created before the last 30 calendar days, today included, and without recorded
  activity in them: for an account a sign-in, an app opened from the portal or an
  OIDC token issued, for an app the latter two. Newer accounts and apps are not
  counted.
- OIDC apps can register more than one address to return to after signing out:
  `post_logout_redirect_uris` in the app's protocol settings, up to 20 absolute
  http(s) URLs, in addition to the logout URL. An address must match exactly,
  except that a native client may use any localhost or loopback address, on any
  port, whose path and query are those of a registered one. For now the list can
  be set only through the API (`PATCH /apps/:id/config`).

### Changed

- Dashboard figures will differ after the upgrade. Active users now include
  people who opened an app or were issued an OIDC token, not only those who
  signed in, and the week and month count whole days including today. "Last 7
  days" and "last 30 days" mean that many calendar days, today included, in every
  card and chart. "Top apps" adds OIDC tokens issued to portal launches and shows
  the two apart.
- `GET /api/v1/console/dashboard/overview` accepts `tz`, an IANA time zone in
  which days are counted (UTC when missing or unknown). `range` accepts 7 and 30;
  any other value now means 7.
- Sign-ins from private, loopback, link-local and carrier-grade NAT addresses are
  shown as "Internal network" in the dashboard's country chart instead of
  "unknown".
- The dashboard's "Export CSV" button is now called "Export audit log", which is
  what it has always exported.
- Dynamic group rules on `username` and `email` now ignore upper and lower case
  for "equals" and "not equals", as the other operators on these fields, sign-in
  and uniqueness already did. Rules on other fields are unchanged.
  **Upgrade note:** group membership, and any access that depends on it, can
  change without further action, within about 30 minutes of the upgrade. A group
  with an "equals" condition can gain a user whose username or e-mail differed
  from the value only in case; one with a "not equals" condition can lose such a
  user. List the rules to review before upgrading: `SELECT g.tenant_id, g.id,
  g.name, r.status, c->>'field' AS field, c->>'cmp' AS cmp, c->>'value' AS value
  FROM mxid_user_group_rule r JOIN mxid_user_group g ON g.id = r.group_id CROSS
  JOIN LATERAL jsonb_array_elements(r.expr->'conditions') AS c WHERE g.deleted_at
  IS NULL AND c->>'field' IN ('username', 'email')`; `eq` and `ne` are the ones
  affected.

## [1.18.6] — 2026-12-24

### Fixed

- Signing out through CAS or SAML left the browser on a page of raw JSON when
  the sign-out link carried no return address (`service` or `RelayState`), or
  one the app does not have registered. It now opens the portal instead.
  Registered return addresses are still followed as before.
- E-mail addresses no longer depend on upper or lower case. An account stored
  as `Alice@Example.com` never received a magic link or password-reset mail and
  could not sign in as `alice@example.com`, while a second account could take the
  same address in another case. Sign-in and mailed links now find the account in
  any case and write to the address on file. Creating, editing or restoring a
  user, changing one's own address and automatic account creation all treat a
  case variant as taken. An address that several existing accounts share in
  different cases now signs in to none of them and receives no links until only
  one keeps it; signing in by username still works.

## [1.18.5] — 2026-12-23

### Security

- Signing in through an external identity provider, with an SMS code or with an
  emailed link now refuses disabled and locked accounts, as password sign-in
  does. So does the second step of password sign-in, for an account disabled or
  locked after its password was accepted.
- Automatic account creation on external sign-in is now refused when the email
  or phone the identity provider reports already belongs to a disabled or locked
  account.

## [1.18.4] — 2026-12-23

### Security

- CAS sign-in now enforces app access policies, as OIDC and SAML do, and so does
  issuing CAS proxy tickets. **Upgrade note:** a CAS app with no access policy
  is now denied to everyone — add a policy before upgrading.

### Fixed

- The portal app list left apps out when the catalogue held more than 100, and
  its sidebar counts could disagree with it. Both now come from the same set:
  every enabled app the user may open, up to the 1,000 newest.

## [1.18.3] — 2026-12-23

### Changed

- The embedded license verification key was replaced. Licenses issued before
  this release stop verifying on upgrade, and the installation falls back to
  Community features until a newly issued license is activated.
  **Upgrade first, then activate the new license:** in this release and
  earlier, submitting a license that fails verification overwrites the stored
  one, so a new license pasted before the upgrade removes the working one.

## [1.18.2] — 2026-12-18

### Fixed

- SAML assertions were encrypted whenever the app had an SP certificate,
  whatever "Encrypt assertion" said — and importing SP metadata fills the
  certificate in. An SP holding no decryption key, AWS IAM among them, then
  refused every sign-in. The setting now decides: off (the default) sends a
  signed, unencrypted assertion; on encrypts it with the SP certificate.
  **Upgrade note:** an app with an SP certificate and encryption off was
  receiving encrypted assertions until now and receives unencrypted ones from
  this release; if that SP requires encryption, turn "Encrypt assertion" on.
- Saving a SAML app with "Encrypt assertion" on and no SP certificate is
  refused with a message saying why. It used to save, and the assertion then
  went out unencrypted.
- User group "Add member" search returned the same first page of users for
  any query, so a user outside it could not be found or added. It now
  searches.
- A user group's members opened in a panel below the whole group list,
  off-screen on a long list, so the member button looked dead. Members now
  open in a side drawer, and the member count reads as a button.
- Binding app roles: the subject picker listed only the first 100 users or
  groups and took one at a time. It now searches the server and takes
  several at once; subjects already bound to the role are shown but not
  selectable, and a partly failed batch names the subjects that failed.

### Added

- User group "Add member" can tick several users and add them in one step.

## [1.18.1] — 2026-12-18

### Fixed

- Importing SAML SP metadata by URL failed with "Failed to fetch" for SPs
  that send no CORS headers, AWS among them, because the browser fetched the
  URL. The server now fetches it: https only, through the SSRF guard (public
  addresses only, re-checked on every redirect), at most 256 KB within 10
  seconds. A refused or failed fetch says why.

## [1.18.0] — 2026-12-18

### Added

- SAML apps can sign users straight into AWS IAM roles, for AWS accounts where
  IAM Identity Center is not an option. Each app role takes an optional SAML
  value (app → Roles), sent in the SAML role attribute instead of the role
  code — for AWS, a `<role ARN>,<provider ARN>` pair of up to 1024 characters.
  OIDC and CAS still send the code. A user bound to roles in several accounts
  gets AWS's role picker. The AWS guide in the console covers the setup.
- SAML apps can add fixed attributes to every assertion (SAML settings →
  Static Attributes), for service provider settings that are constants, such
  as AWS's console session length. At most 20; a name may not repeat one the
  app already sends. Saving anything else is refused with a message saying why.

## [1.17.1] — 2026-12-18

### Added

- SAML apps take an optional default RelayState (app SAML settings → Default
  RelayState). When the app is opened from the portal, it is sent to the
  service provider with the assertion, so the launch can land on a specific
  page instead of the SP's home page — for example an AWS IAM Identity Center
  shortcut link that opens one account and permission set. Sign-ins started at
  the service provider keep the RelayState it sent. The value must be an
  absolute https URL of at most 2048 characters; saving anything else is
  refused.

### Fixed

- The captcha on the portal and console sign-in pages can be answered again.
  Since 1.16.0 the captcha has 6 characters, but both input boxes still
  stopped at 5, so every answer was rejected; users who kept refreshing then
  hit the captcha rate limit and saw only "could not load the captcha". The
  inputs now take 6 characters, and when the limit is hit the box says how
  many minutes to wait.
- The AWS guide in the console no longer says users can be SCIM-provisioned
  into IAM Identity Center or that the console session follows the assumed
  role. MXID does not sync users or groups there; they are created by hand. A
  console session lasts the permission set's session duration and the access
  portal session follows the Identity Center setting.
- A SAML RelayState containing `&` or `#` is no longer cut short when the user
  has to sign in first. It was copied into the portal login address unescaped,
  so the part after the first `&` or `#` was lost on the way back.
- "Remember me" now keeps you signed in. It used to lengthen only the
  browser cookie, while the session behind it still ended at the ordinary
  absolute timeout (24 h by default), so ticking the box changed nothing. A
  remembered password or TOTP sign-in now lasts for the configured remember-me
  duration (Settings → Security, default 168 h), for the portal or console
  session and for the SSO session alike. The idle timeout still applies: a
  remembered session left unused for longer than it signs out as before.
  Sessions created before the upgrade are not extended.
- Disabling, locking or deleting a user now reaches every one of their
  sessions. Each sign-in reset the per-user session index to the current
  absolute timeout, so after an administrator shortened that timeout the index
  could expire before older, longer sessions it listed, leaving them outside
  the revocation. The index now only ever lengthens.

### Changed

- SAML assertions now carry `SessionNotOnOrAfter`, taken from the app's
  session TTL (default 8 h) and never later than the user's MXID sign-in. The
  setting existed before but never reached the service provider. **After
  upgrading**, a service provider that honours the attribute ends its session
  at that time: one that used to keep users signed in for longer now asks them
  to go through SSO again after 8 hours, and AWS IAM Identity Center keeps the
  shorter of this and its own access portal setting. Set an app's session TTL
  higher to lengthen it, or to 0 to stop sending the attribute. The value must
  be 0 or 300–7776000 seconds; saving anything else is refused.
- The remember-me duration must be between 1 and 720 hours; saving the
  security settings with a value outside that range is refused. A value stored
  earlier above 720 hours is treated as 720.

## [1.17.0] — 2026-12-12

### Added

- OIDC resource indicators (RFC 8707) for gateways such as an MCP gateway.
  Register a resource server under Console → Resource servers, list it in an
  OIDC app's allowed resource servers, and that app can request an access token
  bound to it: a short-lived JWT (60–600 s, default 300) whose `aud` is the
  resource identifier and which carries `token_use: "access"`. The resource,
  the app's allowlist, the user's access to the app and the account's status are
  re-checked at authorization, code exchange and every refresh; any failure is
  `invalid_target`, with the reason recorded in the audit log (refusals at the
  authorization endpoint at most once per app per minute). An app with an
  allowlist must have JWT access tokens on, must use PKCE with S256 on every
  authorization request (whatever its `pkce_required` says), and all its access
  tokens — bound or not — get the short lifetime. The token's `sub` is the internal user id,
  and the id_token issued with it also lists the resource in `aud`; the
  gateway must tell them apart as the guide describes. Apps without an
  allowlist are unaffected. The identifier's scheme and host are matched
  case-insensitively and stored lowercased; the path must match exactly, and
  the token's `aud` is always the registered form.
  See `docs/integrations/mcp-gateway.md`.
- OIDC authorization responses carry the issuer as `iss` (RFC 9207), on
  success and error alike, in the query, the fragment or the form_post page,
  and discovery advertises `authorization_response_iss_parameter_supported`.
  A client can now verify which authorization server answered before it
  redeems the code. Clients that do not check `iss` ignore it.
- OAuth Client ID Metadata Documents (CIMD), the client registration the MCP
  authorization spec recommends. Create an OIDC native app with a client
  metadata document URL: the URL is the client_id, and the redirect URIs and
  token endpoint auth method (`none`, or `private_key_jwt` with inline `jwks`)
  come from the document the client publishes. The document is fetched and
  validated when the app is created, then cached per `Cache-Control`
  (5 min–24 h); only registered URLs are ever fetched, through the outbound
  SSRF guard, without following redirects. Discovery advertises
  `client_id_metadata_document_supported`, and the consent page shows the
  client's host. Documents using shared secrets or `jwks_uri` are refused.
- Resource servers can declare their own scopes (Console → Resource servers),
  each with a description shown on the consent page. An app allowed the
  resource may request them; a token bound to the resource carries the granted
  ones in a `scope` claim (RFC 9068), for the gateway to authorize on. Scopes
  of another resource, or requested without a resource, are dropped, and every
  issuance and refresh recomputes them against what the resource declares now,
  so removing a scope stops it at the next refresh. A client wanting a further
  scope authorizes again, and the user approves it on the confirmation page,
  which lists every requested scope with its description. Names are unique per
  tenant and may not be standard OpenID Connect scopes. A resource that
  declares none issues the same token as before.
- OIDC token exchange (RFC 8693), so a gateway can call an upstream service as
  the signed-in user instead of through a shared service account. An app with
  token exchange on (Console → app → OIDC settings) may trade a user's access
  token, bound to one of its exchangeable resource servers, for a token bound
  to one of its allowed resource servers: same `sub`, `preferred_username` and
  `groups`, `client_id` and an `act` claim naming the app, `scope` from the
  app's exchange scope mapping (gateway scope → upstream scopes, applied only
  to scopes the original token holds and both resources still declare; no
  mapping, no scope), and a lifetime no longer than the original's. The app's own roles and mapped
  claims are not carried over.
  Only JWT access tokens can be exchanged, never refresh tokens, id_tokens or
  tokens that were themselves exchanged; only access tokens are issued. The
  target is named in `audience`, spelled exactly as registered (`resource`,
  if also sent, must match). The
  original token, its app, the user's status and access to both apps, and
  both resources are checked again on every exchange. The app authenticates
  with `client_secret_basic`. Each exchange and refusal is audited
  (`oidc.token.exchanged`, `oidc.token.exchange_denied`). A resource server
  listed as exchangeable cannot be deleted while listed.

### Changed

- Request bodies are capped at 1 MiB, except avatar updates (8 MiB) and icon
  and logo uploads (4 MiB). A request declaring a larger body is refused with
  413 and code 41301 before it is read; a streamed one is cut off at the cap.
  The limits sit behind any reverse proxy's own.
- Images: the backend runtime is Alpine 3.24 and the web image builds on
  Node 24; building the SPAs needs Node 22 or later. The Helm chart's
  dependency-wait init container uses busybox 1.38. The OIDC engine is
  zitadel/oidc 3.55.1. The console and portal move to lucide-react 1,
  framer-motion 15, i18next 27 and, for the dashboard charts, recharts 3.
  Console authorization runs on Casbin v3 (gorm-adapter 3.41); the policy
  model and the `casbin_rule` table are unchanged.
- Successful OIDC token issuance and refresh are now recorded in the audit log
  for every app, with the client, scope and (when bound) resource. Expect more
  audit volume on busy relying parties. The entry is written when the token is
  stored, just before it is signed, so a signing failure still leaves one.
- A claim mapper can no longer put `token_use` or `jti` into an id_token or the
  userinfo response, and saving an OIDC app refuses a mapper that emits
  `token_use`, `jti`, `azp`, `iss`, `sub`, `aud`, `exp`, `iat`, `nbf` or
  `client_id`. An app that already has such a mapper must remove it before its
  protocol config can be saved again.

### Fixed

- The portal's consent page now lists the scopes the app asks for. It sent
  them in a form the server did not read, so the list was always empty.
- Go 1.26.12 and updated dependencies close the vulnerabilities the scan found
  reachable: GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7039 and
  GO-2026-7037 (standard library and `golang.org/x/net`), GO-2026-6909
  (`crewjam/saml`), GO-2026-6821 (`goxmldsig`), GO-2026-6817 (`etree`) and
  GO-2026-6810 to GO-2026-6813 (`go-jose`). The console and portal take
  react-router 7.18.7 and axios 1.22, which fix advisories in react-router and
  in axios's `follow-redirects`.
- OIDC issuer metadata is now served at the RFC 8414 and OpenID Connect
  Discovery path-insertion URLs, `/.well-known/oauth-authorization-server/protocol/oidc`
  and `/.well-known/openid-configuration/protocol/oidc`, and at
  `/protocol/oidc/.well-known/oauth-authorization-server`. Those URLs used to
  return the portal's HTML page with status 200, so clients that look there
  first, MCP clients among them, failed discovery unless the metadata URL
  was configured by hand. The Helm chart and the production nginx config route
  both prefixes to the backend; a reverse proxy of your own needs the same two
  routes (see `docs/DEPLOYMENT.md`).

## [1.16.0] — 2026-11-12

### Security

- Fixed several authentication and authorization flaws: a bypass of the login
  challenge, a brute-force counter that was never enforced, a forced
  password-change gate that single sign-on ignored, administrative actions that
  did not compare privileges against their target, and endpoints that acted or
  returned data without checking the caller's entitlement. Instances on 1.15.1
  and earlier are affected; upgrade.
- Go 1.26.11 (GO-2026-6859). The vulnerability scan now covers only the packages
  the release image is built from.

### Changed

- Repeated failed sign-ins on one account get progressively slower, up to a
  ceiling. The response stays identical to any other failed sign-in and no
  session is revoked. The built-in administrator is exempt.
- Administrative actions on another account refuse a target whose privileges are
  not a subset of the caller's; only a super administrator may act on one.
- Console forms use the shared components. Fixes dark-mode inputs, table headers
  wrapping on narrow screens, and dialog and drawer overlays.

## [1.15.1] — 2026-11-04

### Fixed
- The OIDC discovery document went out with two `Access-Control-Allow-Origin`
  headers, and a browser refuses a response carrying more than one — every
  relying party whose origin is allowed failed at discovery, before it could
  reach the authorization endpoint. Reported from a deployment as
  "oidc: failed to fetch".

  Two faults combined, both now fixed:

  - Discovery is buffered so implicit-flow entries can be stripped from it, and
    the buffered headers were replayed onto the real response with `Add`.
    Anything the surrounding middleware had already set stayed, and the
    buffered copy was appended beside it. A buffered response must not overrule
    middleware that ran outside it, so the replay now leaves such headers
    alone — this is the general rule, not a patch for one header.
  - The library's own CORS was never actually switched off. The option meant to
    disable it was passed an empty options struct, which the library treats as
    "configured" and the CORS package treats as "allow every origin", so the
    protocol endpoints answered `*` to anyone who asked. Passing nil is what
    disables it.

  Only discovery showed the doubled header, because only discovery is buffered.
  The other protocol endpoints were quietly answering `*` instead.

### Changed
- `/jwks`, `/userinfo` and discovery no longer answer `Access-Control-Allow-Origin: *`.
  They reflect only origins derived from registered redirect URIs, which is what
  the CORS middleware was always meant to decide alone. A browser-side client
  whose page origin is not covered by its own registered redirect URI loses
  access it previously had by accident; a server-side relying party sends no
  Origin header and is unaffected.

## [1.15.0] — 2026-10-21

### Changed
- An expired password no longer refuses the login. It used to answer 403 and
  stop there, which was a dead end for the person at the prompt: the
  self-service change needs a session they were never given, the reset link
  needs SMTP a deployment may not have configured, and what remained was an
  administrator resetting it by hand — which does not scale and is not
  available at 2am. Relying on the user having linked an external directory is
  no answer either, since many have not. Someone whose password has expired has
  just proved they know the current one, which makes them precisely who may
  choose the next one. So the login now succeeds and the obligation rides on
  the session: the forced-change gate confines them to the change-password
  route until they pick a new one, after which the gate clears itself. MFA is
  unaffected — the second factor is still required before any session exists.

### Fixed
- A session owing a forced password change was still bridged into a protocol
  SSO session, so the gate held the user out of their own profile page while
  letting them single-sign-on into every downstream application — the one place
  the forced change actually matters. The gate guards MXID's own SPA surfaces;
  the protocol endpoints read a different session and could not see the
  obligation. Such a session is no longer bridged; a protocol session is issued
  on the next login, once the debt is settled. This affects every
  administrative password reset, not only expiry.
- Go toolchain raised to 1.26.10 for GO-2026-6809 (`crypto/x509` distrusting
  compromised intermediate certificates), which the TLS handshake in the mailer
  reaches. Disclosed between 1.14.1 and this release.
- The vulnerability scan ran against whatever Go the developer happened to have
  installed rather than the one the release images are built with, so a newer
  local Go that already carried a fix would hide a standard-library
  vulnerability the shipped binary still had. It now pins the toolchain to the
  one in `go.mod` and prints which it used.
- The forced-password-change gate re-checks the debt on every request so it can
  clear itself once settled, and that re-check knew only about the
  `must_change_pwd` column. An expired password therefore marked the session at
  login and had the mark cleared by the very next request, sailing past a gate
  that believed nothing was owed. Both halves now compute the answer in one
  place.
- The password-expiry window was read from the boot configuration, so an
  administrator who changed it in the console found it took effect only after a
  restart. It now reads the runtime setting, like the rest of the password
  policy.

## [1.14.1] — 2026-10-20

### Fixed
- The dashboard reported MFA coverage above 100% — a figure that is not merely
  wrong but visibly impossible. The numerator counted every non-deleted user
  holding a verified factor while the denominator counted only ACTIVE users, so
  a disabled or locked account that had enrolled padded one side alone. The
  metric answers "of the people who could sign in, how many hold a second
  factor", so an account that cannot sign in belongs on neither side.
- Dashboard counts of applications, organizations, groups and identity sources
  included soft-deleted rows, as did the apps-by-protocol chart. These are
  `.Table()` lookups and GORM's soft-delete scope keys off the model type, so
  it never applied. An operator who deleted two identity sources kept reading
  the old number with nothing to suggest it was stale.

## [1.14.0] — 2026-10-20

### Fixed
- A user who only ever signed in through an external identity provider had an
  empty login history: the history table is written by the password engine, and
  a federated sign-in never reaches it. Login history now records federated
  sign-ins too — on both the portal and the admin-console paths — filed under
  the provider ("lark", "teams") rather than a generic "external", so an
  operator can tell which directory was used. This matters beyond the screen:
  conditional access reads the same table to decide whether a sign-in comes
  from a new country, an impossible journey or an unseen device, so a
  federated-only user gave it no baseline at all and every sign-in of theirs
  was silently assessed as the first one. The console path was the starker
  half — the account with the most privilege was the one leaving the least
  trace.
- Conditional access never saw a federated login. The device was never
  remembered, so an external-only user's device history stayed empty and each
  of their sign-ins read as an unseen device; and the assessment never ran, so
  a sign-in from a new country or an implausible journey left no record.
  Federated logins now feed the same device history and the same assessment as
  local ones, sharing the device cookie rather than starting a second one. Note
  what this does NOT change: the verdict is still discarded, exactly as the
  local login path discards it — conditional access has never forced a second
  factor on any path, and making federated logins the first place it does is a
  separate decision, not a side effect of giving it data.
- Three flags did not survive being stored. Each carried a GORM `default` tag,
  and GORM treats a field holding the Go zero value as "not supplied" when it
  has one: the column is dropped from the INSERT and the database default wins,
  so the value an administrator chose never reached the table and nothing
  anywhere reported the disagreement. The defaults now live in the service
  layer, which already applied them when a request omits the field; the column
  defaults stay for rows written outside it. Existing rows are unchanged.
  - An external IdP created with automatic account creation turned OFF stored
    it ON. This is the one that decided something: it is the safety catch
    during a directory migration, and it was being quietly re-armed. (EE)
  - An application registered as third-party stored as first-party. Nothing
    reads that flag today — the consent screen runs off a one-time
    confirmation token — so no authorization decision was affected; what was
    affected is every stored row, on the day the flag does start deciding
    something.
  - A login-history row written without a stage was filed as a password login.
    Nothing about such a row looks wrong on sight, which is what made it worse
    than an empty value: a federated sign-in would read as a local one. No
    caller omits the stage today; this removes the way a future one would be
    disguised rather than caught.

## [1.13.1] — 2026-10-20

### Fixed
- An account provisioned from a federated login kept the domain the provider
  attached to the username, with the `@` turned into an underscore:
  `someone@example.net` became the account `someone_example.net`. Provisioning
  and linking disagreed about what the identity provider's username is — the
  link matcher reduces it to its bare form, auto-create did not — so an account
  created one way was invisible to a match made the other way. Both now use the
  same reduction.
- The case-insensitive username index shipped in 1.13.0 also covered
  soft-deleted rows, so a deleted account kept its username forever and the
  name could never be reused. That is the defect 000047 had already removed
  once, reintroduced by a migration whose comment claimed to mirror the
  existing scope and did not: the app-level pre-check excludes soft-deleted
  rows, so it passes, and the insert then hits the index and reaches the caller
  as a generic 500 rather than "username exists". The index is now partial on
  `deleted_at IS NULL`, matching the plain-username, email and phone indexes
  beside it. Live accounts still collide case-insensitively, which was the
  point of 1.13.0.

## [1.13.0] — 2026-10-20

### Changed
- An external identity is now matched to an existing account by USERNAME,
  case-insensitively, after dropping any domain the provider attached. It was
  matched on the full email address, which fails precisely when it is needed:
  an organisation moving between identity providers routinely moves mail
  domains at the same time, so the same person is `someone@old.example` in one
  directory and `someone@new.example` in the other, and no address ever
  matches. The username survives that move.
  The key is wider than an email address, and that is affordable here for one
  reason: the match decides whether to SHOW a prompt, and the prompt is
  answered with the candidate account's own TOTP code. A wider key cannot hand
  anyone an account; it can only offer the wrong one, and a wrong offer dies at
  the code. An account with no email address is linkable now too, which the
  previous key silently excluded.

### Added
- Usernames are unique per tenant without regard to case, and sign-in accepts
  whichever casing was typed. `alice` and `Alice` are one person, so they are
  one account — the previous constraint was case-sensitive, so both could
  exist, and once they do every lookup has to guess which one was meant. The
  state is now unreachable rather than handled. An account created as `Alice`
  that refuses `alice` at sign-in is, to the person in front of it,
  indistinguishable from a wrong password.
  The migration fails rather than proceeds if a tenant already holds two such
  usernames: which of the two is the person is a question only an administrator
  can answer, and answering it here would mean deleting an account inside a
  migration.

### Fixed
- Native controls stayed light on the dark theme. A `<select>`'s option list,
  the date picker and the scrollbar are painted by the browser, not by CSS, so
  no class reaches them — only `color-scheme` does, and neither app declared
  it. The closed control looked right (Tailwind's preflight leaves it
  transparent, so it took the surface behind it) and the mismatch appeared the
  moment the list opened: an option list on white, with the dark theme's pale
  ink on it. Both apps now declare `color-scheme` alongside their palettes.
  Ten hand-written `<select>` elements also carried no surface or ink token —
  including the provider picker in the add-identity-source dialog, which is
  the one control an operator meets before any IdP exists. The app-management
  page's local copy of `INPUT_CLASS` had drifted from the shared one by
  exactly those two classes; the copy is gone.

## [1.12.0] — 2026-10-19

### Added
- A federated sign-in whose external identity matches an existing account now
  offers to link it instead of quietly creating a second one. The shape this
  exists for is a provider migration: someone's new IdP meets the account their
  old one created, and under the previous behaviour they got a brand-new empty
  profile while their roles, groups and app access stayed on an account they
  could no longer reach — and the relying parties downstream saw a different
  `sub`, so their records pointed at the orphan.
  Matching is on email, never username. The username an IdP reports follows
  that IdP's own conventions (an `en_name` or a mobile number from one, a
  `userPrincipalName` with a domain attached from another), so two records for
  the same human routinely disagree; `UNIQUE(tenant_id, username)` is also
  case-sensitive, so `alice` and `Alice` can both exist and "obviously
  the same person" stops being obvious. Two accounts on one address, or a match
  that already signs in through the same provider, are refused rather than
  guessed.
  **The match only produces a prompt; a TOTP code belonging to the matched
  account is what authorizes the link.** That is deliberate, and it is what
  makes it safe to key off an attribute the identity provider reports: someone
  who can set that email at the IdP reaches a prompt, not an account. The
  pending identity is parked server-side for ten minutes, single-use, and the
  account it will bind to is read from that parked entry — never from the
  request. Detection runs before the auto-provisioning decision, so turning
  auto-provisioning off (the right setting during a migration) no longer also
  blocks everyone it was meant to protect.
  Proof is a TOTP code and not a password on purpose: an account provisioned by
  an external IdP has no usable local password at all, so offering one would
  cover a fraction of the people who need this while adding a password-guessing
  surface to a route that has no session yet. A matched account with no enrolled
  factor is a dead end it cannot solve alone — enrolling needs a session, and a
  session is what it was trying to get — so that case says to ask an
  administrator rather than returning a server error or inviting a retry that
  cannot succeed.
  Bindings made this way are audited distinctly from a portal self-service
  bind. The stored row is identical, so the audit action is the only place the
  difference between the two trust paths survives.
- A claim mapper can now read a user's external identity ids:
  `user.identity.<provider>.<field>`, where provider is a `provider_type`
  (`lark`, `feishu`, `github`, …) and field is one of `external_id`, `user_id`
  or `union_id`. This closes a gap that made an otherwise-present id
  unreachable: a Lark id has been stored on every binding all along, but the
  only nested source a mapper could address was `user.detail.*`, which reads
  `mxid_user_detail` and nothing else. The immediate use is a relying party
  @-mentioning someone in a Lark bot message, which the Lark API will only do
  for an `open_id` or a `user_id` — never an email address.
  Deliberately an allow-list of three id fields rather than the stored
  provider profile, which also holds the subject's email, phone and name:
  addressable arbitrary keys would turn per-app configuration into a
  data-export surface. The lookup runs only for an app that configures such a
  mapper — every id_token, userinfo and introspection response passes through
  this code, and the apps with no use for an external id should not pay a
  query for it. A missing binding, or a failed lookup, emits no claim rather
  than failing the token.
- `user.id_string` emits the user id as a decimal string. `user.id` keeps
  emitting a JSON number, which is wrong for any relying party that parses
  with JavaScript — a snowflake is ~3.9e17, past 2^53, so `JSON.parse`
  silently returns a neighbouring integer. The old source is left alone
  because apps are configured against it; new configuration should use this
  one. Both shapes are now asserted by tests, so neither can be "tidied" into
  the other.

### Fixed
- The console's own integration guides told operators to configure
  `{"claim":"groups","source":"user.groups.codes"}` in six places, and the
  Grafana guide flagged it as required ("otherwise everyone is Viewer"). That
  path has three segments, which claim-source resolution has always ignored,
  so the instruction was silently inert — and the claim it was supposed to
  produce comes from requesting the `groups` scope, needing no mapper at all.
  The guides now say to request the scope, and `docs/integrations/README.md`
  carries the full list of valid sources, which had already recorded that this
  path was invalid while the in-app guides contradicted it.

## [1.11.0] — 2026-10-15

### Security
- The Go toolchain moved from 1.26.8 to 1.26.9 and `golang.org/x/net` from
  v0.57.0 to v0.60.0, clearing seven advisories across `net/http`,
  `net/textproto`, `crypto/tls` and `x/net`. The call paths were reachable, not
  theoretical: the SAML metadata import and the CAS attribute encoder both reach
  the affected HTTP/2 writer. Thirteen pins move together — both editions'
  `go.mod`, the `gormtaglint` helper module, the runtime and dev Dockerfiles, the
  dev compose and cluster manifests, the EE smoke image and the four CI
  workflows — because letting any one of them lag is how the editions drifted
  three patches apart once before. `x/sync`, `x/sys`, `x/term` and `x/text`
  follow as transitive updates.
- CORS on the OIDC endpoints is now decided by the registered applications
  instead of being open to every origin. The upstream library ships
  `AllowOriginFunc` returning true for ALL origins together with
  `AllowCredentials` — credentialed cross-origin access to the protocol
  endpoints from any site on the internet — and that default was in effect. It
  is replaced with an allow-list derived from the registered redirect URIs,
  which also means onboarding a relying party needs no change to MXID's own
  configuration: an origin already trusted to receive an authorization code is
  trusted to present it back. `Access-Control-Allow-Credentials` is never set
  here; these endpoints authenticate with a code, a client secret or a bearer
  token, never the session cookie, so withholding it means a mistake in the
  origin comparison still cannot hand a session to a third party.

### Removed
- The legacy `/apps/:id/access` console endpoints are gone. They wrote the
  pre-policy `mxid_app_access` table, which no authorization decision has read
  since access policies arrived: granting through them returned 200, recorded an
  audit entry, and changed nothing. A no-op authorization API is worse than an
  absent one — the operator believes access was granted and the user is still
  refused, with nothing in the response saying so. Access policies
  (`/apps/:id/access-policies`, `/app-groups/:id/access-policies`) are the only
  path and have been what the console uses throughout. The table and its rows
  are left in place; the decision to drop them is separate from removing the
  code that writes them.

### Fixed
- Public clients could not exchange their authorization code at all. The engine
  read `token_endpoint_auth_mode` and `id_token_ttl` from `protocol_config`,
  while the console, the onboarding templates and the OIDC registration
  metadata all use `token_endpoint_auth_method` and `id_token_lifetime`. Close
  enough to pass review, different enough that the value never arrived: every
  SPA and native client — which the console creates with `"none"` — fell
  through to the `client_secret_post` default and was rejected with
  `invalid_client`, a correctly configured app that could not work and no error
  naming the cause. The engine now reads the registration names and keeps
  reading the old ones, so existing apps lose nothing.
  `verify-protocol-fields` gained the edge it was missing: it compared the
  console form against the engine (both said `mode`) but never the onboarding
  templates, which is where the mismatch lived.
- The OIDC CORS allow-list was empty in practice. It is built from the
  registered redirect URIs, and that query runs under a preflight — a
  cross-origin request with no session, therefore no tenant in the context.
  `tenantscope` is fail-closed for tenant-scoped models, so the query errored
  and every registered origin was refused. It now runs with a system scope, as
  the other IdP-level reads do, and a failed lookup is logged rather than
  silently leaving the list empty: the symptom was a generic browser CORS block
  with nothing on the server pointing at the cause.
- A public client could not complete its code exchange from the browser. The
  global CORS middleware aborted every `OPTIONS` before the protocol layer saw
  it, so the token endpoint's preflight came back `204` with no
  `Access-Control-*` headers and the browser never sent the POST. `GET` requests
  reached the protocol layer and looked correct, which made the failure look
  specific to the token endpoint. The middleware now leaves `/protocol/` to the
  subtree that answers for it.
- Emergency revoke missed every token issued before it existed. It drove off a
  reverse index that `indexAdd` writes only when a token is ISSUED, so tokens
  minted by an earlier version had no entry: the revoke reported zero users and
  returned success while those tokens stayed live, and the operator reading that
  zero could not tell it apart from "nothing to revoke" — during exactly the
  incident the action exists for. It now takes the union of that index and a
  cursor scan of the forward `oidc:utk:*:<client_id>` keys, so a zero means
  zero. The scan is `SCAN`, never `KEYS` (the keyspace is shared with sessions
  and tickets), bounded in cursors, confined to this operator-triggered path,
  and every key is re-checked against the exact `:<client_id>` suffix before its
  user half is used — `MATCH` alone also matches a client whose id merely ends
  with the same text, and acting on that would revoke a different client's
  tokens.
- Emergency revoke was unusable for a public client. It rotated the client
  secret first and only then revoked, but a SPA or native client has no secret
  to rotate, so the request failed with `invalid client_type for protocol` and
  nothing was revoked — for exactly the clients whose tokens are most exposed,
  since they live in a browser or on a device. Rotation is now skipped for
  them and the revoke still runs; the response carries `secret_rotated` so an
  absent secret cannot read as a failure to an operator working an incident.

## [1.10.0] — 2026-10-08

### Security
- The Go toolchain moved from 1.25.14 to 1.26.8 across both editions. The 1.25
  series ended at 1.25.14 — Go supports only its two newest majors, so the
  builder was on a branch that will receive no further security patches. Nine
  pins moved together (both `go.mod` files, the CE runtime and dev Dockerfiles,
  the dev compose and cluster manifests, and the three CI workflows), and CE and
  EE now sit on the same patch instead of the 1.25.14 / 1.26.2 / 1.26.0 spread
  that had accumulated.
  `golang.org/x/crypto` follows to v0.56.0 — it declares `go 1.26.0`, which is
  what deferred it out of the dependency refresh — clearing GO-2026-6354 and
  GO-2026-6355. One advisory remains in a required module, unreachable from this
  code and with no fixed version published.
  A toolchain floor propagates to every tool that parses the module: the
  `tools/gormtaglint` helper is its own module and was pinned to `go 1.25.11`
  with `x/tools` v0.30.0, so the garble-safe GORM-tag guard refused to analyse
  the tree ("package requires newer Go version") rather than running. It moves
  to 1.26.8 / x/tools v0.51.0. Anything built from an older toolchain does the
  same, which is worth knowing before the next bump.
- Base images moved off end-of-life branches. The web image's `nginx:1.29-alpine`
  reached end of life on 2026-05-13 and receives no further patches; it is now
  `nginx:1.30-alpine`. The config needed no changes — it already uses the modern
  `http2 on;` form rather than the `listen ... http2` parameter dropped in 1.25 —
  and the built image was exercised end to end: config test, portal and console
  roots, SPA deep-link fallback, the API proxy, the :80 → :443 redirect, gzip on
  a real bundle, and the HSTS / CSP / X-Frame / nosniff headers.
- The EE builder image moved from `golang:1.26.2-alpine` to `1.26.8-alpine`, and
  the EE CI toolchain pin from 1.26.0 to 1.26.8, keeping the two in step. EE
  stays ahead of CE's 1.25.14 on purpose: garble needs go 1.26, and that
  divergence is the subject of its own change, not this one. Verified by
  building the image — which is the only place the obfuscated build runs, since
  garble refuses a toolchain living under GOMODCACHE.
- Dependency refresh clearing every reachable advisory. `golang.org/x/text`
  v0.40.0 → v0.41.0 is the one that mattered: GO-2026-6629 panics on crafted
  input in `x/text/secure/precis`, and govulncheck traced a live path to it from
  both editions through the database driver (`bootstrap.ensureDatabase` →
  `sql.Open`, and EE's form-fill repository → `gorm.DB.Scan`). Also
  `golang.org/x/mod` v0.38.0 → v0.40.0, `golang.org/x/image` v0.43.0 → v0.45.0
  and `golang.org/x/crypto` v0.54.0 → v0.55.0; both modules are now clean of
  reachable findings.
- Frontend lockfile refresh, clearing 23 advisories (13 high). `axios` 1.18.1 →
  1.20.0 is the only one in the shipped bundle — among its twelve, a `NO_PROXY`
  entry in CIDR form was ignored, so proxy exclusion for internal ranges did not
  apply. The rest are build- and test-time transitives (`postcss`, `nanoid`,
  `browserslist`, `source-map-js`, `brace-expansion`, `vitest`). Every bump fell
  inside the ranges already declared, so no `package.json` changed.
  `golang.org/x/crypto` stops at v0.55.0 deliberately. v0.56.0 declares
  `go 1.26.0`, which would raise this module's own `go` directive and leave the
  pinned `golang:1.25.14-alpine` builder and the three CI workflows unable to
  compile it — a toolchain migration wearing a dependency bump's clothes. The
  two findings it would additionally fix (GO-2026-6354, GO-2026-6355) are not
  reachable from this code. They move with the toolchain, not before it.

### Added
- Keyboard and screen-reader access to the list pages. The application cards
  and every clickable `DataTable` row carried an `onClick` on a bare `div` /
  `tr`: focusable by nobody, activated by no key, and announced as plain text.
  Opening an application — the primary action on that page — was mouse-only.
  They now expose a button's contract (`role`, `tabIndex`, Enter and Space, a
  visible focus ring) through a shared `clickableProps` helper; a real
  `<button>` is not an option because both contain their own buttons. The two
  captcha "click to reload" placeholders became actual buttons.
- Escape closes the application detail drawer and the portal's MFA enrolment
  dialog. Both are hand-rolled rather than built on the shared `Modal` (which
  binds Escape and traps focus), so the only way out of a panel covering the
  page was a mouse click on the backdrop or the X.
- Token-endpoint rejections are now attributable and alertable. A refused token
  exchange adds `oidc_client_id` and `oidc_error` to its access-log line and
  raises an `oidc.grant_rejected` audit event, so one record carries the client,
  the reason, the source IP and the request id. Previously the OIDC library
  logged protocol rejections through its own logger with no request context, and
  nothing produced an audit event at all — which meant the console's alert
  webhook, which dispatches off event types, could not cover a client secret
  being probed. A `mxid_oidc_grant_rejected_total` counter is exported
  alongside, labelled by error code only (the asserted client_id on a token
  request is attacker-chosen and would be unbounded label cardinality).
- `oidc.grant_rejected_burst`, raised once per window when a single client
  crosses ten rejected exchanges in five minutes. The per-request event alone is
  not enough to alert on: the alert dispatcher suppresses by tenant and event
  type, so one misconfigured relying party looping on a bad secret would bury
  the alerts for every other client. The counter is per client_id so it cannot.
  The token endpoint's existing rate limit does not cover this either — at
  300/min per client it is a capacity guard, and a credential-abuse run sits far
  below it.
- Emergency credential containment, as one console action on an app's
  credentials tab: rotate the `client_secret` and drop every token the IdP holds
  for that client. Rotation alone leaves outstanding refresh tokens in place,
  and until now the only lever that covered them was disabling the whole
  application, which also stops every legitimate login. The order is
  rotate-then-revoke, because revoking first leaves a window in which a holder
  of the old secret refreshes its way back in. Step-up gated, audited as
  `app.emergency_revoked`, and the result reports how many users were affected —
  and says so explicitly when the token store could not be reached, instead of
  implying a cleanup that did not happen. Access tokens already issued are
  self-contained JWTs and stay valid until they expire (one hour by default);
  the UI says that too.
- `local.mk`: an optional, gitignored file included at the top of the Makefile.
  It overrides `MIGRATE` and `EE_SMOKE`, so `make migrate-*` and `make ee-smoke`
  (which the EE pre-push hook runs) can target a developer's own database
  without the repository carrying anyone's environment. Without it the defaults
  are unchanged.
- `redis.db` in the Helm chart, emitted as `MXID_REDIS_DB` (default `0`). mxid
  writes plain keys rather than a namespaced prefix, so sharing db 0 with
  another workload means colliding on them; on a shared Redis, give mxid an
  index of its own. Viper already mapped the env var onto `redis.db` — only the
  chart had no way to set it.
- A federated login that never comes back is now explained instead of leaving a
  blank page. The redirect to the provider sets a short-lived marker cookie that
  the callback clears on every exit, so a leftover means the browser left and
  never returned — the provider's own login page failed, which we cannot observe
  any other way (that request never reaches us). The login page says so once and
  clears the marker.
- `mxid_external_login_phase_total{provider,phase}` counts each leg of a
  federated login ("start" / "callback"). Alert on the gap between the two
  rates, not on an error rate: a provider failing on its own pages produces no
  errors here at all.

### Fixed
- Five form-fill credential events (`app.credential.stored` / `.deleted` /
  `.shared_set` / `.revealed` / `.reveal_denied`) were never registered in the
  audit detail schema, so every row fell back to the generic field list and
  silently dropped `mode`. A credential reveal — and a DENIED reveal — recorded
  which app and which user but not which kind of credential was exposed. A new
  guard now fails the build when any subscribed event type lacks an explicit
  schema entry, since the fallback makes the omission invisible.
- Destructive and status controls no longer depend on a dark-mode override to
  be readable. 31 call sites used raw Tailwind light tints (`hover:bg-red-50`
  and friends) with raw text colours, which `index.css` remaps under `.dark`
  with `[class~=]` rules scoped to `main` — so anything rendered outside `main`,
  a portalled dialog for instance, would keep the light fill. They now use the
  semantic `danger` / `success` / `warning` / `info` tokens, which carry their
  own dark values and need no override. Measured on the emergency-revoke
  button: 3.81:1 contrast before, 6.27:1 after (WCAG AA wants 4.5:1).
- The console's "my account" page let an external-IdP account set a first
  password. It only ever offered the change-password form, which demands the
  current password — an account provisioned through Lark has none, so there was
  no way to add one from the console at all. The backend endpoint and both
  locales' strings already existed; only this page never used them. The portal's
  security page was never affected. Everything the section says now follows the
  same branch: the title ("Set password"), the note about other sessions (a first
  set signs none out — there is no old credential to invalidate) and the success
  message.

### Changed
- The vite dev servers read the front door's port from `MXID_DEV_HMR_PORT`
  instead of hardcoding the compose nginx's 3500, which the HMR client needs in
  order to dial back. Unset keeps 3500, so the compose stack is unaffected. An
  empty value makes the HMR client follow the page's own port, for a dev server
  behind a proxy that serves both http and https: a fixed port is right for only
  one scheme, and a client pinned to :80 on an https page attempts TLS against
  plaintext (`net::ERR_SSL_PROTOCOL_ERROR`), so HMR dies while the page loads
  normally.

## [1.9.3] — 2026-09-16

### Fixed
- A federated (external-IdP) login that hit the MFA rate limit was told "invalid
  mfa code" — the same sentence a wrong code gets. Every error the TOTP verify
  could return collapsed into that one message, so a user locked out for fifteen
  minutes was invited to retry on each of the attempts that could not possibly
  succeed, and neither they nor support could tell the two situations apart. The
  federated verify now answers the way local login already did: `429` with
  `Retry-After` for a lockout, the localized "wait for the next code" for a
  replayed code (`NumTOTPCodeReused`, the same code the local step-up uses), and
  a `500` for an unconfigured verifier. A wrong code now carries
  `NumInvalidMFACode` instead of the generic validation code, so the portal
  renders its own translated sentence rather than the server's English. The
  sentinels moved to a new public leaf package, `pkg/mfaerr`, because the EE
  module is a separate Go module and cannot import `internal/...` — which is
  exactly why every error crossing the `registry.VerifyStepUpTOTPFunc` seam
  used to arrive indistinguishable.
- A replayed TOTP code no longer counts toward the MFA lockout. Submitting the
  same correct code twice is a double-submit — the portal auto-submits the moment
  a sixth digit is typed, so it happens routinely — and it was spending the
  attempt budget. Replaying a code the user already held is not a guess, so
  counting it bought nothing.

### Changed
- The MFA lockout is now 15 failed attempts (was 5), and the lock escalates —
  1 minute, then 5, then 15 — instead of a flat 15 minutes. A six-digit code
  checked across a ±1 step window leaves 3 valid codes in a million, so the old
  threshold bought no meaningful brute-force resistance over the new one; what it
  did buy was locking out people who mistype. A correct code still clears the
  counter and the escalation.

## [1.9.2] — 2026-09-01

### Changed
- CI no longer runs twice per push. `dev` and `main` are pushed together and have
  not diverged since PRs stopped being used, so every commit ran the whole
  seven-minute suite under two ref names. `push` is now `main` only; anything that
  merges into `dev` arrives through the `pull_request` trigger, which was already
  there. Same in the EE repo.
- `govulncheck` moved out of the per-push CI job into a daily scheduled workflow
  that files (and updates) a single issue. It reports on a vulnerability database
  that moves on its own, so the same commit is green one morning and red the next
  with nothing in the diff — three of the last six CI failures were exactly that,
  each one painting unrelated work red. It is now a hard gate where it belongs:
  the release workflow.
- `verify-lint` runs golangci-lint through `go run` at the pinned v1.64.8 instead
  of whatever is on PATH. `.golangci.yml` is v1-format config and a v2 binary
  hard-errors on it, so anyone with a current golangci-lint installed had a
  permanently broken `make verify` — it could not pass on a developer machine.
  `govulncheck` is pinned the same way, replacing `@latest`, which let CI change
  its verdict with no commit behind it.

### Fixed
- The release workflow had no quality gate at all. It went straight from a tag
  push to buildx, depending on nothing, so a red CI on the very same commit did
  not stop the images from being built and published — which is what happened
  the first time this version was cut. Both editions now run their full suite (and, for CE,
  govulncheck) on the tagged commit before anything is built.
- `verify-pinned-tag` ran in no gate whatsoever — not pre-commit, not CI — and was
  red. `.env.example`, the file the documented compose path tells a new user to
  copy verbatim, still pinned `MXID_TAG=v1.8.2`: three releases behind, missing
  every fix in v1.9.x. It is now on v1.9.2 and CI runs the check, along with the
  other source-only verifies (i18n, error extraction, toaster mount, protocol
  fields, CSP hash) that were in `make verify` and pre-commit but had never run in
  CI.
- A pre-push hook now runs `verify-lint`, and `verify-web` when `web/` moved, on
  pushes to dev/main. Those two live in `make verify` but in no hook, so they were
  first exercised in the cloud seven minutes after the push — two of the six CI
  failures. `install-hooks.sh` installs both hooks; it used to install only
  pre-commit.
- Declining the SSO login confirmation looped instead of ending the flow. Cancel
  returns the browser to the OIDC login bridge carrying `sso_deny=1`, which
  nothing there read — so the request fell through to the confirmation-token
  check, found no token, and bounced back to the confirm page. Pressing Cancel
  redisplayed the page being cancelled, with no way out but the back button.
  CAS and SAML both handled the parameter; only OIDC did not. The RP is now
  answered with `access_denied` at its registered redirect_uri (OIDC Core
  3.1.2.6) and the auth request is deleted, so replaying the URL cannot resume a
  flow the user rejected.

### Security
- Deleting users through `POST /users/batch` now requires `user.delete` and a fresh step-up,
  the same as `DELETE /users/:id`. The batch route is mounted with `user.update` — right for
  enable/disable — but its delete action reached the same deletion, and the step-up middleware
  sees only method and path, so `POST /users/batch` was neither. `user.update` and
  `user.delete` are separate permissions, so a role could hold one without the other: the
  batch endpoint was a way around both the permission and the sudo window.
- Revoking another user's sessions now requires `user.session.manage` rather than
  `user.update`. That permission was seeded and then never referenced, so editing a user
  implied signing them out everywhere. Both built-in roles that hold `user.update` were
  granted it in the same migration, so no shipped role loses access.
- An application's launch URL is checked to be an absolute `http(s)` URL before the portal is
  told to navigate to it. `home_url` and a form app's `login_url` are admin-typed and only
  length-checked, so a `javascript:` value was stored and returned verbatim — script execution
  on the portal's own origin in every user's browser, reachable by anyone holding `app.update`.
- The build context no longer carries `.env`. The backend Dockerfile does `COPY . .` into its
  builder stage, so a local `.env` — master KEK, database and Redis passwords — landed in an
  intermediate layer. The published images were never affected (the file is gitignored, so CI
  never had it) and the final stage copies only three paths, but that layer sits in the local
  build cache and is uploaded by any `--cache-to` export.
- `scripts/backup.sh` creates dumps owner-only. A dump carries password hashes, TOTP secrets,
  personal data and the audit chain, and was written under the ambient umask — world-readable
  on most hosts.
- The one third-party GitHub Action that runs with `contents: write` is pinned to a commit
  rather than a moving tag.
- The portal's one-shot links — magic sign-in, password reset, email verification — are
  consumed with a single atomic `GETDEL`. They read the token and then deleted it, so two
  requests carrying the same token could both finish the read before either delete landed and
  both be honoured: two sessions from one magic link, two password sets from one reset link.
  Every other single-use value in the codebase was already consumed atomically; these three
  were the outliers, and one carried a comment claiming the atomicity it did not have.
- The SAML redirect-binding signature check now selects the same parameter the handlers act on.
  It matched the parameter name against the raw query while the handlers read it with
  `c.Query()`, which decodes names, so `SAMLReque%73t=…&SAMLRequest=…` had the signature verified
  over one copy and the other processed. Duplicated names are refused outright. The session torn
  down by an SP LogoutRequest is the caller's own, so the reach was logout CSRF rather than
  logging out a chosen user — but a signature check that can be routed around is not a check.
- `react-router` moved to 7.18.2, clearing GHSA-qwww-vcr4-c8h2. The advisory covers RSC mode,
  which neither app uses, so nothing was reachable; the floor is recorded so it stays that way.
- Release mode now validates the issuer that will actually be used, not the config field.
  `MXID_ISSUER` outranks `server.issuer_url`, so the check missed it — and the dev compose file
  carries `MXID_ISSUER=${MXID_ISSUER:-http://localhost:3500}`, meaning a deployment derived from
  it kept a localhost issuer however carefully `MXID_SERVER_ISSUER_URL` was set. A localhost
  issuer is what makes the request's `Host` header stand in for it, so SAML EntityID and CAS
  service URLs followed whoever set that header.
- The consent handler validates the shape of `return_to` server-side before appending a
  confirmation token to it and handing it back to be navigated to. The SPA already checked it,
  but the front end is not a security boundary. Shape only — `javascript:`/`data:`, control
  characters, protocol-relative and backslash smuggles, userinfo — not origin: the legitimate
  destination sits on an admin-editable issuer, so an origin allow-list assembled in the handler
  would reject real logins whenever it disagreed with the value that built the URL.
- `batchNames` in the JIT access repository scoped its name lookups to the caller's tenant. It
  resolves display names through a `.Table()` query scanning into an anonymous struct, a shape
  the tenantscope plugin cannot key off, so the statement went out unscoped and any id resolved
  to a name. Not reachable — the ids come from rows already loaded under the caller's tenant —
  and a no-op on a single-tenant deployment.
- The `.Table()` tenant guard now also rejects a table name held in a variable. It matched
  string literals only, so a dynamic name passed unexamined; nothing in the tree does this, and
  the one function that takes a table as a parameter is allow-listed with its callers checked.
- `make verify-csp-hash` fails the build when the CSP's `script-src` hashes stop matching the
  inline scripts the SPAs ship. The policy allows the theme guard by hash rather than by
  `'unsafe-inline'`, which is what makes it worth having; the cost is a coupling with no
  compiler behind it, and drifting out of sync is silent (the app still works, the guard is
  refused, and the theme flashes on every load).
- The two SPA HTML entrypoints now carry a Content-Security-Policy. It is the backstop for the
  admin-authored branding HTML the login pages render as markup — that value is sanitized on
  write, so this covers a sanitizer bypass or a value that predates it. `script-src` allows no
  inline script beyond the theme guard in `index.html`, which is pinned by hash. The policy is
  set per-entrypoint rather than server-wide because `/protocol/` would inherit it, and the SAML
  HTTP-POST binding page is an auto-submitting form with an inline handler that posts
  cross-origin — a server-wide policy strict enough to be worth having would break SAML SSO.
- The Go toolchain is pinned to 1.25.14. The 1.25.12 pin the images were built from carries
  seven fixed standard-library advisories that `govulncheck` reports as reachable from this
  code: `crypto/tls` accepting unbounded post-handshake messages (GO-2026-6090, reached from
  the mailer's STARTTLS path and the syslog audit sink), `net/http` skipping
  `ReadHeaderTimeout` on the unencrypted HTTP/2 check (GO-2026-6089, on the server's own
  listener) and GO-2026-5026, `net/url` resolvePath quadratic blowup (GO-2026-6218, reached
  through the SSRF-guarded HTTP client), `html/template` JavaScript regexp context tracking
  (GO-2026-6091, reached from mail rendering), and recursion-depth guards in `encoding/xml`
  and `encoding/asn1` (GO-2026-6088, GO-2026-5972, on the SAML parse path). No product code
  changes; the pin moves in lockstep across `go.mod`, CI, both Dockerfiles and dev compose.

## [1.9.1] — 2026-08-11

### Added
- OIDC apps can carry the identity claims (`email`, `name`, `phone_number`, `locale`) in the
  id_token as well as the userinfo endpoint, via `id_token_userinfo_claims` in the app's
  protocol config. Off by default — the spec prefers the smaller token and a conformant
  relying party fetches userinfo for the rest. It exists because several real ones never do:
  Confluence's OIDC plugin reads the id_token only, and its just-in-time user provisioning
  fails with "Claim [email] could not be found" on a login that otherwise succeeded. Such an
  RP has no setting to change on its side. Enable it per app rather than globally, since it
  widens what a leaked id_token discloses.
- `docs/integrations/confluence-oidc.md`, covering the three traps that flow hits: JIT
  provisioning off, the writable-directory requirement, and the id_token claim gap above.
- `pkce_required` now does something. The key had been parsed into the OIDC client config and
  read by no code at all, so an operator who required PKCE got no enforcement and no warning.
  An app with it set now rejects an authorization request carrying no `code_challenge`, and
  rejects the downgrade to the `plain` challenge method. Off unless set, so no existing app
  changes behaviour.
- The OIDC protocol tab exposes settings that previously could only be changed by editing the
  database: back-channel logout URI, claim mappers, ID token TTL and the per-app rate limit.
- `PATCH /api/v1/console/apps/:id/config` merges into an app's protocol config; a key sent as
  null is deleted. `PUT` keeps its replace semantics for callers holding the whole document.
- Protocol-config changes now record the configuration before and after, plus the list of keys
  that moved, in the audit entry. The app table keeps no history, so before this a mistaken
  overwrite could not be reconstructed from anything short of a database backup.

### Fixed
- The console had no mandatory-MFA-enrollment screen, so an administrator under an enforce-MFA
  policy with no factor was shown the forced-password-change form — and on the console a
  password change is itself a high-risk operation requiring MFA, so every submission answered
  "mfa enrollment required" with no way to enrol. The seeded administrator account ships
  flagged for a password change, which made this reachable on a fresh deployment with nobody
  left to unlock it. The enrollment screen is now shared between console and portal and is
  shown first, MFA being the prerequisite of the two.
- The console raised the enrollment notice once per failed request, so the page a user had
  just been sent to was buried under a stack of identical toasts. It announces once.
- A user who owed both a forced password change and a mandatory MFA enrollment could not
  satisfy either. The two gates each permitted only their own remediation surface, so the
  enrollment call was refused by the password gate and vice versa; the portal showed both
  demands and offered no way out short of an administrator clearing a flag in the database.
  This is the state a restored account lands in — the administrator sets a password to hand
  it back, and under an enforce-MFA policy the factor is gone with the deletion. Both gates
  now permit both surfaces, and the user is still held until every debt is paid.
- The console's protocol-config tab no longer destroys an app's protocol configuration when
  saved. Four defects stacked into one silent data loss, all reproduced end to end:
  - Loading the tab crashed on any app with `claim_mappers`. The loader stringified every
    returned key to fill a text box, including ones it has no field for, and that threw on
    an array of objects — sending the whole load into its error path, which blanks the form.
    Operators saw an empty form for an app that was configured, and no error.
  - Saving rebuilt the payload from only the keys the form renders, while the update replaces
    the entire config blob. Combined with the blank form above, one save wiped `scopes`,
    `grant_types`, `claim_mappers`, `id_token_ttl`, `rate_limit_per_min` and the back-channel
    logout endpoint — silently turning off single logout for that app.
  - `scopes`, `grant_types` and `response_types` are `[]string` on the backend but were sent
    back as the comma-joined display string, which `json.Unmarshal` rejected and dropped.
  - A failed load left an empty but editable form with a working save button, so any load
    error could be promoted into deletion of the stored config.
  Keys with no field now ride through untouched, the list fields carry the right conversion,
  the display conversion can no longer throw, the save goes through PATCH, and a form that
  failed to load refuses to save at all. See
  [the postmortem](docs/postmortems/2026-08-11-protocol-config-wipe.md) for how to find
  affected apps.
- Six fields in the OIDC protocol tab did nothing. Four had no counterpart in the engine at
  all (`access_token_lifetime`, `refresh_token_lifetime`, `id_token_signing_alg`,
  `subject_type`) and two were spelled differently from the key the engine reads
  (`id_token_lifetime` → `id_token_ttl`, `token_endpoint_auth_method` →
  `token_endpoint_auth_mode`). Setting them reported success and changed nothing. The dead
  ones are gone, the misspelled ones corrected, and `make verify-protocol-fields` now fails
  the build when the console offers a setting the engine does not read.
- The CAS "renew enabled" field was a text box whose value was compared against `"true"`, so
  a typed `yes` or `1` silently meant false. It is a select now.
- Corrected the `groups` claim instructions in `docs/integrations/README.md` and
  `docs/integrations/jenkins-oidc.md`. Both told operators to add a claim mapper with source
  `user.groups.codes`, which is not a valid source path and was silently ignored; `groups`
  comes from the `groups` scope and needs no mapper.

## [1.9.0] — 2026-08-11

### Added
- Deleted accounts can be restored from the console user list. Previously a soft-deleted user
  had no recovery path, and an external-IdP login against it failed with an opaque error
  instead of saying the account was deleted. The user list has a "show deleted" filter and a
  restore action; restoring the account does NOT restore its identity bindings — that stays a
  separate, separately-audited action on the user detail page.
- An admin can now restore a mis-clicked identity unbind. Unbinding an external
  (e.g. Lark) identity is soft-delete only; the console exposes the deleted
  bindings for a user and a restore action that hands the external login back,
  refusing only if the external account has since been claimed by another live
  binding. The unbind confirmation now spells out what is actually lost —
  the user's ability to sign in through that provider — states plainly that
  MFA is unaffected, and points at the new "Unbound" section to undo it, so it
  can no longer be mistaken for an MFA reset.
- A signed-in user can now recreate their own external-identity binding by
  re-authenticating against the IdP, for when an administrator's unbind (or a
  never-created binding) would otherwise lock them out with no recovery path.
  The portal starts an authorization round-trip against the chosen provider,
  gated on a fresh step-up (sudo) MFA challenge — the same window console
  uses — and the callback attaches the resulting identity only when it lands
  on the SAME session that started it, so a bind link can't be handed to
  someone else to attach an attacker's account to their profile. (EE)

### Fixed
- Deleting a user now soft-deletes its external identity bindings (Lark etc.)
  first. The bindings' foreign key is `ON DELETE CASCADE`, but user deletion
  is a soft delete — an `UPDATE` — and `UPDATE` never fires `CASCADE`, so a
  binding could survive its user and point at an account nobody could load.
  In production this locked a real user out of Lark login after an admin
  deleted an unrelated shell account that happened to leave an orphaned
  binding behind. The swept bindings are recoverable through the same
  console restore action added above, not destroyed.
- External-IdP login (Lark etc.) now tells a deleted account's owner why they
  can't sign in instead of failing silently, and never auto-provisions a
  replacement account behind an administrator's back. It distinguishes two
  cases that used to be conflated: if the account itself was deleted, the
  login is refused with a clear "account deleted" message; if only the
  provider binding was unbound while the account stayed live (the restorable
  case above), the login is refused as "no account linked" instead — never
  telling a live user their account was deleted.
- Admin writes that answered `204 No Content` — unbind identity, force-remove an MFA factor,
  revoke sessions, delete an access-eligibility policy — reported a successful operation as a
  failure in the console. The SPA reads the `{code,message,data}` envelope, and a 204 has no
  body to read it from. All five now answer `200` with the envelope.
- The shared API client's response interceptor no longer treats an empty or missing body (a
  204/205, or a proxy that strips the body on any status) as an envelope failure. This is the
  client-side backstop for the incident above, so a future 204 from anywhere cannot resurrect it.
- Audit entries for identity-binding changes now record what actually happened. Every one of
  them — bind, unbind, restore, takeover, account restore, admin MFA removal — was stored as an
  indistinguishable "user updated" row, because the audit detail dropped the `action`,
  `provider`, `identity_id` and `previous_user_id` fields the events carried. A takeover, where
  an external account moves from one user to another, is only recorded by this event (its
  callback route is outside the catch-all API audit), so the previous owner was not written down
  anywhere.
- The portal security page no longer shows a permanent red "Identity bindings" error to every
  Community-edition user. The section fetched the external-IdP list, which exists only in
  Enterprise, and let that 404 fail the whole section — discarding the bindings that had loaded
  successfully. A missing provider list now simply means there is nothing to offer; only a
  genuine failure of the bindings call is reported as an error.
- Binding an external identity is refused unless the signed-in account is still live and in the
  stated tenant, and restoring an unbound identity is refused when the account itself is deleted
  — with a message telling the administrator to restore the account first. Both could previously
  recreate the orphaned "live binding on a deleted user" that caused the lockout.
- Re-binding an external identity now stores the profile the provider just returned. On the
  restore/takeover paths it was computed and thrown away, leaving whatever the row carried
  before it was unbound.
- The console's unbind confirmation no longer claims the user "can no longer sign in through"
  the provider. With self-service rebind that is not true; it now says the user can restore it
  themselves and points at lock/disable as the way to actually cut off access.

## [1.8.6] — 2026-08-07

### Added
- The portal has a step-up (sudo) endpoint of its own, plus a `/step-up` page
  the form-fill browser extension deep-links to. Only the console had one, and
  the sudo window is per session namespace — so a portal-side gate that went
  stale could not be cleared at all: the extension sent the user to the portal
  root, which just rendered the app list, and auto-fill stayed dead until they
  signed out and back in.
- Step-up now accepts the account password when the account has **no**
  authenticator enrolled (the GitHub / Google sudo-mode model). Before this,
  every step-up-gated action — revealing a form-fill credential, pairing the
  extension, revoking a connected extension — was permanently unreachable for
  those accounts: the gate demanded a code they had no way to produce. An
  enrolled account is still challenged for TOTP and cannot downgrade to the
  password; an external-IdP account with neither is pointed at enrollment.
  `GET /auth/step-up` reports which of the two the SPA should prompt for.

### Fixed
- A failed step-up no longer signs the user out. A wrong code answered 401, and
  both SPAs treat any 401 as "your session died" and bounce to the login screen
  — so mistyping a digit, or hitting a step-up gate with no MFA enrolled, threw
  away whatever the user was doing. The session is valid in that case and stays
  valid: the refusal is now a 403. Same for the form-fill step-up / pairing
  refusals (codes 40133 / 40137), which were 401 for the same reason.
- A failed step-up now says so in the reader's language. The refusal carried a
  *generic* business code, and a generic code means the SPA prints the server's
  message verbatim — so a Chinese-locale user got a translated toast title over
  an English sentence ("step-up verification failed"). It now carries a
  localized code (40334) with one sentence for both proofs.
- Toasts raised outside the main layout are no longer swallowed. Both apps
  mounted `<Toaster />` inside `MainLayout`, and several real screens render
  outside it — the portal's step-up page and forced MFA-enrollment gate, the
  console's login screen and forced password-change gate. Every toast those
  screens published had no host to render it, so a failed step-up reported
  nothing at all and the button simply looked dead. The Toaster now mounts once
  at each app's root, and `make verify-toaster-mount` fails the build if it
  moves back into a subtree or is mounted twice.
- The form-fill step-up refusal now drives the portal's step-up prompt instead
  of surfacing as an opaque error: the portal registers the global handler the
  console already had, and the API client recognises the form-fill code
  alongside the generic one, replaying the original request once it passes.
- Native controls stayed light on the dark theme. A `<select>`'s option list,
  the date picker and the scrollbar are painted by the browser, not by CSS, so
  no class reaches them — only `color-scheme` does, and neither app declared it.
  The closed control looked right (Tailwind's preflight leaves it transparent,
  so it took the surface behind it) and the mismatch appeared the moment the
  list opened. Both apps now declare `color-scheme` alongside their palettes.
- Nine hand-written `<select>` elements carried no surface or ink token, and
  the app-management page used a local copy of `INPUT_CLASS` that had drifted
  from the shared one by exactly those two classes. The copy is gone; it now
  imports the shared constant.

## [1.8.5] — 2026-08-06

### Fixed
- User-group writes now leave a domain audit entry. Ten operations — create,
  update, add / remove member (singular and batch), attach / delete / sync rule,
  delete group — published their events and had their field allow-lists, but
  nothing subscribed, so they reached the log only as the `api.*` catch-all rows
  the audit page hides by default. An operator asking who added someone to a
  group found an empty page, and group membership is what grants application
  access. Rule changes carry the added / removed counts, because "the rule
  changed" does not describe the blast radius and "the rule changed and 13
  people joined" does. A test now fails the build when an event has an audit
  allow-list but no subscription.
- Audit detail no longer rounds snowflake ids. The handler decoded the stored
  JSON into `map[string]any` and re-encoded it, and `encoding/json` makes every
  number a float64 — 53 bits against 18-19 digits — so the server read
  ...850752 from the database and wrote ...850750 to the client. A well-formed
  id that matches no row, in the one record whose job is to say what happened to
  what. Ids past 2^53 are now stored as strings and the detail column is passed
  through unaltered.
- Twelve audit allow-lists named `code` and the sensitive-key filter dropped
  every one, so the log recorded that an app / org / group / tenant was created
  without recording its code — the string downstream systems match on. No
  publisher ever used `code` for a one-time password, which is what the filter
  entry meant; it now names `otp_code`, `verify_code` and friends precisely. A
  test fails the build when an allow-list claims a field the filter removes.
- Removing someone who is already not a member answered 500. The repository
  returned a bare `fmt.Errorf`, which `response.MapError` cannot classify, so a
  second click on Remove — or a first click after a colleague had already
  removed them — produced a server error with a stack trace in the log. Now
  idempotent, matching the batch endpoint and group deletion next door.
- `%` and `_` in a dynamic-group rule value were read as SQL wildcards, so a
  rule written for `dept_eng` also matched `deptXeng` and enrolled people it was
  meant to exclude. Group membership grants application access, which makes this
  an authorization question rather than a search-quality one. The same escaping
  bug affected group, user and audit search; all three now go through
  `dberr.EscapeLike` with an explicit `ESCAPE` clause.
- A dynamic-group rule with an empty comparison value was accepted and matched
  nearly everyone (`email contains ""` is true for anyone who has an email), and
  reported it as a normal successful sync. Rejected now, in both the console and
  the API.
- Group codes were unvalidated: spaces, Chinese characters, capitals and
  `<script>alert(1)</script>` all created successfully. The code travels in the
  OIDC `groups` claim and the SAML group attribute, and it is immutable after
  creation — so a bad one can only be repaired by deleting the group and
  re-granting everything that referenced it. Validated on create only; existing
  groups keep working.
- The forced password-change screen showed no feedback at all. It renders
  instead of the app, so the `<Toaster />` in MainLayout never mounts with it and
  all three of its toasts published into nothing — including a rejected password
  whose exact rule the server had named, and the confirmation that the change
  succeeded.
- Password-policy refusals were half English and half Chinese ("password does
  not meet complexity policy: 密码至少需要 8 位"), wrong for either reader. Each
  of the five rules now has its own catalogued code and the sentence is written
  in the locale files; the minimum length travels in `detail`.
- The sign-in screen printed the server's English for a locked or disabled
  account, an expired password and too many attempts — the localized copy for
  all four already existed in the locale files, unused. Account-locked also
  moved off the generic 40301 onto its own 40304 so the SPA can tell it apart.
- A first captcha challenge was reported as "incorrect captcha" — the box had
  only just appeared and held nothing to be wrong. Demanded and mistyped are now
  two different sentences.
- An expired session dropped the user back at sign-in with the form they were
  filling gone and no explanation, which from their side is indistinguishable
  from the product crashing. The login screen now says the session expired.
- `errcode.Lookup` returns the most specific bound sentinel rather than whichever
  the map iteration reached first. Password policy is the first place a narrow
  sentinel wraps a broad one, and picking either at random would have answered a
  different code — and shown a different sentence — from one process start to
  the next.

### Fixed
- Every error message in the console and portal now goes through
  `extractMessage`. Forty-eight call sites across twenty-four files read
  `response.data.message` or `err.message` directly, which loses the
  code-specific translation and the request id alike — so a 500 anywhere in
  those screens still degraded to axios' own string with nothing to quote.
  `make verify-error-extraction` fails the build on a hand-rolled extraction.

### Fixed
- One more i18n key on the forced password-change screen pointed at a namespace
  that does not exist, so the toast asking for a TOTP code rendered as a raw
  key. `make verify-i18n-keys` now checks that every literal `t()` key resolves
  in both locales — a missing key does not throw, i18next just renders the key
  itself, which is why the whole screen shipped showing `account.password.*`
  before anyone noticed.

### Fixed
- **Every error response now carries its request id.** The envelope has always
  been {code, message, data, traceId}, but seventeen call sites wrote their own
  body instead — the authz, tenant, rate-limit and CSRF middleware, and the
  panic recovery. Those errors reached the client with no traceId, so the log
  line for them could not be found; the panic recovery was worse, answering with
  a bare status and NO body at all, which is why a panic showed up in the console
  as nothing but 'Request failed with status code 500'. A guard test now fails
  the build on a hand-written error response.
- Four error codes were numeric literals catalogued nowhere (50000, 50301, 40310,
  40311), and one 500 leaked the underlying error text to the client. All are
  named constants now, and the cause goes to the log instead of the response.

### Fixed
- **Creating a dynamic user group no longer fails, and no longer takes the pod
  down.** The audit capture plugin read the primary key straight off the
  statement value; on a batch insert that value is a slice, and reflect panics
  reaching for a struct field on it. Adding members to a dynamic group is
  exactly one batch insert, so every rule sync panicked — as a 500 with no
  usable message inside a request, and as a dead process on the startup
  reconcile worker, which put the pod in CrashLoopBackOff until the group was
  deleted by hand, because the data was still there on each restart. The
  sibling function three lines above already handled the slice; this one did
  not.

### Fixed
- A server error now tells the user something they can act on. A 500 surfaced as
  axios' own 'Request failed with status code 500' — neither what failed nor
  what to do — because the request id the server stamps on every response was
  dropped on the way to the toast. The message now carries it, so an operator can
  find the actual cause in the server log. A response with no parseable body at
  all (gateway page, dropped connection) is reported as a server-side failure
  rather than as an axios string.

### Fixed
- **An account forced to change its password could not change it.** With TOTP
  enrolled, the change-password route demanded a code unconditionally — ignoring
  that the session had just passed MFA at sign-in. Both fall inside the same
  30-second TOTP window, so the only code the user has is the one they just
  spent, and it comes back rejected as a replay. Every other route stays closed
  until the change succeeds, so the seeded administrator (and anyone an admin had
  just reset) was locked out of the installation by following the product own
  instructions. The route now honours the same sudo window as every other
  high-risk operation.
- The forced-change screen showed raw i18n keys (`account.password.forceTitle`
  and seven others). The locale namespace is `account.pwd`; the component asked
  for `account.password`.
- The forced-change screen had nowhere to enter a TOTP code, so once the sudo
  window did expire there was no way to satisfy the demand. It now reveals a code
  field when the server asks for one.

## [1.8.4] — 2026-08-06

### Fixed
- Two error sentinels that nothing ever returned are gone (`app.ErrAccountNotFound`,
  `group.ErrGroupNotDynamic`). Both were declared and bound to a business code,
  so they held a number and implied an error path that did not exist.
- **No goroutine can take the process down any more.** Fixing `SpawnWorker`
  covered its twelve callers; a sweep found **nine more** started with a bare
  `go func` — the OIDC and CAS logout fan-outs, four Redis pub/sub loops, the
  JIT sweeper, the dlock campaign and the HTTP server itself. Every one of them
  had the same failure mode. They now go through `pkg/safego`, and a guard test
  fails the build on a new bare goroutine, because the rule is only worth as
  much as its weakest call site: the outage came from the one goroutine written
  before the rule existed, and nine more were found in code by people who knew it.
- **A panicking background worker no longer takes the whole process down.**
  `SpawnWorker` ran the job without a recover, and an unrecovered panic in any
  goroutine kills the program — so one bad row could stop every login in the
  deployment. It was not transient either: the row survives the restart, the
  reconcile worker runs again, and the pod sits in CrashLoopBackOff until
  someone finds and deletes the data. A panic is now contained, logged with its
  stack, and costs one background job instead of the service.
- The dynamic-group reconcile no longer scans the whole group table. It filters
  on `(tenant_id, type)` while the only index was `UNIQUE (tenant_id, code)`
  (migration 000067).
- Creating a user group cannot fire twice from one submit. The in-flight guard
  was React state, so a second click in the window before the re-render went
  through and conflicted with the row the first was still creating; it is a ref
  now, which is written synchronously.

### Added
- `mxid-server admin reset-password` — the break-glass path for a forgotten
  administrator password when no second super-admin can reset it. Until now the
  only recovery was hand-writing a bcrypt hash into `mxid_user`, which bypassed
  the password policy, the reuse history, the session revocation and the audit
  trail alike, and required handing out database access. The subcommand goes
  through the same service method the console uses, forces a password change at
  first sign-in, optionally unlocks the account (`-unlock`), and records the
  actor as `cli` so the change is distinguishable from a console reset. There
  is no `-password` flag by design — the password is prompted for, piped in, or
  generated. See *Administrator password recovery* in the deployment guide.

### Fixed
- The API-token garbage collector no longer scans the whole table. It deleted on
  `expires_at` OR `revoked_at`, and neither column was indexed, so the periodic
  purge was a sequential scan that grew with every token ever issued. The query
  is now two statements, each matching a partial index (migration 000066).
- A duplicate user-group or organization code is reported as a conflict instead
  of a server error. The uniqueness violation reached the console as a bare 500
  `failed to create user group`, which reads as a server fault rather than
  `pick another code` — so an administrator retried, every retry collided with
  the row the first attempt had already created, and the log filled with 500s
  for a group that existed all along. Both domains now return 40906 and the SPA
  renders one translated sentence for it.

## [1.8.3] — 2026-08-05

### Fixed
- **A fresh release install is no longer locked out of itself.** v1.8.2 locked
  the seeded `admin` account when `MXID_BOOTSTRAP_ADMIN_PASSWORD` was unset. On a
  first deployment `admin` is the only account, so that left nobody able to sign
  in — and the documented way back in, setting the variable and restarting, did
  not exist under Helm, whose chart never exposed it. The account now stays
  usable and owes a password change instead: a session opened with the published
  password reaches nothing but the change-password endpoint, because
  `PwdGateMiddleware` blocks every other route while `must_change_pwd` stands.
  **Upgrading is enough to recover an install v1.8.2 locked out** — the same
  startup pass releases the account, with no operator action.
- The Helm chart now exposes `secrets.bootstrapAdminPassword`
  (`MXID_BOOTSTRAP_ADMIN_PASSWORD`), so the supported way to set the initial
  administrator password exists for Helm deployments and not only for Compose.
- The web image builds reproducibly. `corepack enable` had no version to
  resolve, so every build downloaded whatever pnpm was newest at that moment and
  the same tag built differently from one week to the next. `web/package.json`
  now pins `packageManager`, which corepack honours everywhere it runs: the
  release image, the dev image and the dev-compose vite containers.

## [1.8.2] — 2026-08-04

**Security release. Upgrade if you run v1.8.1 or earlier.** Every install before
this one starts with a super-admin password that is written in plaintext in a
migration file in this public repository, and nothing forced it to be changed.
See the first entry under Security.

### Added
- `scripts/backup.sh` (`make backup`, `make backup-verify`) — dump, verify and
  restore. `verify` restores the file into a throwaway database and checks the
  schema version and core tables, because a backup nobody has restored is a hope
  rather than a backup. It also states what a dump does NOT contain: the
  encryption key (secrets restore as unreadable bytes without it), Redis
  sessions, and the EE licence fingerprint, which a logical restore into a new
  cluster invalidates.
- Audit records can be mirrored to a syslog collector as they are written
  (`audit.forward.addr`, RFC 5424 over UDP / TCP / TCP+TLS). The tamper-evident
  chain proves nobody rewrote history; it does nothing about someone with
  database access dropping the table, and an off-host copy is what survives
  that. Forwarding NEVER blocks the audit write — it runs on a path synchronous
  with every write API, so the queue is bounded and overflow is dropped and
  counted (`mxid_audit_forward_total`) rather than waited on. A stalled
  collector costs you mirror completeness, never availability.
- The audit alert webhook now actually sends. `alert_webhook_url` and
  `alert_on_event_types` have been in the console since the settings existed and
  nothing read them: an administrator filled the field in, got a "saved" toast,
  and no alert would ever have been delivered. Selected events are now POSTed as
  JSON through the transactional outbox, so an alert about a security event
  survives a restart, and through `pkg/safehttp`, because an administrator-
  supplied URL is otherwise an SSRF primitive. Repeats of one event type are
  held for five minutes and the next alert reports how many it stands for —
  ten thousand failed logins is one incident, and a channel that floods gets
  muted.

### Removed
- The "high-risk recipients" field is gone from the audit-policy page. Nothing
  delivered to an email address or a phone number, so it accepted a value, said
  "saved", and did nothing. It returns when a channel exists behind it.

### Security
- **A release deployment no longer serves with the seeded administrator
  password.** Migration 000009 seeds `admin` with a password written in
  plaintext in the migration itself, in a public repository, and nothing changed
  it, warned about it, or forced it to be changed — so every production install
  started with a super-admin credential that any reader of the source already
  had. Release builds now take the password from
  `MXID_BOOTSTRAP_ADMIN_PASSWORD`, and **lock the account if it is unset**.
  Locking rather than merely gating is the point: a gated session can still
  reach the change-password endpoint, so anyone who knew the published password
  could have taken the account over instead of being kept out. Other
  administrators are unaffected and one restart with the variable set restores
  it. Development builds are untouched.
- **`must_change_pwd` is enforced.** It was written by every administrative
  password reset and documented as forcing the user to choose a new password at
  their next sign-in; the only thing in the codebase that read it was a badge on
  the console user-detail page. An administrator resetting a compromised
  account's password believed they had forced a change that never happened. A
  session that owes one now reaches nothing but the change-password endpoint,
  decided at session creation so every login path is covered — password, SMS,
  magic link and external IdP alike — and self-healing once the password is
  changed.
- The server container runs as an unprivileged user. The Helm chart already
  applied `runAsNonRoot`, but the image had no `USER` and the compose path — the
  one the deployment guide leads with — ran the server as root. The image now
  ships a uid-1000 user with a read-only `/app`, and the compose service drops
  all capabilities and mounts the root filesystem read-only.
- Locking or disabling an account now cuts the sessions it already holds.
  `AuthMiddleware` resolves a session without re-reading the user's status, so
  disabling a leaver did not actually stop them — they kept working until the
  session idled out. Deletion and admin password reset already revoked; lock and
  disable did not. A lockout from the brute-force limiter deliberately does NOT
  revoke: an attacker who could trigger it would otherwise be able to throw
  someone out of a live session by failing logins against their username.
- Session revocation now covers the protocol namespace — the shared SSO session
  — alongside the console and portal ones. A deleted user kept a live SSO
  session and could go on completing OIDC/SAML/CAS sign-ins to downstream
  applications, which is the access revocation exists to cut. The offboarding
  flow already revoked all three; the event-driven paths revoked two.
- Session revocation no longer depends on winning a race with the HTTP response.
  Event handlers run on their own goroutine, so the request context that
  published the event was usually already cancelled by the time the handler
  reached Redis; go-redis honours cancellation and the error was discarded, so
  the revocation silently did not happen. Confirmed by test: under a cancelled
  context, every session in all three namespaces survived.
- Audit retention can no longer be shortened past a floor the deployment sets
  (`audit.min_retention_days`, default 180 days). Retention is runtime-editable
  in the console and had no validation at all, so anyone with `settings.manage`
  could quietly reduce it to a week — destroying evidence in a way that leaves
  no evidence. A stored value below the floor is raised to it when the purge
  reads the policy, so introducing or raising a floor never deletes anything it
  would not have deleted before.

### Fixed
- Audit entries for a lock or a status change now record the account's new
  status. The detail allow-list dropped the field, so the log said a user was
  updated without saying what they were updated to.

## [1.8.1] — 2026-08-04

### Changed
- Console and portal forms now use one label style throughout. 57 hand-rolled
  label/control/hint blocks moved onto the shared `Field` primitive, which draws
  the required marker, associates the label with its control and carries
  `aria-invalid` / `aria-describedby` — none of which the hand-rolled blocks had.
  Labels are a step larger and darker than before, matching the forms that
  already used the primitive. The dark sign-in screens keep their own labels:
  they are a different surface, and `Field`'s light-surface styling would break
  them.
- `make seed-demo` now gives every demo app a description and enrols a second
  factor for most demo users. Without them the console and portal read
  "No description" on every card and the dashboard reported "MFA coverage 0.0%",
  which made a populated demo look like an empty one.
- The default subject strategy is now chosen per protocol: OIDC keeps
  `persistent_id`, while SAML and CAS default to the username. One shared
  default served all three and the OIDC-shaped answer won, so a CAS app created
  through the console emitted a snowflake id as `cas:user` — and JumpServer,
  Redmine and Zabbix key local accounts off that value. Existing apps are
  untouched; this only changes what a newly created app starts with.
- The account page's form labels now match the rest of the console. It declared
  a private copy of the shared `Field` primitive that shadowed the import, so its
  labels were styled differently and it had no slot for a validation message. A
  second unused copy (`FormField`) has been removed as well.

### Security
- `brace-expansion` pinned to a patched version (GHSA-mh99-v99m-4gvg). It is a
  dev-only transitive dependency so nothing reached a user, but a lockfile
  carrying a known-vulnerable version shows up on every scan.
- Failed logins against a username that matches no account now count towards the
  per-IP brute-force limit. They were skipped entirely, so a scripted scan over
  invented usernames incremented nothing: no captcha was ever demanded and no IP
  lock ever tripped, however many attempts it made.
- A mistyped SAML `sp_cert` is now rejected when the SP descriptor is built.
  Most short strings are valid base64, so garbage decoded cleanly and only
  surfaced later as an opaque signature failure on the SP's next signed
  AuthnRequest.
- External-IdP providers (Lark/Feishu, Teams, GitHub) now make their OAuth calls
  through the SSRF-guarded client instead of a bare HTTP client, so a redirect
  from a compromised IdP cannot walk the request onto an internal address with
  the app's bearer token attached. (EE) **Deployment note:** that client ignores
  `HTTPS_PROXY`, as every other outbound fetch already did, so a network that
  needs an egress proxy to reach Lark/Feishu/Teams must allow those hosts
  directly. See *Outbound requests do not use an egress proxy* in
  `docs/DEPLOYMENT.md`.
- Five error responses showed the user a message about something else. The SPA
  replaces the server message with a fixed translated sentence for certain
  numeric codes, and those codes had been reused: a bad dynamic-group rule and an
  invalid access-eligibility body both rendered as "this app has no login URL", a
  missing captcha rendered as "that code was just used", and a disabled login
  method and a missing TOTP code both rendered as "that password matches a recent
  one". All five now carry codes of their own.
- Access-policy label resolvers now filter by tenant, honouring the shared-app
  rule: a globally shared app has no tenant, so scoping it with a plain equality
  would have hidden every shared app's name. They query with `.Table()`
  into anonymous scan structs, which the tenantscope plugin cannot see, so any id
  from any tenant resolved to a name — a cross-tenant label oracle. Request-bound
  callers now carry the predicate; the tenant-less paths (logout terminators,
  background jobs) are unchanged, since they have no tenant to filter by.

### Fixed
- `make smoke` has not worked since v1.0.0. It sends no `Origin` header, which
  the CSRF middleware requires, so it died at the first login with a bare 403 —
  unnoticed because CI never ran it. Its portal probe also signed in as `admin`,
  who administers apps rather than being granted any, so the last check failed
  against a healthy system. Both fixed.
- The example env files pinned `MXID_TAG=v0.1.0`, a tag that is no longer
  published. Since deploying starts with `cp .env.example .env`, the first thing
  a new user hit was an image pull failure. Now pinned to the current release,
  with a check that fails the build if it goes stale again.
- Creating an organization with a hyphen in its code returned a bare 500. The
  code becomes a PostgreSQL ltree label, which allows only letters, digits and
  underscore — and the console's own hint recommended "lowercase + hyphens" and
  used `tech-team` as the worked example, so an admin following the interface was
  guaranteed to hit it. The code is now validated with a message naming the rule,
  and the hint recommends what actually works.
- A portal app card with an unbreakable name (no spaces) rendered it as one long
  line that escaped the card instead of ellipsing, pushing the protocol badge
  underneath the launch icon. Names and descriptions now break, and the badge
  keeps clear of the icon.
- The login captcha could not appear, on either screen, for two separate
  reasons. Both branched on the old numeric code for "captcha required", and
  both read that code off the wrong property of the rejected request: the API
  client rejects with an error carrying a numeric `code` and no `response`, so
  the message lookup (which falls back correctly) showed the right text while
  the branch that reveals the widget got `undefined` and never fired. A user who
  tripped the captcha threshold could not log in at all. Both fixed, and the
  codes are now named constants read through one shared helper.
- A captcha that fails to load now says so instead of reading "loading…"
  forever. It is only ever fetched because the backend has made it mandatory,
  so the user could not log in and had no way to tell that from a slow network.
- The organization member list reports a failed load. An empty list and a failed
  request looked identical, so an org could appear to have no members.
- Eight forms did nothing when submitted with a missing or too-short value: the
  group, app and app-group create dialogs (empty code), the API-token dialog
  (empty name), the admin password reset (under six characters), and the portal
  forgot-password, magic-link and SMS-login screens (empty email/phone). Each
  now shows the reason on the field. These were the inputs with no native
  `required` attribute, so nothing stopped the submit and nothing explained it.
- Admin password reset is now one transaction. A partial failure could leave the
  temporary password live without the must-change flag (making it permanent) or
  without a history row (making it reusable past the reuse policy). The reset
  also refreshes the password-expiry clock and clears a stale must-change flag,
  so resetting an expired account actually lets its owner back in.
- Removing a TOTP factor now deletes its backup codes in the same transaction,
  and only that factor. Previously the backup-code delete ran separately with its
  error discarded, so "MFA removed" could leave working backup codes behind.
- Dynamic-group recompute is debounced per tenant (2s trailing edge). A batch
  action over N users emitted N events, each triggering a full tenant-wide
  recompute; it now runs once.

## [1.8.0] — 2026-07-28

### Added
- Brand asset upload: branding logo/favicon uploadable to `mxid_upload` via
  `POST /upload/brand-logo` (reuses the app-icon DB pipeline — immutable caching,
  SVG byte-sniffing, CSP sandbox); gated by `settings.manage` + `RequireFeature(branding)`.
- `Branding.favicon_url` (empty = reuse `logo_url`).
- Login return URI: re-login returns the user to where the session expired, on both
  SPAs, validated through `safeReturnPath` (rejects absolute / protocol-relative /
  backslash forms and `/login`).
- URL-persisted list state: filters, pagination and tabs live in the URL for console
  users / groups / access-approvals and the portal app grid. `useUrlState` /
  `useTabParam` promoted to `@mxid/shared`.

### Fixed
- App card titles overflowed their card (missing `min-w-0` on the flex parent).

## [1.7.4] — 2026-07-23

### Security
- `golang.org/x/text` → v0.39.0 (GO-2026-5970).

### Changed
- Go + frontend dependency refresh; nginx image aligned. (EE: transitive deps
  synced — x/text v0.40.0, gorm v1.31.2.)

## [1.7.3] — 2026-07-22

### Added
- Batch access policies: `POST .../access-policies/batch` for apps and app-groups,
  with a searchable multi-select subject picker; re-adding an existing subject is an
  idempotent no-op (skipped client- and server-side).
- App list filters by app-group / environment / access-policy + page-size selector
  (10/20/50/100).
- App-group member picker: debounced server-side search.
- Icon upload accepts `image/svg+xml`, byte-sniffed so an HTML document can't be
  smuggled behind the content-type.

### Fixed
- App-group picker/member list silently truncated at 100 (page_size:200 request vs a
  100 server cap) — members now come from the relation endpoint.

## [1.7.2] — 2026-07-21

### Changed
- Portal navbar decluttered.

### Fixed
- Stale-SPA caching fixed at the nginx + Helm layer (index.html no-cache, hashed
  assets immutable).

## [1.7.1] — 2026-07-21

### Added
- **Global Single-Logout.** Logging out of the portal or console now fans SLO out to
  every downstream SP the user holds a session with — previously only MXID's own
  sessions were destroyed and SP sessions survived.
  - SAML `SessionIndexStore` and CAS `ServiceRegistry` gain a per-user app index
    (`AppsForUser`) for reverse lookup.
  - `authn` logout gains a `SetGlobalLogout` seam, invoked before local session
    teardown (OIDC fan-out needs the live SSO session to enumerate RPs).
  - Best-effort, non-blocking: each protocol reads its index synchronously and POSTs
    to SPs on detached goroutines.

## [1.7.0] — 2026-07-21

### Added
- **Dual login for external users** — external-IdP (Lark) users can set an initial
  local password via portal self-service (no old password required) or console admin;
  guarded by `HasUsablePassword` so it can never bypass the old-password check.
- **Email as a login identifier** alongside username (username matched first; email
  fallback only when the input looks like one), preserving the anti-enumeration
  timing equalizer.
- **SAML/CAS group dispatch** — opt-in per-app `group_attribute` emits the user's
  group codes as a multi-value attribute (empty = not sent); `app_roles` unaffected.
- Console surfaces `role_attribute` + `group_attribute` in the SAML/CAS protocol
  config UI (`role_attribute` was backend-only).

### Fixed
- Admin user-list search did nothing (frontend sent `keyword`, backend bound `search`).

## [1.6.4] — 2026-07-20

### Fixed
- Portal password change, error surfacing, HTTPS/CSRF hardening, console UX.

## [1.6.3] — 2026-07-20

### Fixed
- CAS login falls back to the portal session, breaking an SLO redirect loop.

## [1.6.2] — 2026-07-20

### Added
- Admin UI to set a form app's shared credential. (EE: `GET` shared-credential
  status endpoint.)

## [1.6.1] — 2026-07-17

### Added
- Configure a form app in one step via the extension's Record mode.
  (EE: endpoint accepting the captured descriptor from the extension.)

## [1.6.0] — 2026-07-14

### Added
- External-IdP MFA-challenge seam + portal verify flow for federated login.
  (EE: enforce the MFA challenge on federated login.)
- i18n for protocol-config, provider and timezone descriptors.

### Fixed
- Portal: uniform app-card height; localized form-fill/link protocol badge; long app
  names no longer truncated.
- Duplicate `common.close` i18n key broke the web build.

## [1.5.2] — 2026-07-14

### Fixed
- A valid EE license now grants every *implemented* feature — new features light up
  on binary upgrade with no re-issued license.

## [1.5.1] — 2026-07-14

### Added
- Console browser-extension rollout page for form-fill SSO.

## [1.5.0] — 2026-07-14

### Added
- **Form-fill SSO (SWA).** Vault seams in CE + the MV3 browser extension for
  auto-login into password-only web apps. (EE: credential vault + browser-extension
  token binding, feature key `form_fill`.)

## [1.4.1] — 2026-07-13

### Fixed
- Last-login stamping, app-icon upload authz, custom environment labels.
  (EE: stamp last-login on federated logins.)

## [1.4.0] — 2026-07-10

### Added
- Per-app environment label with portal environment sub-grouping.

### Fixed
- Missing `ON DELETE CASCADE` healed on app child tables.
- Portal consent app icon rendered via the shared `AppIcon`.

## [1.3.1] — 2026-07-10

### Fixed
- OIDC honours the runtime issuer override.
- OIDC/SAML `logout_token` `sub` resolved via the app's subject strategy.

## [1.3.0] — 2026-07-10

### Added
- Observability, CI hardening, shared-UI a11y.

### Security
- P0/P1/P2 hardening pass + CAS proxy authentication.

### Changed
- Console modals migrated to the shared `Modal` primitive.

### Fixed
- Domain error leakage; frontend 40003 error-code collision.

## [1.2.3] — 2026-07-10

### Added
- Periodic dynamic-group reconcile sweeper.

### Security
- All sessions revoked when a user is deleted.

### Fixed
- Deleting a user strips their memberships, bindings and grants.
- Dynamic groups resync on user attribute changes.
- Config entities hard-deleted so cascades fire; orphans removed.
- Stopped swallowing errors that hid failures.

## [1.2.2] — 2026-07-09

### Fixed
- GORM scan structs tagged so they survive garble field obfuscation.
  (EE: pre-push garble-safety gate; `login.success` published on federated login.)

## [1.2.1] — 2026-07-09

### Added
- TOTP code auto-submits at 6 digits.

### Fixed
- Dynamic subtree groups resync when an org is re-parented.
- Orphaned access policies purged when a subject group/org/role is deleted.
- Step-up MFA modal renders above the triggering dialog.

## [1.2.0] — 2026-07-09

### Changed
- **Migrated to `zitadel/oidc` v3 as the sole OIDC provider**, at full parity.
  Consequences: `response_type` is `code` only (implicit + hybrid dropped, OAuth 2.1),
  `offline_access` is required to be issued a refresh token, `client_secret_jwt` is
  unsupported (secrets are bcrypt-hashed one-way — use `private_key_jwt`).

### Added
- Admin-configurable per-user request rate limit (SSE streams exempt).
- OIDC integration overview + Jenkins guide under `docs/integrations/`.

### Fixed
- OIDC claims resolved cross-tenant at the token endpoint.
- Live dynamic-group sync, user org visibility, tenant scoping.
- Health-check probe logs muted in the web nginx ConfigMap.

## [1.1.4] — 2026-07-08

### Added
- Helm: independent per-component image tags (`image.backendTag` / `image.webTag`).
- Friendly console message when external-IdP login is denied.

### Changed
- Release images published to the repo owner's GHCR namespace (CE + EE).

### Fixed
- nginx mutes health-check probe access logs (GoogleHC / kube-probe).

## [1.1.3] — 2026-07-08

### Added
- Super-admin managed through the Super Admin role; member names shown.
- Dev-EE hot-reload compose target.
- (EE) SCIM 2.0 L2 offboarding deprovision connector; external-idp + ee/info console
  routes declared to the deny-by-default gateway.

### Security
- Mandatory MFA enrollment enforced on **every** login path.

### Fixed
- `external_idp (tenant_id, code)` uniqueness made soft-delete-aware.
- L2 authz cache purged on coarse invalidation so role-member adds apply at once.

## [1.1.2] — 2026-07-07

### Added
- `MXID_SERVER_TRUSTED_PROXIES` env + chart `config.trustedProxies`.
- Helm: optional GKE `HealthCheckPolicy` pointing the LB health check at `/health`.
- Helm: configurable `image.registry` for private / Harbor mirrors (air-gapped).

## [1.1.1] — 2026-07-06

### Added
- Dependency-aware **`/readyz`** readiness probe (pings DB + Redis, 503 on failure)
  and a `wait-for-deps` initContainer. Liveness stays on `/health`.

## [1.1.0] — 2026-07-06

### Added
- **Tamper-proof audit (Phases 1–5).**
  - GORM capture plugin (create/update/delete with before-snapshot + SET delta),
    `Audited` marker interface, resource detector, redaction; write aborts if capture
    fails. `audit_pending` → single-writer chainer → append-only `audit_entry`
    (DB trigger + `bytea` payload) → `chain_head`. Canonical JSON + HMAC entry hash.
  - Merkle roots per segment, range-bound **Ed25519** anchors persisted to an
    `AnchorSink` (local `FileSink`), background anchorer loop.
  - Verification: `verify-audit` CLI (chain + anchor status + sink-diff, detects
    deleted anchor rows via contiguity + from_seq reconciliation), multi-key anchor
    registry surviving key rotation (retired pubkeys config).
  - **Third-party-verifiable export**: `audit-export` builds a bundle, offline
    `verify-export` proves it with the public key alone.
  - Auth / sensitive-read app events bridged into the chain with redacted detail.
- **JIT privileged access** (EE-gated via `conditional_access`): time-bound role and
  app-role bindings, eligibility config, self-service request → approval → auto-expire.
  Separation-of-duties + per-eligibility approver scoping + `require_stepup` on
  approve; background expiry sweeper; console approvals + eligibility pages, portal
  request page; expired/revoked bindings excluded from both console RBAC and SSO
  `app_roles`.
  - **Downstream grant termination** on expire/revoke, composite across protocols:
    OIDC per-app back-channel logout, SAML IdP-initiated SLO (per-user-per-app session
    index), CAS Single Logout (per-user service-ticket registry).
- **Offboarding.** L1 one-click access cutoff (disable + kill all sessions +
  back-channel logout fan-out + audit). L3 review checklist of the user's app
  footprint. L3 signed (HMAC-SHA256) webhook to customer IT/HR/ITSM. L2 downstream
  SCIM deprovision seam (per-app provisioning config UI in CE; connector in EE).
- **Transactional outbox** (`internal/outbox`, `mxid_outbox`): `EnqueueTx` in the same
  transaction as the state change; worker claims with `FOR UPDATE SKIP LOCKED`
  (replica-safe, no leader election), backoff + dead-letter.
- **App template marketplace** (CE): embedded catalog (DingTalk, WeCom, GitLab,
  Grafana, Jenkins, Jira, Confluence, JumpServer) + create-app template picker with
  brand icons.
- **HA multi-replica hardening**: leader election for single-writer jobs, cross-pod
  cache invalidation, upgrade-safe migrations, graceful shutdown of background workers.
- **SP-initiated login confirmation** + per-app JIT roles across OIDC/SAML/CAS.
- Registry seam extended with `OutboxRegister` + `ProvisioningConfig` hooks so EE
  features can bind durable handlers and read CE-stored config.
- Inline base64 avatars with crop upload; user-list avatar/MFA badges.
- Design system: token-driven theming + dark mode + shared component kit; console
  shell, dashboard, users, audit, tenants, approvals, offboarding, idps rebuilt on it.
- Observability: `traceId` in responses + `request_id` propagation.
- Error-code registry + `response.MapError`.
- AGPL v3.0 declared; README rewritten; SECURITY policy; `.github/` issue + PR
  templates; `docs/DEPLOYMENT.md`, `docs/ARCHITECTURE.md`.

### Security
- Hard deny-by-default console authz gateway enabled.
- bcrypt cost raised to 12 (enumeration equalizer kept in sync).
- SAML SP-initiated `LogoutRequest` signature verified; non-S256 PKCE rejected.
- Admin per-user session endpoints secured; settings writes require `settings.manage`;
  branding `login_footer_html` sanitized; app provisioning config tenant-scoped.
- Stopped leaking gin binding-error detail / raw error text / sensitive query params
  and SQL literals; RP `jwks_uri` and SMS provider response bodies capped; all SMS
  providers routed through timeout-bounded `safehttp`.
- Release mode requires `allowed_origins` + a non-localhost issuer.
- Dependency bumps: `jackc/pgx/v5` v5.9.2, x/crypto, x/net, x/image, edwards25519,
  `@babel/core` 7.29.7 (GHSA-4x5r-pxfx-6jf8).

### Fixed
- Audit: `app.*` events record their resource id (was always blank), the
  changed-field list on updates, and the failure reason on `login.failed`; the
  api.* catch-all carries the route's `:id`; console audit log gains an api-noise
  filter. Closed blind spots: app access grants, signing certs, app roles, role
  bindings and access policies emit attributed domain events.
- A disabled account entering the correct password is told the account is disabled
  (403) instead of "wrong password" — without leaking account state to enumerators.
- OIDC refresh grant rejects disabled users (a live refresh token no longer mints
  access tokens after the account is disabled).
- Console org members resolve by id instead of a broken list filter.
- Domain not-found / conflict / validation errors map to 4xx, not 500; 500 causes are
  logged instead of swallowed.
- Username uniqueness made soft-delete-aware; group member-count N+1 fixed;
  user create + detail + password-history now one transaction.
- Idempotent TOTP setup; step-up-fresh on enroll; distinct replay error.
- Helm production hardening (non-root backend, secret guardrail, prereq notes);
  canonical external URLs wired so prod stops issuing under the placeholder.

## [1.0.0] — 2026-06-15

First stable release.

### Added
- **Icon storage in database** — app/org icons are now stored as BLOBs in the
  database rather than on the local filesystem. The backend is stateless (no PVC
  required for Kubernetes), icons survive container restarts, and all replicas
  serve consistent data. Single-file size limit: 2 MB.
- **`make prod-docker-up`** — new Makefile target for production compose
  orchestration; dev and prod nginx containers now use distinct names to avoid
  conflicts when both stacks are present on the same host.

### Changed
- **Platform-level config physical isolation** — license and install-fingerprint
  records have been moved to dedicated tables, isolated from tenant-scoped
  settings. This fixes startup-time read failures that occurred when the settings
  loader ran without a valid tenant scope, which caused the install fingerprint to
  drift between restarts in multi-tenant setups.
- **Tenant-scope root-cause fix** — settings reads that run outside a scoped
  context (background tasks, startup, platform-level reads) now explicitly inject
  the correct tenant, rather than falling through to an empty scope and silently
  returning defaults.
- **`/system/info` feature advertisement by binary capability** — `features` now
  reflects only what the running binary actually contains. Code-separated features
  (`external_idp`, `webauthn`, `scim`, …) are published only when the EE binary
  is running and has registered them; they are never listed for the CE binary even
  if an EE license is active.
- **External IdP callback and post-login redirect URLs resolved at runtime** —
  callback and redirect URLs for external IdP flows are now read from the live
  console configuration on each request, removing the need to restart after
  changing `ExternalURLs` settings.

### Fixed
- **Logout global cleanup** — sign-out now terminates all active sessions across
  console, portal, and protocol layers in a single operation. Previously, logging
  out of one surface left the others active.

## [0.1.0] — 2026-06-10

Initial public preview. Two integrations verified end-to-end: **Grafana (OIDC)** and **JumpServer v4 (CAS 3.0)**.

### Protocols
- OIDC 1.0: Authorization Code + PKCE, Refresh, Implicit, Hybrid, Client Credentials
  *(Implicit + Hybrid removed in 1.2.0 — OAuth 2.1 alignment)*. Discovery, JWKS,
  RP-Initiated + Back-channel Logout. Per-app claim mappers.
- SAML 2.0: IdP- + SP-initiated, SHA-256 signed assertions, SLO, per-app attribute mapping.
- CAS 3.0: `serviceValidate`, `p3/serviceValidate`, per-app `service_urls` allowlist + `ticket_ttl` + `attribute_mapping`.
- JWT: HS256 / RS256 app-shared secret.

### Identity
- Local users with password policy (length, character classes, history, expire, lockout, captcha).
- MFA: TOTP (RFC 6238) + backup recovery codes.
- External IdPs: Lark / Feishu / Microsoft Teams.
- Per-app access policies (user / group / org / role / public).
- Per-app roles propagated as `app_roles` claim.
- Sessions in Redis with runtime idle/absolute/remember-me from `SecurityPolicy.Session`.

### Operations
- Setting domain (hot-reload): `MailSMTP`, `MailTemplates`, `SecurityPolicy`, `LoginMethods`, `Branding`, `Localization`, `SMS`, `AuditPolicy`, `License`, `ProtocolDefaults`, `ExternalURLs`.
- Audit retention cron (6h tick) reads `AuditPolicy.RetentionDays`.
- License quota enforcement on user / tenant create.
- Mailer flows: email verification, password reset, magic-link, welcome.
- SMS senders: Aliyun (HMAC-SHA1), Tencent Cloud (TC3-HMAC-SHA256 v3), Twilio.
- Portal public endpoints (pre-auth): password forgot/reset, magic-link send/callback, SMS OTP send/login.
- `pkg/urlswap`: handlers resolve `Provider` URLs → swap `localhost` to inbound request host. Works for dev / LAN-IP without config changes.

### Console UI
- Settings pages for every setting type with `GenericForm` + typed coerce (csv/int/json/bool) for CAS protocol_config.
- Integration docs at `/docs` — Grafana, JumpServer, Harbor, Gitea, Jira, Confluence, AWS, Jenkins, Lark playbooks.
- App icon library: simple-icons subset + hand-crafted JumpServer SVG.
- Multi-namespace i18n (16 namespaces × zh-CN / en-US).
- Toast notifications (top-center) shared by console + portal.

### Portal UI
- Login + MFA challenge + external IdP buttons + magic-link + SMS OTP + password reset.
- Apps grouped (favorites / recent / all), drag-drop favorites.
- Profile, security, sessions, login history, MFA enroll.
- SSO resume: portal detects `?protocol=cas&app_code=&service=` on /login, bounces back through the protocol endpoint after credentials succeed.

### Infrastructure
- PostgreSQL 32 migrations covering users / tenants / orgs / groups / apps / audit / sessions / api tokens / favorites.
- Redis 7 for sessions, tickets, TOTP rate-limit, event SSE.
- Docker compose dev stack (air hot reload) + production compose example.
- pnpm workspaces (`console` / `portal` / `shared`).
- Tailwind v4 monorepo `@source` directive so shared package UI compiles into both SPAs.

[Unreleased]: https://github.com/imkerbos/mxid/compare/v1.19.0...HEAD
[1.19.0]: https://github.com/imkerbos/mxid/compare/v1.18.7...v1.19.0
[1.18.7]: https://github.com/imkerbos/mxid/compare/v1.18.6...v1.18.7
[1.18.6]: https://github.com/imkerbos/mxid/compare/v1.18.5...v1.18.6
[1.18.5]: https://github.com/imkerbos/mxid/compare/v1.18.4...v1.18.5
[1.18.4]: https://github.com/imkerbos/mxid/compare/v1.18.3...v1.18.4
[1.18.3]: https://github.com/imkerbos/mxid/compare/v1.18.2...v1.18.3
[1.18.2]: https://github.com/imkerbos/mxid/compare/v1.18.1...v1.18.2
[1.18.1]: https://github.com/imkerbos/mxid/compare/v1.18.0...v1.18.1
[1.18.0]: https://github.com/imkerbos/mxid/compare/v1.17.1...v1.18.0
[1.17.1]: https://github.com/imkerbos/mxid/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/imkerbos/mxid/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/imkerbos/mxid/compare/v1.15.1...v1.16.0
[1.15.1]: https://github.com/imkerbos/mxid/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/imkerbos/mxid/compare/v1.14.1...v1.15.0
[1.14.1]: https://github.com/imkerbos/mxid/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/imkerbos/mxid/compare/v1.13.1...v1.14.0
[1.13.1]: https://github.com/imkerbos/mxid/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/imkerbos/mxid/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/imkerbos/mxid/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/imkerbos/mxid/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/imkerbos/mxid/compare/v1.9.3...v1.10.0
[1.9.3]: https://github.com/imkerbos/mxid/compare/v1.9.2...v1.9.3
[1.9.2]: https://github.com/imkerbos/mxid/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/imkerbos/mxid/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/imkerbos/mxid/compare/v1.8.6...v1.9.0
[1.8.6]: https://github.com/imkerbos/mxid/compare/v1.8.5...v1.8.6
[1.8.5]: https://github.com/imkerbos/mxid/compare/v1.8.4...v1.8.5
[1.8.4]: https://github.com/imkerbos/mxid/compare/v1.8.3...v1.8.4
[1.8.3]: https://github.com/imkerbos/mxid/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/imkerbos/mxid/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/imkerbos/mxid/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/imkerbos/mxid/compare/v1.7.4...v1.8.0
[1.7.4]: https://github.com/imkerbos/mxid/compare/v1.7.3...v1.7.4
[1.7.3]: https://github.com/imkerbos/mxid/compare/v1.7.2...v1.7.3
[1.7.2]: https://github.com/imkerbos/mxid/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/imkerbos/mxid/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/imkerbos/mxid/compare/v1.6.4...v1.7.0
[1.6.4]: https://github.com/imkerbos/mxid/compare/v1.6.3...v1.6.4
[1.6.3]: https://github.com/imkerbos/mxid/compare/v1.6.2...v1.6.3
[1.6.2]: https://github.com/imkerbos/mxid/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/imkerbos/mxid/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/imkerbos/mxid/compare/v1.5.2...v1.6.0
[1.5.2]: https://github.com/imkerbos/mxid/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/imkerbos/mxid/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/imkerbos/mxid/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/imkerbos/mxid/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/imkerbos/mxid/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/imkerbos/mxid/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/imkerbos/mxid/compare/v1.2.3...v1.3.0
[1.2.3]: https://github.com/imkerbos/mxid/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/imkerbos/mxid/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/imkerbos/mxid/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/imkerbos/mxid/compare/v1.1.4...v1.2.0
[1.1.4]: https://github.com/imkerbos/mxid/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/imkerbos/mxid/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/imkerbos/mxid/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/imkerbos/mxid/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/imkerbos/mxid/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/imkerbos/mxid/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/imkerbos/mxid/releases/tag/v0.1.0
