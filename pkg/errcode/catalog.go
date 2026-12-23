package errcode

// The catalog is the one place a numeric business code may be introduced.
//
// Why it has to exist: the numbers are a frozen wire contract, and a subset of
// them are *localized* — the SPA throws the server's message away and renders a
// fixed translated sentence keyed on the number (toast.tsx LOCALIZED_CODES).
// Reusing one of those for an unrelated error is not a style problem, it shows
// the user the wrong sentence.
//
// That had already happened three times, each time to a developer who was
// actively trying to avoid it. Six files carry a comment warning that 40003 is
// taken by totpCodeReused, and 40003 was still reused for "captcha is required".
// Two domains picked 40010 to *escape* 40003, after 40010 had itself become
// appNoLoginURL. Comments cannot enforce this: they live next to the code that
// already knows, not next to the developer picking a fresh number.
//
// So: every number lives here, exactly once, with its kind. Picking a new one
// means adding an entry, which means seeing the localized ones. A guard test
// (catalog_guard_test.go) fails the build if a response.* call uses a number
// that is not catalogued, and if the localized set here drifts from the SPA's.

// Kind says how the frontend treats a code.
type Kind int

const (
	// Generic — the SPA shows the server's message verbatim. Sharing a generic
	// code across unrelated domains is correct and expected: the number says
	// "your request was rejected", the message says why.
	Generic Kind = iota
	// Localized — the SPA REPLACES the server message with a fixed translated
	// string. Each of these has exactly one meaning product-wide, and reusing
	// one is a user-visible bug.
	Localized
)

// Generic codes. No fixed meaning beyond the HTTP-status family; reuse freely.
const (
	NumBadRequest      = 40001 // body malformed or unbindable
	NumInvalidInput    = 40002 // bound, but a value failed validation
	NumInputRejected   = 40004 // well-formed but unacceptable (weak password, bad captcha, expired challenge)
	NumInvalidCode     = 40006 // a supplied code/scope did not check out
	NumSignatureFailed = 40008 // signature or request-envelope verification failed
	NumAppValidation   = 40011 // app-domain validation refusal

	NumUnauthenticated = 40101 // no valid session
	NumInvalidMFACode  = 40102 // session valid, MFA answer wrong

	NumForbidden      = 40300 // requires a privilege the caller lacks
	NumForbiddenScope = 40301 // allowed in principle, refused for this target

	NumNotFound         = 40401 // the addressed resource does not exist
	NumTemplateNotFound = 40407 // app template lookup miss

	NumConflict = 40901 // uniqueness or state conflict

	// NumInternalError is the general 5xx business code. The message is
	// deliberately generic — the cause belongs in the server log, not in a
	// response — so the traceId travelling with it is what makes the log entry
	// findable. It was a bare 50001 in three files and catalogued in none.
	NumInternalError = 50001
	// NumNotConfigured is a 5xx too, but a distinguishable one: the request was
	// refused because a dependency was never wired, not because it failed.
	NumNotConfigured = 50000
	// NumDependencyDown — a dependency the request needs is unreachable
	// (the rate limiter's Redis). 503, not 500: it is expected to recover.
	NumDependencyDown = 50301

	// CSRF refusals. Two codes because the two cases need different advice:
	// a missing Origin usually means a non-browser client, a rejected one means
	// the deployment's allowed-origins list does not cover where the SPA is served.
	NumCSRFOriginMissing = 40310
	NumCSRFOriginDenied  = 40311

	// NumCodeExists is LOCALIZED — see the Localized block below. It is the one
	// number that means "the code you typed is taken", product-wide.
	NumCodeExists = 40906

	// Emitted via response.Error, whose SECOND argument is the business code
	// (the first is the HTTP status).
	NumRouteNotFound   = 40400 // no such route
	NumAccessDenied    = 40302 // policy refused this subject
	NumAccountDisabled = 40303 // account disabled
	// NumAccountLocked is the login-time sibling of NumAccountDisabled. It was
	// NumForbiddenScope — a generic "refused for this target" — which the SPA
	// cannot tell apart from any other scope refusal, so the sign-in screen fell
	// through to printing the server's English sentence at a Chinese-locale user.
	NumAccountLocked   = 40304 // account locked (admin lock, or lockout threshold)
	NumTooManyAttempts = 42901 // rate limited / temporarily locked
	NumBodyTooLarge    = 41301 // request body over the route's size cap
)

// Localized codes. Adding one here means adding the matching entry to
// LOCALIZED_CODES in web/packages/shared/src/ui/toast.tsx — the guard test
// asserts the two sets are identical, so a half-done change fails.
//
// Each of these must be referenced by name, never as a bare literal, and from
// exactly one place. The guard enforces both.
const (
	NumTOTPCodeReused      = 40003 // errors.totpCodeReused
	NumPasswordReused      = 40005 // errors.passwordReused
	NumTOTPRequired        = 40007 // errors.totpRequired
	NumAppNoLoginURL       = 40010 // errors.appNoLoginURL
	NumSelfApproval        = 40012 // errors.selfApproval
	NumApproverNotEligible = 40013 // errors.approverNotEligible
	NumEEFeatureRequired   = 40332 // errors.eeFeatureRequired
	// NumStepUpVerifyFailed — the step-up challenge was answered wrongly (bad
	// TOTP / backup code, or bad password on the no-factor fallback). Localized
	// because it is the one sentence the person retyping the box reads, and it
	// must not depend on which proof the server happened to ask for. It is NOT
	// NumInvalidMFACode: that one is generic, so the SPA printed the server's
	// English "step-up verification failed" verbatim at a Chinese-locale user.
	NumStepUpVerifyFailed = 40334 // errors.stepUpFailed

	// Password-policy refusals. One number per rule, because each is a
	// different sentence to the person retyping the box.
	//
	// These were all NumInputRejected carrying a server-built sentence, and the
	// sentence was half English half Chinese — the sentinel read "password does
	// not meet complexity policy" and the reason was hard-coded Chinese, so a
	// Chinese user got English boilerplate and an English user got Chinese
	// rules. Wording belongs in the locale files, not in Go.
	NumPasswordTooShort    = 40025 // errors.pwdTooShort — detail carries the minimum
	NumPasswordNeedUpper   = 40026 // errors.pwdNeedUpper
	NumPasswordNeedLower   = 40027 // errors.pwdNeedLower
	NumPasswordNeedDigit   = 40028 // errors.pwdNeedDigit
	NumPasswordNeedSpecial = 40029 // errors.pwdNeedSpecial

	// OIDC app settings for resource servers, token exchange and client
	// metadata documents. One number per refusal, for the same reason as the
	// password rules: these were all NumAppValidation carrying the server's
	// English sentence, which a Chinese console showed as is.
	NumResourceAllowlistInvalid  = 40041 // errors.appResourceAllowlist
	NumResourceLifetimeInvalid   = 40042 // errors.appResourceLifetime — detail carries the allowed range
	NumJWTAccessTokenInvalid     = 40043 // errors.appJWTAccessToken
	NumReservedClaimName         = 40044 // errors.appReservedClaim
	NumResourceNeedsJWT          = 40045 // errors.appResourceNeedsJWT
	NumExchangeSubjectsInvalid   = 40046 // errors.appExchangeSubjects
	NumTokenExchangeInvalid      = 40047 // errors.appTokenExchangeFlag
	NumTokenExchangeNeeds        = 40048 // errors.appTokenExchangeNeeds
	NumExchangeScopeMapInvalid   = 40049 // errors.appExchangeScopeMap — detail carries the limits
	NumClientMetadataNeedsNative = 40050 // errors.appCIMDNeedsNative
	NumClientMetadataDisabled    = 40051 // errors.appCIMDDisabled
	NumClientIDTaken             = 40052 // errors.appClientIDTaken
	NumClientMetadataRejected    = 40053 // errors.appCIMDRejected — detail carries the verifier's reason

	// SAML app settings. Localized for the same reason as the OIDC block above.
	NumSAMLRelayStateInvalid       = 40054 // errors.appSAMLRelayState
	NumSAMLSessionTTLInvalid       = 40055 // errors.appSAMLSessionTTL
	NumSAMLStaticAttributesInvalid = 40056 // errors.appSAMLStaticAttributes
	NumSAMLMetadataFetchFailed     = 40057 // errors.appSAMLMetadataFetch — detail carries the reason
	NumSAMLEncryptNeedsCert        = 40058 // errors.appSAMLEncryptNeedsCert

	// Saving a license token that does not verify. Refused, and the stored
	// license is kept. One number per reason so each gets its own sentence.
	NumLicenseInvalid  = 40059 // errors.licenseInvalid
	NumLicenseExpired  = 40060 // errors.licenseExpired
	NumLicenseMismatch = 40061 // errors.licenseMismatch

	// Identity-rebind conflicts (40907-40909 were the next free numbers in the
	// 409xx family; 40902-40906 were already taken — see the Generic Catalog
	// entries around 40902 for what those mean). These three ARE localized:
	// the sentence a person reads after a failed bind or restore must not
	// depend on the server's English wording, so the SPA replaces it exactly
	// like every other entry in this block. See errors.externalIDTaken /
	// identityAlreadyBound / externalUserDeleted in toast.tsx.
	NumExternalIDTaken      = 40907 // errors.externalIDTaken
	NumIdentityAlreadyBound = 40908 // errors.identityAlreadyBound
	NumExternalUserDeleted  = 40909 // errors.externalUserDeleted
	// NumIdentityOwnerDeleted refuses an admin restore of a binding whose user
	// is soft-deleted. Distinct from NumExternalUserDeleted, which refuses a
	// LOGIN: this one is addressed to an administrator who can fix it, and its
	// sentence has to name the fix (restore the account first).
	NumIdentityOwnerDeleted = 40910 // errors.identityOwnerDeleted
	// NumLinkNeedsMFAFactor refuses a login-time identity link because the
	// matched account holds no MFA factor, so there is nothing it can prove
	// ownership with. Localized, and its own number, because the honest advice
	// is a dead end the person cannot act on alone: they cannot enrol a factor
	// without signing in, and signing in is what they were trying to do. The
	// sentence has to send them to an administrator rather than invite a retry
	// — which is what NumInvalidMFACode or NumMFAEnrollRequired would do.
	NumLinkNeedsMFAFactor = 40335 // errors.linkNeedsMFAFactor
)

// Numbers that replaced a collided use of a localized code. Kept as named
// constants so the swap is greppable and cannot silently revert.
const (
	NumBadGroupRule      = 40014 // was 40010, which the SPA renders as appNoLoginURL
	NumInvalidClientType = 40015 // was 40010, same collision
	NumCaptchaRequired   = 40016 // was 40003, which the SPA renders as totpCodeReused
	NumStepUpRequiredNum = 40330
	NumMFAEnrollRequired = 40331
	// NumPasswordChangeRequired gates a session whose owner must pick a new
	// password before doing anything else. The SPA branches on it to route to
	// the change-password screen, so it must not be reused.
	NumPasswordChangeRequired = 40333
)

// Passkey (WebAuthn) refusals. Generic for now: the SPA that will localize them
// does not exist yet, and a Localized entry must land together with its
// toast.tsx sentence.
const (
	NumPasskeyCeremonyInvalid = 40062 // ceremony token unknown, expired, replayed or bound elsewhere
	NumPasskeyVerifyFailed    = 40063 // the authenticator response did not verify
	NumPasskeyRPIDInvalid     = 40064 // passkey_rp_id override is not the portal host or a parent of it
	NumPasskeyUnavailable     = 40336 // no usable relying party for this surface
	NumPasskeyRequired        = 40337 // this account's step-up is answered with a passkey
	NumPasskeyLimitReached    = 40911 // per-user passkey cap reached
	// NumBackupCodesNeedFactor refuses minting backup codes on an account that
	// holds no second factor (they would outlive it as a planted factor).
	NumBackupCodesNeedFactor = 40338
)

// Catalog is every number the API may return, with its kind and what it means.
// Domain-specific 404/409 variants are included so a new domain cannot silently
// mint a number that another domain already uses for something incompatible.
var Catalog = map[int]struct {
	Kind Kind
	Desc string
}{
	NumBadRequest:      {Generic, "malformed or unbindable request body"},
	NumInvalidInput:    {Generic, "request bound, a value failed validation"},
	NumTOTPCodeReused:  {Localized, "TOTP code already consumed this window"},
	NumInputRejected:   {Generic, "well-formed but unacceptable value"},
	NumPasswordReused:  {Localized, "new password matches a recent one"},
	NumInvalidCode:     {Generic, "supplied code or scope did not check out"},
	NumTOTPRequired:    {Localized, "step-up needs a TOTP code that was not supplied"},
	NumSignatureFailed: {Generic, "signature or request-envelope verification failed"},
	NumAppNoLoginURL:   {Localized, "form-fill app has no login URL configured"},
	NumAppValidation:   {Generic, "app-domain validation refusal"},

	NumSelfApproval:        {Localized, "JIT approval refused: separation of duties"},
	NumApproverNotEligible: {Localized, "JIT approval refused: approver not in eligibility"},
	NumPasswordTooShort:    {Localized, "new password is shorter than the policy minimum"},
	NumPasswordNeedUpper:   {Localized, "new password needs an uppercase letter"},
	NumPasswordNeedLower:   {Localized, "new password needs a lowercase letter"},
	NumPasswordNeedDigit:   {Localized, "new password needs a digit"},
	NumPasswordNeedSpecial: {Localized, "new password needs a special character"},

	NumResourceAllowlistInvalid:    {Localized, "resource_server_ids names resource servers the app may not hold"},
	NumResourceLifetimeInvalid:     {Localized, "resource_access_token_lifetime out of range"},
	NumJWTAccessTokenInvalid:       {Localized, "jwt_access_token is not a boolean"},
	NumReservedClaimName:           {Localized, "a claim mapper emits a reserved claim"},
	NumResourceNeedsJWT:            {Localized, "resource_server_ids requires jwt_access_token"},
	NumExchangeSubjectsInvalid:     {Localized, "exchange_subject_resource_ids names resource servers the app may not hold"},
	NumTokenExchangeInvalid:        {Localized, "token_exchange_enabled is not a boolean"},
	NumTokenExchangeNeeds:          {Localized, "token exchange needs client_secret_basic and both resource lists"},
	NumExchangeScopeMapInvalid:     {Localized, "exchange_scope_map malformed or names undeclared scopes"},
	NumClientMetadataNeedsNative:   {Localized, "client_id_metadata_url needs an OIDC native client"},
	NumClientMetadataDisabled:      {Localized, "client metadata documents are not enabled"},
	NumClientIDTaken:               {Localized, "an app with this client_id already exists"},
	NumClientMetadataRejected:      {Localized, "client_id_metadata_url refused by the verifier"},
	NumSAMLRelayStateInvalid:       {Localized, "default_relay_state is not an absolute https URL"},
	NumSAMLSessionTTLInvalid:       {Localized, "session_ttl is not 0 or 300-7776000 seconds"},
	NumSAMLStaticAttributesInvalid: {Localized, "static_attributes has an invalid or colliding entry"},
	NumSAMLMetadataFetchFailed:     {Localized, "SP metadata URL refused or could not be fetched"},
	NumSAMLEncryptNeedsCert:        {Localized, "encrypt_assertion needs sp_cert"},

	NumLicenseInvalid:    {Localized, "license token malformed, forged or for another product"},
	NumLicenseExpired:    {Localized, "license token past expiry and grace"},
	NumLicenseMismatch:   {Localized, "license token bound to another installation"},
	NumBadGroupRule:      {Generic, "dynamic-group rule expression is invalid"},
	NumInvalidClientType: {Generic, "app client type is not valid for this operation"},
	NumCaptchaRequired:   {Generic, "captcha required before this attempt"},

	40020: {Generic, "access: eligibility definition invalid"},
	40021: {Generic, "access: request not allowed by eligibility"},
	40022: {Generic, "access: request is not pending"},
	40023: {Generic, "access: request is not cancellable"},
	40024: {Generic, "access: grant is not revocable"},
	40030: {Generic, "approle: role definition invalid"},
	40031: {Generic, "approle: binding invalid"},
	40040: {Generic, "appaccess: policy invalid"},

	NumUnauthenticated: {Generic, "no valid session"},
	NumInvalidMFACode:  {Generic, "session valid, MFA answer wrong"},

	NumForbidden:              {Generic, "requires a privilege the caller lacks"},
	NumForbiddenScope:         {Generic, "refused for this specific target"},
	NumStepUpRequiredNum:      {Generic, "step-up MFA required (SPA branches on this)"},
	NumMFAEnrollRequired:      {Generic, "MFA enrollment required (SPA branches on this)"},
	NumPasswordChangeRequired: {Generic, "password change required (SPA branches on this)"},
	NumPasskeyCeremonyInvalid: {Generic, "passkey ceremony unknown, expired, replayed or bound elsewhere"},
	NumPasskeyVerifyFailed:    {Generic, "passkey response did not verify"},
	NumPasskeyRPIDInvalid:     {Generic, "passkey_rp_id is not the portal host or a parent domain of it"},
	NumPasskeyUnavailable:     {Generic, "passkeys are not available on this surface"},
	NumPasskeyRequired:        {Generic, "step-up for this account is answered with a passkey"},
	NumPasskeyLimitReached:    {Generic, "per-user passkey limit reached"},
	NumBackupCodesNeedFactor:  {Generic, "backup codes can only be generated while a second factor is enrolled"},
	NumEEFeatureRequired:      {Localized, "feature requires an Enterprise licence"},
	NumStepUpVerifyFailed:     {Localized, "step-up challenge answered wrongly"},

	40201: {Generic, "licence user quota exhausted"},

	NumNotFound:         {Generic, "addressed resource does not exist"},
	40402:               {Generic, "secondary resource not found / not in tenant"},
	40403:               {Generic, "tertiary resource not found / not in tenant"},
	40404:               {Generic, "quaternary resource not found / not in tenant"},
	40405:               {Generic, "app: account not found"},
	40406:               {Generic, "app: subject not in tenant"},
	NumTemplateNotFound: {Generic, "app template not found"},
	40410:               {Generic, "access: request not found"},
	40411:               {Generic, "access: eligibility not found"},
	40420:               {Generic, "approle: role not found"},
	40421:               {Generic, "approle: parent not in tenant"},
	40422:               {Generic, "approle: subject not in tenant"},
	40423:               {Generic, "approle: app role not in parent"},
	40430:               {Generic, "appaccess: parent not in tenant"},
	40431:               {Generic, "appaccess: subject not in tenant"},

	NumConflict: {Generic, "uniqueness or state conflict"},
	40902:       {Generic, "secondary uniqueness conflict"},
	40903:       {Generic, "tertiary uniqueness conflict"},
	40904:       {Generic, "user: last super admin cannot be demoted"},
	40905:       {Generic, "user: password already set"},

	// Identity-rebind conflicts. All Localized: each is a sentence an end
	// user or admin reads after a failed bind/restore, and it must not
	// depend on the server's own (English) wording. See toast.tsx
	// LOCALIZED_CODES for the matching zh-CN/en-US sentences.
	NumExternalIDTaken:      {Localized, "external account already bound to a live user"},
	NumIdentityAlreadyBound: {Localized, "identity binding is already active"},
	NumExternalUserDeleted:  {Localized, "the account behind this external identity was deleted"},
	NumIdentityOwnerDeleted: {Localized, "the account this binding belongs to is deleted; restore it first"},
	NumLinkNeedsMFAFactor:   {Localized, "login-time identity link needs an MFA factor the account does not have"},

	// Localized: every domain whose resource is keyed by an operator-chosen
	// `code` reports a duplicate with THIS number, so the SPA can say "that
	// code is taken, pick another" once instead of surfacing an English
	// sentence from the server. Sharing it is safe precisely because the
	// sentence is identical for every one of them — unlike the generic 409xx
	// numbers, which mean different things per domain (40903 is a duplicate
	// phone in the user domain) and must never be localized.
	NumCodeExists: {Localized, "resource code already exists"},

	NumInternalError:  {Generic, "server-side failure; the cause is in the log under this traceId"},
	NumNotConfigured:  {Generic, "a required dependency was never wired at startup"},
	NumDependencyDown: {Generic, "a dependency the request needs is unreachable"},

	NumCSRFOriginMissing: {Generic, "csrf: request carried no Origin or Referer"},
	NumCSRFOriginDenied:  {Generic, "csrf: Origin is not in the allow-list"},

	NumRouteNotFound:   {Generic, "no such route"},
	NumAccessDenied:    {Generic, "policy refused this subject"},
	NumAccountDisabled: {Generic, "account disabled"},
	NumAccountLocked:   {Generic, "account locked"},
	NumTooManyAttempts: {Generic, "rate limited or temporarily locked"},
	NumBodyTooLarge:    {Generic, "request body too large"},
}

// IsLocalized reports whether the SPA overrides the server message for num.
func IsLocalized(num int) bool {
	e, ok := Catalog[num]
	return ok && e.Kind == Localized
}
