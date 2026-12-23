package registry

import (
	"context"
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/pkg/session"
)

// This file is the dependency-injection seam used by features that need more
// than a console route group — the external-IdP framework (pkg/externalidp) and
// the heavier EE features: they require the bootstrap App (DB/Redis/router/
// groups), plus a handful of CE-domain hooks they cannot construct themselves
// (account linking lives in the CE user domain; tenant-code resolution and
// console authorization live in CE too). pkg/externalidp does not import the
// internal domains, and EE packages cannot (separate Go module).
//
// A feature registers an Initializer from its init(); app/run.go calls
// RunInit once at startup with a populated InitContext. In CE the only
// Initializer is the external-IdP framework (pkg/externalidp); EE feature
// packages add theirs.

// ResolverInput is the neutral account-linking contract between an external IdP
// callback (pkg/externalidp) and the CE user domain. It mirrors
// user.ExternalLoginInput but lives here so neither side imports the other: CE's
// adapter and the external-IdP handler both reference this type. Carries every field needed to link an existing user
// or auto-provision a new one.
type ResolverInput struct {
	TenantID     int64
	ProviderType string
	ProviderID   string
	ExternalID   string
	Username     string
	DisplayName  string
	Email        string
	Phone        string
	Avatar       string
	Raw          map[string]any
	AutoCreate   bool
	DefaultOrgID *int64
}

// ExternalLoginFunc resolves an external identity to a local user, returning the
// user id and username. Implemented by the CE user domain.
type ExternalLoginFunc func(ctx context.Context, in *ResolverInput) (userID int64, username string, err error)

// BindIdentityInput is the neutral binding contract between an external IdP
// callback (pkg/externalidp) and the CE user domain. Mirrors ResolverInput but carries the
// already-authenticated local user instead of auto-provision knobs.
type BindIdentityInput struct {
	TenantID     int64
	UserID       int64
	ProviderType string
	ProviderID   string
	ExternalID   string
	DisplayName  string
	Raw          map[string]any
	// LinkedAtLogin marks a bind that came from the login-time link flow,
	// where the caller held no session and proved ownership with a TOTP code.
	// Carried across the seam so the audit action can say which path it was.
	LinkedAtLogin bool
}

// BindIdentityFunc links an already-authenticated external identity to an
// existing local user. Implemented by the CE user domain. Account linking is a
// CE concern on purpose: the rule deciding who may take over an external
// identity is a security decision and belongs in auditable open code, not in an
// obfuscated EE build.
type BindIdentityFunc func(ctx context.Context, in *BindIdentityInput) error

// Stable identity-rebind conflict sentinels. BindIdentityFunc and
// ExternalLoginFunc implementations (CE) translate their internal
// user.ErrExternalIDTaken / ErrIdentityAlreadyBound / ErrExternalUserDeleted
// into these before returning, so a caller across the seam — the external-IdP
// handlers, which do not import the internal user domain — can still tell a
// known conflict apart from an arbitrary failure via errors.Is, and choose a
// fixed, URL-safe slug for it.
//
// This exists because an external-IdP callback handler once put a bind failure's raw
// err.Error() straight into a redirect's query string: a wrapped database
// error ("create identity: %w") flowed unfiltered into the browser's address
// bar, its history, and server access logs. errors.Is against these values —
// never the error's own text — is how a caller crossing this seam picks a
// slug safely. Mirrors errcode.NumExternalIDTaken / NumIdentityAlreadyBound /
// NumExternalUserDeleted in pkg/errcode/catalog.go; these are the same three
// conflicts, just referenceable from a package that must not import CE
// internals.
var (
	ErrExternalIDTaken      = errors.New("external account already bound to a live user")
	ErrIdentityAlreadyBound = errors.New("identity binding is already active")
	ErrExternalUserDeleted  = errors.New("the account behind this external identity was deleted")
	// ErrExternalLinkAmbiguous means the identity matched more than one local
	// account, or matched one that already signs in through this same
	// provider. Both are situations where picking a side would be picking who
	// receives the identity, so the caller must refuse and point at an
	// administrator.
	ErrExternalLinkAmbiguous = errors.New("more than one local account matches this identity")
	// ErrExternalLinkRequired is the sentinel behind *ExternalLinkRequired.
	ErrExternalLinkRequired = errors.New("external identity matches an existing account and must be linked")
)

// Console-gate refusals. ConsoleGate implementations return these so the
// console callback can pick a fixed failure slug with errors.Is instead of
// putting the error's text in the redirect.
var (
	ErrConsoleNotAuthorized  = errors.New("not authorized for console")
	ErrConsoleBuiltinAccount = errors.New("builtin account must use local login")
)

// ExternalLinkRequired reports that an external identity has no binding, but a
// local account carrying the same email does exist — the shape of a provider
// migration, where someone's second IdP meets the account their first one
// created.
//
// It is NOT an authorization to bind. The caller must make the user prove they
// hold the candidate account (a fresh MFA factor, or its password) before any
// binding is written; without that step, matching on an attribute the IdP
// reports would let anyone who can set that attribute claim the account.
//
// Carries identifiers because the caller has to park the pending identity
// against the candidate and name the account in a prompt. Mask them before
// they reach a browser: unmasked, the prompt answers "does this person have an
// account here" for anyone who can reach the login page.
type ExternalLinkRequired struct {
	UserID   int64
	Username string
	Email    string
}

func (e *ExternalLinkRequired) Error() string {
	// Deliberately carries no identifiers: this string reaches logs.
	return "external identity matches an existing local account; linking required"
}

// Unwrap lets errors.Is(err, ErrExternalLinkRequired) succeed.
func (e *ExternalLinkRequired) Unwrap() error { return ErrExternalLinkRequired }

// TenantByCodeFunc maps a tenant code to its id (0 when unknown). Implemented by
// the CE tenant domain.
type TenantByCodeFunc func(ctx context.Context, code string) int64

// UpdateLastLoginFunc stamps last_login_at / last_login_ip after a successful
// login. The CE password engine does this in completeLogin; external-IdP logins
// run outside that engine (and the CE resolver seam has no client IP), so the
// external-IdP handler must call this after minting the session or the user's "last login"
// never reflects a federated sign-in. Implemented by the CE user domain.
type UpdateLastLoginFunc func(ctx context.Context, userID int64, ip string) error

// RecordLoginFunc writes one row to the login history. Same reason
// UpdateLastLoginFunc exists: the CE password engine records its own attempts,
// and a federated sign-in never goes through that engine, so without this call
// a user who only ever signs in through an external IdP has an empty login
// history — and `mxid_login_record` is also what conditional access reads to
// decide whether a sign-in comes from a new country, an impossible journey or
// an unseen device. No history, no basis to compare against.
//
// Best-effort by contract: the implementation logs and swallows its own
// failures, and the caller must not fail a sign-in because the history write
// did. It returns no error for that reason.
type RecordLoginFunc func(ctx context.Context, in *LoginRecordInput)

// LoginRecordInput is one login attempt, in terms a seam caller can supply
// without importing CE internals.
type LoginRecordInput struct {
	TenantID int64
	UserID   int64
	Username string
	// AuthType names the provider the sign-in came through ("lark", "teams",
	// …) rather than a generic "external": an operator reading the history has
	// to be able to tell which directory a person actually used, and the
	// local-password path already writes its own "local" here.
	AuthType  string
	Success   bool
	Stage     string
	Reason    string
	IP        string
	UserAgent string
}

// AssessLoginRiskFunc runs conditional access over a federated login that has
// just succeeded, and records the device it came from. Takes the gin context
// rather than plain values so the device-cookie semantics (name, max-age,
// SameSite, httpOnly) stay in one place in CE: a second cookie name on this
// path would give federated users a permanently empty device history, which
// reads as "unseen device" on every single sign-in.
//
// secondFactorCleared says whether this login already passed an interactive
// TOTP challenge. It decides how a risk signal is handled: cleared means the
// risk was already mitigated, not cleared means the assessment records the
// risky sign-in (the "allow but audit" path) because THIS path has no way to
// challenge afterwards.
//
// Deliberately returns nothing. Conditional access currently never forces a
// factor on any login path — the local path discards the same verdict — so
// enforcing it here would make federated logins the only place it bites, and
// with an empty device history the first thing it would do is challenge
// everyone. Wiring enforcement is a separate decision; when it happens, the
// verdict has to come back through here AND secondFactorCleared has to become
// the real answer, or risky logins silently stop being recorded.
//
// Best-effort by contract: swallows its own failures, never fails a sign-in.
type AssessLoginRiskFunc func(c *gin.Context, tenantID, userID int64, secondFactorCleared bool)

// ConsoleGateFunc authorizes an external identity for console login: it must
// reject break-glass built-in accounts and users without any console
// permission. Implemented in CE (authz + user repo).
type ConsoleGateFunc func(ctx context.Context, tenantID, userID int64) error

// AdminCheckFunc reports whether a user is an administrator (holds at least one
// console permission). Unlike ConsoleGateFunc it does NOT reject built-in
// accounts — it answers "may this user perform admin-level actions", not "may
// this external identity federate into console". Use it to gate admin writes
// reached over the portal (e.g. the form-fill extension pushing app descriptors).
type AdminCheckFunc func(ctx context.Context, tenantID, userID int64) bool

// ExternalURLsFunc returns the externally-reachable issuer (the OAuth callback
// target), portal, and console URLs for a tenant — read at REQUEST time from the
// CE settings store so external-IdP callbacks use the admin-configured URLs
// rather than a boot-time env default. Any empty return value means "fall back
// to the boot-time env value". Implemented in CE over settings.ExternalURLs (it
// injects the tenant scope itself, since external-IdP start runs pre-login
// without one). Unifies external URL config across the protocols and external IdP.
type ExternalURLsFunc func(ctx context.Context, tenantID int64) (issuer, portal, console string)

// OutboxHandler processes a durable outbox message. payload is the raw JSON the
// producer enqueued. Returning an error reschedules the message with backoff
// (dead-lettered after max attempts); nil marks it delivered. Must be
// idempotent — at-least-once delivery means a message can be retried after a
// crash mid-processing. Neutral ([]byte) so the EE module needs no CE internal
// type.
type OutboxHandler func(ctx context.Context, payload []byte) error

// OutboxRegisterFunc binds an EE handler to an outbox message kind. Implemented
// in CE over the outbox worker. The CE binary registers no EE handler and never
// enqueues an EE-only kind, so the kind simply has no consumer there.
type OutboxRegisterFunc func(kind string, h OutboxHandler)

// StepUpFreshFunc reports whether the caller's session has a fresh step-up (sudo)
// authentication within the configured window. EE credential-reveal gates on it —
// a honeypot vault must never hand out plaintext without a recent MFA. Implemented
// in CE over authn.StepUpChecker.Fresh.
type StepUpFreshFunc func(c *gin.Context, tenantID int64) bool

// OptionalSessionMiddlewareFunc builds gin middleware that resolves the given
// session namespace's cookie when one is present and valid, and does nothing
// otherwise — it never rejects. The external-IdP callback is the motivating
// caller: the same URL serves both an anonymous visitor signing in and a
// signed-in user attaching an external account to their profile (identity
// rebind), and only the second needs to know who is calling. Implemented in
// CE over authn.OptionalAuthMiddleware, which pkg/externalidp does not import
// (and mxid-ee, a separate module, cannot) — hence the seam.
type OptionalSessionMiddlewareFunc func(namespace string) gin.HandlerFunc

// MFAChallengeRequiredFunc reports whether an already-first-factor-authenticated
// user must clear an interactive MFA (TOTP) challenge before a session is issued:
// the MFA policy applies to them (all → everyone, admin_only → admins) AND they
// hold a verified factor. Used by external-IdP login to enforce MFA on federated
// sign-ins (a Lark login otherwise bypasses the second factor). A user with NO
// factor is handled separately by the mandatory-enrollment gate at session
// creation, not here.
type MFAChallengeRequiredFunc func(ctx context.Context, tenantID, userID int64) bool

// VerifyStepUpTOTPFunc validates a TOTP (or backup) code for a user mid-login,
// rate-limited per user+IP. Returns nil on success. Reused by external-IdP MFA
// so the federated challenge shares the same verifier + limiter as local login.
type VerifyStepUpTOTPFunc func(ctx context.Context, userID int64, clientIP, code string) error

// Federated passkey purposes: which parked federated step a passkey answers.
// They match authn.PasskeyPurposeFederated* (asserted by a test in app).
const (
	// FederatedPasskeyMFA answers the MFA step of a parked federated login.
	FederatedPasskeyMFA = "ext_mfa"
	// FederatedPasskeyLink proves ownership of the existing account a
	// federated identity matched, before the identity is linked to it.
	FederatedPasskeyLink = "ext_link"
)

// FederatedPasskey lets a parked federated sign-in be completed with a
// passkey. Implemented in CE over the authn engine; the user id passed in is
// always the one from the parked state, and pendingToken binds the ceremony
// to it. Errors are the pkg/mfaerr sentinels (ErrVerifyFailed, ErrRateLimited,
// ErrPasskeyUnavailable) or an internal error.
type FederatedPasskey struct {
	// MFAMethods lists what the parked MFA step of userID can be answered with
	// ("totp", "webauthn"), as the local login's mfa_methods does.
	MFAMethods func(ctx context.Context, userID int64) ([]string, error)
	// LinkOffered reports whether the identity-link step takes a passkey. It
	// has no account argument on purpose: the caller has proved nothing yet,
	// so the answer must not vary with the matched account.
	LinkOffered func(ctx context.Context) bool
	// Begin starts the ceremony; it does not consume the parked token.
	Begin func(ctx context.Context, purpose, pendingToken string, userID int64, clientIP string) (ceremony string, options any, err error)
	// Finish verifies the assertion. A refusal counts on the MFA limiter.
	Finish func(ctx context.Context, purpose, pendingToken string, userID int64, clientIP, ceremony string, credential []byte) error
}

// AppAccessFunc reports whether a user is authorized to launch an app (passes the
// app's access policy). EE form-fill gates credential access on it so a user can
// only reach a credential for an app they may actually use — and, for shared
// credentials, so only authorized users see the shared secret. Implemented in CE
// over appaccess.Service.CanAccess.
type AppAccessFunc func(ctx context.Context, userID, appID int64) (bool, error)

// ProvisioningConfigFunc returns an app's live, decrypted outbound-provisioning
// config. enabled=false means no downstream deprovision should run. Implemented
// in CE over the provisioning domain so the EE SCIM connector never touches the
// config table or the master key.
type ProvisioningConfigFunc func(ctx context.Context, appID int64) (enabled bool, connector, baseURL, token string, err error)

// InitContext carries everything a registered feature needs from CE at startup.
// App exposes DB/Redis/router/route-groups/config; the func hooks bridge to CE
// domains those packages must not import.
type InitContext struct {
	App           *bootstrap.App
	SessionMgr    *session.Manager
	ExternalLogin ExternalLoginFunc
	// BindIdentity links an already-authenticated external identity to an
	// existing local user (account-linking, as opposed to ExternalLogin's
	// resolve-or-auto-provision). Implemented by the CE user domain.
	BindIdentity BindIdentityFunc
	TenantByCode TenantByCodeFunc
	ConsoleGate  ConsoleGateFunc
	// IsAdmin reports whether a user holds admin (console) permissions, without
	// the built-in-account rejection ConsoleGate applies. Gates admin writes made
	// over the portal (form-fill descriptor push).
	IsAdmin      AdminCheckFunc
	ExternalURLs ExternalURLsFunc
	// UpdateLastLogin stamps last-login after a federated sign-in (external IdP
	// runs outside the CE password engine that normally owns the stamp).
	UpdateLastLogin UpdateLastLoginFunc
	// RecordLogin appends the sign-in to the login history. Federated logins
	// bypass the password engine that records its own, so without this the
	// history — and the baseline conditional access compares against — has a
	// hole exactly the size of the users who never type a password.
	RecordLogin RecordLoginFunc
	// OutboxRegister binds an EE outbox handler (e.g. SCIM deprovision delivery).
	OutboxRegister OutboxRegisterFunc
	// ProvisioningConfig reads an app's outbound-provisioning credentials at
	// delivery time (the EE SCIM connector uses it).
	ProvisioningConfig ProvisioningConfigFunc
	// StepUpFresh gates EE credential reveal on a fresh step-up (sudo) window.
	StepUpFresh StepUpFreshFunc
	// OptionalSessionMiddleware resolves a session without requiring one — used
	// to mount an optional-auth check on a single route (the external-IdP
	// callback) rather than a whole route group.
	OptionalSessionMiddleware OptionalSessionMiddlewareFunc
	// CanLaunchApp reports whether a user passes an app's access policy — EE
	// form-fill only reveals a credential for an app the user may launch.
	CanLaunchApp AppAccessFunc
	// MFAChallengeRequired gates external-IdP login on an interactive MFA
	// challenge when policy applies and the user holds a factor.
	MFAChallengeRequired MFAChallengeRequiredFunc
	// VerifyStepUpTOTP validates the TOTP code the external-IdP MFA challenge
	// collects, sharing the local-login verifier + rate limiter.
	VerifyStepUpTOTP VerifyStepUpTOTPFunc
	// FederatedPasskey lets the external-IdP MFA and identity-link steps be
	// answered with a passkey. nil = passkeys are not offered there.
	FederatedPasskey *FederatedPasskey
	// AssessLoginRisk runs conditional access over a completed federated login
	// and remembers the device, so an external-only user is not invisible to
	// the risk signals the local path already feeds.
	AssessLoginRisk AssessLoginRiskFunc
}

// Initializer wires one feature. Returning an error aborts startup.
type Initializer func(*InitContext) error

var initializers []Initializer

// RegisterInit adds a feature initializer. Called from a feature package init().
func RegisterInit(i Initializer) {
	if i != nil {
		initializers = append(initializers, i)
	}
}

// RunInit invokes every registered initializer with the given context. In CE
// that is only the external-IdP framework.
func RunInit(ic *InitContext) error {
	for _, i := range initializers {
		if err := i(ic); err != nil {
			return err
		}
	}
	return nil
}
