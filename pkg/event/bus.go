package event

import (
	"github.com/imkerbos/mxid/pkg/safego"

	"context"
	"sync"

	"go.uber.org/zap"
)

// Event represents a domain event.
type Event struct {
	Type    string
	Payload any
}

// Handler processes events.
type Handler func(ctx context.Context, event Event)

// Bus is an in-process event bus for module decoupling.
type Bus struct {
	mu       sync.RWMutex
	handlers map[string][]Handler
	logger   *zap.Logger
}

// NewBus creates a new event bus.
func NewBus(logger *zap.Logger) *Bus {
	return &Bus{
		handlers: make(map[string][]Handler),
		logger:   logger,
	}
}

// Subscribe registers a handler for an event type.
func (b *Bus) Subscribe(eventType string, handler Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventType] = append(b.handlers[eventType], handler)
}

// Publish sends an event to all registered handlers asynchronously. Safe to
// call on a nil Bus (no subscribers → no-op), so services wired without an
// event bus — unit tests, minimal embeddings — don't need to guard each call.
func (b *Bus) Publish(ctx context.Context, evt Event) {
	if b == nil {
		return
	}
	b.mu.RLock()
	handlers := b.handlers[evt.Type]
	b.mu.RUnlock()

	for _, h := range handlers {
		handler := h
		safego.Go(b.logger, "event handler: "+evt.Type, func() {
			handler(ctx, evt)
		})
	}
}

// Event type constants.
const (
	UserCreated         = "user.created"
	UserUpdated         = "user.updated"
	UserDeleted         = "user.deleted"
	UserLocked          = "user.locked"
	UserUnlocked        = "user.unlocked"
	UserPasswordChanged = "user.password_changed"
	// UserPIIView fires when an admin reads another user's full PII
	// (phone / email / address / id-card). Self-views are excluded.
	// Carries actor_id, target_user_id, tenant_id, fields=[...]
	UserPIIView = "user.pii_view"
	// UserSuperAdminGrant / Revoke fires when the is_super_admin flag
	// flips on a user. Always audited; never auto-granted.
	UserSuperAdminGrant  = "user.super_admin.grant"
	UserSuperAdminRevoke = "user.super_admin.revoke"

	// UserOffboarded fires on a one-click offboard: the user is disabled and
	// all their sessions are killed in one atomic admin action (L1 access
	// cutoff). Audited as a high-risk security event.
	UserOffboarded = "user.offboarded"

	LoginSuccess = "login.success"
	LoginFailed  = "login.failed"
	Logout       = "logout"
	// LoginRisk marks a login that conditional access flagged as risky (new
	// country / impossible travel / new device) but allowed through because the
	// user had no second factor to challenge. Surfaced in the audit trail.
	LoginRisk = "login.risk"

	AppCreated  = "app.created"
	AppUpdated  = "app.updated"
	AppDeleted  = "app.deleted"
	AppLaunched = "app.launched" // portal user clicked an app card → drives "Recently used"

	// Security-sensitive app sub-resource changes. The resource is the parent
	// app (resource_id = app_id) so the trail reads "who changed access/keys on
	// which app". Distinct from the SSE cache-bust events (EventAppRoleChanged,
	// EventAccessPolicyChanged) which carry no actor.
	AppCertCreated         = "app.cert_created"
	AppCertDeleted         = "app.cert_deleted"
	AppRoleCreated         = "app.role_created"
	AppRoleUpdated         = "app.role_updated"
	AppRoleDeleted         = "app.role_deleted"
	AppRoleBindingCreated  = "app.role_binding_created"
	AppRoleBindingDeleted  = "app.role_binding_deleted"
	AppAccessPolicyCreated = "app.access_policy_created"
	AppAccessPolicyDeleted = "app.access_policy_deleted"

	// Form-fill (SWA) credential-vault events, emitted by the EE form_fill
	// feature. All carry app_id (resource = the parent app). Reveal is the
	// highest-signal audit anchor: a plaintext downstream password was handed to
	// the browser extension. reveal_denied records a blocked attempt (no step-up
	// / not authorized / rate-limited).
	// AppEmergencyRevoked records the credential-containment action: an app's
	// client secret rotated AND its outstanding tokens dropped, in one
	// operator step. "complete" distinguishes a full run from one where the
	// token revoke failed or was unavailable — the rotation stands either way,
	// so the row must say which.
	AppEmergencyRevoked = "app.emergency_revoked"

	AppCredentialStored       = "app.credential.stored"
	AppCredentialDeleted      = "app.credential.deleted"
	AppSharedCredentialSet    = "app.credential.shared_set"
	AppCredentialRevealed     = "app.credential.revealed"
	AppCredentialRevealDenied = "app.credential.reveal_denied"
	// AppFormDescriptorUpdated records an admin writing a form app's capture-time
	// descriptor (login_url + selectors) from the browser extension — config, not
	// a secret, but app-level and a tamper surface, so it is audited.
	AppFormDescriptorUpdated = "app.form.descriptor_updated"

	OrgCreated     = "org.created"
	OrgUpdated     = "org.updated"
	OrgDeleted     = "org.deleted"
	OrgMemberMoved = "org.member_moved"
	// OrgMoved fires when an org node is re-parented (its ltree path, and every
	// descendant's, changes). A dynamic group whose rule keys on org subtree
	// membership (org_id in_subtree) must recompute: users under the moved node
	// may now be inside/outside a rule's root org. Carries {tenant_id, org_id}.
	OrgMoved = "org.moved"
	// OrgMemberAdded / OrgMemberRemoved fire when a user is planted into /
	// removed from an org. They drive dynamic-group re-sync: a group whose rule
	// keys on org membership (org_id eq/in/in_subtree) must recompute when the
	// org's roster changes. Carry {tenant_id, user_id, org_id}.
	OrgMemberAdded   = "org.member_added"
	OrgMemberRemoved = "org.member_removed"

	GroupCreated       = "group.created"
	GroupUpdated       = "group.updated"
	GroupDeleted       = "group.deleted"
	GroupMemberAdded   = "group.member_added"
	GroupMemberRemoved = "group.member_removed"

	// Dynamic-group rule changes. Editing a rule rewrites the entire roster in
	// one step, and the roster is what grants application access — so a rule
	// edit is a bulk permission change, not a settings tweak. Carry
	// {tenant_id, group_id, added, removed} so the entry says how many people
	// moved rather than merely that something was saved.
	GroupRuleUpdated = "group.rule_updated"
	GroupRuleDeleted = "group.rule_deleted"
	GroupRuleSynced  = "group.rule_synced"

	SessionKicked = "session.kicked"
	MFAEnabled    = "mfa.enabled"
	MFADisabled   = "mfa.disabled"
	// MFAUpdated records a change to an enrolled factor that neither adds nor
	// removes it — today a passkey rename.
	MFAUpdated = "mfa.updated"

	// OIDC token-lifecycle events. Captured into the audit log so admins can
	// trace per-RP token issuance, refresh, revoke and reuse-detection
	// incidents across the IdP.
	OIDCTokenIssued       = "oidc.token.issued"
	OIDCTokenRefreshed    = "oidc.token.refreshed"
	OIDCTokenRevoked      = "oidc.token.revoked"
	OIDCTokenReuse        = "oidc.token.reuse_detected"
	OIDCConsentGranted    = "oidc.consent.granted"
	OIDCConsentRevoked    = "oidc.consent.revoked"
	OIDCBackchannelLogout = "oidc.backchannel_logout"

	// OIDCGrantRejected records a token-endpoint request the engine refused:
	// a wrong client secret, an invalid or expired authorization code, a
	// disabled client.
	//
	// These used to be invisible. zitadel writes protocol rejections to its
	// own slog with no request context — no client_id, no IP, no request id —
	// so a probing run against a leaked client_secret produced only
	// unattributable text lines, and the console's alert webhook (which
	// dispatches off audit event types) could not cover it at all: rejected
	// token exchanges accumulated in the log with nothing able to alert on
	// them and no way to say afterwards which client had been probed.
	//
	// Published from the token-endpoint observer, so it is a protocol-layer
	// signal, NOT a user action: there is no session behind it and the actor
	// is the calling client.
	OIDCGrantRejected = "oidc.grant_rejected"

	// OIDCGrantRejectedBurst fires once per window when ONE client crosses a
	// low count of rejected token exchanges.
	//
	// It exists because OIDCGrantRejected alone is not enough to alert on.
	// The alert dispatcher's suppression gate is keyed by tenant + event type
	// (auditalert.Dispatcher), so a single misconfigured RP looping on a bad
	// secret would suppress the alerts for every OTHER client's rejections —
	// including the one actually being probed. This event is counted per
	// client_id, so a burst against one client cannot be masked by noise from
	// another.
	//
	// The token endpoint's rate limit does not cover this either: it caps
	// volume at 300/min per client, two orders of magnitude above the 38
	// attempts in 15 minutes that a real credential replay produced. A
	// capacity limit is not a credential-abuse signal.
	OIDCGrantRejectedBurst = "oidc.grant_rejected_burst"

	// OIDCResourceDenied records a refused RFC 8707 resource request
	// (invalid_target). The client only ever sees one generic description, so
	// the reason lives here — telling an unregistered resource apart from a
	// disabled or non-allowlisted one on the wire would let a client enumerate
	// what is registered.
	OIDCResourceDenied = "oidc.resource_denied"

	// OIDCTokenExchanged records an RFC 8693 token exchange: which client
	// (the actor) traded which user's token for one bound to which resource.
	OIDCTokenExchanged = "oidc.token.exchanged"
	// OIDCTokenExchangeDenied records a refused exchange and why. Only an
	// authenticated client reaches the checks that publish it. A refused
	// target resource is OIDCResourceDenied instead, as for any other grant.
	OIDCTokenExchangeDenied = "oidc.token.exchange_denied"

	// Tenant lifecycle (super-admin operations).
	TenantCreated = "tenant.created"
	TenantUpdated = "tenant.updated"
	TenantDeleted = "tenant.deleted"

	// External IdP (inbound federation) configuration changes.
	IDPCreated = "idp.created"
	IDPUpdated = "idp.updated"
	IDPDeleted = "idp.deleted"

	// Application group lifecycle + membership.
	AppGroupCreated       = "app_group.created"
	AppGroupUpdated       = "app_group.updated"
	AppGroupDeleted       = "app_group.deleted"
	AppGroupMemberAdded   = "app_group.member_added"
	AppGroupMemberRemoved = "app_group.member_removed"

	// SettingsUpdated fires when an admin changes a runtime config section
	// (security policy, branding, SMTP, login methods, MFA, …). Carries the
	// changed `section` so the audit row reads which knob moved.
	SettingsUpdated = "settings.updated"

	// Portal self-service identity changes.
	ProfileUpdated  = "profile.updated"
	APITokenCreated = "api_token.created"
	APITokenRevoked = "api_token.revoked"
)
