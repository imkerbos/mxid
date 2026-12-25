package audit

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/imkerbos/mxid/internal/domain/auditalert"
	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/auditsink"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/geoip"
	"github.com/imkerbos/mxid/pkg/metrics"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// Service provides business logic for audit logging.
type Service struct {
	repo      Repository
	idGen     *snowflake.Generator
	eventBus  *event.Bus
	logger    *zap.Logger
	forwarder Forwarder
	alerter   Alerter
	tenantID  int64
	geo       geoip.Resolver
	// nameResolver denormalizes an actor's username at write time for events
	// whose publisher only carries a user_id (e.g. app.launched fired from the
	// portal middleware context, which holds no username). nil falls back to a
	// blank ActorName — the actor_id is still recorded, so the row stays
	// attributable. Set via SetUserNameResolver.
	nameResolver func(ctx context.Context, userID int64) string
	// chainCapturer/chainDB wire the tamper-proof chain bridge (see bridge.go).
	// Both nil = legacy-only (no chain writes). Set via SetChainBridge.
	chainCapturer *Capturer
	chainDB       *gorm.DB
}

// NewService creates a new audit service.
func NewService(repo Repository, idGen *snowflake.Generator, eventBus *event.Bus, logger *zap.Logger, tenantID int64) *Service {
	return &Service{
		repo:     repo,
		idGen:    idGen,
		eventBus: eventBus,
		logger:   logger,
		tenantID: tenantID,
		geo:      geoip.NoopResolver{},
	}
}

// SetUserNameResolver wires a user_id → username lookup used to denormalize
// ActorName for events whose payload omits the username. Best-effort: a nil
// resolver or empty result leaves ActorName blank (actor_id still recorded).
func (s *Service) SetUserNameResolver(fn func(ctx context.Context, userID int64) string) {
	s.nameResolver = fn
}

// SetGeoResolver wires the GeoIP backend. Pass geoip.NoopResolver{} to
// disable lookups (the default). Wrap with PrivateAwareResolver to skip
// RFC1918 / loopback addresses.
func (s *Service) SetGeoResolver(r geoip.Resolver) {
	if r == nil {
		s.geo = geoip.NoopResolver{}
		return
	}
	s.geo = r
}

// fillGeo resolves the IP and writes Country / City pointers onto the
// passed log. Errors are logged at debug and swallowed — geo enrichment
// is best-effort, never blocking the audit write.
func (s *Service) fillGeo(log *AuditLog, ip string) {
	if ip == "" || s.geo == nil {
		return
	}
	loc, err := s.geo.Lookup(ip)
	if err != nil {
		s.logger.Debug("geoip lookup", zap.String("ip", ip), zap.Error(err))
		return
	}
	if loc.Country != "" {
		c := loc.Country
		log.GeoCountry = &c
	}
	if loc.City != "" {
		c := loc.City
		log.GeoCity = &c
	}
}

// SubscribeEvents subscribes to domain events and creates audit logs automatically.
func (s *Service) SubscribeEvents() {
	// Login events
	s.eventBus.Subscribe(event.LoginSuccess, s.handleLoginSuccess)
	s.eventBus.Subscribe(event.LoginFailed, s.handleLoginFailed)
	s.eventBus.Subscribe(event.LoginRisk, s.handleLoginRisk)
	s.eventBus.Subscribe(event.Logout, s.handleLogout)

	// User events
	s.eventBus.Subscribe(event.UserCreated, s.handleUserEvent(event.UserCreated, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserUpdated, s.handleUserEvent(event.UserUpdated, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserDeleted, s.handleUserEvent(event.UserDeleted, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserLocked, s.handleUserEvent(event.UserLocked, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserUnlocked, s.handleUserEvent(event.UserUnlocked, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserPasswordChanged, s.handleUserEvent(event.UserPasswordChanged, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserPIIView, s.handleUserEvent(event.UserPIIView, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserSuperAdminGrant, s.handleUserEvent(event.UserSuperAdminGrant, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserSuperAdminRevoke, s.handleUserEvent(event.UserSuperAdminRevoke, EventStatusSuccess))
	s.eventBus.Subscribe(event.UserOffboarded, s.handleUserEvent(event.UserOffboarded, EventStatusSuccess))

	// App events
	s.eventBus.Subscribe(event.AppCreated, s.handleResourceEvent(event.AppCreated, "app"))
	s.eventBus.Subscribe(event.AppUpdated, s.handleResourceEvent(event.AppUpdated, "app"))
	s.eventBus.Subscribe(event.AppDeleted, s.handleResourceEvent(event.AppDeleted, "app"))
	s.eventBus.Subscribe(event.AppLaunched, s.handleAppLaunched)

	// Security-sensitive app sub-resource changes (access grants, signing
	// certs, app roles, role bindings, access policies). Access/cert always
	// carry app_id so resolve to resource_type "app"; role/binding/policy can
	// hang off an app OR an app-group, so handleAppOwnedEvent picks the right
	// resource_type from the payload.
	s.eventBus.Subscribe(event.AppCertCreated, s.handleResourceEvent(event.AppCertCreated, "app"))
	s.eventBus.Subscribe(event.AppCertDeleted, s.handleResourceEvent(event.AppCertDeleted, "app"))
	s.eventBus.Subscribe(event.AppRoleCreated, s.handleAppOwnedEvent(event.AppRoleCreated))
	s.eventBus.Subscribe(event.AppRoleUpdated, s.handleAppOwnedEvent(event.AppRoleUpdated))
	s.eventBus.Subscribe(event.AppRoleDeleted, s.handleAppOwnedEvent(event.AppRoleDeleted))
	s.eventBus.Subscribe(event.AppRoleBindingCreated, s.handleAppOwnedEvent(event.AppRoleBindingCreated))
	s.eventBus.Subscribe(event.AppRoleBindingDeleted, s.handleAppOwnedEvent(event.AppRoleBindingDeleted))
	s.eventBus.Subscribe(event.AppAccessPolicyCreated, s.handleAppOwnedEvent(event.AppAccessPolicyCreated))
	s.eventBus.Subscribe(event.AppAccessPolicyDeleted, s.handleAppOwnedEvent(event.AppAccessPolicyDeleted))

	// Form-fill credential-vault events (EE form_fill feature emits these; the
	// CE binary has no emitter so these subscriptions simply never fire there).
	// Reveal / reveal_denied are the security-monitoring anchors for the vault.
	s.eventBus.Subscribe(event.AppEmergencyRevoked, s.handleResourceEvent(event.AppEmergencyRevoked, "app"))
	s.eventBus.Subscribe(event.AppCredentialStored, s.handleResourceEvent(event.AppCredentialStored, "app"))
	s.eventBus.Subscribe(event.AppCredentialDeleted, s.handleResourceEvent(event.AppCredentialDeleted, "app"))
	s.eventBus.Subscribe(event.AppSharedCredentialSet, s.handleResourceEvent(event.AppSharedCredentialSet, "app"))
	s.eventBus.Subscribe(event.AppCredentialRevealed, s.handleResourceEvent(event.AppCredentialRevealed, "app"))
	s.eventBus.Subscribe(event.AppCredentialRevealDenied, s.handleResourceEvent(event.AppCredentialRevealDenied, "app"))

	// Org events
	s.eventBus.Subscribe(event.OrgCreated, s.handleResourceEvent(event.OrgCreated, "org"))
	s.eventBus.Subscribe(event.OrgUpdated, s.handleResourceEvent(event.OrgUpdated, "org"))
	s.eventBus.Subscribe(event.OrgDeleted, s.handleResourceEvent(event.OrgDeleted, "org"))

	// Tenant events (super-admin operations)
	s.eventBus.Subscribe(event.TenantCreated, s.handleResourceEvent(event.TenantCreated, "tenant"))
	s.eventBus.Subscribe(event.TenantUpdated, s.handleResourceEvent(event.TenantUpdated, "tenant"))
	s.eventBus.Subscribe(event.TenantDeleted, s.handleResourceEvent(event.TenantDeleted, "tenant"))

	// External IdP (inbound federation) config events
	s.eventBus.Subscribe(event.IDPCreated, s.handleResourceEvent(event.IDPCreated, "idp"))
	s.eventBus.Subscribe(event.IDPUpdated, s.handleResourceEvent(event.IDPUpdated, "idp"))
	s.eventBus.Subscribe(event.IDPDeleted, s.handleResourceEvent(event.IDPDeleted, "idp"))

	// User group events.
	//
	// These were the one resource whose domain events nobody subscribed to. The
	// events were published, and schema.go already carried their field
	// allow-lists — the subscription line was simply never written, so every
	// user-group write landed in the audit log only as the api.* catch-all. The
	// audit page hides those by default, which meant an operator looking for
	// "who put this person in the admins group" found nothing at all, and group
	// membership is what grants application access.
	// resourceType is "group", not "user_group", because handleResourceEvent
	// falls back to payload[resourceType+"_id"] for the primary key and the
	// member events carry "group_id". Named "user_group" here, every member
	// row would have landed with resource_id 0 — an audit entry that cannot say
	// which group it is about.
	s.eventBus.Subscribe(event.GroupCreated, s.handleResourceEvent(event.GroupCreated, "group"))
	s.eventBus.Subscribe(event.GroupUpdated, s.handleResourceEvent(event.GroupUpdated, "group"))
	s.eventBus.Subscribe(event.GroupDeleted, s.handleResourceEvent(event.GroupDeleted, "group"))
	s.eventBus.Subscribe(event.GroupMemberAdded, s.handleResourceEvent(event.GroupMemberAdded, "group"))
	s.eventBus.Subscribe(event.GroupMemberRemoved, s.handleResourceEvent(event.GroupMemberRemoved, "group"))
	s.eventBus.Subscribe(event.GroupRuleUpdated, s.handleResourceEvent(event.GroupRuleUpdated, "group"))
	s.eventBus.Subscribe(event.GroupRuleDeleted, s.handleResourceEvent(event.GroupRuleDeleted, "group"))
	s.eventBus.Subscribe(event.GroupRuleSynced, s.handleResourceEvent(event.GroupRuleSynced, "group"))

	// Application group events
	s.eventBus.Subscribe(event.AppGroupCreated, s.handleResourceEvent(event.AppGroupCreated, "app_group"))
	s.eventBus.Subscribe(event.AppGroupUpdated, s.handleResourceEvent(event.AppGroupUpdated, "app_group"))
	s.eventBus.Subscribe(event.AppGroupDeleted, s.handleResourceEvent(event.AppGroupDeleted, "app_group"))
	s.eventBus.Subscribe(event.AppGroupMemberAdded, s.handleResourceEvent(event.AppGroupMemberAdded, "app_group"))
	s.eventBus.Subscribe(event.AppGroupMemberRemoved, s.handleResourceEvent(event.AppGroupMemberRemoved, "app_group"))

	// Runtime settings changes (security policy, branding, SMTP, …)
	s.eventBus.Subscribe(event.SettingsUpdated, s.handleGenericEvent(event.SettingsUpdated))

	// Portal self-service identity changes
	s.eventBus.Subscribe(event.ProfileUpdated, s.handleUserEvent(event.ProfileUpdated, EventStatusSuccess))
	s.eventBus.Subscribe(event.APITokenCreated, s.handleGenericEvent(event.APITokenCreated))
	s.eventBus.Subscribe(event.APITokenRevoked, s.handleGenericEvent(event.APITokenRevoked))

	// Session and MFA events
	s.eventBus.Subscribe(event.SessionKicked, s.handleGenericEvent(event.SessionKicked))
	s.eventBus.Subscribe(event.MFAEnabled, s.handleGenericEvent(event.MFAEnabled))
	s.eventBus.Subscribe(event.MFADisabled, s.handleGenericEvent(event.MFADisabled))
	s.eventBus.Subscribe(event.MFAUpdated, s.handleGenericEvent(event.MFAUpdated))

	// OIDC token-lifecycle events. Persisted as generic audit rows so
	// admins can trace per-RP issuance / refresh / reuse-detection / consent
	// across the IdP.
	s.eventBus.Subscribe(event.OIDCTokenIssued, s.handleOIDCTokenIssued)
	s.eventBus.Subscribe(event.OIDCTokenRefreshed, s.handleGenericEvent(event.OIDCTokenRefreshed))
	s.eventBus.Subscribe(event.OIDCTokenRevoked, s.handleGenericEvent(event.OIDCTokenRevoked))
	s.eventBus.Subscribe(event.OIDCTokenReuse, s.handleGenericEvent(event.OIDCTokenReuse))
	s.eventBus.Subscribe(event.OIDCConsentGranted, s.handleGenericEvent(event.OIDCConsentGranted))
	s.eventBus.Subscribe(event.OIDCConsentRevoked, s.handleGenericEvent(event.OIDCConsentRevoked))
	s.eventBus.Subscribe(event.OIDCBackchannelLogout, s.handleGenericEvent(event.OIDCBackchannelLogout))
	s.eventBus.Subscribe(event.OIDCGrantRejected, s.handleGenericEvent(event.OIDCGrantRejected))
	s.eventBus.Subscribe(event.OIDCResourceDenied, s.handleGenericEvent(event.OIDCResourceDenied))
	s.eventBus.Subscribe(event.OIDCTokenExchanged, s.handleGenericEvent(event.OIDCTokenExchanged))
	s.eventBus.Subscribe(event.OIDCTokenExchangeDenied, s.handleGenericEvent(event.OIDCTokenExchangeDenied))
	s.eventBus.Subscribe(event.OIDCGrantRejectedBurst, s.handleGenericEvent(event.OIDCGrantRejectedBurst))
}

// List returns a paginated list of audit logs.
func (s *Service) List(ctx context.Context, params ListParams) ([]*AuditLog, int64, error) {
	return s.repo.List(ctx, params)
}

// GetStats returns audit statistics.
func (s *Service) GetStats(ctx context.Context, tenantID int64, start, end time.Time) (*AuditStatsResponse, error) {
	return s.repo.GetStats(ctx, tenantID, start, end)
}

// handleLoginSuccess creates an audit entry for a successful login.
func (s *Service) handleLoginSuccess(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	userID := s.toInt64(payload["user_id"])
	username := s.toString(payload["username"])
	ip := s.toString(payload["ip"])
	userAgent := s.toString(payload["user_agent"])
	tenantID := s.toInt64OrDefault(payload["tenant_id"], s.tenantID)

	resourceType := "session"

	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     tenantID,
		ActorID:      &userID,
		ActorName:    &username,
		ActorType:    ActorUser,
		EventType:    event.LoginSuccess,
		EventStatus:  EventStatusSuccess,
		ResourceType: &resourceType,
		IP:           strPtr(ip),
		UserAgent:    strPtr(userAgent),
		Detail:       s.marshalDetailFor(event.LoginSuccess, payload),
		CreatedAt:    time.Now(),
	}

	s.createLog(ctx, log)
}

// handleLoginRisk records a conditional-access risk event: a login that fired a
// risk signal but was allowed through (the user had no second factor to
// challenge). Persisted so security operators can review risky logins.
func (s *Service) handleLoginRisk(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	userID := s.toInt64(payload["user_id"])
	ip := s.toString(payload["ip"])
	tenantID := s.toInt64OrDefault(payload["tenant_id"], s.tenantID)
	resourceType := "session"

	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     tenantID,
		ActorID:      &userID,
		ActorType:    ActorUser,
		EventType:    event.LoginRisk,
		EventStatus:  EventStatusSuccess,
		ResourceType: &resourceType,
		IP:           strPtr(ip),
		Detail:       s.marshalDetailFor(event.LoginRisk, payload),
		CreatedAt:    time.Now(),
	}

	s.createLog(ctx, log)
}

// handleLoginFailed creates an audit entry for a failed login attempt.
func (s *Service) handleLoginFailed(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	userID := s.toInt64(payload["user_id"])
	username := s.toString(payload["username"])
	ip := s.toString(payload["ip"])
	userAgent := s.toString(payload["user_agent"])
	tenantID := s.toInt64OrDefault(payload["tenant_id"], s.tenantID)

	resourceType := "session"

	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     tenantID,
		ActorID:      int64Ptr(userID),
		ActorName:    strPtr(username),
		ActorType:    ActorUser,
		EventType:    event.LoginFailed,
		EventStatus:  EventStatusFail,
		ResourceType: &resourceType,
		IP:           strPtr(ip),
		UserAgent:    strPtr(userAgent),
		Detail:       s.marshalDetailFor(event.LoginFailed, payload),
		CreatedAt:    time.Now(),
	}

	s.createLog(ctx, log)
}

// handleLogout creates an audit entry for a logout.
func (s *Service) handleLogout(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	userID := s.toInt64(payload["user_id"])
	sessionID := s.toString(payload["session_id"])
	ip := s.toString(payload["ip"])
	userAgent := s.toString(payload["user_agent"])

	resourceType := "session"

	// A logout is definitionally a user action. The logout route runs without
	// AuthMiddleware (it reads the cookie directly), so auditctx isn't stamped —
	// pin ActorType here rather than letting enrich() fall back to system. Name
	// still resolves from actor_id via nameResolver; IP comes from the payload.
	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
		ActorID:      int64Ptr(userID),
		ActorType:    ActorUser,
		EventType:    event.Logout,
		EventStatus:  EventStatusSuccess,
		ResourceType: &resourceType,
		IP:           strPtr(ip),
		UserAgent:    strPtr(userAgent),
		SessionID:    strPtr(sessionID),
		Detail:       s.marshalDetailFor(event.Logout, payload),
		CreatedAt:    time.Now(),
	}

	s.createLog(ctx, log)
}

// handleUserEvent returns a handler for user-related domain events.
func (s *Service) handleUserEvent(eventType string, status int) event.Handler {
	return func(ctx context.Context, evt event.Event) {
		payload := s.toMap(evt.Payload)

		userID := s.toInt64(payload["user_id"])
		resourceType := "user"

		// Actor (the admin or self-service user performing the change) is filled
		// by enrich() from auditctx. ResourceID is the *target* user.
		log := &AuditLog{
			ID:           s.idGen.Generate(),
			TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
			EventType:    eventType,
			EventStatus:  status,
			ResourceType: &resourceType,
			ResourceID:   int64Ptr(userID),
			Detail:       s.marshalDetailFor(eventType, payload),
			CreatedAt:    time.Now(),
		}

		// Denormalize the target user's name onto the resource column when the
		// publisher carried it, so the row reads "<actor> changed <username>".
		if name := s.toString(payload["username"]); name != "" {
			log.ResourceName = &name
		}

		s.createLog(ctx, log)
	}
}

// handleResourceEvent returns a handler for generic resource events (app, org, etc.).
func (s *Service) handleResourceEvent(eventType, resourceType string) event.Handler {
	return func(ctx context.Context, evt event.Event) {
		payload := s.toMap(evt.Payload)

		// Actor identity is filled by enrich() from auditctx.
		rt := resourceType
		// Publishers are inconsistent about the primary-key field name: some
		// emit a bare "id", others a domain-scoped "<resource>_id" (e.g. app
		// events carry "app_id"). Accept either so ResourceID is never silently
		// dropped to 0 — an audit row that can't name its subject is useless.
		resourceID := s.toInt64(payload["id"])
		if resourceID == 0 {
			resourceID = s.toInt64(payload[resourceType+"_id"])
		}
		log := &AuditLog{
			ID:           s.idGen.Generate(),
			TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
			EventType:    eventType,
			EventStatus:  EventStatusSuccess,
			ResourceType: &rt,
			ResourceID:   int64Ptr(resourceID),
			Detail:       s.marshalDetailFor(eventType, payload),
			CreatedAt:    time.Now(),
		}

		if name := s.toString(payload["name"]); name != "" {
			log.ResourceName = &name
		}

		s.createLog(ctx, log)
	}
}

// ResourceEventHandler returns a public event handler for domain events whose
// payload self-describes its subject via "resource_type" / "resource_id" keys
// (e.g. the JIT access.* lifecycle events). Unlike handleResourceEvent, it does
// not need the resource type baked in at subscribe time — it reads it from the
// payload, falling back to defaultResourceType when absent. Exposed so callers
// in app/run.go can wire domain events (e.g. access.*) onto the audit log
// without audit importing those domain packages. Actor identity / IP are filled
// by enrich() from the request-scoped auditctx; sweeper-fired events with no
// caller fall back to actor_type=system.
func (s *Service) ResourceEventHandler(eventType, defaultResourceType string) event.Handler {
	return func(ctx context.Context, evt event.Event) {
		payload := s.toMap(evt.Payload)

		rt := s.toString(payload["resource_type"])
		if rt == "" {
			rt = defaultResourceType
		}
		rid := s.toInt64(payload["resource_id"])
		if rid == 0 {
			rid = s.toInt64(payload["id"])
		}

		// JIT access rows name the SUBJECT (requester), not the actor: expiry and
		// revoke are fired by the sweeper / an admin, so without this the row
		// can't say WHOSE grant ended. Denormalize the requester username into
		// both ResourceName and the detail (before marshaling) so the lifecycle
		// reads start-to-end — created → approved → expired all name the same
		// beneficiary. No-op for events without a requester_id (e.g. eligibility
		// config writes). Best-effort: a nil / empty resolver leaves the id-only
		// trail intact.
		var resourceName string
		if name := s.toString(payload["name"]); name != "" {
			resourceName = name
		} else if reqID := s.toInt64(payload["requester_id"]); reqID != 0 && s.nameResolver != nil {
			if uname := s.nameResolver(ctx, reqID); uname != "" {
				resourceName = uname
				payload["requester_name"] = uname
			}
		}

		log := &AuditLog{
			ID:           s.idGen.Generate(),
			TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
			EventType:    eventType,
			EventStatus:  EventStatusSuccess,
			ResourceType: &rt,
			ResourceID:   int64Ptr(rid),
			Detail:       s.marshalDetailFor(eventType, payload),
			CreatedAt:    time.Now(),
		}
		if resourceName != "" {
			log.ResourceName = &resourceName
		}
		s.createLog(ctx, log)
	}
}

// handleAppOwnedEvent records a change to a resource that may belong to either
// an app or an app-group (app roles, role bindings, access policies). The
// resource_type / resource_id are picked from whichever parent id the payload
// carries, so the trail reads "who changed role X on app Y" vs "…on group Z".
func (s *Service) handleAppOwnedEvent(eventType string) event.Handler {
	return func(ctx context.Context, evt event.Event) {
		payload := s.toMap(evt.Payload)

		rt := "app"
		rid := s.toInt64(payload["app_id"])
		if rid == 0 {
			if g := s.toInt64(payload["app_group_id"]); g != 0 {
				rt = "app_group"
				rid = g
			}
		}
		log := &AuditLog{
			ID:           s.idGen.Generate(),
			TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
			EventType:    eventType,
			EventStatus:  EventStatusSuccess,
			ResourceType: &rt,
			ResourceID:   int64Ptr(rid),
			Detail:       s.marshalDetailFor(eventType, payload),
			CreatedAt:    time.Now(),
		}
		if name := s.toString(payload["name"]); name != "" {
			log.ResourceName = &name
		}
		s.createLog(ctx, log)
	}
}

// handleAppLaunched records a portal-user app launch. ActorType is User
// (not Admin like CRUD writes) and ResourceID is the launched app — the
// "recently used" portal endpoint reads back via (actor_id, event_type,
// created_at DESC) so each field matters.
func (s *Service) handleAppLaunched(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	userID := s.toInt64(payload["user_id"])
	appID := s.toInt64(payload["app_id"])
	ip := s.toString(payload["ip"])
	userAgent := s.toString(payload["user_agent"])
	sessionID := s.toString(payload["session_id"])

	// Actor identity (id / name / type) is filled by enrich() from the
	// request-scoped auditctx; the launch publisher only carries the network
	// fields and the launched app id.
	rt := "app"
	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
		ActorID:      int64Ptr(userID),
		EventType:    event.AppLaunched,
		EventStatus:  EventStatusSuccess,
		ResourceType: &rt,
		ResourceID:   int64Ptr(appID),
		IP:           strPtr(ip),
		UserAgent:    strPtr(userAgent),
		SessionID:    strPtr(sessionID),
		Detail:       s.marshalDetailFor(event.AppLaunched, payload),
		CreatedAt:    time.Now(),
	}

	if name := s.toString(payload["name"]); name != "" {
		log.ResourceName = &name
	}

	s.createLog(ctx, log)
}

// handleOIDCTokenIssued records a token issuance with the user as actor and the
// app as resource. client_credentials has no user: the actor columns stay empty
// and the row is attributed to the system.
func (s *Service) handleOIDCTokenIssued(ctx context.Context, evt event.Event) {
	payload := s.toMap(evt.Payload)

	rt := "app"
	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
		EventType:    event.OIDCTokenIssued,
		EventStatus:  EventStatusSuccess,
		ResourceType: &rt,
		ResourceID:   int64Ptr(s.toInt64(payload["app_id"])),
		Detail:       s.marshalDetailFor(event.OIDCTokenIssued, payload),
		CreatedAt:    time.Now(),
	}
	// The protocol layer carries the user as an OIDC subject, hence a string.
	if id, err := strconv.ParseInt(s.toString(payload["user_id"]), 10, 64); err == nil && id > 0 {
		log.ActorID = &id
		log.ActorType = ActorUser
	}

	s.createLog(ctx, log)
}

// handleGenericEvent returns a handler for events that don't fit the resource pattern.
func (s *Service) handleGenericEvent(eventType string) event.Handler {
	return func(ctx context.Context, evt event.Event) {
		payload := s.toMap(evt.Payload)

		// Derive a resource type from the event prefix so generic rows still
		// render a 资源类型 column (e.g. api_token.created → "api_token",
		// settings.updated → "settings"). Actor identity is filled by enrich()
		// from auditctx — do NOT hardcode ActorType here, or self-service /
		// admin events would be mis-tagged as system.
		rt := eventResourcePrefix(eventType)
		log := &AuditLog{
			ID:           s.idGen.Generate(),
			TenantID:     s.toInt64OrDefault(payload["tenant_id"], s.tenantID),
			EventType:    eventType,
			EventStatus:  EventStatusSuccess,
			ResourceType: &rt,
			ResourceID:   int64Ptr(s.toInt64(payload["id"])),
			Detail:       s.marshalDetailFor(eventType, payload),
			CreatedAt:    time.Now(),
		}

		s.createLog(ctx, log)
	}
}

// eventResourcePrefix returns the segment of an event_type before the first
// dot, used as a fallback resource_type for generic events.
func eventResourcePrefix(eventType string) string {
	if i := strings.IndexByte(eventType, '.'); i > 0 {
		return eventType[:i]
	}
	return eventType
}

// enrich fills actor identity and request network context from the
// request-scoped actor stamped by the auth middleware (auditctx). Per-event
// handlers set only what they uniquely know (resource, event-specific detail);
// the "who / from where" is centralized here so every audit row is
// attributable without each publisher reassembling the fields. Values already
// set by the handler win — an explicit payload actor overrides the caller.
func (s *Service) enrich(ctx context.Context, log *AuditLog) {
	if a, ok := auditctx.From(ctx); ok {
		if log.ActorID == nil && a.ActorID != 0 {
			id := a.ActorID
			log.ActorID = &id
		}
		if log.ActorType == "" {
			log.ActorType = a.ActorType
		}
		if log.IP == nil {
			log.IP = strPtr(a.IP)
		}
		if log.UserAgent == nil {
			log.UserAgent = strPtr(a.UserAgent)
		}
		if log.SessionID == nil {
			log.SessionID = strPtr(a.SessionID)
		}
		if log.TenantID == 0 {
			log.TenantID = a.TenantID
		}
	}

	// Denormalize the actor name once, using a cancellation-detached context:
	// the bus delivers events asynchronously (see pkg/event/bus.go) so the
	// originating request context is frequently already canceled by the time
	// this runs — resolving with the raw ctx silently yielded a blank name.
	// Token issuance is skipped: it is by far the most frequent event, the
	// publisher has no name to offer, and a user query per token is not worth one.
	if log.ActorName == nil && log.ActorID != nil && s.nameResolver != nil && log.EventType != event.OIDCTokenIssued {
		if name := s.nameResolver(context.WithoutCancel(ctx), *log.ActorID); name != "" {
			log.ActorName = &name
		}
	}

	// actor_type is NOT NULL. Fall back to system for events with no
	// authenticated caller (protocol-layer token lifecycle, scheduled jobs).
	if log.ActorType == "" {
		log.ActorType = ActorSystem
	}
}

// createLog enriches the row with request-scoped actor context, then persists
// it. Uses a background context for the write because event handlers may run
// after the HTTP request context is canceled.
// auditFailReason buckets a write failure into a low-cardinality metric label.
// "no_partition" is called out on its own because it is not a transient fault:
// it means the table has run past its provisioned partitions and EVERY audit
// write will fail until a partition is created. That deserves a different
// alert and a different runbook from a connection blip.
func auditFailReason(err error) string {
	if err == nil {
		return "none"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no partition of relation"):
		return "no_partition"
	case strings.Contains(msg, "context canceled"), strings.Contains(msg, "context deadline"):
		return "context"
	case strings.Contains(msg, "connection"), strings.Contains(msg, "closed pool"):
		return "connection"
	default:
		return "other"
	}
}

func (s *Service) createLog(ctx context.Context, log *AuditLog) {
	s.enrich(ctx, log)
	if log.IP != nil {
		s.fillGeo(log, *log.IP)
	}
	if err := s.repo.Create(context.Background(), log); err != nil {
		// A dropped audit write is itself a security incident: the action
		// happened but left no trail. We can't fail the originating request
		// (it already committed), so the log line below MUST stand in as the
		// fallback record — it carries every field needed to reconstruct the
		// lost row. The stable "audit_write_failed" marker + alert=true field
		// are what log-based alerting keys on.
		// The counter is the machine-readable half: log-based alerting needs a
		// log pipeline, and the deployments most likely to lose audit rows are
		// the ones least likely to have one. Alert on any increase.
		metrics.AuditWriteFailed(auditFailReason(err))
		fields := []zap.Field{
			zap.String("marker", "audit_write_failed"),
			zap.Bool("alert", true),
			zap.Int64("audit_id", log.ID),
			zap.String("event_type", log.EventType),
			zap.Int("event_status", log.EventStatus),
			zap.Int64("tenant_id", log.TenantID),
			zap.Error(err),
		}
		if log.ActorID != nil {
			fields = append(fields, zap.Int64("actor_id", *log.ActorID))
		}
		if log.ActorName != nil {
			fields = append(fields, zap.String("actor_name", *log.ActorName))
		}
		if log.ResourceType != nil {
			fields = append(fields, zap.String("resource_type", *log.ResourceType))
		}
		if log.ResourceID != nil {
			fields = append(fields, zap.Int64("resource_id", *log.ResourceID))
		}
		if log.IP != nil {
			fields = append(fields, zap.String("ip", *log.IP))
		}
		if len(log.Detail) > 0 {
			fields = append(fields, zap.ByteString("detail", log.Detail))
		}
		s.logger.Error("audit write failed — row dropped, this log line is the fallback record", fields...)
		// Nothing to mirror: forwarding a record that is not in the database
		// would put a claim on the collector that the system cannot corroborate.
		return
	}
	s.forward(log)
	s.alert(log)
	s.bridgeToChain(ctx, log)
}

// SetAlerter wires outbound alerting for selected audit events. Optional: a nil
// alerter sends nothing.
func (s *Service) SetAlerter(a Alerter) { s.alerter = a }

// Alerter decides which persisted audit records warrant notifying somebody, and
// arranges it. Implementations MUST NOT block — this runs on the audit write
// path — and MUST NOT fail the caller: the audited action already happened.
type Alerter interface {
	Dispatch(ctx context.Context, a auditalert.Alert)
}

func (s *Service) alert(log *AuditLog) {
	if s.alerter == nil {
		return
	}
	// A detached context, for the same reason repo.Create uses one: this runs
	// in an event-handler goroutine whose originating request has usually
	// already returned, and a cancelled context would silently drop the alert.
	s.alerter.Dispatch(context.Background(), auditalert.Alert{
		AuditID:      log.ID,
		TenantID:     log.TenantID,
		Time:         log.CreatedAt,
		EventType:    log.EventType,
		Success:      log.EventStatus == EventStatusSuccess,
		ActorID:      log.ActorID,
		ActorName:    derefString(log.ActorName),
		ResourceType: derefString(log.ResourceType),
		ResourceID:   log.ResourceID,
		ResourceName: derefString(log.ResourceName),
		IP:           derefString(log.IP),
		UserAgent:    derefString(log.UserAgent),
		Detail:       log.Detail,
	})
}

// SetForwarder wires the off-host audit mirror. Optional: a nil forwarder (the
// default, and what a deployment with no collector configured gets) forwards
// nothing.
func (s *Service) SetForwarder(f Forwarder) { s.forwarder = f }

// Forwarder mirrors a persisted audit record to a collector outside the
// database. Implementations MUST NOT block: this runs on the audit write path,
// which is synchronous with every write API in the product.
type Forwarder interface {
	Forward(auditsink.Record)
}

// forward mirrors a record that has just been persisted. Called after the write
// succeeds and before the chain bridge — the chain proves nobody edited
// history, the mirror is what survives someone deleting it.
func (s *Service) forward(log *AuditLog) {
	if s.forwarder == nil {
		return
	}
	s.forwarder.Forward(auditsink.Record{
		ID:           log.ID,
		TenantID:     log.TenantID,
		Time:         log.CreatedAt,
		EventType:    log.EventType,
		Success:      log.EventStatus == EventStatusSuccess,
		ActorID:      log.ActorID,
		ActorName:    derefString(log.ActorName),
		ActorType:    log.ActorType,
		ResourceType: derefString(log.ResourceType),
		ResourceID:   log.ResourceID,
		ResourceName: derefString(log.ResourceName),
		IP:           derefString(log.IP),
		UserAgent:    derefString(log.UserAgent),
		SessionID:    derefString(log.SessionID),
		Detail:       log.Detail,
	})
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// --- helpers ---

func (s *Service) toMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func (s *Service) toString(v any) string {
	if str, ok := v.(string); ok {
		return str
	}
	return ""
}

func (s *Service) toInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func (s *Service) toInt64OrDefault(v any, def int64) int64 {
	val := s.toInt64(v)
	if val == 0 {
		return def
	}
	return val
}

// marshalDetailFor is the audit handlers' single path to producing the
// Detail column bytes. Routes through the per-event_type allow-list in
// schema.go so unrelated payload keys (incl. accidental secret leaks)
// are stripped before persist.
func (s *Service) marshalDetailFor(eventType string, payload map[string]any) json.RawMessage {
	return projectDetail(eventType, payload)
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func int64Ptr(n int64) *int64 {
	if n == 0 {
		return nil
	}
	return &n
}

// RecordOutOfBand writes one audit record SYNCHRONOUSLY, for callers that are
// not a request and not a subscriber — currently the operator subcommands on
// the server binary.
//
// The event bus is fire-and-forget: Publish starts a goroutine per handler and
// returns. That is right for a request, which stays alive long enough for the
// handler to finish, and wrong for a command that exits immediately afterwards
// — the process is gone before the write lands, so a break-glass password reset
// would leave no trace at all. The whole point of routing such a reset through
// the product instead of an UPDATE statement is that it IS recorded.
//
// Actor, IP and tenant come from auditctx on ctx, exactly as they do for a
// request, so an out-of-band change is attributable in the same columns as
// every other one.
func (s *Service) RecordOutOfBand(ctx context.Context, eventType, resourceType string, resourceID int64, resourceName string, detail map[string]any) {
	log := &AuditLog{
		ID:           s.idGen.Generate(),
		TenantID:     s.tenantID,
		EventType:    eventType,
		EventStatus:  EventStatusSuccess,
		ResourceType: &resourceType,
		ResourceID:   int64Ptr(resourceID),
		Detail:       s.marshalDetailFor(eventType, detail),
		CreatedAt:    time.Now(),
	}
	if resourceName != "" {
		log.ResourceName = &resourceName
	}
	s.createLog(ctx, log)
}
