package resourceserver

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/resourceid"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

var (
	ErrNotFound          = errors.New("resource server not found")
	ErrInvalidIdentifier = errors.New("identifier must be an absolute http(s) URI without a fragment")
	ErrInvalidName       = errors.New("name must be 1-128 characters")
	ErrIdentifierTaken   = errors.New("a resource server with this identifier already exists")
	// ErrCollidesWithClient: a token whose aud equals a client_id could be
	// introspected by that client, which trusts aud (see oidcop storage).
	ErrCollidesWithClient = errors.New("identifier equals an existing client_id")
	ErrInUse              = errors.New("resource server is still allowed by one or more applications; remove it from their allowlists first")
	ErrUnknownInAllowlist = errors.New("resource_server_ids lists a resource server that does not exist in this tenant")
	ErrInvalidScope       = errors.New("scope names must be 1-64 printable ASCII characters without spaces, quotes or backslashes, unique, and not a standard OpenID Connect scope; at most 50 scopes, descriptions at most 200 characters")
	ErrScopeTaken         = errors.New("a scope with this name is already declared by another resource server")
)

// scopeNameConstraint is the per-tenant unique constraint on scope names
// (migration 000073).
const scopeNameConstraint = "uq_oidc_resource_server_scope_name"

// Scope declaration bounds. The count bounds the consent page and the claim;
// the name length the `scope` claim of every token.
const (
	maxScopesPerServer  = 50
	maxScopeNameLen     = 64
	maxScopeDescription = 200
)

// reservedScopes are the scopes the OIDC engine itself interprets. A resource
// declaring one would turn a userinfo grant into a resource permission.
var reservedScopes = map[string]struct{}{
	"openid": {}, "profile": {}, "email": {}, "phone": {}, "address": {},
	"offline_access": {}, "groups": {},
}

// validScopeName: RFC 6749 §3.3 scope-token, %x21 / %x23-5B / %x5D-7E.
func validScopeName(n string) bool {
	if n == "" || len(n) > maxScopeNameLen {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c < 0x21 || c > 0x7E || c == '"' || c == '\\' {
			return false
		}
	}
	_, reserved := reservedScopes[n]
	return !reserved
}

// ClientIDChecker reports whether any application uses s as its client_id.
type ClientIDChecker func(ctx context.Context, s string) (bool, error)

// Service manages the registry.
type Service struct {
	repo        Repository
	idGen       *snowflake.Generator
	clientTaken ClientIDChecker
}

// NewService wires the service. clientTaken may not be nil: registration
// fails closed without it.
func NewService(repo Repository, idGen *snowflake.Generator, clientTaken ClientIDChecker) *Service {
	return &Service{repo: repo, idGen: idGen, clientTaken: clientTaken}
}

// CreateInput is a registration request.
type CreateInput struct {
	Identifier  string
	Name        string
	Description string
	Scopes      []ScopeInput
}

// UpdateInput changes the mutable fields. nil leaves a field alone; a non-nil
// Scopes replaces the declared set (an empty list removes them all).
type UpdateInput struct {
	Name        *string
	Description *string
	Enabled     *bool
	Scopes      *[]ScopeInput
}

// buildScopes validates a declared set and turns it into rows of server.
func (s *Service) buildScopes(server *ResourceServer, in []ScopeInput, now time.Time) ([]*Scope, error) {
	if len(in) > maxScopesPerServer {
		return nil, ErrInvalidScope
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]*Scope, 0, len(in))
	for _, sc := range in {
		if !validScopeName(sc.Name) {
			return nil, ErrInvalidScope
		}
		if _, dup := seen[sc.Name]; dup {
			return nil, ErrInvalidScope
		}
		seen[sc.Name] = struct{}{}
		row := &Scope{
			ID:               s.idGen.Generate(),
			TenantID:         server.TenantID,
			ResourceServerID: server.ID,
			Name:             sc.Name,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if d := strings.TrimSpace(sc.Description); d != "" {
			if len([]rune(d)) > maxScopeDescription {
				return nil, ErrInvalidScope
			}
			row.Description = &d
		}
		out = append(out, row)
	}
	return out, nil
}

// scopesOf loads the scopes of rows, grouped by server id.
func (s *Service) scopesOf(ctx context.Context, tenantID int64, rows ...*ResourceServer) (map[int64][]*Scope, error) {
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	scopes, err := s.repo.Scopes(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("load scopes: %w", err)
	}
	out := make(map[int64][]*Scope, len(rows))
	for _, sc := range scopes {
		out[sc.ResourceServerID] = append(out[sc.ResourceServerID], sc)
	}
	return out, nil
}

func (s *Service) List(ctx context.Context, tenantID int64) ([]Response, error) {
	rows, err := s.repo.List(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list resource servers: %w", err)
	}
	scopes, err := s.scopesOf(ctx, tenantID, rows...)
	if err != nil {
		return nil, err
	}
	out := make([]Response, 0, len(rows))
	for _, r := range rows {
		out = append(out, toResponse(r, scopes[r.ID]))
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, tenantID, id int64) (Response, error) {
	row, err := s.get(ctx, tenantID, id)
	if err != nil {
		return Response{}, err
	}
	scopes, err := s.scopesOf(ctx, tenantID, row)
	if err != nil {
		return Response{}, err
	}
	return toResponse(row, scopes[row.ID]), nil
}

func (s *Service) get(ctx context.Context, tenantID, id int64) (*ResourceServer, error) {
	row, err := s.repo.Get(ctx, id, tenantID)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get resource server: %w", err)
	}
	return row, nil
}

func validName(n string) bool {
	n = strings.TrimSpace(n)
	return n != "" && len([]rune(n)) <= 128
}

func (s *Service) Create(ctx context.Context, tenantID int64, in CreateInput) (Response, error) {
	if !resourceid.Valid(in.Identifier) {
		return Response{}, ErrInvalidIdentifier
	}
	// Stored in canonical form: it becomes the tokens' aud verbatim, and two
	// case variants of one host must not register as two resources.
	in.Identifier = resourceid.Canonical(in.Identifier)
	if !validName(in.Name) {
		return Response{}, ErrInvalidName
	}
	if s.clientTaken == nil {
		return Response{}, errors.New("client_id checker not configured")
	}
	taken, err := s.clientTaken(ctx, in.Identifier)
	if err != nil {
		return Response{}, fmt.Errorf("check client_id collision: %w", err)
	}
	if taken {
		return Response{}, ErrCollidesWithClient
	}
	dup, err := s.repo.IdentifierTaken(ctx, tenantID, in.Identifier)
	if err != nil {
		return Response{}, fmt.Errorf("check identifier: %w", err)
	}
	if dup {
		return Response{}, ErrIdentifierTaken
	}
	now := time.Now()
	row := &ResourceServer{
		ID:         s.idGen.Generate(),
		TenantID:   tenantID,
		Identifier: in.Identifier,
		Name:       strings.TrimSpace(in.Name),
		Status:     StatusEnabled,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if d := strings.TrimSpace(in.Description); d != "" {
		row.Description = &d
	}
	scopes, err := s.buildScopes(row, in.Scopes, now)
	if err != nil {
		return Response{}, err
	}
	if err := s.repo.Create(ctx, row, scopes); err != nil {
		if dberr.IsUniqueViolationOn(err, scopeNameConstraint) {
			return Response{}, ErrScopeTaken
		}
		if dberr.IsUniqueViolation(err) {
			return Response{}, ErrIdentifierTaken
		}
		return Response{}, fmt.Errorf("create resource server: %w", err)
	}
	return toResponse(row, scopes), nil
}

func (s *Service) Update(ctx context.Context, tenantID, id int64, in UpdateInput) (Response, error) {
	row, err := s.get(ctx, tenantID, id)
	if err != nil {
		return Response{}, err
	}
	if in.Name != nil {
		if !validName(*in.Name) {
			return Response{}, ErrInvalidName
		}
		row.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		if d := strings.TrimSpace(*in.Description); d != "" {
			row.Description = &d
		} else {
			row.Description = nil
		}
	}
	if in.Enabled != nil {
		row.Status = StatusDisabled
		if *in.Enabled {
			row.Status = StatusEnabled
		}
	}
	row.UpdatedAt = time.Now()
	var scopes []*Scope
	if in.Scopes != nil {
		if scopes, err = s.buildScopes(row, *in.Scopes, row.UpdatedAt); err != nil {
			return Response{}, err
		}
	}
	if err := s.repo.Update(ctx, row, scopes, in.Scopes != nil); err != nil {
		if dberr.IsUniqueViolationOn(err, scopeNameConstraint) {
			return Response{}, ErrScopeTaken
		}
		return Response{}, fmt.Errorf("update resource server: %w", err)
	}
	return s.Get(ctx, tenantID, id)
}

// Delete removes a resource server no application references. Disabling is
// the way to stop issuance immediately; deletion is cleanup.
func (s *Service) Delete(ctx context.Context, tenantID, id int64) error {
	if _, err := s.get(ctx, tenantID, id); err != nil {
		return err
	}
	apps, err := s.repo.ReferencingApps(ctx, tenantID, id)
	if err != nil {
		return fmt.Errorf("check references: %w", err)
	}
	if len(apps) > 0 {
		return ErrInUse
	}
	if err := s.repo.Delete(ctx, id, tenantID); err != nil {
		return fmt.Errorf("delete resource server: %w", err)
	}
	return nil
}

// ValidateAllowlist checks an app's resource_server_ids before it is saved:
// every entry must be a decimal id of a resource server in the app's tenant.
// tenantID 0 (a shared app) may not hold any.
func (s *Service) ValidateAllowlist(ctx context.Context, tenantID int64, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if tenantID == 0 {
		return ErrUnknownInAllowlist
	}
	seen := make(map[int64]struct{}, len(ids))
	parsed := make([]int64, 0, len(ids))
	for _, raw := range ids {
		id, err := strconv.ParseInt(raw, 10, 64)
		// Canonical form only: ReferencingApps matches the stored string, so
		// "07" would slip past the delete guard for id 7.
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
			return ErrUnknownInAllowlist
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		parsed = append(parsed, id)
	}
	rows, err := s.repo.ByIDs(ctx, parsed)
	if err != nil {
		return fmt.Errorf("load resource servers: %w", err)
	}
	found := 0
	for _, r := range rows {
		if r.TenantID == tenantID {
			found++
		}
	}
	if found != len(parsed) {
		return ErrUnknownInAllowlist
	}
	return nil
}

func formatID(id int64) string { return strconv.FormatInt(id, 10) }
