// Package resourceserver is the registry of OAuth 2.0 protected resources —
// the RFC 8707 `resource` targets a client may request a token for, and the
// `aud` such a token carries. Which client may request which resource is not
// stored here: it is the client's resource_server_ids allowlist in its OIDC
// protocol_config, so the decision sits with the client it constrains.
package resourceserver

import "time"

// Status values.
const (
	StatusDisabled = 0
	StatusEnabled  = 1
)

// ResourceServer is one registered resource.
type ResourceServer struct {
	ID       int64 `gorm:"column:id;primaryKey"`
	TenantID int64 `gorm:"column:tenant_id;not null"`
	// Identifier is the absolute URI clients send as `resource` and tokens
	// carry as `aud`. Immutable after creation: changing it would silently
	// re-target every grant that names this row.
	Identifier  string    `gorm:"column:identifier;size:512;not null"`
	Name        string    `gorm:"column:name;size:128;not null"`
	Description *string   `gorm:"column:description"`
	Status      int       `gorm:"column:status;not null;default:1"`
	CreatedAt   time.Time `gorm:"column:created_at;not null"`
	UpdatedAt   time.Time `gorm:"column:updated_at;not null"`
}

// TableName binds the model to its table.
func (ResourceServer) TableName() string { return "mxid_oidc_resource_server" }

// AuditResource implements audit.Audited: every write lands in the
// tamper-evident chain with its before/after state.
func (ResourceServer) AuditResource() string { return "resource_server" }

// TenantScoped marks the table for automatic tenant isolation.
func (ResourceServer) TenantScoped() {}

// Scope is one scope a resource server declares. Name is unique per tenant
// (see migration 000073 for why).
type Scope struct {
	ID               int64     `gorm:"column:id;primaryKey"`
	TenantID         int64     `gorm:"column:tenant_id;not null"`
	ResourceServerID int64     `gorm:"column:resource_server_id;not null"`
	Name             string    `gorm:"column:name;size:64;not null"`
	Description      *string   `gorm:"column:description;size:512"`
	CreatedAt        time.Time `gorm:"column:created_at;not null"`
	UpdatedAt        time.Time `gorm:"column:updated_at;not null"`
}

// TableName binds the model to its table.
func (Scope) TableName() string { return "mxid_oidc_resource_server_scope" }

// AuditResource implements audit.Audited.
func (Scope) AuditResource() string { return "resource_server_scope" }

// TenantScoped marks the table for automatic tenant isolation.
func (Scope) TenantScoped() {}

// ScopeInput / ScopeResponse are the API shape of a declared scope.
type ScopeInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type ScopeResponse struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Response is the API shape. Ids are strings: snowflakes exceed 2^53.
type Response struct {
	ID          string          `json:"id"`
	Identifier  string          `json:"identifier"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Enabled     bool            `json:"enabled"`
	Scopes      []ScopeResponse `json:"scopes"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

func toResponse(r *ResourceServer, scopes []*Scope) Response {
	out := Response{
		ID:          formatID(r.ID),
		Identifier:  r.Identifier,
		Name:        r.Name,
		Description: deref(r.Description),
		Enabled:     r.Status == StatusEnabled,
		Scopes:      make([]ScopeResponse, 0, len(scopes)),
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
	for _, sc := range scopes {
		out.Scopes = append(out.Scopes, ScopeResponse{Name: sc.Name, Description: deref(sc.Description)})
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
