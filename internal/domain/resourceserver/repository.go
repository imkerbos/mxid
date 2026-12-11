package resourceserver

import (
	"context"
	"strconv"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// Repository persists resource servers.
type Repository interface {
	List(ctx context.Context, tenantID int64) ([]*ResourceServer, error)
	Get(ctx context.Context, id, tenantID int64) (*ResourceServer, error)
	IdentifierTaken(ctx context.Context, tenantID int64, identifier string) (bool, error)
	// Create inserts the row and its scopes in one transaction.
	Create(ctx context.Context, r *ResourceServer, scopes []*Scope) error
	// Update writes the mutable fields; with replaceScopes it also makes the
	// stored scopes exactly `scopes`, in the same transaction.
	Update(ctx context.Context, r *ResourceServer, scopes []*Scope, replaceScopes bool) error
	// Delete removes the row and its scopes in one transaction.
	Delete(ctx context.Context, id, tenantID int64) error
	// Scopes lists the scopes of the given resource servers in tenantID.
	Scopes(ctx context.Context, tenantID int64, serverIDs []int64) ([]*Scope, error)
	// ScopesByServerIDs loads scopes regardless of tenant, for the token
	// endpoint; the caller pairs them with rows whose TenantID it compared.
	ScopesByServerIDs(ctx context.Context, serverIDs []int64) ([]*Scope, error)
	// ByIDs loads rows regardless of tenant; the caller compares TenantID.
	// Used by the token endpoint, which has no tenant context.
	ByIDs(ctx context.Context, ids []int64) ([]*ResourceServer, error)
	// ReferencingApps names the live OIDC apps whose allowlist or
	// token-exchange subject list holds id.
	ReferencingApps(ctx context.Context, tenantID, id int64) ([]string, error)
}

type gormRepo struct{ db *gorm.DB }

// NewRepository returns the GORM-backed repository.
func NewRepository(db *gorm.DB) Repository { return &gormRepo{db: db} }

func (r *gormRepo) List(ctx context.Context, tenantID int64) ([]*ResourceServer, error) {
	var rows []*ResourceServer
	err := r.db.WithContext(ctx).Where("tenant_id = ?", tenantID).Order("created_at DESC").Find(&rows).Error
	return rows, err
}

func (r *gormRepo) Get(ctx context.Context, id, tenantID int64) (*ResourceServer, error) {
	var row ResourceServer
	if err := r.db.WithContext(ctx).Where("id = ? AND tenant_id = ?", id, tenantID).First(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func (r *gormRepo) IdentifierTaken(ctx context.Context, tenantID int64, identifier string) (bool, error) {
	var n int64
	err := r.db.WithContext(ctx).Model(&ResourceServer{}).
		Where("tenant_id = ? AND identifier = ?", tenantID, identifier).Count(&n).Error
	return n > 0, err
}

func (r *gormRepo) Create(ctx context.Context, row *ResourceServer, scopes []*Scope) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(row).Error; err != nil {
			return err
		}
		for _, sc := range scopes {
			if err := tx.Create(sc).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *gormRepo) Update(ctx context.Context, row *ResourceServer, scopes []*Scope, replaceScopes bool) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		err := tx.Model(&ResourceServer{}).
			Where("id = ? AND tenant_id = ?", row.ID, row.TenantID).
			Updates(map[string]any{
				"name":        row.Name,
				"description": row.Description,
				"status":      row.Status,
				"updated_at":  row.UpdatedAt,
			}).Error
		if err != nil || !replaceScopes {
			return err
		}
		return replaceScopesTx(tx, row, scopes)
	})
}

// replaceScopesTx makes the stored scopes of row exactly `want`, by name:
// gone names are deleted, new ones inserted, changed descriptions updated.
// Unchanged rows are not touched, so the audit chain records only real edits.
func replaceScopesTx(tx *gorm.DB, row *ResourceServer, want []*Scope) error {
	var have []*Scope
	if err := tx.Where("resource_server_id = ? AND tenant_id = ?", row.ID, row.TenantID).Find(&have).Error; err != nil {
		return err
	}
	byName := make(map[string]*Scope, len(have))
	for _, h := range have {
		byName[h.Name] = h
	}
	keep := make(map[string]struct{}, len(want))
	for _, w := range want {
		keep[w.Name] = struct{}{}
	}
	// Deletes first: a name moved off this server and back in one edit is a
	// no-op, and a freed name is gone before any insert could need it.
	for _, h := range have {
		if _, ok := keep[h.Name]; ok {
			continue
		}
		if err := tx.Where("id = ? AND tenant_id = ?", h.ID, h.TenantID).Delete(&Scope{}).Error; err != nil {
			return err
		}
	}
	for _, w := range want {
		h, ok := byName[w.Name]
		if !ok {
			if err := tx.Create(w).Error; err != nil {
				return err
			}
			continue
		}
		if deref(h.Description) == deref(w.Description) {
			continue
		}
		err := tx.Model(&Scope{}).
			Where("id = ? AND tenant_id = ?", h.ID, h.TenantID).
			Updates(map[string]any{"description": w.Description, "updated_at": w.UpdatedAt}).Error
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *gormRepo) Delete(ctx context.Context, id, tenantID int64) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Explicit rather than left to ON DELETE CASCADE, so each scope's
		// removal is a recorded write.
		if err := tx.Where("resource_server_id = ? AND tenant_id = ?", id, tenantID).Delete(&Scope{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ? AND tenant_id = ?", id, tenantID).Delete(&ResourceServer{}).Error
	})
}

func (r *gormRepo) Scopes(ctx context.Context, tenantID int64, serverIDs []int64) ([]*Scope, error) {
	if len(serverIDs) == 0 {
		return nil, nil
	}
	var rows []*Scope
	err := r.db.WithContext(ctx).
		Where("tenant_id = ? AND resource_server_id IN ?", tenantID, serverIDs).
		Order("name").Find(&rows).Error
	return rows, err
}

func (r *gormRepo) ScopesByServerIDs(ctx context.Context, serverIDs []int64) ([]*Scope, error) {
	if len(serverIDs) == 0 {
		return nil, nil
	}
	var rows []*Scope
	err := r.db.WithContext(tenantscope.WithCrossTenant(ctx)).
		Where("resource_server_id IN ?", serverIDs).
		Order("name").Find(&rows).Error
	return rows, err
}

func (r *gormRepo) ByIDs(ctx context.Context, ids []int64) ([]*ResourceServer, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var rows []*ResourceServer
	err := r.db.WithContext(tenantscope.WithCrossTenant(ctx)).Where("id IN ?", ids).Find(&rows).Error
	return rows, err
}

// appRef is the slice of mxid_app the reference check reads. Not tenant-scoped
// by the plugin (it does not implement TenantScoped), so the query carries its
// own tenant_id predicate.
type appRef struct {
	Name string `gorm:"column:name"`
}

func (appRef) TableName() string { return "mxid_app" }

func (r *gormRepo) ReferencingApps(ctx context.Context, tenantID, id int64) ([]string, error) {
	var rows []appRef
	err := r.db.WithContext(ctx).Model(&appRef{}).
		Select("name").
		Where("tenant_id = ? AND deleted_at IS NULL AND protocol = ?", tenantID, "oidc").
		// Either list: a token-exchange subject is as much a reference as a
		// target, and deleting it would leave the app unsavable.
		Where("(protocol_config -> 'resource_server_ids' @> jsonb_build_array(?::text) OR protocol_config -> 'exchange_subject_resource_ids' @> jsonb_build_array(?::text))",
			strconv.FormatInt(id, 10), strconv.FormatInt(id, 10)).
		Order("name").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, a := range rows {
		out = append(out, a.Name)
	}
	return out, nil
}
