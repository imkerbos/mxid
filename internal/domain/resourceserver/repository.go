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
	Create(ctx context.Context, r *ResourceServer) error
	Update(ctx context.Context, r *ResourceServer) error
	Delete(ctx context.Context, id, tenantID int64) error
	// ByIDs loads rows regardless of tenant; the caller compares TenantID.
	// Used by the token endpoint, which has no tenant context.
	ByIDs(ctx context.Context, ids []int64) ([]*ResourceServer, error)
	// ReferencingApps names the live OIDC apps whose allowlist holds id.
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

func (r *gormRepo) Create(ctx context.Context, row *ResourceServer) error {
	return r.db.WithContext(ctx).Create(row).Error
}

func (r *gormRepo) Update(ctx context.Context, row *ResourceServer) error {
	return r.db.WithContext(ctx).
		Model(&ResourceServer{}).
		Where("id = ? AND tenant_id = ?", row.ID, row.TenantID).
		Updates(map[string]any{
			"name":        row.Name,
			"description": row.Description,
			"status":      row.Status,
			"updated_at":  row.UpdatedAt,
		}).Error
}

func (r *gormRepo) Delete(ctx context.Context, id, tenantID int64) error {
	return r.db.WithContext(ctx).Where("id = ? AND tenant_id = ?", id, tenantID).Delete(&ResourceServer{}).Error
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
		Where("protocol_config -> 'resource_server_ids' @> jsonb_build_array(?::text)", strconv.FormatInt(id, 10)).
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
