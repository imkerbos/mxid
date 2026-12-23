package app

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/app"
	"github.com/imkerbos/mxid/internal/gateway/portal"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const (
	catalogueTenant = int64(100)
	catalogueGroup  = int64(10)
)

// seedCatalogue stores apps with ids first..last in one group. A higher id is a
// newer app.
func seedCatalogue(t *testing.T, db *gorm.DB, tenantID, first, last int64, mutate func(*app.App)) []int64 {
	t.Helper()
	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var apps []app.App
	var rels []app.AppGroupRel
	var ids []int64
	for id := first; id <= last; id++ {
		at := epoch.Add(time.Duration(id) * time.Minute)
		tid := tenantID
		row := app.App{
			ID: id, TenantID: &tid, Name: fmt.Sprintf("app-%d", id), Code: fmt.Sprintf("app-%d", id),
			Protocol: app.ProtocolOIDC, Scope: app.ScopeTenant, Status: app.StatusEnabled,
			ProtocolConfig: []byte("{}"), RedirectURIs: []byte("[]"), CreatedAt: at, UpdatedAt: at,
		}
		if mutate != nil {
			mutate(&row)
		}
		apps = append(apps, row)
		rels = append(rels, app.AppGroupRel{ID: id, AppID: id, GroupID: catalogueGroup, CreatedAt: at})
		ids = append(ids, id)
	}
	sys := tenantscope.WithSystem(context.Background())
	if err := db.WithContext(sys).CreateInBatches(&apps, 100).Error; err != nil {
		t.Fatalf("seed apps: %v", err)
	}
	if err := db.WithContext(sys).CreateInBatches(&rels, 100).Error; err != nil {
		t.Fatalf("seed rels: %v", err)
	}
	return ids
}

// newCatalogueAdapter runs with the tenant-isolation plugin on, as production
// does.
func newCatalogueAdapter(t *testing.T) (*gorm.DB, *portalAppQuerierAdapter, context.Context) {
	t.Helper()
	db := newGroupCountTestDB(t)
	if err := db.Use(tenantscope.NewPlugin()); err != nil {
		t.Fatalf("tenantscope plugin: %v", err)
	}
	now := time.Now()
	if err := db.WithContext(tenantscope.WithSystem(context.Background())).Create(&app.AppGroup{
		ID: catalogueGroup, TenantID: catalogueTenant, Name: "all", Code: "all", CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed group: %v", err)
	}
	return db, &portalAppQuerierAdapter{
		app:       &bootstrap.App{DB: db},
		appModule: &app.Module{Repo: app.NewGormRepository(db)},
	}, tenantscope.WithTenant(context.Background(), catalogueTenant)
}

func listAndCount(t *testing.T, ctx context.Context, a *portalAppQuerierAdapter) (ids []int64, counted int) {
	t.Helper()
	list, err := a.ListAuthorizedApps(ctx, 7, catalogueTenant, "")
	if err != nil {
		t.Fatalf("ListAuthorizedApps: %v", err)
	}
	groups, err := a.ListAuthorizedAppGroups(ctx, 7, catalogueTenant)
	if err != nil {
		t.Fatalf("ListAuthorizedAppGroups: %v", err)
	}
	for _, g := range groups {
		counted += g.AppCount
	}
	return appInfoIDs(list), counted
}

func appInfoIDs(list []*portal.AppInfo) []int64 {
	ids := make([]int64, len(list))
	for i, ap := range list {
		ids[i] = ap.ID
	}
	return ids
}

// The user's apps are the oldest in a catalogue of 150: all of them are listed,
// newest first, and the sidebar counts the same ones.
func TestPortalApps_OldestAuthorizedAppsAreListedAndCounted(t *testing.T) {
	db, a, ctx := newCatalogueAdapter(t)
	all := seedCatalogue(t, db, catalogueTenant, 1, 150, nil)
	a.accessSvc = stubAccessSvc(all[:20]...)

	got, counted := listAndCount(t, ctx, a)
	want := slices.Clone(all[:20])
	slices.Reverse(want)
	if !slices.Equal(got, want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
	if counted != len(got) {
		t.Fatalf("sidebar counts %d apps, list shows %d", counted, len(got))
	}
}

// Disabled, unauthorised and other-tenant apps are neither listed nor counted,
// even when the policy names them; a shared app is.
func TestPortalApps_OnlyLaunchableAppsAreListedAndCounted(t *testing.T) {
	db, a, ctx := newCatalogueAdapter(t)
	seedCatalogue(t, db, catalogueTenant, 1, 3, nil)
	seedCatalogue(t, db, catalogueTenant, 4, 4, func(r *app.App) { r.Status = app.StatusDisabled })
	seedCatalogue(t, db, 200, 5, 5, nil)
	seedCatalogue(t, db, 200, 6, 6, func(r *app.App) { r.TenantID = nil; r.Scope = app.ScopeShared })
	// 3 is enabled and in the tenant, but not authorised; 99 no longer exists.
	a.accessSvc = stubAccessSvc(1, 2, 4, 5, 6, 99)

	// The second context switches the isolation plugin off: the query has to hold
	// the tenant boundary by itself too.
	for name, ctx := range map[string]context.Context{
		"tenant context": ctx,
		"system context": tenantscope.WithSystem(context.Background()),
	} {
		t.Run(name, func(t *testing.T) {
			got, counted := listAndCount(t, ctx, a)
			if want := []int64{6, 2, 1}; !slices.Equal(got, want) {
				t.Fatalf("listed %v, want %v", got, want)
			}
			if counted != len(got) {
				t.Fatalf("sidebar counts %d apps, list shows %d", counted, len(got))
			}
		})
	}
}

func TestPortalApps_SearchFiltersWithinAuthorizedApps(t *testing.T) {
	db, a, ctx := newCatalogueAdapter(t)
	all := seedCatalogue(t, db, catalogueTenant, 1, 150, nil)
	a.accessSvc = stubAccessSvc(all[:20]...)

	// "app-15" also matches app-150, which the user may not open.
	list, err := a.ListAuthorizedApps(ctx, 7, catalogueTenant, "  APP-15 ")
	if err != nil {
		t.Fatalf("ListAuthorizedApps: %v", err)
	}
	if got := appInfoIDs(list); !slices.Equal(got, []int64{15}) {
		t.Fatalf("search returned %v, want [15]", got)
	}
}

// Past the bound the newest maxPortalApps are listed, the counts agree, and the
// q filter still reaches an app the plain list left out.
func TestPortalApps_BoundIsSharedByListAndCounts(t *testing.T) {
	db, a, ctx := newCatalogueAdapter(t)
	all := seedCatalogue(t, db, catalogueTenant, 1, maxPortalApps+5, func(r *app.App) {
		// Same instant for all: the cut must not depend on row order.
		r.CreatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	a.accessSvc = stubAccessSvc(all...)

	got, counted := listAndCount(t, ctx, a)
	want := slices.Clone(all[5:])
	slices.Reverse(want)
	if !slices.Equal(got, want) {
		t.Fatalf("listed %d apps, want the newest %d in order", len(got), maxPortalApps)
	}
	if counted != maxPortalApps {
		t.Fatalf("sidebar counts %d apps, want %d", counted, maxPortalApps)
	}
	list, err := a.ListAuthorizedApps(ctx, 7, catalogueTenant, "app-3")
	if err != nil {
		t.Fatalf("ListAuthorizedApps: %v", err)
	}
	if !slices.Contains(appInfoIDs(list), 3) {
		t.Fatal("q did not reach an app past the bound")
	}
}
