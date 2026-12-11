package resourceserver

import (
	"context"
	"errors"
	"testing"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/snowflake"
)

type fakeRepo struct {
	rows    map[int64]*ResourceServer
	refs    map[int64][]string
	deleted []int64
	byIDErr error
}

func newFakeRepo(rows ...*ResourceServer) *fakeRepo {
	r := &fakeRepo{rows: map[int64]*ResourceServer{}, refs: map[int64][]string{}}
	for _, row := range rows {
		r.rows[row.ID] = row
	}
	return r
}

func (r *fakeRepo) List(_ context.Context, tenantID int64) ([]*ResourceServer, error) {
	var out []*ResourceServer
	for _, row := range r.rows {
		if row.TenantID == tenantID {
			out = append(out, row)
		}
	}
	return out, nil
}

func (r *fakeRepo) Get(_ context.Context, id, tenantID int64) (*ResourceServer, error) {
	if row, ok := r.rows[id]; ok && row.TenantID == tenantID {
		c := *row
		return &c, nil
	}
	return nil, errNotFoundDB
}

func (r *fakeRepo) IdentifierTaken(_ context.Context, tenantID int64, identifier string) (bool, error) {
	for _, row := range r.rows {
		if row.TenantID == tenantID && row.Identifier == identifier {
			return true, nil
		}
	}
	return false, nil
}

func (r *fakeRepo) Create(_ context.Context, row *ResourceServer) error {
	r.rows[row.ID] = row
	return nil
}

func (r *fakeRepo) Update(_ context.Context, row *ResourceServer) error {
	r.rows[row.ID] = row
	return nil
}

func (r *fakeRepo) Delete(_ context.Context, id, _ int64) error {
	r.deleted = append(r.deleted, id)
	delete(r.rows, id)
	return nil
}

func (r *fakeRepo) ByIDs(_ context.Context, ids []int64) ([]*ResourceServer, error) {
	if r.byIDErr != nil {
		return nil, r.byIDErr
	}
	var out []*ResourceServer
	for _, id := range ids {
		if row, ok := r.rows[id]; ok {
			out = append(out, row)
		}
	}
	return out, nil
}

func (r *fakeRepo) ReferencingApps(_ context.Context, _, id int64) ([]string, error) {
	return r.refs[id], nil
}

// errNotFoundDB is what GORM returns for First on no rows.
var errNotFoundDB = gorm.ErrRecordNotFound

func newSvc(t *testing.T, repo Repository, taken ClientIDChecker) *Service {
	t.Helper()
	gen, err := snowflake.New(1)
	if err != nil {
		t.Fatal(err)
	}
	return NewService(repo, gen, taken)
}

func notTaken(context.Context, string) (bool, error) { return false, nil }

func TestCreate(t *testing.T) {
	ctx := context.Background()
	existing := &ResourceServer{ID: 1, TenantID: 10, Identifier: "https://mcp.example.com/", Name: "x"}
	cases := []struct {
		name  string
		in    CreateInput
		taken ClientIDChecker
		want  error
	}{
		{"ok", CreateInput{Identifier: "https://other.example.com/mcp", Name: "MCP"}, notTaken, nil},
		{"bad identifier", CreateInput{Identifier: "mcp.example.com", Name: "MCP"}, notTaken, ErrInvalidIdentifier},
		{"fragment", CreateInput{Identifier: "https://a.example.com/#x", Name: "MCP"}, notTaken, ErrInvalidIdentifier},
		{"blank name", CreateInput{Identifier: "https://a.example.com/", Name: "  "}, notTaken, ErrInvalidName},
		{"duplicate", CreateInput{Identifier: "https://mcp.example.com/", Name: "MCP"}, notTaken, ErrIdentifierTaken},
		{"collides with client_id", CreateInput{Identifier: "https://a.example.com/", Name: "MCP"},
			func(context.Context, string) (bool, error) { return true, nil }, ErrCollidesWithClient},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(t, newFakeRepo(existing), tc.taken)
			_, err := svc.Create(ctx, 10, tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// The same identifier in another tenant is not a duplicate.
	if _, err := newSvc(t, newFakeRepo(existing), notTaken).Create(ctx, 20, CreateInput{Identifier: "https://mcp.example.com/", Name: "MCP"}); err != nil {
		t.Fatalf("other tenant: %v", err)
	}
}

// Without a client_id checker the collision cannot be ruled out, so creation
// refuses rather than skipping the check.
func TestCreate_NoCheckerFailsClosed(t *testing.T) {
	svc := newSvc(t, newFakeRepo(), nil)
	if _, err := svc.Create(context.Background(), 10, CreateInput{Identifier: "https://a.example.com/", Name: "MCP"}); err == nil {
		t.Fatal("created without a client_id checker")
	}
	failing := func(context.Context, string) (bool, error) { return false, errors.New("db down") }
	if _, err := newSvc(t, newFakeRepo(), failing).Create(context.Background(), 10, CreateInput{Identifier: "https://a.example.com/", Name: "MCP"}); err == nil {
		t.Fatal("created while the client_id check failed")
	}
}

func TestDelete_RefusedWhileReferenced(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo(&ResourceServer{ID: 1, TenantID: 10}, &ResourceServer{ID: 2, TenantID: 10})
	repo.refs[1] = []string{"cli-tool"}
	svc := newSvc(t, repo, notTaken)
	if err := svc.Delete(ctx, 10, 1); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete referenced = %v, want ErrInUse", err)
	}
	if err := svc.Delete(ctx, 20, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete other tenant's = %v, want ErrNotFound", err)
	}
	if err := svc.Delete(ctx, 10, 2); err != nil {
		t.Fatalf("delete unreferenced: %v", err)
	}
	if len(repo.deleted) != 1 || repo.deleted[0] != 2 {
		t.Fatalf("deleted = %v, want [2]", repo.deleted)
	}
}

func TestValidateAllowlist(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo(
		&ResourceServer{ID: 1, TenantID: 10},
		&ResourceServer{ID: 2, TenantID: 10},
		&ResourceServer{ID: 3, TenantID: 20},
		// Not creatable through the API; here so the shared-app refusal is
		// not merely a side effect of the lookup finding nothing.
		&ResourceServer{ID: 4, TenantID: 0},
	)
	svc := newSvc(t, repo, notTaken)
	cases := []struct {
		name   string
		tenant int64
		ids    []string
		ok     bool
	}{
		{"empty", 10, nil, true},
		{"own rows", 10, []string{"1", "2"}, true},
		{"duplicate entries", 10, []string{"1", "1"}, true},
		{"other tenant's row", 10, []string{"1", "3"}, false},
		{"missing row", 10, []string{"99"}, false},
		{"not a number", 10, []string{"https://mcp.example.com/"}, false},
		{"negative", 10, []string{"-1"}, false},
		{"zero", 10, []string{"0"}, false},
		{"leading zero", 10, []string{"01"}, false},
		{"plus sign", 10, []string{"+1"}, false},
		{"shared app", 0, []string{"1"}, false},
		{"shared app, tenant-0 row", 0, []string{"4"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.ValidateAllowlist(ctx, tc.tenant, tc.ids)
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrUnknownInAllowlist) {
				t.Fatalf("err = %v, want ErrUnknownInAllowlist", err)
			}
		})
	}
	repo.byIDErr = errors.New("db down")
	if err := svc.ValidateAllowlist(ctx, 10, []string{"1"}); err == nil {
		t.Fatal("lookup failure accepted the allowlist")
	}
}

// Update cannot reach the identifier: it is not an UpdateInput field, and the
// row it writes back keeps the stored one.
func TestUpdate_KeepsIdentifier(t *testing.T) {
	repo := newFakeRepo(&ResourceServer{ID: 1, TenantID: 10, Identifier: "https://mcp.example.com/", Name: "x", Status: StatusEnabled})
	svc := newSvc(t, repo, notTaken)
	off := false
	name := "renamed"
	got, err := svc.Update(context.Background(), 10, 1, UpdateInput{Name: &name, Enabled: &off})
	if err != nil {
		t.Fatal(err)
	}
	if got.Identifier != "https://mcp.example.com/" || got.Enabled || got.Name != "renamed" {
		t.Fatalf("got %+v", got)
	}
	if _, err := svc.Update(context.Background(), 20, 1, UpdateInput{Name: &name}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant update = %v, want ErrNotFound", err)
	}
}
