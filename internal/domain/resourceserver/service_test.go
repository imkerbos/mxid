package resourceserver

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/snowflake"
)

type fakeRepo struct {
	rows    map[int64]*ResourceServer
	refs    map[int64][]string
	scopes  map[int64][]*Scope
	deleted []int64
	byIDErr error
}

func newFakeRepo(rows ...*ResourceServer) *fakeRepo {
	r := &fakeRepo{rows: map[int64]*ResourceServer{}, refs: map[int64][]string{}, scopes: map[int64][]*Scope{}}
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

// scopeConflict mirrors the per-tenant unique constraint on scope names.
func (r *fakeRepo) scopeConflict(serverID int64, want []*Scope) error {
	for sid, have := range r.scopes {
		if sid == serverID {
			continue
		}
		for _, h := range have {
			for _, w := range want {
				if h.TenantID == w.TenantID && h.Name == w.Name {
					return &pgconn.PgError{Code: "23505", ConstraintName: scopeNameConstraint}
				}
			}
		}
	}
	return nil
}

func (r *fakeRepo) Create(_ context.Context, row *ResourceServer, scopes []*Scope) error {
	if err := r.scopeConflict(row.ID, scopes); err != nil {
		return err
	}
	r.rows[row.ID] = row
	r.scopes[row.ID] = scopes
	return nil
}

func (r *fakeRepo) Update(_ context.Context, row *ResourceServer, scopes []*Scope, replace bool) error {
	if replace {
		if err := r.scopeConflict(row.ID, scopes); err != nil {
			return err
		}
		r.scopes[row.ID] = scopes
	}
	r.rows[row.ID] = row
	return nil
}

func (r *fakeRepo) Delete(_ context.Context, id, _ int64) error {
	r.deleted = append(r.deleted, id)
	delete(r.rows, id)
	delete(r.scopes, id)
	return nil
}

func (r *fakeRepo) Scopes(_ context.Context, tenantID int64, ids []int64) ([]*Scope, error) {
	var out []*Scope
	for _, id := range ids {
		for _, sc := range r.scopes[id] {
			if sc.TenantID == tenantID {
				out = append(out, sc)
			}
		}
	}
	return out, nil
}

func (r *fakeRepo) ScopesByServerIDs(_ context.Context, ids []int64) ([]*Scope, error) {
	var out []*Scope
	for _, id := range ids {
		out = append(out, r.scopes[id]...)
	}
	return out, nil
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
		{"duplicate in another case", CreateInput{Identifier: "HTTPS://MCP.Example.com/", Name: "MCP"}, notTaken, ErrIdentifierTaken},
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

// The identifier is stored with scheme and host lowercased: it becomes the
// tokens' aud verbatim. The path keeps its case.
func TestCreate_StoresCanonicalIdentifier(t *testing.T) {
	var checked string
	taken := func(_ context.Context, id string) (bool, error) { checked = id; return false, nil }
	got, err := newSvc(t, newFakeRepo(), taken).Create(context.Background(), 10,
		CreateInput{Identifier: "HTTPS://MCP.Example.COM/Grafana/mcp", Name: "MCP"})
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://mcp.example.com/Grafana/mcp"
	if got.Identifier != want || checked != want {
		t.Fatalf("stored %q, collision-checked %q, want %q for both", got.Identifier, checked, want)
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

func TestScopes_Validation(t *testing.T) {
	ctx := context.Background()
	many := make([]ScopeInput, 51)
	for i := range many {
		many[i] = ScopeInput{Name: "s" + strings.Repeat("x", i)}
	}
	cases := []struct {
		name   string
		scopes []ScopeInput
		ok     bool
	}{
		{"none", nil, true},
		{"plain", []ScopeInput{{Name: "grafana:read", Description: "Read dashboards"}}, true},
		{"edge characters", []ScopeInput{{Name: "!#[]~"}}, true},
		{"64 chars", []ScopeInput{{Name: strings.Repeat("a", 64)}}, true},
		{"65 chars", []ScopeInput{{Name: strings.Repeat("a", 65)}}, false},
		{"empty", []ScopeInput{{Name: ""}}, false},
		{"space", []ScopeInput{{Name: "a b"}}, false},
		{"quote", []ScopeInput{{Name: `a"b`}}, false},
		{"backslash", []ScopeInput{{Name: `a\b`}}, false},
		{"del", []ScopeInput{{Name: "a\x7f"}}, false},
		{"non-ascii", []ScopeInput{{Name: "读取"}}, false},
		{"reserved openid", []ScopeInput{{Name: "openid"}}, false},
		{"reserved offline_access", []ScopeInput{{Name: "offline_access"}}, false},
		{"reserved groups", []ScopeInput{{Name: "groups"}}, false},
		{"duplicate", []ScopeInput{{Name: "a"}, {Name: "a"}}, false},
		{"50 scopes", many[:50], true},
		{"51 scopes", many, false},
		{"200-rune description", []ScopeInput{{Name: "a", Description: strings.Repeat("读", 200)}}, true},
		{"201-rune description", []ScopeInput{{Name: "a", Description: strings.Repeat("读", 201)}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(t, newFakeRepo(), notTaken)
			_, err := svc.Create(ctx, 10, CreateInput{Identifier: "https://a.example.com/mcp", Name: "MCP", Scopes: tc.scopes})
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("err = %v, want ErrInvalidScope", err)
			}
		})
	}
}

func TestScopes_CreateUpdateRoundTrip(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo()
	svc := newSvc(t, repo, notTaken)
	got, err := svc.Create(ctx, 10, CreateInput{Identifier: "https://a.example.com/mcp", Name: "A",
		Scopes: []ScopeInput{{Name: "a:read", Description: "  Read  "}, {Name: "a:write"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Scopes) != 2 || got.Scopes[0] != (ScopeResponse{Name: "a:read", Description: "Read"}) {
		t.Fatalf("created scopes = %+v", got.Scopes)
	}
	id := repo.rows[mustParse(t, got.ID)].ID
	for _, sc := range repo.scopes[id] {
		if sc.TenantID != 10 || sc.ResourceServerID != id || sc.ID == 0 {
			t.Fatalf("scope row not bound to its server: %+v", sc)
		}
	}

	// nil Scopes leaves them alone.
	name := "A2"
	if got, err = svc.Update(ctx, 10, id, UpdateInput{Name: &name}); err != nil || len(got.Scopes) != 2 {
		t.Fatalf("rename touched scopes: %+v %v", got.Scopes, err)
	}
	// An empty list removes them all.
	empty := []ScopeInput{}
	if got, err = svc.Update(ctx, 10, id, UpdateInput{Scopes: &empty}); err != nil || len(got.Scopes) != 0 {
		t.Fatalf("empty list kept scopes: %+v %v", got.Scopes, err)
	}
	bad := []ScopeInput{{Name: "openid"}}
	if _, err := svc.Update(ctx, 10, id, UpdateInput{Scopes: &bad}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("update with reserved scope = %v", err)
	}
}

// A scope name means one thing per tenant: consent is recorded per app and
// scope name, so a second resource may not reuse it.
func TestScopes_NameUniquePerTenant(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo()
	svc := newSvc(t, repo, notTaken)
	if _, err := svc.Create(ctx, 10, CreateInput{Identifier: "https://a.example.com/mcp", Name: "A", Scopes: []ScopeInput{{Name: "tools:write"}}}); err != nil {
		t.Fatal(err)
	}
	b, err := svc.Create(ctx, 10, CreateInput{Identifier: "https://b.example.com/mcp", Name: "B"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, 10, CreateInput{Identifier: "https://c.example.com/mcp", Name: "C", Scopes: []ScopeInput{{Name: "tools:write"}}}); !errors.Is(err, ErrScopeTaken) {
		t.Fatalf("create with taken scope = %v, want ErrScopeTaken", err)
	}
	taken := []ScopeInput{{Name: "tools:write"}}
	if _, err := svc.Update(ctx, 10, mustParse(t, b.ID), UpdateInput{Scopes: &taken}); !errors.Is(err, ErrScopeTaken) {
		t.Fatalf("update with taken scope = %v, want ErrScopeTaken", err)
	}
	if _, err := svc.Create(ctx, 20, CreateInput{Identifier: "https://a.example.com/mcp", Name: "A", Scopes: []ScopeInput{{Name: "tools:write"}}}); err != nil {
		t.Fatalf("same name in another tenant: %v", err)
	}
}

func mustParse(t *testing.T, s string) int64 {
	t.Helper()
	var id int64
	for _, c := range s {
		id = id*10 + int64(c-'0')
	}
	return id
}

// The token endpoint reads scopes across tenants; a scope row whose tenant
// differs from its server's is not attributed to that server.
func TestProtocolResolver_Scopes(t *testing.T) {
	repo := newFakeRepo(&ResourceServer{ID: 1, TenantID: 10, Identifier: "https://a.example.com/mcp", Status: StatusEnabled})
	repo.scopes[1] = []*Scope{
		{ID: 11, TenantID: 10, ResourceServerID: 1, Name: "a:read"},
		{ID: 12, TenantID: 20, ResourceServerID: 1, Name: "foreign"},
	}
	rows, err := ProtocolResolver{Repo: repo}.ResourceServersByIDs(context.Background(), []int64{1})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if got := rows[0].Scopes; len(got) != 1 || got[0] != "a:read" {
		t.Fatalf("scopes = %v, want [a:read]", got)
	}
}
