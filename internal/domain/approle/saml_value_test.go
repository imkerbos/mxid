package approle

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const awsRolePair = "arn:aws:iam::123456789012:role/sso-admin-role,arn:aws:iam::123456789012:saml-provider/mxid"

func TestNormalizeSAMLValue(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want *string
		ok   bool
	}{
		{"empty is no override", "", nil, true},
		{"blank is no override", "   ", nil, true},
		{"aws pair kept verbatim", awsRolePair, ptr(awsRolePair), true},
		{"surrounding space trimmed", "  " + awsRolePair + "\t", ptr(awsRolePair), true},
		{"at the limit", strings.Repeat("a", MaxSAMLValueLen), ptr(strings.Repeat("a", MaxSAMLValueLen)), true},
		{"over the limit", strings.Repeat("a", MaxSAMLValueLen+1), nil, false},
		{"inner newline", "a\nb", nil, false},
		{"inner NUL", "a\x00b", nil, false},
		{"invalid utf-8", "a\xffb", nil, false},
	}
	for _, tc := range cases {
		got, err := normalizeSAMLValue(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
			continue
		}
		if err != nil {
			if !errors.Is(err, ErrInvalidRole) {
				t.Errorf("%s: err = %v, want ErrInvalidRole", tc.name, err)
			}
			continue
		}
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, deref(got), deref(tc.want))
		}
	}
}

// The value survives create, can be changed and cleared on update, and is left
// alone by an update that does not name it.
func TestService_RoleSAMLValueLifecycle(t *testing.T) {
	db := newApproleDB(t)
	svc := newApproleSvc(t, db)
	ctx := tenantscope.WithTenant(context.Background(), 100)

	r, err := svc.CreateRole(ctx, CreateRoleRequest{AppID: aid(1), TenantID: 100, Code: "admin", Name: "Admin", SAMLValue: " " + awsRolePair + " "})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if got := stored(t, svc, ctx, r.ID); got != awsRolePair {
		t.Fatalf("after create: saml_value = %q, want the trimmed pair", got)
	}

	name := "Administrators"
	if _, err := svc.UpdateRole(ctx, UpdateRoleRequest{ID: r.ID, TenantID: 100, Name: &name}); err != nil {
		t.Fatalf("UpdateRole (name only): %v", err)
	}
	if got := stored(t, svc, ctx, r.ID); got != awsRolePair {
		t.Fatalf("an update without saml_value changed it to %q", got)
	}

	bad := "a\nb"
	if _, err := svc.UpdateRole(ctx, UpdateRoleRequest{ID: r.ID, TenantID: 100, SAMLValue: &bad}); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("UpdateRole (bad value): err = %v, want ErrInvalidRole", err)
	}
	if got := stored(t, svc, ctx, r.ID); got != awsRolePair {
		t.Fatalf("a refused update changed saml_value to %q", got)
	}

	empty := ""
	if _, err := svc.UpdateRole(ctx, UpdateRoleRequest{ID: r.ID, TenantID: 100, SAMLValue: &empty}); err != nil {
		t.Fatalf("UpdateRole (clear): %v", err)
	}
	if got := stored(t, svc, ctx, r.ID); got != "" {
		t.Fatalf("after clear: saml_value = %q, want none", got)
	}

	if _, err := svc.CreateRole(ctx, CreateRoleRequest{AppID: aid(1), TenantID: 100, Code: "x", Name: "X", SAMLValue: strings.Repeat("a", MaxSAMLValueLen+1)}); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("CreateRole (over-long value): err = %v, want ErrInvalidRole", err)
	}
}

func stored(t *testing.T, svc *Service, ctx context.Context, id int64) string {
	t.Helper()
	r, err := svc.repo.GetRoleByID(ctx, id, 100)
	if err != nil {
		t.Fatalf("GetRoleByID: %v", err)
	}
	return derefString(r.SAMLValue)
}

func ptr(s string) *string { return &s }

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}
