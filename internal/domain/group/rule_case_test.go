package group

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"gorm.io/gorm"
)

func newRuleUserDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := newGroupChildGuardDB(t)
	for _, sql := range []string{
		`CREATE TABLE mxid_user (id INTEGER, tenant_id INTEGER, username TEXT, email TEXT, display_name TEXT, deleted_at DATETIME)`,
		`CREATE TABLE mxid_user_detail (user_id INTEGER, department TEXT, job_title TEXT, employee_no TEXT)`,
		`INSERT INTO mxid_user VALUES
			(1, 100, 'Alice', 'Alice@Example.com', 'Alice', NULL),
			(2, 100, 'bob',   'bob@example.com',   'alice', NULL),
			(3, 100, 'carol', NULL,                'Carol', NULL),
			(4, 200, 'alice', 'alice@example.com', 'alice', NULL),
			(5, 100, 'ALICE', 'ALICE@example.com', 'alice', '2026-01-01')`,
		`INSERT INTO mxid_user_detail VALUES (1, 'ENG', 'SRE', 'E1'), (2, 'eng', 'sre', 'e1'), (3, 'ops', 'dba', 'x1')`,
	} {
		if err := db.Exec(sql).Error; err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	return db
}

func evalRule(t *testing.T, db *gorm.DB, field, cmp, value string) []int64 {
	t.Helper()
	expr, err := ValidateRule(fmt.Appendf(nil, `{"conditions":[{"field":%q,"cmp":%q,"value":%q}]}`, field, cmp, value))
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	cr, err := Compile(expr)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	ids, err := NewRepository(db).EvaluateRule(context.Background(), 100, cr)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	slices.Sort(ids)
	return ids
}

func TestRule_UsernameAndEmailIgnoreCase(t *testing.T) {
	db := newRuleUserDB(t)
	for _, tc := range []struct {
		field, cmp, value string
		want              []int64
	}{
		{"username", "eq", "aLICE", []int64{1}},
		{"username", "ne", "aLICE", []int64{2, 3}},
		{"email", "eq", "aLICE@example.COM", []int64{1}},
		// Carol has no address; ne has never matched those.
		{"email", "ne", "aLICE@example.COM", []int64{2}},
	} {
		if got := evalRule(t, db, tc.field, tc.cmp, tc.value); !slices.Equal(got, tc.want) {
			t.Errorf("%s %s %q = %v, want %v", tc.field, tc.cmp, tc.value, got, tc.want)
		}
	}
}

func TestRule_OtherFieldsStayCaseSensitive(t *testing.T) {
	db := newRuleUserDB(t)
	for _, tc := range []struct {
		field, cmp, value string
		want              []int64
	}{
		{"display_name", "eq", "alice", []int64{2}},
		{"detail.department", "eq", "eng", []int64{2}},
		{"detail.department", "ne", "eng", []int64{1, 3}},
		{"detail.job_title", "eq", "sre", []int64{2}},
		{"detail.job_title", "ne", "sre", []int64{1, 3}},
		{"detail.employee_no", "eq", "e1", []int64{2}},
		{"detail.employee_no", "ne", "e1", []int64{1, 3}},
	} {
		if got := evalRule(t, db, tc.field, tc.cmp, tc.value); !slices.Equal(got, tc.want) {
			t.Errorf("%s %s %q = %v, want %v", tc.field, tc.cmp, tc.value, got, tc.want)
		}
	}
}

// Every operator these two fields accept ignores case; one that is added later
// has to be given a decision here.
func TestRule_UsernameAndEmailOperators(t *testing.T) {
	for _, field := range []string{"username", "email"} {
		ops := slices.Clone(AllowedRuleFields()[field])
		slices.Sort(ops)
		if want := []string{"contains", "endswith", "eq", "ne", "startswith"}; !slices.Equal(ops, want) {
			t.Errorf("%s operators = %v, want %v", field, ops, want)
		}
		for _, cmp := range ops {
			cr, err := Compile(&RuleExpr{Op: "and", Conditions: []RuleCondition{{Field: field, Cmp: cmp, Value: "a"}}})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(cr.WhereSQL, "ILIKE") && strings.Count(cr.WhereSQL, "lower(") != 2 {
				t.Errorf("%s %s compares case: %s", field, cmp, cr.WhereSQL)
			}
		}
		if _, err := ValidateRule(fmt.Appendf(nil, `{"conditions":[{"field":%q,"cmp":"in","value":["a"]}]}`, field)); !errors.Is(err, ErrRuleUnknownCmp) {
			t.Errorf("%s in: err = %v, want ErrRuleUnknownCmp", field, err)
		}
	}
}
