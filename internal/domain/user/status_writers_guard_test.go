package user

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// An account's sessions end, and the audit trail shows why, only because the
// code that changes its status publishes an event saying so. A new place that
// writes the column without the event works in every visible way: the status
// changes, and the person stays signed in. So each place is listed here with
// what makes it safe.
//
// The key is "<file>:<function>", the count is how many writes the function
// holds: another write in a listed function has to be looked at too.
type statusWriter struct {
	count int
	why   string
}

var statusWriters = map[string]statusWriter{
	"internal/domain/user/service.go:Service.Create":       {1, "a new account has no sessions"},
	"internal/domain/user/service.go:Service.Update":       {3, "publishStatusChange; the column, the returned copy, the write"},
	"internal/domain/user/service.go:Service.UpdateStatus": {1, "publishStatusChange"},
	"internal/domain/user/service.go:Service.LockUser":     {1, "publishes user.locked with the status"},
	"internal/domain/user/service.go:Service.UnlockUser":   {1, "publishes user.unlocked; ends no sessions"},
	"internal/domain/user/service.go:Service.BatchAction":  {2, "through Service.UpdateStatus"},

	"internal/domain/user/external_login.go:Service.ResolveExternalLogin": {1, "a new account has no sessions"},
	"internal/domain/user/repository_impl.go:gormRepository.UpdateStatus": {1, "the write itself; its callers are listed here"},
	"internal/domain/user/handler.go:Handler.UpdateStatus":                {1, "through Service.UpdateStatus"},
	"internal/domain/user/handler.go:Handler.RegisterRoutes":              {1, "the route of Handler.UpdateStatus"},
	"internal/domain/offboarding/register.go:userDisabler.Disable":        {1, "through Service.UpdateStatus"},

	"internal/bootstrap/admin_credential.go:SecureSeededAdmin":      {1, "only ever to active"},
	"internal/bootstrap/admin_credential.go:flagSeededAdmin":        {1, "only ever to active"},
	"app/admin_cli.go:runResetPassword":                             {1, "only ever to active"},
	"app/run.go:registerModules":                                    {1, "handed to the login engine, which does not call it"},
	"app/adapters_portal.go:portalUserQuerierAdapter.UpdateProfile": {1, "UpdateFields without the status column"},

	"internal/domain/app/service.go:Service.UpdateStatus":   {1, "the status of an app, not of an account"},
	"internal/domain/app/handler.go:Handler.UpdateStatus":   {1, "the status of an app, not of an account"},
	"internal/domain/app/handler.go:Handler.RegisterRoutes": {1, "the status of an app, not of an account"},
}

// userTableSQL matches a statement that sets the column by hand.
var userTableSQL = regexp.MustCompile(`(?is)\bupdate\s+"?mxid_user"?\s.*\bset\b.*\bstatus\b\s*=.*|\binsert\s+into\s+"?mxid_user"?[\s(].*\bstatus\b`)

// statusWrites lists the functions of a file that write an account's status,
// one entry per write. It goes by names, not types, and errs on the side of
// reporting: what it reports wrongly is listed above with the reason.
func statusWrites(file *ast.File) []string {
	inUserPkg := file.Name.Name == "user"
	var found []string
	for _, decl := range file.Decls {
		name := "package level"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = funcName(fn)
		}
		add := func() { found = append(found, name) }

		// The narrowest function around a write is what must name the table, so
		// that a long function mentioning it elsewhere is not taken for one.
		var walk func(root ast.Node)
		walk = func(root ast.Node) {
			onUserTable, sets := false, 0
			ast.Inspect(root, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncLit:
					if n != root {
						walk(n)
						return false
					}
				case *ast.SelectorExpr:
					// Not only calls: the method can be passed on as a value.
					switch n.Sel.Name {
					case "UpdateStatus", "UpdateFields":
						add()
						onUserTable = onUserTable || n.Sel.Name == "UpdateFields"
					}
				case *ast.CompositeLit:
					if isUserType(n.Type, inUserPkg) {
						onUserTable = true
						for _, e := range n.Elts {
							if kv, ok := e.(*ast.KeyValueExpr); ok && isIdent(kv.Key, "Status") {
								add()
							}
						}
					}
				case *ast.AssignStmt:
					for _, l := range n.Lhs {
						if ix, ok := l.(*ast.IndexExpr); ok && isString(ix.Index, "status") {
							sets++
						}
						if sel, ok := l.(*ast.SelectorExpr); ok && inUserPkg && sel.Sel.Name == "Status" {
							add()
						}
					}
				case *ast.CallExpr:
					sel, ok := n.Fun.(*ast.SelectorExpr)
					if !ok {
						break
					}
					switch sel.Sel.Name {
					case "Table":
						onUserTable = onUserTable || len(n.Args) > 0 && namesUserTable(n.Args[0])
					case "Update", "UpdateColumn":
						if len(n.Args) > 0 && isString(n.Args[0], "status") {
							sets++
						}
					case "Updates", "UpdateColumns":
						for _, arg := range n.Args {
							sets += statusKeys(arg)
						}
					}
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil && userTableSQL.MatchString(s) {
						add()
					}
				}
				return true
			})
			if onUserTable {
				for range sets {
					add()
				}
			}
		}
		walk(decl)
	}
	return found
}

func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func isString(e ast.Expr, want string) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && s == want
}

func namesUserTable(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	f := strings.Fields(s)
	return err == nil && len(f) > 0 && f[0] == "mxid_user"
}

func isUserType(e ast.Expr, inUserPkg bool) bool {
	if sel, ok := e.(*ast.SelectorExpr); ok {
		return isIdent(sel.X, "user") && sel.Sel.Name == "User"
	}
	return inUserPkg && isIdent(e, "User")
}

// statusKeys counts the column in a map handed to Updates. A struct handed to it
// is seen as a User literal.
func statusKeys(arg ast.Expr) int {
	lit, ok := arg.(*ast.CompositeLit)
	if !ok {
		return 0
	}
	n := 0
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok && isString(kv.Key, "status") {
			n++
		}
	}
	return n
}

func TestAccountStatusIsWrittenOnlyInKnownPlaces(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	got := map[string]int{}
	files := 0
	for _, dir := range []string{"app", "cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			files++
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, fn := range statusWrites(file) {
				got[filepath.ToSlash(rel)+":"+fn]++
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("only %d files read; the paths are wrong", files)
	}

	for key, n := range got {
		if want := statusWriters[key].count; n != want {
			t.Errorf("%s writes an account's status %d time(s), %d known. Setting it must go through "+
				"Service.UpdateStatus, or publish the status as publishStatusChange does; otherwise the account's "+
				"sessions go on. Then list it in statusWriters.", key, n, want)
		}
	}
	for key := range statusWriters {
		if got[key] == 0 {
			t.Errorf("%s no longer writes an account's status; remove it from statusWriters", key)
		}
	}
}

// Each way to write the column that the guard claims to see.
func TestStatusWrites_SeesEveryShape(t *testing.T) {
	for name, tc := range map[string]struct {
		pkg, body string
		want      int
	}{
		"repository method":           {"app", `repo.UpdateStatus(ctx, id, 3)`, 1},
		"repository method as value":  {"app", `f := repo.UpdateStatus; _ = f`, 1},
		"update by column map":        {"app", `cols := map[string]any{}; cols["status"] = 3; repo.UpdateFields(ctx, id, cols)`, 2},
		"model, one column":           {"app", `db.Model(&user.User{}).Update("status", 3)`, 1},
		"model, one column, no hooks": {"app", `db.Model(&user.User{}).UpdateColumn("status", 3)`, 1},
		"model, map":                  {"app", `db.Model(&user.User{}).Updates(map[string]any{"status": 3})`, 1},
		"model, struct":               {"app", `db.Model(&user.User{}).Updates(user.User{Status: 3})`, 1},
		"model, map built before":     {"app", `m := map[string]any{}; m["status"] = 3; db.Model(&user.User{}).Updates(m)`, 1},
		"table":                       {"app", `db.Table("mxid_user").Updates(map[string]any{"status": 3})`, 1},
		"table with alias":            {"app", `db.Table("mxid_user AS u").Update("status", 3)`, 1},
		"SQL":                         {"app", "db.Exec(`UPDATE mxid_user\n SET updated_at = now(), status = 3 WHERE id = ?`, id)", 1},
		"in a closure":                {"app", `f := func() { db.Table("mxid_user").Update("status", 3) }; f()`, 1},
		"field, own package":          {"user", `u.Status = 3; r.save(u)`, 1},
		"literal, own package":        {"user", `r.save(&User{Status: 3})`, 1},

		"another table":           {"app", `db.Table("mxid_app").Update("status", 3)`, 0},
		"another table beginning": {"app", `db.Table("mxid_user_group").Update("status", 3)`, 0},
		"another table in SQL":    {"app", "db.Exec(`UPDATE mxid_user_group SET status = 3`)", 0},
		"only read":               {"app", `db.Table("mxid_user").Where("status = ?", 1).Count(&n)`, 0},
		"an event":                {"user", `bus.Publish(map[string]any{"status": 3})`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), "x.go", fmt.Sprintf("package %s\nfunc f() { %s }", tc.pkg, tc.body), 0)
			if err != nil {
				t.Fatal(err)
			}
			got := statusWrites(file)
			if len(got) != tc.want || slices.ContainsFunc(got, func(fn string) bool { return fn != "f" }) {
				t.Errorf("found %v, want %d in f", got, tc.want)
			}
		})
	}
}
