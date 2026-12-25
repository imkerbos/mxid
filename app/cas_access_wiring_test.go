package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Each protocol module takes the app-access checker as a constructor argument,
// and nothing in the type system rejects a nil there. Run cannot be constructed
// in a unit test, so this reads the wiring: every module must be handed
// accessAdapter, and accessAdapter must be the adapter over the real policy
// service.
func TestProtocolModulesReceiveTheAppAccessChecker(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "run.go", nil, 0)
	if err != nil {
		t.Fatalf("parse run.go: %v", err)
	}

	// Argument position of the checker, counted from the end of the call.
	fromEnd := map[string]int{"cas": 2, "saml": 3}
	wired := map[string]bool{}
	adapterAssignments, adapterReal := 0, false

	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Register" {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if pos, tracked := fromEnd[pkg.Name]; tracked && len(n.Args) >= pos {
				arg, ok := n.Args[len(n.Args)-pos].(*ast.Ident)
				wired[pkg.Name] = ok && arg.Name == "accessAdapter"
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name != "accessAdapter" || i >= len(n.Rhs) {
					continue
				}
				adapterAssignments++
				adapterReal = isAccessAdapterOverService(n.Rhs[i])
			}
		}
		return true
	})

	for name := range fromEnd {
		if !wired[name] {
			t.Errorf("%s.Register is not given accessAdapter: its sign-ins would not follow the app access policy", name)
		}
	}
	if adapterAssignments != 1 || !adapterReal {
		t.Errorf("accessAdapter must be assigned once, as &oidcAccessAdapter{svc: accessSvc} (assignments=%d, matches=%v)",
			adapterAssignments, adapterReal)
	}
}

func isAccessAdapterOverService(e ast.Expr) bool {
	addr, ok := e.(*ast.UnaryExpr)
	if !ok {
		return false
	}
	lit, ok := addr.X.(*ast.CompositeLit)
	if !ok || len(lit.Elts) != 1 {
		return false
	}
	typ, ok := lit.Type.(*ast.Ident)
	if !ok || typ.Name != "oidcAccessAdapter" {
		return false
	}
	kv, ok := lit.Elts[0].(*ast.KeyValueExpr)
	if !ok {
		return false
	}
	val, ok := kv.Value.(*ast.Ident)
	return ok && val.Name == "accessSvc"
}
