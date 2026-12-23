package externalidp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The portal handler's seam fields are optional by construction — every one is
// nil-checked before use, so a handler built without them still serves logins.
// That is deliberate (bookkeeping must not fail a sign-in) and it is exactly
// why forgetting one in register.go is invisible: it compiles, the flow works,
// and the capability is simply absent at runtime. The behavioural tests build
// their own handler, so they cannot see this either.
//
// This reads the registration source and asserts each seam reaches the real
// handler. It is a structural check, not a behavioural one — it proves the key
// is written, not that it carries the right value.
func TestRegister_WiresPortalSeams(t *testing.T) {
	wiredSeams(t, "PortalHandlerOpts", []string{
		"UpdateLastLogin",      // last_login_at on a federated sign-in
		"RecordLogin",          // login history / conditional-access baseline
		"AssessLoginRisk",      // device history + risky-sign-in record
		"MFAChallengeRequired", // force-MFA policy on federated login
		"VerifyStepUpTOTP",
		"FederatedPasskey", // passkey answer to the federated MFA / link steps
		"BindIdentity",     // identity rebind round-trip
		"StepUpFresh",
		"SessionMgr",
	})
}

// Same for the console callback. This guard covered only the portal literal
// at first, and the console path was found in production to be missing both
// the history and the risk assessment — the admin login, of all of them,
// leaving no trace. A guard that watches one of two identical wirings is how
// that happens.
func TestRegister_WiresConsoleSeams(t *testing.T) {
	wiredSeams(t, "ConsoleHandlerOpts", []string{
		"UpdateLastLogin",
		"RecordLogin",
		"AssessLoginRisk",
		"Gate", // ConsoleGate: rejects non-admins and break-glass built-ins
		"SessionMgr",
	})
}

func wiredSeams(t *testing.T, typeName string, want []string) {
	t.Helper()

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "register.go", nil, 0)
	if err != nil {
		t.Fatalf("parse register.go: %v", err)
	}

	var lit *ast.CompositeLit
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if id, ok := cl.Type.(*ast.Ident); ok && id.Name == typeName {
			lit = cl
			return false
		}
		return true
	})
	if lit == nil {
		t.Fatalf("no %s literal in register.go — did that handler stop being registered?", typeName)
	}

	set := map[string]bool{}
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok {
			set[k.Name] = true
		}
	}

	for _, field := range want {
		if !set[field] {
			t.Errorf("register.go does not pass %s to %s: the capability is silently absent at runtime (the field is nil-checked, so nothing fails)", field, typeName)
		}
	}
}
