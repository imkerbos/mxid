package session

import (
	"context"
	"testing"
	"time"
)

// A password stamp opens the window only while the account holds no factor. A
// stamp written before the proof kind existed reads as a password one: it
// cannot be told apart, and the cost of guessing "password" is one more prompt.
func TestStepUpFresh_PasswordProofIsVoidOnceAFactorExists(t *testing.T) {
	at := time.Now()
	for _, tc := range []struct {
		proof             StepUpProof
		noFactor, aFactor bool
	}{
		{StepUpProofPassword, true, false},
		{"", true, false},
		{StepUpProofFactor, true, true},
		{StepUpProofLoginPassword, false, false},
		{StepUpProofLoginFederated, false, false},
		{StepUpProofLoginMagicLink, false, false},
		{StepUpProofLoginSMS, false, false},
		{StepUpProofLoginFactor, false, false},
		{"a-later-version's-proof", false, false},
	} {
		s := &Session{MFAVerifiedAt: &at, StepUpProof: tc.proof}
		if got := s.StepUpFresh(at, time.Minute, false); got != tc.noFactor {
			t.Errorf("proof %q, no factor: fresh = %v", tc.proof, got)
		}
		if got := s.StepUpFresh(at, time.Minute, true); got != tc.aFactor {
			t.Errorf("proof %q, with a factor: fresh = %v", tc.proof, got)
		}
	}
}

func TestStepUpStampsRecordTheirProof(t *testing.T) {
	m := newTestManager(t)
	ctx := context.Background()
	mk := func(ns string) string {
		s, err := m.Create(ctx, ns, 1, 1, "ip", "ua", "password")
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	get := func(ns, id string) *Session {
		s, err := m.Get(ctx, ns, id)
		if err != nil || s == nil {
			t.Fatalf("get: %v %v", s, err)
		}
		return s
	}

	id := mk(NamespacePortal)
	if err := m.MarkPasswordVerified(ctx, NamespacePortal, id); err != nil {
		t.Fatal(err)
	}
	src := get(NamespacePortal, id)
	if src.StepUpProof != StepUpProofPassword || src.MFAVerifiedAt == nil {
		t.Fatalf("password stamp = %+v", src)
	}

	// A derived session inherits the moment and the proof, neither renewed nor
	// upgraded; one derived from a session that proved nothing has nothing.
	past := src.MFAVerifiedAt.Add(-5 * time.Minute)
	src.MFAVerifiedAt = &past
	derived := mk(NamespaceConsole)
	if err := m.CarryStepUp(ctx, NamespaceConsole, derived, src); err != nil {
		t.Fatal(err)
	}
	if d := get(NamespaceConsole, derived); d.StepUpProof != StepUpProofPassword || !d.MFAVerifiedAt.Equal(past) {
		t.Fatalf("carried stamp = %v %q, want %v password", d.MFAVerifiedAt, d.StepUpProof, past)
	}
	bare := mk(NamespaceConsole)
	if err := m.CarryStepUp(ctx, NamespaceConsole, bare, &Session{}); err != nil {
		t.Fatal(err)
	}
	if d := get(NamespaceConsole, bare); d.MFAVerifiedAt != nil {
		t.Fatal("a session derived from an unproved one gained freshness")
	}

	if err := m.MarkMFAVerified(ctx, NamespacePortal, id); err != nil {
		t.Fatal(err)
	}
	if s := get(NamespacePortal, id); s.StepUpProof != StepUpProofFactor {
		t.Fatalf("factor stamp = %q", s.StepUpProof)
	}
}

func TestClearStepUpOfOthers(t *testing.T) {
	m := newTestManager(t)
	ctx := context.Background()
	type ref struct{ ns, id string }
	var mine []ref
	for _, ns := range []string{NamespaceConsole, NamespacePortal, NamespaceProtocol, NamespacePortal} {
		s, _ := m.Create(ctx, ns, 1, 1, "ip", "ua", "password")
		if err := m.MarkMFAVerified(ctx, ns, s.ID); err != nil {
			t.Fatal(err)
		}
		mine = append(mine, ref{ns, s.ID})
	}
	other, _ := m.Create(ctx, NamespacePortal, 2, 1, "ip", "ua", "password")
	_ = m.MarkMFAVerified(ctx, NamespacePortal, other.ID)

	keep := mine[1]
	if err := m.ClearStepUpOfOthers(ctx, 1, keep.id); err != nil {
		t.Fatal(err)
	}
	for _, r := range mine {
		s, err := m.Get(ctx, r.ns, r.id)
		if err != nil || s == nil {
			t.Fatalf("%s: session lost: %v", r.ns, err)
		}
		if fresh := s.StepUpFresh(time.Now(), time.Minute, true); fresh != (r == keep) {
			t.Errorf("%s: fresh = %v, kept = %v", r.ns, fresh, r == keep)
		}
	}
	if s, _ := m.Get(ctx, NamespacePortal, other.ID); !s.StepUpFresh(time.Now(), time.Minute, true) {
		t.Error("another user's session was cleared")
	}
}

// The login proofs are kinds of their own: never a step-up, and nothing else
// passes for one, a session older than the field included.
func TestLoginProofFresh(t *testing.T) {
	at := time.Now()
	for proof, login := range map[StepUpProof]bool{
		StepUpProofLoginPassword: true, StepUpProofLoginFederated: true,
		StepUpProofLoginMagicLink: true, StepUpProofLoginSMS: true,
		StepUpProofPassword: false, StepUpProofFactor: false, "": false, "login_unknown": false,
		StepUpProofLoginFactor: false,
	} {
		s := &Session{MFAVerifiedAt: &at, StepUpProof: proof}
		if got := s.LoginProofFresh(at, time.Minute); got != login {
			t.Errorf("%q: login proof fresh = %v", proof, got)
		}
		if got := s.AnyLoginProofFresh(at, time.Minute); got != (login || proof == StepUpProofLoginFactor) {
			t.Errorf("%q: any login proof fresh = %v", proof, got)
		}
		if s.AnyLoginProofFresh(at.Add(time.Minute), time.Minute) || s.AnyLoginProofFresh(at, 0) {
			t.Errorf("%q: any login proof fresh outside its window", proof)
		}
		if s.LoginProofFresh(at.Add(time.Minute), time.Minute) || s.LoginProofFresh(at, 0) {
			t.Errorf("%q: fresh outside its window", proof)
		}
	}
	if (&Session{StepUpProof: StepUpProofLoginPassword}).LoginProofFresh(at, time.Minute) ||
		(&Session{StepUpProof: StepUpProofLoginFactor}).AnyLoginProofFresh(at, time.Minute) {
		t.Error("fresh without a stamp")
	}
}
