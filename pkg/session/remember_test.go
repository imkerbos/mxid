package session

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestManagerMR(t *testing.T) (*Manager, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	return NewManager(rdb, 30*time.Minute, 12*time.Hour), mr
}

const remember = 168 * time.Hour

func near(t *testing.T, what string, got, want time.Duration) {
	t.Helper()
	if d := got - want; d < -time.Minute || d > time.Minute {
		t.Fatalf("%s = %v, want ~%v", what, got, want)
	}
}

func TestExtendAbsolute_LengthensSessionAndIndex(t *testing.T) {
	ctx := context.Background()
	m, mr := newTestManagerMR(t)
	s, err := m.Create(ctx, NamespacePortal, 7, 1, "ip", "ua", "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ExtendAbsolute(ctx, NamespacePortal, s.ID, remember); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(ctx, NamespacePortal, s.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %v %v", got, err)
	}
	near(t, "ExpiresAt-CreatedAt", got.ExpiresAt.Sub(got.CreatedAt), remember)
	near(t, "session key TTL", mr.TTL(NamespacePortal+":"+s.ID), remember)
	near(t, "user index TTL", mr.TTL(fmt.Sprintf("%s:user:%d", NamespacePortal, 7)), remember)
}

func TestExtendAbsolute_NeverShortens(t *testing.T) {
	ctx := context.Background()
	m, mr := newTestManagerMR(t)
	s, _ := m.Create(ctx, NamespacePortal, 7, 1, "ip", "ua", "password")
	if err := m.ExtendAbsolute(ctx, NamespacePortal, s.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Get(ctx, NamespacePortal, s.ID)
	near(t, "ExpiresAt-CreatedAt", got.ExpiresAt.Sub(got.CreatedAt), 12*time.Hour)
	near(t, "session key TTL", mr.TTL(NamespacePortal+":"+s.ID), 12*time.Hour)
}

func TestExtendAbsolute_IdleTimeoutStillApplies(t *testing.T) {
	ctx := context.Background()
	m, _ := newTestManagerMR(t)
	s, _ := m.Create(ctx, NamespacePortal, 7, 1, "ip", "ua", "password")
	if err := m.ExtendAbsolute(ctx, NamespacePortal, s.ID, remember); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Get(ctx, NamespacePortal, s.ID)
	got.LastActiveAt = time.Now().Add(-31 * time.Minute)
	if err := m.save(ctx, got); err != nil {
		t.Fatal(err)
	}
	if again, _ := m.Get(ctx, NamespacePortal, s.ID); again != nil {
		t.Fatal("extended session survived the idle timeout")
	}
}

func TestExtendAbsolute_MissingSessionNoError(t *testing.T) {
	m, _ := newTestManagerMR(t)
	if err := m.ExtendAbsolute(context.Background(), NamespacePortal, "gone", remember); err != nil {
		t.Fatalf("want nil, got %v", err)
	}
}

// A later ordinary login must not shrink the user's session index below a
// remembered session's lifetime: the index is how revocation finds sessions,
// so once it expired the remembered session would survive DeleteAllByUser.
func TestUserIndex_LaterShortLoginDoesNotHideRememberedSession(t *testing.T) {
	ctx := context.Background()
	m, mr := newTestManagerMR(t)
	long, _ := m.Create(ctx, NamespacePortal, 7, 1, "ip", "ua", "password")
	if err := m.ExtendAbsolute(ctx, NamespacePortal, long.ID, remember); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(ctx, NamespacePortal, 7, 1, "ip", "ua", "password"); err != nil {
		t.Fatal(err)
	}
	userKey := fmt.Sprintf("%s:user:%d", NamespacePortal, 7)
	near(t, "user index TTL after short login", mr.TTL(userKey), remember)

	// Past the ordinary absolute timeout: the short session's key is gone,
	// the index and the remembered session must remain.
	mr.FastForward(13 * time.Hour)
	if err := m.DeleteAllByUser(ctx, NamespacePortal, 7); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Get(ctx, NamespacePortal, long.ID); got != nil {
		t.Fatal("remembered session survived DeleteAllByUser")
	}
}
