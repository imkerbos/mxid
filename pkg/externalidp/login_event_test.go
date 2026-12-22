package externalidp

import (
	"context"
	"testing"
	"time"

	"github.com/imkerbos/mxid/pkg/event"
	"go.uber.org/zap"
)

// TestPublishLoginSuccess asserts a federated login publishes a login.success
// event carrying the provider bucket in auth_type — the field the dashboard
// groups its auth-method breakdown by. Regression guard for the "100% local"
// bug where external logins never emitted an event.
func TestPublishLoginSuccess(t *testing.T) {
	bus := event.NewBus(zap.NewNop())

	got := make(chan event.Event, 1)
	bus.Subscribe(event.LoginSuccess, func(_ context.Context, e event.Event) {
		got <- e
	})

	s := &Service{eventBus: bus}
	s.PublishLoginSuccess(context.Background(), 42, 1001, "lark", "alice", "1.2.3.4", "UA")

	select {
	case e := <-got:
		p, ok := e.Payload.(map[string]any)
		if !ok {
			t.Fatalf("payload type = %T, want map[string]any", e.Payload)
		}
		if p["auth_type"] != "lark" {
			t.Errorf("auth_type = %v, want lark", p["auth_type"])
		}
		if p["user_id"] != int64(1001) {
			t.Errorf("user_id = %v, want 1001", p["user_id"])
		}
		if p["tenant_id"] != int64(42) {
			t.Errorf("tenant_id = %v, want 42", p["tenant_id"])
		}
		if p["success"] != true {
			t.Errorf("success = %v, want true", p["success"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no login.success event published")
	}
}

// TestPublishLoginSuccess_NilBusNoPanic: a Service without an event bus (unit
// embeddings) must no-op rather than panic.
func TestPublishLoginSuccess_NilBusNoPanic(t *testing.T) {
	s := &Service{}
	s.PublishLoginSuccess(context.Background(), 1, 2, "lark", "u", "ip", "ua")
}
