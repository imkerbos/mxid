package audit

import (
	"context"
	"testing"
	"time"

	"github.com/imkerbos/mxid/pkg/event"
	"go.uber.org/zap"
)

// Token issuance rows had empty actor and resource columns: the ids sat only in
// detail, where neither the audit page nor its filters look. Driven through the
// bus so the subscription itself is covered.
func TestOIDCTokenIssued_FillsActorAndResource(t *testing.T) {
	const userID, appID = int64(360787997051850752), int64(360787997051850999)

	record := func(t *testing.T, payload map[string]any) (*AuditLog, AuditPending) {
		t.Helper()
		db := newTestDB(t)
		repo := &captureRepo{}
		bus := event.NewBus(zap.NewNop())
		svc := NewService(repo, newTestIDGen(t), bus, zap.NewNop(), 1)
		svc.SetChainBridge(db, NewCapturer(newTestIDGen(t)))
		svc.SetUserNameResolver(func(context.Context, int64) string {
			t.Error("a user lookup ran for a token issuance")
			return "looked-up"
		})
		svc.SubscribeEvents()
		bus.Publish(context.Background(), event.Event{Type: event.OIDCTokenIssued, Payload: payload})

		// The chain row is written after repo.Create, so seeing it means the
		// captured log is complete.
		var pending []AuditPending
		for deadline := time.Now().Add(5 * time.Second); len(pending) == 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the event never reached the chain")
			}
			if err := db.Find(&pending).Error; err != nil {
				t.Fatal(err)
			}
		}
		return repo.last, pending[0]
	}

	t.Run("user", func(t *testing.T) {
		// The publisher sends the subject as a string.
		row, chained := record(t, map[string]any{"user_id": "360787997051850752", "client_id": "wiki", "app_id": appID, "tenant_id": int64(7)})
		if row.ActorID == nil || *row.ActorID != userID || row.ActorType != ActorUser {
			t.Errorf("actor = %v (%s), want %d (user)", row.ActorID, row.ActorType, userID)
		}
		if row.ActorName != nil {
			t.Errorf("actor name = %q, want none", *row.ActorName)
		}
		if row.ResourceType == nil || *row.ResourceType != "app" || row.ResourceID == nil || *row.ResourceID != appID {
			t.Errorf("resource = %v/%v, want app/%d", row.ResourceType, row.ResourceID, appID)
		}
		if row.TenantID != 7 {
			t.Errorf("tenant = %d, want 7", row.TenantID)
		}
		if chained.ActorID != userID || chained.ResourceID != appID || chained.ResourceType != "app" {
			t.Errorf("chain row disagrees with the audit row: %+v", chained)
		}
	})

	t.Run("client_credentials", func(t *testing.T) {
		row, _ := record(t, map[string]any{"client_id": "batch", "app_id": appID})
		if row.ActorID != nil || row.ActorName != nil || row.ActorType != ActorSystem {
			t.Errorf("actor = %v (%s), want none (system)", row.ActorID, row.ActorType)
		}
		if row.ResourceID == nil || *row.ResourceID != appID {
			t.Errorf("resource id = %v, want %d", row.ResourceID, appID)
		}
	})
}
