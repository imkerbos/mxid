package user

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/event"
)

// oneUserRepo holds user 10 of tenant 1 in memory. No database: its goroutines
// would keep synctest from telling that every event handler has finished.
type oneUserRepo struct {
	Repository
	user     User
	written  map[string]any
	writeErr error
}

func (r *oneUserRepo) GetByID(context.Context, int64) (*User, error) {
	u := r.user
	return &u, nil
}

func (r *oneUserRepo) FindByEmailFold(context.Context, int64, string, int) ([]*User, error) {
	return nil, nil
}

func (r *oneUserRepo) GetByPhone(context.Context, int64, string) (*User, error) {
	return nil, gorm.ErrRecordNotFound
}

func (r *oneUserRepo) UpdateFields(_ context.Context, _ int64, columns map[string]any) error {
	r.written = columns
	return r.writeErr
}

func (r *oneUserRepo) UpdateStatus(_ context.Context, _ int64, status int) error {
	r.user.Status = status
	return nil
}

// published returns every user event do causes on an account whose status is
// from, and the columns it writes.
func published(t *testing.T, from int, do func(*Service) error) (events []event.Event, written map[string]any) {
	t.Helper()
	repo := &oneUserRepo{user: User{ID: 10, TenantID: 1, Status: from, Email: ptr("alice@example.com"), Phone: ptr("13800000000")}}
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		bus := event.NewBus(nil)
		for _, typ := range []string{event.UserUpdated, event.UserLocked, event.UserUnlocked} {
			bus.Subscribe(typ, func(_ context.Context, e event.Event) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, e)
			})
		}
		if err := do(&Service{repo: repo, eventBus: bus}); err != nil {
			t.Error(err)
		}
		synctest.Wait()
	})
	return events, repo.written
}

func update(req *UpdateUserRequest) func(*Service) error {
	return func(s *Service) error {
		_, err := s.Update(context.Background(), 10, 1, req)
		return err
	}
}

func hasEvent(events []event.Event, want event.Event) bool {
	return slices.ContainsFunc(events, func(e event.Event) bool { return reflect.DeepEqual(e, want) })
}

// The plain event every update publishes, whatever it changed.
func plainUpdate(fields ...string) event.Event {
	p := map[string]any{"user_id": int64(10), "tenant_id": int64(1)}
	if len(fields) > 0 {
		p["fields"] = fields
	}
	return event.Event{Type: event.UserUpdated, Payload: p}
}

// DeepEqual tells int from int64, which matters: the subscriber that ends the
// sessions ignores a status that is not an int.
func statusEvent(typ string, status int) event.Event {
	return event.Event{Type: typ, Payload: map[string]any{"user_id": int64(10), "tenant_id": int64(1), "status": status}}
}

func TestUpdate_ReportsAStatusChangeAsUpdateStatusDoes(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to int
		typ      string
	}{
		"disable":            {StatusActive, StatusDisabled, event.UserUpdated},
		"lock":               {StatusActive, StatusLocked, event.UserLocked},
		"locked to disabled": {StatusLocked, StatusDisabled, event.UserUpdated},
		"unlock":             {StatusLocked, StatusActive, event.UserUnlocked},
		"enable":             {StatusDisabled, StatusActive, event.UserUnlocked},
	} {
		t.Run(name, func(t *testing.T) {
			want := statusEvent(tc.typ, tc.to)

			got, written := published(t, tc.from, update(&UpdateUserRequest{Status: ptr(tc.to)}))
			if len(got) != 2 || !hasEvent(got, plainUpdate()) || !hasEvent(got, want) {
				t.Errorf("Update published %+v, want the plain update and %+v", got, want)
			}
			if !reflect.DeepEqual(written, map[string]any{"status": tc.to}) {
				t.Errorf("Update wrote %v", written)
			}

			got, _ = published(t, tc.from, func(s *Service) error { return s.UpdateStatus(context.Background(), 10, tc.to) })
			if len(got) != 1 || !hasEvent(got, want) {
				t.Errorf("UpdateStatus published %+v, want %+v", got, want)
			}
		})
	}
}

// The console's forms send every field on every save.
func TestUpdate_StatusSentWithOtherFields(t *testing.T) {
	form := func(status int, email string) *UpdateUserRequest {
		return &UpdateUserRequest{DisplayName: ptr("Alice"), Email: ptr(email), Phone: ptr("13800000000"), Status: ptr(status)}
	}

	t.Run("status and address changed", func(t *testing.T) {
		got, _ := published(t, StatusActive, update(form(StatusDisabled, "new@example.com")))
		if len(got) != 2 || !hasEvent(got, plainUpdate("email")) || !hasEvent(got, statusEvent(event.UserUpdated, StatusDisabled)) {
			t.Errorf("published %+v", got)
		}
	})

	// Otherwise every rename of an active user would be recorded as an unlock,
	// and every edit of a locked one as another lock.
	for _, status := range []int{StatusActive, StatusLocked, StatusDisabled} {
		got, written := published(t, status, update(form(status, "alice@example.com")))
		if len(got) != 1 || !hasEvent(got, plainUpdate()) {
			t.Errorf("status %d sent back unchanged: published %+v", status, got)
		}
		if _, ok := written["status"]; ok {
			t.Errorf("status %d sent back unchanged was written", status)
		}
	}

	t.Run("no status", func(t *testing.T) {
		got, _ := published(t, StatusLocked, update(&UpdateUserRequest{DisplayName: ptr("Alice")}))
		if len(got) != 1 || !hasEvent(got, plainUpdate()) {
			t.Errorf("published %+v", got)
		}
	})
}

func TestUpdate_FailedWriteReportsNothing(t *testing.T) {
	failed := errors.New("the database is gone")
	got, _ := published(t, StatusActive, func(s *Service) error {
		s.repo.(*oneUserRepo).writeErr = failed
		if _, err := s.Update(context.Background(), 10, 1, &UpdateUserRequest{Status: ptr(StatusDisabled)}); !errors.Is(err, failed) {
			t.Errorf("err = %v", err)
		}
		return nil
	})
	if len(got) != 0 {
		t.Errorf("published %+v", got)
	}
}

func TestLockUserAndBatchDisable_ReportTheStatus(t *testing.T) {
	got, _ := published(t, StatusActive, func(s *Service) error { return s.LockUser(context.Background(), 10, "left", 7) })
	if want := (event.Event{Type: event.UserLocked, Payload: map[string]any{
		"user_id": int64(10), "status": StatusLocked, "reason": "left", "source": "admin", "actor_id": int64(7),
	}}); len(got) != 1 || !hasEvent(got, want) {
		t.Errorf("LockUser published %+v", got)
	}

	got, _ = published(t, StatusActive, func(s *Service) error {
		_, err := s.BatchAction(context.Background(), []int64{10}, BatchActionDisable, 7)
		return err
	})
	if len(got) != 2 || !hasEvent(got, statusEvent(event.UserUpdated, StatusDisabled)) {
		t.Errorf("BatchAction published %+v", got)
	}
}
