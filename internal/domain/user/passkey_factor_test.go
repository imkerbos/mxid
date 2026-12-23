package user

import (
	"context"
	"errors"
	"testing"

	"github.com/imkerbos/mxid/pkg/event"
)

func countCodes(t *testing.T, s *Service, userID int64) int64 {
	t.Helper()
	var n int64
	if err := s.repo.(*gormRepository).db.Model(&MFABackupCode{}).Where("user_id = ?", userID).Count(&n).Error; err != nil {
		t.Fatalf("count codes: %v", err)
	}
	return n
}

// Removing TOTP takes the backup codes with it only when TOTP was the last
// factor. A user who still holds a passkey keeps them: they are that
// passkey's recovery path. The same rule the passkey delete path applies.
func TestDeleteTOTPKeepsBackupCodesWhilePasskeysRemain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		held      bool
		heldErr   error
		wantCodes int64
		wantErr   bool
		wantTOTP  bool
	}{
		{"passkey remains", true, nil, 3, false, false},
		{"last factor", false, nil, 0, false, false},
		{"lookup fails", false, errors.New("db down"), 3, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, db := newPwdMFARepo(t)
			seedUser(t, db)
			seedTOTPWithCodes(t, db)
			s := &Service{repo: repo, eventBus: event.NewBus(nil)}
			s.SetPasskeyLookups(func(context.Context, int64) (bool, error) { return tc.held, tc.heldErr }, nil)

			err := s.DeleteMFA(context.Background(), 1, MFATypeTotp)
			if (err != nil) != tc.wantErr {
				t.Fatalf("DeleteMFA: %v", err)
			}
			if n := countCodes(t, s, 1); n != tc.wantCodes {
				t.Fatalf("%d backup codes left, want %d", n, tc.wantCodes)
			}
			has, _ := repo.GetMFA(context.Background(), 1, MFATypeTotp)
			if (has != nil) != tc.wantTOTP {
				t.Fatalf("TOTP row present = %v, want %v", has != nil, tc.wantTOTP)
			}
		})
	}
}

// A passkey-only user is MFA-enabled in the list view.
func TestMFAEnabledCountsPasskeys(t *testing.T) {
	repo, db := newPwdMFARepo(t)
	seedUser(t, db)
	seedTOTPWithCodes(t, db) // user 1: TOTP
	s := &Service{repo: repo, eventBus: event.NewBus(nil)}
	var asked []int64
	s.SetPasskeyLookups(nil, func(_ context.Context, ids []int64) (map[int64]bool, error) {
		asked = ids
		return map[int64]bool{2: true}, nil
	})
	got, err := s.MFAEnabledByUserIDs(context.Background(), []int64{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	if !got[1] || !got[2] || got[3] {
		t.Fatalf("MFAEnabledByUserIDs = %v, want 1 (TOTP) and 2 (passkey)", got)
	}
	if len(asked) != 3 {
		t.Fatalf("passkey lookup asked for %v, want the same page of ids", asked)
	}
	s.SetPasskeyLookups(nil, func(context.Context, []int64) (map[int64]bool, error) { return nil, errors.New("db down") })
	if _, err := s.MFAEnabledByUserIDs(context.Background(), []int64{1, 2}); err == nil {
		t.Fatal("a failed passkey lookup was read as \"no passkey\"")
	}
}
