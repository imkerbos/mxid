package passkey

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/imkerbos/mxid/pkg/dberr"
)

// listCap bounds every per-user read. The service caps registrations at
// MaxPerUser, so this is only reached if rows arrived some other way; it keeps
// a corrupted table from turning one login into an unbounded scan.
const listCap = 50

// Repository is the storage seam. Every method is keyed by the owning user id
// as well as the row id, so a caller can never address another user's row by
// guessing an id, and every query runs through the tenantscope plugin.
type Repository interface {
	ListByUser(ctx context.Context, userID int64) ([]*Passkey, error)
	CountByUser(ctx context.Context, userID int64) (int64, error)
	Get(ctx context.Context, userID, id int64) (*Passkey, error)
	CredentialExists(ctx context.Context, credentialID []byte) (bool, error)
	// EnsureHandle returns the user's WebAuthn user handle, storing candidate
	// as it when the user has none yet. Concurrent callers all get the one
	// stored value.
	EnsureHandle(ctx context.Context, userID int64, candidate []byte) ([]byte, error)
	// CreateCapped inserts p unless the user already holds max passkeys
	// (ErrLimitReached) or p.UserHandle is not the user's stored handle
	// (ErrCeremonyInvalid). The count and the insert run under a lock on the
	// user's handle row, so concurrent registrations cannot exceed max. An
	// empty p.Name is replaced by "Passkey <n>".
	CreateCapped(ctx context.Context, p *Passkey, max int64) error
	// UsersWithPasskeys returns which of userIDs hold at least one passkey.
	// One query for the whole list; the caller bounds the list (a page).
	UsersWithPasskeys(ctx context.Context, userIDs []int64) (map[int64]bool, error)
	// RecordUse stores the state an assertion produced. It only applies when
	// the stored counter is still below the new one (or both are zero, for
	// authenticators that do not count), so two concurrent assertions with the
	// same counter cannot both succeed. Returns false when nothing changed.
	RecordUse(ctx context.Context, userID, id int64, signCount uint32, f Flags, at time.Time) (bool, error)
	Rename(ctx context.Context, userID, id int64, name string) (bool, error)
	Delete(ctx context.Context, userID, id int64) (bool, error)
}

// Flags is the stored subset of the authenticator flags.
type Flags struct {
	UserPresent    bool
	UserVerified   bool
	BackupEligible bool
	BackupState    bool
}

type gormRepo struct{ db *gorm.DB }

// NewGormRepository builds the gorm-backed repository.
func NewGormRepository(db *gorm.DB) Repository { return &gormRepo{db: db} }

func (r *gormRepo) ListByUser(ctx context.Context, userID int64) ([]*Passkey, error) {
	var rows []*Passkey
	err := r.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("created_at ASC").
		Limit(listCap).
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	return rows, nil
}

func (r *gormRepo) CountByUser(ctx context.Context, userID int64) (int64, error) {
	var n int64
	if err := r.db.WithContext(ctx).Model(&Passkey{}).Where("user_id = ?", userID).Count(&n).Error; err != nil {
		return 0, fmt.Errorf("count passkeys: %w", err)
	}
	return n, nil
}

func (r *gormRepo) Get(ctx context.Context, userID, id int64) (*Passkey, error) {
	var p Passkey
	err := r.db.WithContext(ctx).Where("id = ? AND user_id = ?", id, userID).Take(&p).Error
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get passkey: %w", err)
	}
	return &p, nil
}

func (r *gormRepo) CredentialExists(ctx context.Context, credentialID []byte) (bool, error) {
	var n int64
	if err := r.db.WithContext(ctx).Model(&Passkey{}).Where("credential_id = ?", credentialID).Count(&n).Error; err != nil {
		return false, fmt.Errorf("check credential: %w", err)
	}
	return n > 0, nil
}

func (r *gormRepo) EnsureHandle(ctx context.Context, userID int64, candidate []byte) ([]byte, error) {
	db := r.db.WithContext(ctx)
	row := &UserHandle{UserID: userID, Handle: candidate, CreatedAt: time.Now()}
	// DO NOTHING on the user_id key: the loser of a race keeps the winner's
	// handle instead of overwriting it.
	if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, DoNothing: true}).Create(row).Error; err != nil {
		return nil, fmt.Errorf("store user handle: %w", err)
	}
	var stored UserHandle
	if err := db.Where("user_id = ?", userID).Take(&stored).Error; err != nil {
		return nil, fmt.Errorf("load user handle: %w", err)
	}
	return stored.Handle, nil
}

func (r *gormRepo) CreateCapped(ctx context.Context, p *Passkey, max int64) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// A self-assignment is a write, so it takes the row lock on PostgreSQL
		// and the database write lock on SQLite. Every finish for this user
		// queues here, which makes the count below exact. SELECT ... FOR UPDATE
		// would not do on SQLite, whose dialect drops the locking clause.
		res := tx.Model(&UserHandle{}).Where("user_id = ?", p.UserID).
			Update("user_handle", gorm.Expr("user_handle"))
		if res.Error != nil {
			return fmt.Errorf("lock user handle: %w", res.Error)
		}
		if res.RowsAffected != 1 {
			return ErrCeremonyInvalid
		}
		var h UserHandle
		var count int64
		if err := tx.Where("user_id = ?", p.UserID).Take(&h).Error; err != nil {
			return fmt.Errorf("load user handle: %w", err)
		}
		if !bytes.Equal(h.Handle, p.UserHandle) {
			return ErrCeremonyInvalid
		}
		if err := tx.Model(&Passkey{}).Where("user_id = ?", p.UserID).Count(&count).Error; err != nil {
			return fmt.Errorf("count passkeys: %w", err)
		}
		if count >= max {
			return ErrLimitReached
		}
		if p.Name == "" {
			// Named after its position, which is only known under the lock.
			p.Name = "Passkey " + strconv.FormatInt(count+1, 10)
		}
		if err := tx.Create(p).Error; err != nil {
			if dberr.IsUniqueViolation(err) {
				return ErrAlreadyRegistered
			}
			return fmt.Errorf("create passkey: %w", err)
		}
		return nil
	})
}

func (r *gormRepo) UsersWithPasskeys(ctx context.Context, userIDs []int64) (map[int64]bool, error) {
	out := make(map[int64]bool, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	var ids []int64
	if err := r.db.WithContext(ctx).Model(&Passkey{}).
		Distinct("user_id").
		Where("user_id IN ?", userIDs).
		Pluck("user_id", &ids).Error; err != nil {
		return nil, fmt.Errorf("batch passkey lookup: %w", err)
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func (r *gormRepo) RecordUse(ctx context.Context, userID, id int64, signCount uint32, f Flags, at time.Time) (bool, error) {
	n := int64(signCount)
	res := r.db.WithContext(ctx).Model(&Passkey{}).
		Where("id = ? AND user_id = ?", id, userID).
		Where("(sign_count < ? OR (? = 0 AND sign_count = 0))", n, n).
		Updates(map[string]any{
			"sign_count":      n,
			"user_present":    f.UserPresent,
			"user_verified":   f.UserVerified,
			"backup_eligible": f.BackupEligible,
			"backup_state":    f.BackupState,
			"last_used_at":    at,
		})
	if res.Error != nil {
		return false, fmt.Errorf("record passkey use: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}

func (r *gormRepo) Rename(ctx context.Context, userID, id int64, name string) (bool, error) {
	res := r.db.WithContext(ctx).Model(&Passkey{}).
		Where("id = ? AND user_id = ?", id, userID).
		Update("name", name)
	if res.Error != nil {
		return false, fmt.Errorf("rename passkey: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}

func (r *gormRepo) Delete(ctx context.Context, userID, id int64) (bool, error) {
	res := r.db.WithContext(ctx).Where("id = ? AND user_id = ?", id, userID).Delete(&Passkey{})
	if res.Error != nil {
		return false, fmt.Errorf("delete passkey: %w", res.Error)
	}
	return res.RowsAffected == 1, nil
}
