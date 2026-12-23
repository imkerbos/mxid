package passkey

import "time"

// Passkey is one WebAuthn credential (table mxid_user_passkey).
//
// Columns rather than a serialized webauthn.Credential blob: an assertion only
// needs the credential id, public key, flags, sign count, attestation format
// and transports, and each of those is either indexed (credential_id,
// user_handle), shown in a listing, or updated on every login. The attestation
// statement and client data are deliberately not kept — attestation is "none",
// there is no metadata service to re-verify against, and storing them would
// only widen what a dump of this table discloses.
type Passkey struct {
	ID       int64 `gorm:"column:id;primaryKey"`
	TenantID int64 `gorm:"column:tenant_id;not null"`
	UserID   int64 `gorm:"column:user_id;not null;index"`
	// UserHandle is the WebAuthn user.id: random, shared by all of a user's
	// rows, never the username or email. A later passwordless login maps the
	// handle an authenticator returns back to the user through this column.
	UserHandle        []byte `gorm:"column:user_handle;not null;index"`
	CredentialID      []byte `gorm:"column:credential_id;not null"`
	PublicKey         []byte `gorm:"column:public_key;not null"`
	AttestationType   string `gorm:"column:attestation_type;size:32;not null"`
	AttestationFormat string `gorm:"column:attestation_format;size:32;not null"`
	AAGUID            []byte `gorm:"column:aaguid"`
	// SignCount is a uint32 on the wire; int64 holds it without the sign
	// trouble a uint column would bring.
	SignCount      int64      `gorm:"column:sign_count;not null"`
	Transports     string     `gorm:"column:transports;size:128;not null"`
	Attachment     string     `gorm:"column:attachment;size:16;not null"`
	UserPresent    bool       `gorm:"column:user_present;not null"`
	UserVerified   bool       `gorm:"column:user_verified;not null"`
	BackupEligible bool       `gorm:"column:backup_eligible;not null"`
	BackupState    bool       `gorm:"column:backup_state;not null"`
	Name           string     `gorm:"column:name;size:64;not null"`
	CreatedAt      time.Time  `gorm:"column:created_at;not null"`
	LastUsedAt     *time.Time `gorm:"column:last_used_at"`
}

// TableName returns the table name.
func (Passkey) TableName() string { return "mxid_user_passkey" }

// TenantScoped opts the table into automatic tenant isolation.
func (Passkey) TenantScoped() {}

// UserHandle is the one WebAuthn user.id an account has (table
// mxid_user_passkey_handle). One row per user, keyed by user_id, so two
// concurrent first registrations cannot mint two handles for one account: the
// second insert loses on the primary key and reads the winner's handle. The
// row also serves as the per-user lock that keeps the passkey cap exact.
type UserHandle struct {
	UserID    int64     `gorm:"column:user_id;primaryKey;autoIncrement:false"`
	TenantID  int64     `gorm:"column:tenant_id;not null"`
	Handle    []byte    `gorm:"column:user_handle;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
}

// TableName returns the table name.
func (UserHandle) TableName() string { return "mxid_user_passkey_handle" }

// TenantScoped opts the table into automatic tenant isolation.
func (UserHandle) TenantScoped() {}

// View is the response DTO. It structurally cannot carry the public key,
// credential id or user handle.
type View struct {
	ID          int64      `json:"id,string"`
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	BackupState bool       `json:"backup_state"`
	// BackupEligible says the credential can be synced (a "multi-device"
	// passkey); BackupState says it currently is.
	BackupEligible bool     `json:"backup_eligible"`
	Transports     []string `json:"transports"`
}

func toView(p *Passkey) View {
	return View{
		ID:             p.ID,
		Name:           p.Name,
		CreatedAt:      p.CreatedAt,
		LastUsedAt:     p.LastUsedAt,
		BackupState:    p.BackupState,
		BackupEligible: p.BackupEligible,
		Transports:     splitTransports(p.Transports),
	}
}
