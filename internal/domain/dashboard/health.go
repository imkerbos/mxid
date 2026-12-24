package dashboard

import (
	"context"
	"time"

	"github.com/imkerbos/mxid/pkg/ee/license"
)

// Values owned by other domains, repeated for the same reason as statusActive.
const (
	accessRequestPending  = "pending" // access.StatusPending
	offboardingTaskOpen   = 0         // offboarding.TaskStatusOpen
	signingKeyActive      = 1         // oidckey.StatusActive, app.CertStatusActive
	certTypeSigning       = "signing" // app.CertTypeSigning
	protocolSAML          = "saml"    // app.ProtocolSAML
	expiresAtSoonestFirst = "expires_at ASC"
)

func (s *Service) mfaMethods(ctx context.Context, tenantID int64) ([]NameValue, error) {
	out := []NameValue{}
	// Same population as MFAEnrolled: verified factors of accounts that can
	// sign in. One person with two factors counts once under each type.
	err := s.db.WithContext(ctx).Table("mxid_user_mfa AS m").
		Select("m.type AS name, count(*) AS value").
		Joins("JOIN mxid_user u ON u.id = m.user_id AND u.deleted_at IS NULL").
		Where("u.tenant_id = ? AND u.status = ? AND m.verified = true", tenantID, statusActive).
		Group("m.type").Order("value DESC, name").Scan(&out).Error
	return out, err
}

func (s *Service) fillTodo(ctx context.Context, tenantID int64, t *Todo) error {
	db := s.db.WithContext(ctx)
	if err := db.Table("mxid_access_request").
		Where("tenant_id = ? AND status = ?", tenantID, accessRequestPending).
		Count(&t.AccessRequests).Error; err != nil {
		return err
	}
	return db.Table("mxid_offboarding_task").
		Where("tenant_id = ? AND status = ?", tenantID, offboardingTaskOpen).
		Count(&t.Offboardings).Error
}

// fillHealth reports states and dates only. No token, key, host or account may
// be added here: the route needs nothing more than user.read.
func (s *Service) fillHealth(ctx context.Context, tenantID int64, h *Health) error {
	lic := license.Current()
	h.LicenseState = lic.State()
	if exp := lic.ExpiresAt(); !exp.IsZero() {
		h.LicenseExpiresAt = &exp
	}

	type expiry struct {
		ExpiresAt *time.Time `gorm:"column:expires_at"`
	}
	db := s.db.WithContext(ctx)

	var key expiry
	if err := db.Table("mxid_oidc_keyset").Select("expires_at").
		Where("status = ? AND expires_at IS NOT NULL", signingKeyActive).
		Order(expiresAtSoonestFirst).Limit(1).Scan(&key).Error; err != nil {
		return err
	}
	h.OIDCKeyExpiresAt = key.ExpiresAt

	var cert expiry
	if err := db.Table("mxid_app_cert AS c").Select("c.expires_at AS expires_at").
		Joins("JOIN mxid_app a ON a.id = c.app_id AND a.deleted_at IS NULL").
		Where("(a.tenant_id = ? OR a.tenant_id IS NULL) AND a.status = ? AND a.protocol = ?", tenantID, statusActive, protocolSAML).
		Where("c.cert_type = ? AND c.status = ? AND c.expires_at IS NOT NULL", certTypeSigning, signingKeyActive).
		Order(expiresAtSoonestFirst).Limit(1).Scan(&cert).Error; err != nil {
		return err
	}
	h.SAMLCertExpiresAt = cert.ExpiresAt

	// An unreadable setting is reported as unknown (absent) rather than "off",
	// and does not take the whole dashboard down with it.
	if s.mailEnabled != nil {
		if on, err := s.mailEnabled(ctx, tenantID); err == nil {
			h.MailEnabled = &on
		}
	}
	return nil
}
