package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// Clients registered by OAuth client metadata document URL (CIMD): the app's
// client_id is the URL, and the OIDC engine reads redirect URIs, auth method
// and keys from the document it serves. Registering the app is the
// administrator's approval of that URL; everything else about the app —
// access policy, resource allowlist, consent — works as for any client.

var (
	ErrClientMetadataNeedsNative = errors.New("client_id_metadata_url requires an OIDC native client")
	ErrClientMetadataDisabled    = errors.New("client metadata documents are not enabled")
	ErrClientIDTaken             = errors.New("an app with this client_id already exists")
	// ErrClientMetadataRejected wraps the verifier's reason, which is written
	// to be shown to the administrator.
	ErrClientMetadataRejected = errors.New("client_id_metadata_url refused")
)

func init() {
	bind := func(err error, num int) { errcode.Bind(err, errcode.Code{HTTP: 400, Num: num}) }
	bind(ErrClientMetadataNeedsNative, errcode.NumClientMetadataNeedsNative)
	bind(ErrClientMetadataDisabled, errcode.NumClientMetadataDisabled)
	bind(ErrClientIDTaken, errcode.NumClientIDTaken)
	bind(ErrClientMetadataRejected, errcode.NumClientMetadataRejected)
}

// ClientMetadataVerifier checks a client_id URL before an app is registered
// under it: URL shape, no collision with the issuer or a resource server of
// tenantID, and a live fetch of a valid document. A refusal is returned as
// ErrClientMetadataRejected; any other error is internal.
type ClientMetadataVerifier func(ctx context.Context, tenantID int64, clientID string) error

// SetClientMetadataVerifier injects the verifier. Left nil, creating an app
// by metadata URL is refused (fail closed).
func (s *Service) SetClientMetadataVerifier(v ClientMetadataVerifier) {
	s.clientMetadataVerifier = v
}

// RejectClientMetadata builds the refusal a verifier returns for reason.
// The reason also travels as the localization detail, since the translated
// sentence around it is fixed.
func RejectClientMetadata(reason string) error {
	return errcode.WithDetail(fmt.Errorf("%w: %s", ErrClientMetadataRejected, reason), reason)
}

// metadataClientID validates a create request that names a metadata URL and
// returns the URL to use as client_id.
func (s *Service) metadataClientID(ctx context.Context, tenantID int64, req *CreateAppRequest, clientType string) (string, error) {
	url := req.ClientIDMetadataURL
	if req.Protocol != ProtocolOIDC || clientType != ClientTypeNative {
		return "", ErrClientMetadataNeedsNative
	}
	if s.clientMetadataVerifier == nil {
		return "", ErrClientMetadataDisabled
	}
	if _, err := s.repo.GetByClientID(ctx, url); err == nil {
		return "", ErrClientIDTaken
	} else if !dberr.IsNotFound(err) {
		return "", fmt.Errorf("check client_id: %w", err)
	}
	if err := s.clientMetadataVerifier(ctx, tenantID, url); err != nil {
		return "", err
	}
	return url, nil
}
