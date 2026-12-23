package passkey

import (
	"context"
	"errors"

	"github.com/imkerbos/mxid/internal/domain/authn"
)

// authnVerifier adapts Service to authn.PasskeyVerifier, keeping the engine
// free of WebAuthn types.
type authnVerifier struct{ s *Service }

var _ authn.PasskeyVerifier = authnVerifier{}

// AuthnVerifier returns the seam authn.Engine.SetPasskeyVerifier expects.
func (s *Service) AuthnVerifier() authn.PasskeyVerifier { return authnVerifier{s: s} }

func (a authnVerifier) Has(ctx context.Context, userID int64) (bool, error) {
	return a.s.Has(ctx, userID)
}

func (a authnVerifier) Available(ctx context.Context, namespace string) bool {
	return a.s.Available(ctx, namespace)
}

func (a authnVerifier) BeginLogin(ctx context.Context, namespace string, userID int64, binding string) (string, any, error) {
	b, err := a.s.BeginLogin(ctx, namespace, userID, binding)
	if err != nil {
		return "", nil, toAuthnErr(err)
	}
	return b.Ceremony, b.Options, nil
}

func (a authnVerifier) FinishLogin(ctx context.Context, namespace string, userID int64, binding, ceremony string, credential []byte) error {
	return toAuthnErr(a.s.FinishLogin(ctx, namespace, userID, binding, ceremony, credential))
}

// toAuthnErr hands the engine its own sentinel for "no relying party": the
// relying party can stop resolving between begin and finish (a settings
// change), and the engine maps only authn.ErrPasskeyUnavailable to the 403
// "passkeys unavailable" answer. Anything else stays as it is, so an internal
// failure is still an internal failure.
func toAuthnErr(err error) error {
	if errors.Is(err, ErrUnavailable) {
		return authn.ErrPasskeyUnavailable
	}
	return err
}

func (a authnVerifier) IsVerificationFailure(err error) bool { return IsVerificationFailure(err) }

func (a authnVerifier) BeginFederated(ctx context.Context, purpose, namespace string, userID int64, binding string) (string, any, error) {
	b, err := a.s.BeginFederated(ctx, purpose, namespace, userID, binding)
	if err != nil {
		return "", nil, toAuthnErr(err)
	}
	return b.Ceremony, b.Options, nil
}

func (a authnVerifier) FinishFederated(ctx context.Context, purpose, namespace string, userID int64, binding, ceremony string, credential []byte) error {
	return toAuthnErr(a.s.FinishFederated(ctx, purpose, namespace, userID, binding, ceremony, credential))
}
