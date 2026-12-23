package app

import (
	"testing"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/ee/registry"
)

// The purposes cross the registry seam as plain strings: pkg/externalidp sends
// registry's, the engine accepts its own. A mismatch refuses every ceremony.
func TestFederatedPasskeyPurposesMatchTheEngine(t *testing.T) {
	if registry.FederatedPasskeyMFA != authn.PasskeyPurposeFederatedMFA {
		t.Errorf("MFA purpose: registry %q, authn %q", registry.FederatedPasskeyMFA, authn.PasskeyPurposeFederatedMFA)
	}
	if registry.FederatedPasskeyLink != authn.PasskeyPurposeFederatedLink {
		t.Errorf("link purpose: registry %q, authn %q", registry.FederatedPasskeyLink, authn.PasskeyPurposeFederatedLink)
	}
}
