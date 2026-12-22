package app

// The external-IdP framework registers its routes through registry.RunInit, so
// importing it here mounts them in every binary built on app.Run. The generic
// OIDC connector is imported alongside it so every edition can configure an
// OIDC upstream; vendor connector types are registered by the EE build.
import (
	_ "github.com/imkerbos/mxid/pkg/externalidp"
	_ "github.com/imkerbos/mxid/pkg/externalidp/oidc"
)
