package app

// The external-IdP framework registers its routes through registry.RunInit, so
// importing it here mounts them in every binary built on app.Run. Connector
// types are registered separately; with none registered the framework offers
// no IdP type to configure.
import _ "github.com/imkerbos/mxid/pkg/externalidp"
