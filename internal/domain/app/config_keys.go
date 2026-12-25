package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/imkerbos/mxid/internal/protocol/cas"
	"github.com/imkerbos/mxid/internal/protocol/oidclogout"
	"github.com/imkerbos/mxid/internal/protocol/oidcop"
	"github.com/imkerbos/mxid/internal/protocol/saml"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// ErrMisspelledConfigKey rejects a protocol_config key that differs from a known
// one in case only. The protocol handlers read such a key as the known one, but
// the checks made on saving go by the exact name and would pass its value by.
var ErrMisspelledConfigKey = errors.New("protocol_config key in the wrong case")

func init() {
	errcode.Bind(ErrMisspelledConfigKey, errcode.Code{HTTP: 400, Num: errcode.NumInvalidInput})
}

// configKeys are the protocol_config keys the handlers of each protocol read,
// taken from the very types they decode into.
var configKeys = map[string][]string{
	ProtocolSAML: jsonKeys(saml.SAMLConfig{}),
	ProtocolCAS:  jsonKeys(cas.CASConfig{}),
	ProtocolOIDC: append(jsonKeys(oidcop.ConfigShape()), jsonKeys(oidclogout.ConfigShape())...),
}

func jsonKeys(shape any) []string {
	var keys []string
	for _, f := range reflect.VisibleFields(reflect.TypeOf(shape)) {
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}

// validateProtocolConfig runs every save-time rule on a protocol_config as it
// will be stored. tenantID is the app's tenant, 0 for a shared app.
func (s *Service) validateProtocolConfig(ctx context.Context, protocol string, tenantID int64, cfg map[string]any) error {
	if err := validateConfigKeys(protocol, cfg); err != nil {
		return err
	}
	if err := s.validateOIDCResourceConfig(ctx, protocol, tenantID, cfg); err != nil {
		return err
	}
	return validateSAMLConfig(protocol, cfg)
}

// validateConfigKeys refuses a misspelled key. EqualFold is how encoding/json
// matches a key to a field.
func validateConfigKeys(protocol string, cfg map[string]any) error {
	for key := range cfg {
		for _, known := range configKeys[protocol] {
			if key != known && strings.EqualFold(key, known) {
				return fmt.Errorf("%w: %q must be %q", ErrMisspelledConfigKey, key, known)
			}
		}
	}
	return nil
}
