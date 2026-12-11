package app

import (
	"context"
	"testing"

	"github.com/imkerbos/mxid/pkg/errcode"
)

// Each OIDC-settings refusal has its own localized code, so the console can
// show a translated sentence for exactly that refusal. Sharing one code (they
// all used to be NumAppValidation) is what left the server's English text on
// a Chinese screen.
func TestAppConfigRefusalsCarryTheirOwnCode(t *testing.T) {
	want := map[error]int{
		ErrBadResourceAllowlist:      errcode.NumResourceAllowlistInvalid,
		ErrBadResourceLifetime:       errcode.NumResourceLifetimeInvalid,
		ErrBadJWTAccessToken:         errcode.NumJWTAccessTokenInvalid,
		ErrReservedClaimName:         errcode.NumReservedClaimName,
		ErrResourceNeedsJWT:          errcode.NumResourceNeedsJWT,
		ErrBadExchangeSubjects:       errcode.NumExchangeSubjectsInvalid,
		ErrBadTokenExchange:          errcode.NumTokenExchangeInvalid,
		ErrTokenExchangeNeeds:        errcode.NumTokenExchangeNeeds,
		ErrBadExchangeScopeMap:       errcode.NumExchangeScopeMapInvalid,
		ErrClientMetadataNeedsNative: errcode.NumClientMetadataNeedsNative,
		ErrClientMetadataDisabled:    errcode.NumClientMetadataDisabled,
		ErrClientIDTaken:             errcode.NumClientIDTaken,
		ErrClientMetadataRejected:    errcode.NumClientMetadataRejected,
	}
	seen := map[int]bool{}
	for err, num := range want {
		got, ok := errcode.Lookup(err)
		if !ok || got.Num != num || got.HTTP != 400 {
			t.Errorf("%q: code %+v (found %v), want 400/%d", err, got, ok, num)
		}
		if entry := errcode.Catalog[num]; entry.Kind != errcode.Localized {
			t.Errorf("%d is not catalogued as Localized", num)
		}
		if seen[num] {
			t.Errorf("%d used twice", num)
		}
		seen[num] = true
	}
}

// The sentences these codes stand for leave a range, a limit or the
// verifier's reason to the server; without the detail they read "0 or  seconds".
func TestAppConfigRefusalsCarryTheirDetail(t *testing.T) {
	ctx := context.Background()
	s := &Service{}
	cases := []struct {
		name   string
		err    error
		num    int
		detail string
	}{
		{"lifetime", s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"resource_access_token_lifetime":3600}`)),
			errcode.NumResourceLifetimeInvalid, "60-600"},
		{"scope map", s.validateExchangeScopeMap(ctx, 10, "not a map", nil, nil),
			errcode.NumExchangeScopeMapInvalid, "32/8"},
		{"metadata refused", RejectClientMetadata("the document has no redirect_uris"),
			errcode.NumClientMetadataRejected, "the document has no redirect_uris"},
	}
	for _, tc := range cases {
		got, ok := errcode.Lookup(tc.err)
		if !ok || got.Num != tc.num {
			t.Errorf("%s: %v -> %+v, want %d", tc.name, tc.err, got, tc.num)
		}
		if d := errcode.DetailOf(tc.err); d != tc.detail {
			t.Errorf("%s: detail %q, want %q", tc.name, d, tc.detail)
		}
	}
}
