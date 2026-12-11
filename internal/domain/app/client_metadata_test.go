package app

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const metadataURL = "https://client.example.com/oauth/client-metadata"

// newCreateService is a Service able to complete Create: OIDC apps get a
// signing key, so the key service has to be real.
func newCreateService(t *testing.T, db *gorm.DB) *Service {
	t.Helper()
	mk, err := crypto.NewMasterKey(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	repo := NewGormRepository(db)
	svc := &Service{repo: repo, idGen: testIDGen(t)}
	svc.SetKeyService(NewKeyService(repo, db, svc.idGen, mk))
	return svc
}

func metadataReq(code string) *CreateAppRequest {
	return &CreateAppRequest{
		Name: "CLI", Code: code, Protocol: ProtocolOIDC, ClientType: ClientTypeNative,
		RedirectURIs:        []string{"https://smuggled.example.com/cb"},
		ClientIDMetadataURL: metadataURL,
	}
}

func TestCreate_ClientIDMetadataURL(t *testing.T) {
	svc := newCreateService(t, newAppChildGuardDB(t))
	ctx := tenantscope.WithTenant(context.Background(), 100)

	if _, err := svc.Create(ctx, 100, metadataReq("cli-unwired")); !errors.Is(err, ErrClientMetadataDisabled) {
		t.Fatalf("no verifier wired: err = %v, want ErrClientMetadataDisabled", err)
	}

	var verified []string
	svc.SetClientMetadataVerifier(func(_ context.Context, tenantID int64, clientID string) error {
		if tenantID != 100 {
			t.Errorf("verifier got tenant %d", tenantID)
		}
		verified = append(verified, clientID)
		return nil
	})

	for _, ct := range []string{ClientTypeWebApp, ClientTypeSPA, ClientTypeM2M} {
		req := metadataReq("cli-" + ct)
		req.ClientType = ct
		if _, err := svc.Create(ctx, 100, req); !errors.Is(err, ErrClientMetadataNeedsNative) {
			t.Fatalf("client_type %s: err = %v, want ErrClientMetadataNeedsNative", ct, err)
		}
	}
	saml := metadataReq("cli-saml")
	saml.Protocol = ProtocolSAML
	if _, err := svc.Create(ctx, 100, saml); !errors.Is(err, ErrClientMetadataNeedsNative) {
		t.Fatalf("saml: err = %v", err)
	}
	if len(verified) != 0 {
		t.Fatalf("verifier ran for a refused request: %v", verified)
	}

	res, err := svc.Create(ctx, 100, metadataReq("cli"))
	if err != nil {
		t.Fatal(err)
	}
	if res.App.ClientID == nil || *res.App.ClientID != metadataURL {
		t.Fatalf("client_id = %v, want the metadata URL", res.App.ClientID)
	}
	if res.App.ClientSecret != nil || res.ClientSecretPlain != "" {
		t.Fatal("a metadata client was given a secret")
	}
	if string(res.App.RedirectURIs) != "[]" {
		t.Fatalf("redirect_uris = %s: the request's URIs must not be stored, the document owns them", res.App.RedirectURIs)
	}
	if len(verified) != 1 || verified[0] != metadataURL {
		t.Fatalf("verified = %v", verified)
	}

	if _, err := svc.Create(ctx, 100, metadataReq("cli-again")); !errors.Is(err, ErrClientIDTaken) {
		t.Fatalf("second app for the same URL: err = %v, want ErrClientIDTaken", err)
	}
}

func TestCreate_ClientIDMetadataURL_VerifierRefusal(t *testing.T) {
	svc := newCreateService(t, newAppChildGuardDB(t))
	ctx := tenantscope.WithTenant(context.Background(), 100)
	svc.SetClientMetadataVerifier(func(context.Context, int64, string) error {
		return RejectClientMetadata("client_id does not match the document URL")
	})
	_, err := svc.Create(ctx, 100, metadataReq("cli"))
	if !errors.Is(err, ErrClientMetadataRejected) {
		t.Fatalf("err = %v, want ErrClientMetadataRejected", err)
	}
	if _, gerr := svc.repo.GetByClientID(ctx, metadataURL); gerr == nil {
		t.Fatal("the app was stored although its document was refused")
	}
}

// Without a metadata URL nothing changes: a generated client_id, the request's
// redirect URIs, and the verifier is not consulted.
func TestCreate_NoMetadataURLUnchanged(t *testing.T) {
	svc := newCreateService(t, newAppChildGuardDB(t))
	ctx := tenantscope.WithTenant(context.Background(), 100)
	svc.SetClientMetadataVerifier(func(context.Context, int64, string) error {
		t.Error("verifier called without a metadata URL")
		return nil
	})
	req := metadataReq("plain")
	req.ClientIDMetadataURL = ""
	res, err := svc.Create(ctx, 100, req)
	if err != nil {
		t.Fatal(err)
	}
	if *res.App.ClientID == metadataURL || string(res.App.RedirectURIs) == "[]" {
		t.Fatalf("client_id=%s redirect_uris=%s", *res.App.ClientID, res.App.RedirectURIs)
	}
}
