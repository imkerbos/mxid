package saml

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// ssoResponse signs a user in to an app with this protocol_config through the
// real route and returns the answer, with the decoded Response when one was
// issued, and what was logged.
func ssoResponse(t *testing.T, cfg map[string]any) (w *httptest.ResponseRecorder, respXML []byte, logs *observer.ObservedLogs) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cert := testSigningCert(t, 9)
	app := &resolver.AppConfig{ID: 9, TenantID: 1, Protocol: "saml", Code: "sp1", Status: 1, ProtocolConfig: raw}
	apps := resolver.NewAppResolver(
		func(context.Context, int64, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64, string) (*resolver.CertConfig, error) { return cert, nil },
		func(context.Context, int64) ([]*resolver.CertConfig, error) { return []*resolver.CertConfig{cert}, nil },
		func(context.Context) ([]*resolver.CertConfig, error) { return nil, nil },
		func(context.Context, int64) (*resolver.CertConfig, error) { return cert, nil },
		func(context.Context) ([]string, error) { return nil, nil },
	)
	core, logs := observer.New(zap.WarnLevel)
	sess := stubSessRes{sess: &resolver.SSOSession{ID: "s", UserID: 5, TenantID: 1, ExpiresAt: time.Now().Add(time.Hour)}}
	h := NewHandler("https://idp.example.com", "", apps, stubIdentity{}, sess, nil, nil, zap.New(core))
	engine := gin.New()
	h.RegisterRoutes(engine.Group("/protocol"))
	req := httptest.NewRequest(http.MethodGet, "/protocol/saml/sp1/sso", nil)
	req.AddCookie(&http.Cookie{Name: "mxid_portal_sid", Value: "s"})
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if m := samlResponseField.FindSubmatch(w.Body.Bytes()); m != nil {
		if respXML, err = base64.StdEncoding.DecodeString(html.UnescapeString(string(m[1]))); err != nil {
			t.Fatal(err)
		}
	}
	return w, respXML, logs
}

func ecCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSSO_EncryptionWithoutAUsableCertificateIsRefused(t *testing.T) {
	missing := struct{}{}
	for name, cert := range map[string]any{
		"missing":           missing,
		"null":              nil,
		"empty":             "",
		"blank":             " \n",
		"a number":          42,
		"a list":            []string{newTestCert(t).certPEM},
		"not a certificate": "bm90IGEgY2VydA==",
		"cannot encrypt":    ecCertPEM(t),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := spConfig(map[string]any{"encrypt_assertion": true})
			if cert != missing {
				cfg["sp_cert"] = cert
			}
			w, respXML, logs := ssoResponse(t, cfg)
			if respXML != nil {
				t.Errorf("a Response was issued; encrypted: %v, carries the user in the clear: %v",
					bytes.Contains(respXML, []byte("EncryptedAssertion")), bytes.Contains(respXML, []byte("<saml:Subject")))
			}
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), strconv.Itoa(errcode.NumInternalError)) {
				t.Errorf("status=%d body=%.200s", w.Code, w.Body.String())
			}
			if strings.Contains(strings.ToLower(w.Body.String()), "cert") || strings.Contains(w.Body.String(), "encrypt") {
				t.Errorf("the answer names the cause: %s", w.Body.String())
			}
			var logged bool
			for _, l := range logs.All() {
				logged = logged || strings.Contains(l.Message, "encrypt")
				for _, v := range l.ContextMap() {
					if s, ok := v.(string); ok && cert != missing && strings.Contains(s, "BEGIN") {
						t.Errorf("certificate material in the log: %v", l.ContextMap())
					}
				}
			}
			if !logged {
				t.Errorf("cause not logged: %v", logs.All())
			}
		})
	}
}

// A switch stored as anything but a boolean says that somebody set it, not to
// what, so the assertion is neither sent in the clear nor guessed about.
func TestSSO_UnreadableEncryptionSwitchIsRefused(t *testing.T) {
	good := newTestCert(t).certPEM
	for name, extra := range map[string]map[string]any{
		"text":                       {"encrypt_assertion": "true"},
		"text saying no":             {"encrypt_assertion": "false"},
		"empty text":                 {"encrypt_assertion": ""},
		"a number":                   {"encrypt_assertion": 1},
		"a list":                     {"encrypt_assertion": []bool{true}},
		"text under a cased key":     {"Encrypt_Assertion": "true"},
		"beside a cased boolean key": {"encrypt_assertion": "true", "Encrypt_Assertion": false},
	} {
		t.Run(name, func(t *testing.T) {
			extra["sp_cert"] = good
			w, respXML, logs := ssoResponse(t, spConfig(extra))
			if respXML != nil || w.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d, Response issued: %v", w.Code, respXML != nil)
			}
			if strings.Contains(w.Body.String(), "encrypt") {
				t.Errorf("the answer names the cause: %s", w.Body.String())
			}
			if logs.FilterMessageSnippet("encrypt_assertion").Len() != 1 {
				t.Errorf("cause not logged: %v", logs.All())
			}
		})
	}
}

func TestSSO_EncryptionRuleLeavesOtherConfigsAlone(t *testing.T) {
	good := newTestCert(t).certPEM
	for name, tc := range map[string]struct {
		extra     map[string]any
		encrypted bool
	}{
		"encryption with a certificate":           {map[string]any{"encrypt_assertion": true, "sp_cert": good}, true},
		"no encryption, no certificate":           {nil, false},
		"encryption null, as if never set":        {map[string]any{"encrypt_assertion": nil}, false},
		"no encryption, certificate not a string": {map[string]any{"sp_cert": 42}, false},
		"unrelated key of the wrong type":         {map[string]any{"session_ttl": "3600"}, false},
		"the same with encryption":                {map[string]any{"session_ttl": "3600", "encrypt_assertion": true, "sp_cert": good}, true},
	} {
		t.Run(name, func(t *testing.T) {
			w, respXML, _ := ssoResponse(t, spConfig(tc.extra))
			if w.Code != http.StatusOK || respXML == nil {
				t.Fatalf("status=%d body=%.200s, want a Response", w.Code, w.Body.String())
			}
			if got := bytes.Contains(respXML, []byte("EncryptedAssertion")); got != tc.encrypted {
				t.Errorf("encrypted = %v, want %v", got, tc.encrypted)
			}
		})
	}
}
