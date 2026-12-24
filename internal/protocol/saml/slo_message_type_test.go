package saml

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/beevik/etree"
)

// logoutResponseEl is an SP's answer to a LogoutRequest of ours: signed by the
// SP, sent to /slo, and not a request to sign anybody out.
func logoutResponseEl() *etree.Element {
	el := logoutRequestEl("req-7", sloSPEntityID)
	el.Tag = "LogoutResponse"
	return el
}

func foreignNamespaceEl() *etree.Element {
	el := logoutRequestEl("req-7", sloSPEntityID)
	for i, a := range el.Attr {
		if a.Value == samlProtocolNS {
			el.Attr[i].Value = "urn:example:other"
		}
	}
	return el
}

func spAuthnRequestEl() *etree.Element {
	el := logoutRequestEl("req-7", sloSPEntityID)
	el.Tag = "AuthnRequest"
	return el
}

// Every message an SP signs with its key verifies here; only one kind of them
// asks for a sign-out.
func TestSLO_OnlyALogoutRequestIsOne(t *testing.T) {
	sp := newTestCert(t)
	for name, build := range map[string]func() *etree.Element{
		"AuthnRequest":               spAuthnRequestEl,
		"LogoutResponse":             logoutResponseEl,
		"other namespace, same name": foreignNamespaceEl,
	} {
		plain := b64(elXML(t, build()))
		t.Run(name+", signed redirect", func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLORejected(t, e, e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, plain, "", false), nil))
		})
		t.Run(name+", signed POST", func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLORejected(t, e, e.slo(http.MethodPost,
				url.Values{"SAMLRequest": {b64(elXML(t, signEl(t, build(), sp)))}}.Encode(), nil))
		})
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+", no certificate, "+method, func(t *testing.T) {
				e := newSPEnv(t, sloSPSLOURL, "")
				assertSLORejected(t, e, e.slo(method, url.Values{"SAMLRequest": {plain}}.Encode(), nil))
			})
		}
	}
	for name, garbage := range map[string]string{"not base64": "!!!", "not XML": b64("hello")} {
		t.Run(name+", no certificate", func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, "")
			assertSLORejected(t, e, e.slo(http.MethodGet, url.Values{"SAMLRequest": {garbage}}.Encode(), nil))
		})
	}

	t.Run("a LogoutRequest is", func(t *testing.T) {
		plain := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLOAnswered(t, e, e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, plain, "", false), nil), "req-7")
		e = newSPEnv(t, sloSPSLOURL, "")
		assertSLOAnswered(t, e, e.slo(http.MethodGet, url.Values{"SAMLRequest": {plain}}.Encode(), nil), "req-7")
	})
}
