package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/safehttp"
	"go.uber.org/zap"
)

const testSPMetadata = `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:sp">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>
    <md:AssertionConsumerService index="1" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/saml"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`

type fakeSAMLRepo struct {
	Repository
	stored []byte
}

func (f *fakeSAMLRepo) GetByID(_ context.Context, id int64) (*App, error) {
	return &App{ID: id, Protocol: ProtocolSAML, ProtocolConfig: f.stored}, nil
}

func (f *fakeSAMLRepo) UpdateProtocolConfig(_ context.Context, _ int64, config []byte) error {
	f.stored = config
	return nil
}

// metadataServer serves the SP document and lets each case alter the reply.
type metadataServer struct {
	*httptest.Server
	status   int
	body     string
	location string
	hits     int
}

func newMetadataServer(t *testing.T) *metadataServer {
	t.Helper()
	m := &metadataServer{status: http.StatusOK, body: testSPMetadata}
	m.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits++
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("fetch sent credentials: %v", r.Header)
		}
		if m.location != "" {
			http.Redirect(w, r, m.location, http.StatusFound)
			return
		}
		w.WriteHeader(m.status)
		_, _ = w.Write([]byte(m.body))
	}))
	t.Cleanup(m.Close)
	return m
}

// localFetch reaches the local TLS server, which the SSRF guard refuses; the
// redirect cap of the production client is reproduced.
func (m *metadataServer) localFetch() samlMetadataFetcher {
	hc := m.Client()
	hc.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
		if len(via) > samlMetadataMaxRedirects {
			return safehttp.ErrTooManyRedirects
		}
		return nil
	}
	return samlMetadataFetchVia(hc.Do)
}

func newSAMLImportService(fetch samlMetadataFetcher) (*Service, *fakeSAMLRepo) {
	repo := &fakeSAMLRepo{stored: []byte(`{"sign_assertions":true}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
	svc.samlMetadataFetch = fetch
	return svc, repo
}

func wantRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, ErrSAMLMetadataFetch) {
		t.Fatalf("err = %v, want ErrSAMLMetadataFetch", err)
	}
	if d := errcode.DetailOf(err); !strings.Contains(d, reason) {
		t.Fatalf("detail %q of %v does not mention %q", d, err, reason)
	}
}

func TestImportSAMLSPMetadataFromURL_FillsConfig(t *testing.T) {
	srv := newMetadataServer(t)
	svc, repo := newSAMLImportService(srv.localFetch())

	cfg, err := svc.ImportSAMLSPMetadataFromURL(context.Background(), 1, srv.URL+"/saml-metadata.xml")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if cfg["sp_entity_id"] != "urn:example:sp" || cfg["acs_url"] != "https://sp.example.com/saml" {
		t.Fatalf("config = %v", cfg)
	}
	var stored map[string]any
	_ = json.Unmarshal(repo.stored, &stored)
	if stored["acs_url"] != "https://sp.example.com/saml" || stored["sign_assertions"] != true {
		t.Fatalf("stored = %s, want the parsed fields merged into the existing config", repo.stored)
	}
}

func TestSAMLMetadataFetch_Refusals(t *testing.T) {
	srv := newMetadataServer(t)
	for _, tc := range []struct {
		name   string
		url    string
		setup  func()
		reason string
	}{
		{"plain http", "http://sp.example.com/m.xml", nil, "absolute https URL"},
		{"relative", "/m.xml", nil, "absolute https URL"},
		{"credentials", "https://user:pw@sp.example.com/m.xml", nil, "credentials"},
		{"too long", "https://sp.example.com/" + strings.Repeat("a", samlMetadataMaxURLLen), nil, "characters"},
		{"empty url", "", nil, "characters"},
		{"not found", "", func() { srv.status = http.StatusNotFound }, "HTTP 404"},
		{"server error", "", func() { srv.status = http.StatusBadGateway }, "HTTP 502"},
		{"too large", "", func() { srv.body = strings.Repeat(" ", SAMLMetadataMaxBytes+1) }, "larger than 256 KB"},
		{"empty body", "", func() { srv.body = "" }, "empty document"},
		{"redirect loop", "", func() { srv.location = "/again" }, "too many redirects"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.status, srv.body, srv.location, srv.hits = http.StatusOK, testSPMetadata, "", 0
			target := tc.url
			if tc.setup != nil {
				tc.setup()
				target = srv.URL + "/m.xml"
			}
			svc, repo := newSAMLImportService(srv.localFetch())
			_, err := svc.ImportSAMLSPMetadataFromURL(context.Background(), 1, target)
			wantRefusal(t, err, tc.reason)
			if string(repo.stored) != `{"sign_assertions":true}` {
				t.Fatalf("a refused import wrote the config: %s", repo.stored)
			}
			if tc.setup == nil && srv.hits != 0 {
				t.Fatalf("an invalid URL was fetched")
			}
		})
	}
}

// A document of exactly the cap is accepted: the limit is inclusive.
func TestSAMLMetadataFetch_AtCap(t *testing.T) {
	srv := newMetadataServer(t)
	srv.body = testSPMetadata + strings.Repeat(" ", SAMLMetadataMaxBytes-len(testSPMetadata))
	body, err := srv.localFetch()(context.Background(), srv.URL+"/m.xml")
	if err != nil || len(body) != SAMLMetadataMaxBytes {
		t.Fatalf("len=%d err=%v", len(body), err)
	}
}

// The production fetcher must refuse internal addresses — the URL is chosen
// by an administrator, and the request leaves from inside the network.
func TestSAMLMetadataFetch_GuardRefusesLoopback(t *testing.T) {
	srv := newMetadataServer(t)
	svc, _ := newSAMLImportService(nil) // nil → the SSRF-guarded default
	_, err := svc.ImportSAMLSPMetadataFromURL(context.Background(), 1, srv.URL+"/m.xml")
	wantRefusal(t, err, "the host is not allowed")
	if srv.hits != 0 {
		t.Fatal("the guarded client reached a loopback server")
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("the admin-facing reason leaks the address: %q", err.Error())
	}
}

func TestSAMLMetadataFetch_ErrorCode(t *testing.T) {
	c, ok := errcode.Lookup(rejectSAMLMetadataURL("x"))
	if !ok || c.Num != errcode.NumSAMLMetadataFetchFailed || c.HTTP != http.StatusBadRequest {
		t.Fatalf("code = %+v ok=%v", c, ok)
	}
}

// The handler takes JSON {"url"} through the fetcher and anything else as the
// document itself.
func TestImportSAMLMetadataHandler_URLAndXML(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := newMetadataServer(t)
	svc, _ := newSAMLImportService(srv.localFetch())
	r := gin.New()
	r.POST("/apps/:id/saml/import-metadata", NewHandler(svc, 1).ImportSAMLMetadata)

	post := func(ctype, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/apps/1/saml/import-metadata", strings.NewReader(body))
		req.Header.Set("Content-Type", ctype)
		r.ServeHTTP(w, req)
		return w
	}

	if w := post("application/json", `{"url":"`+srv.URL+`/m.xml"}`); w.Code != http.StatusOK || srv.hits != 1 {
		t.Fatalf("url import: %d hits=%d %s", w.Code, srv.hits, w.Body)
	}
	if w := post("application/xml", testSPMetadata); w.Code != http.StatusOK || srv.hits != 1 {
		t.Fatalf("xml import: %d hits=%d %s", w.Code, srv.hits, w.Body)
	}
	if w := post("application/json", `{"url":""}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty url: %d", w.Code)
	}
	w := post("application/json", `{"url":"http://sp.example.com/m.xml"}`)
	var resp struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != http.StatusBadRequest || resp.Code != errcode.NumSAMLMetadataFetchFailed {
		t.Fatalf("http url: %d %s", w.Code, w.Body)
	}
}
