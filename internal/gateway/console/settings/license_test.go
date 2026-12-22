package settings

// Saving a license. A token that does not verify used to be stored anyway: one
// bad paste replaced a working license, dropped the install to CE, and the good
// token could not be recovered (the API never returns it).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/domain/platformconfig"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/errcode"
)

func newLicenseTestHandler(t *testing.T) (*Handler, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&platformconfig.PlatformConfig{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	platform := platformconfig.NewService(platformconfig.NewRepository(db))
	return NewHandler(nil, platform, nil, 1, nil), db
}

func storedLicense(t *testing.T, db *gorm.DB) setting.License {
	t.Helper()
	var row platformconfig.PlatformConfig
	if err := db.Where("key = ?", platformconfig.KeyLicense).First(&row).Error; err != nil {
		t.Fatalf("read stored license: %v", err)
	}
	var lic setting.License
	if err := json.Unmarshal(row.Value, &lic); err != nil {
		t.Fatalf("decode stored license: %v", err)
	}
	return lic
}

func TestPutLicenseRefusesATokenThatDoesNotVerify(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, db := newLicenseTestHandler(t)

	// The license in force. Its token cannot be minted here (the private key is
	// not in this repo), so the row is seeded directly and the active Manager
	// is a sentinel whose identity the test checks afterwards.
	const goodToken = "the-working-token"
	raw, _ := json.Marshal(setting.License{Key: goodToken, RegisteredTo: "ACME", ExpiresAt: "2099-01-01"})
	if err := db.Create(&platformconfig.PlatformConfig{
		Key: platformconfig.KeyLicense, Value: raw, UpdatedAt: time.Now(),
	}).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	active := license.CE()
	license.SetCurrent(active)

	for _, bad := range []string{"garbage", "bm90LWEtbGljZW5zZQ.c2ln", "a.b.c"} {
		t.Run(bad, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"key": bad})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPut, "/settings/license", bytes.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")

			h.putLicense(c)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
			}
			var resp struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if resp.Code != errcode.NumLicenseInvalid {
				t.Fatalf("code = %d, want %d", resp.Code, errcode.NumLicenseInvalid)
			}
			got := storedLicense(t, db)
			if got.Key != goodToken || got.RegisteredTo != "ACME" || got.ExpiresAt != "2099-01-01" {
				t.Fatalf("the stored license was overwritten: %+v", got)
			}
			if license.Current() != active {
				t.Fatal("the active license was swapped by a refused token")
			}
		})
	}
}

// Each way a token can fail gets its own code, so the console can say which.
func TestLicenseRejectionCodes(t *testing.T) {
	cases := map[string]int{
		"expired":  errcode.NumLicenseExpired,
		"mismatch": errcode.NumLicenseMismatch,
		"invalid":  errcode.NumLicenseInvalid,
		"ce":       errcode.NumLicenseInvalid, // not reachable for a submitted token; must not fall through to success
	}
	for state, want := range cases {
		if num, msg := licenseRejection(state); num != want || msg == "" {
			t.Errorf("state %q: code=%d msg=%q, want code %d", state, num, msg, want)
		}
	}
}

// unreadableStore fails every read and records whether anything was written.
type unreadableStore struct{ writes int }

func (s *unreadableStore) Get(context.Context, string) (*platformconfig.PlatformConfig, error) {
	return nil, errors.New("connection reset")
}

func (s *unreadableStore) Upsert(context.Context, string, []byte) error {
	s.writes++
	return nil
}

// A blank save means "unchanged". If the stored license cannot be read, the
// handler must stop rather than treat it as absent: it used to carry on with an
// empty key, store that, and switch the running install to CE.
func TestPutLicenseBlankSaveStopsWhenTheStoredLicenseIsUnreadable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := &unreadableStore{}
	h := NewHandler(nil, platformconfig.NewService(store), nil, 1, nil)
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	active := license.CE()
	license.SetCurrent(active)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/settings/license", bytes.NewReader([]byte(`{"key":""}`)))
	c.Request.Header.Set("Content-Type", "application/json")

	h.putLicense(c)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
	}
	if store.writes != 0 {
		t.Fatalf("an empty license was written over the stored one (%d writes)", store.writes)
	}
	if license.Current() != active {
		t.Fatal("the active license was swapped after a failed read")
	}
}

// memStore is an in-memory platform-config store. The real Upsert stamps the
// row with a PostgreSQL function, so it cannot run on the sqlite test database.
type memStore struct{ rows map[string][]byte }

func (s *memStore) Get(_ context.Context, key string) (*platformconfig.PlatformConfig, error) {
	v, ok := s.rows[key]
	if !ok {
		return nil, platformconfig.ErrNotFound
	}
	return &platformconfig.PlatformConfig{Key: key, Value: v}, nil
}

func (s *memStore) Upsert(_ context.Context, key string, value []byte) error {
	s.rows[key] = value
	return nil
}

// Removing a license clears the stored token and puts the install on CE.
func TestDeleteLicenseClearsTheStoredTokenAndFallsBackToCE(t *testing.T) {
	gin.SetMode(gin.TestMode)
	raw, _ := json.Marshal(setting.License{Key: "the-working-token", RegisteredTo: "ACME", ExpiresAt: "2099-01-01"})
	store := &memStore{rows: map[string][]byte{platformconfig.KeyLicense: raw}}
	h := NewHandler(nil, platformconfig.NewService(store), nil, 1, nil)
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	before := license.CE()
	license.SetCurrent(before)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodDelete, "/settings/license", nil)

	h.deleteLicense(c)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var got setting.License
	if err := json.Unmarshal(store.rows[platformconfig.KeyLicense], &got); err != nil {
		t.Fatalf("decode stored license: %v", err)
	}
	if got.Key != "" || got.RegisteredTo != "" || got.ExpiresAt != "" {
		t.Fatalf("the stored license survived removal: %+v", got)
	}
	if cur := license.Current(); cur == before || cur.IsEE() {
		t.Fatal("the active license was not replaced with CE")
	}
}
