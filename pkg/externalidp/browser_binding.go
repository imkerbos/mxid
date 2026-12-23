package externalidp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
)

// Both the callback address (state and code) and a parked login's token travel
// in URLs, so either can be handed to someone else: an attacker could
// authenticate at the IdP as themselves, not open what comes back, and send it
// to the owner of the matched account, whose browser would sign in as the
// attacker or whose second factor would bind the attacker's identity.
//
// Two links close that, each a random secret in an HttpOnly cookie whose hash
// the server-side entry stores:
//   - start -> callback: FinishLogin exchanges the code only for the browser
//     that called start (or startBind).
//   - callback -> link / MFA step: the parked entry answers only to the browser
//     that completed that callback, hence the one that started the login.

const (
	// startCookiePrefix is followed by a digest of the state, so sign-ins under
	// way in two tabs do not overwrite each other's secret.
	startCookiePrefix = "mxid_ext_start_"
	pendingLinkCookie = "mxid_ext_link"
	pendingMFACookie  = "mxid_ext_mfa"
)

// pendingCookiePaths are the narrowest paths covering every route that reads
// the entry (see RegisterRoutes), as the browser sees them.
var pendingCookiePaths = map[string]string{
	pendingLinkCookie: "/api/v1/" + portalCallbackNamespace + "/auth/external/link",
	pendingMFACookie:  "/api/v1/" + portalCallbackNamespace + "/auth/external/mfa",
}

// newBrowserSecret returns the cookie value and the hash to store. crypto/rand
// never fails: the runtime aborts instead (Go 1.24+).
func newBrowserSecret() (secret, hash string) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	secret = base64.RawURLEncoding.EncodeToString(b[:])
	return secret, browserHash(secret)
}

func browserHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func startCookieName(state string) string {
	return startCookiePrefix + browserHash(state)[:16]
}

// startCookie builds the start -> callback cookie. Its path is that of the very
// redirect_uri the IdP sends the browser to. Lax, not Strict: the callback is a
// top-level navigation arriving from the IdP's site.
func startCookie(state, value, redirectURI, domain string, secure bool, maxAge int) *http.Cookie {
	path := "/api/v1/"
	if u, err := url.Parse(redirectURI); err == nil && u.Path != "" {
		path = u.EscapedPath()
	}
	return &http.Cookie{
		Name: startCookieName(state), Value: value, MaxAge: maxAge,
		Path: path, Domain: domain,
		Secure: secure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

// takeStartSecret reads this browser's secret for the state in the callback URL
// and expires the cookie: a callback is the end of its login whatever comes of
// it. "" (no cookie) matches no entry.
func takeStartSecret(c *gin.Context, redirectURI, domain string, secure bool) string {
	state := c.Query("state")
	if state == "" {
		return ""
	}
	secret, err := c.Cookie(startCookieName(state))
	if err != nil {
		return ""
	}
	http.SetCookie(c.Writer, startCookie(state, "", redirectURI, domain, secure, -1))
	return secret
}

func (h *PortalHandler) setPendingCookie(c *gin.Context, name, value string, ttl time.Duration) {
	h.writePendingCookie(c, name, value, int(ttl.Seconds()))
}

func (h *PortalHandler) clearPendingCookie(c *gin.Context, name string) {
	h.writePendingCookie(c, name, "", -1)
}

// writePendingCookie bypasses gin's SetCookie: its SameSite is a setting on the
// request context that would carry over to the session cookies set later in the
// same request.
func (h *PortalHandler) writePendingCookie(c *gin.Context, name, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: name, Value: value, MaxAge: maxAge,
		Path: pendingCookiePaths[name], Domain: h.cookieDomain,
		Secure: h.cookieSecure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// sameBrowser reports whether the request carries the secret behind
// storedHash. An entry with no hash matches nothing.
func sameBrowser(c *gin.Context, cookie, storedHash string) bool {
	v, err := c.Cookie(cookie)
	if err != nil {
		return false
	}
	return secretMatches(v, storedHash)
}

// secretMatches fails closed: no secret matches nothing, and an entry without
// a hash (written by an older version) is matched by nothing, as no digest is
// empty.
func secretMatches(secret, storedHash string) bool {
	return secret != "" && subtle.ConstantTimeCompare([]byte(browserHash(secret)), []byte(storedHash)) == 1
}

// peekMFA is PeekPendingMFA for this browser's own entry. Another browser's is
// ErrStateMismatch, the same as an unknown token, and stays parked for the
// browser it belongs to.
func (h *PortalHandler) peekMFA(c *gin.Context, token string) (*PendingMFA, error) {
	p, err := h.svc.PeekPendingMFA(c.Request.Context(), token)
	if err != nil {
		return nil, err
	}
	if !sameBrowser(c, pendingMFACookie, p.BrowserHash) {
		return nil, ErrStateMismatch
	}
	return p, nil
}

// peekLink is peekMFA for a parked identity link.
func (h *PortalHandler) peekLink(c *gin.Context, token string) (*PendingLink, error) {
	p, err := h.svc.PeekPendingLink(c.Request.Context(), token)
	if err != nil {
		return nil, err
	}
	if !sameBrowser(c, pendingLinkCookie, p.BrowserHash) {
		return nil, ErrStateMismatch
	}
	return p, nil
}
