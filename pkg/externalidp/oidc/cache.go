package oidc

import (
	"sync"
	"time"

	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
)

// discoveryTTL is how long a discovered configuration and its key set are
// reused. Short enough that endpoint or key rotation at the OP is picked up
// without a restart; a token signed by a key not yet cached also triggers a
// JWKS refetch inside the key set.
const discoveryTTL = 10 * time.Minute

// discoveryCacheMax bounds the cache (successes and failures together);
// entries are per IdP row and config.
const discoveryCacheMax = 128

// discoveryFailureTTL is how long a failed discovery is remembered.
const discoveryFailureTTL = 15 * time.Second

// discovered is what one discovery round-trip yields.
type discovered struct {
	authURL     string
	tokenURL    string
	userinfoURL string
	keySet      zoidc.KeySet
}

// discoveryCache is keyed by a hash of the IdP row id and its decrypted config,
// so an edited row never reuses what its previous config discovered.
type discoveryCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	failTTL time.Duration
	max     int
	now     func() time.Time
	entries map[string]cacheEntry
}

type cacheEntry struct {
	val     *discovered
	failed  bool
	stored  time.Time
	expires time.Time
}

func newDiscoveryCache(ttl time.Duration, max int) *discoveryCache {
	return &discoveryCache{ttl: ttl, failTTL: discoveryFailureTTL, max: max, now: time.Now, entries: make(map[string]cacheEntry)}
}

var defaultCache = newDiscoveryCache(discoveryTTL, discoveryCacheMax)

// get returns a live entry; failed reports a remembered discovery failure.
func (c *discoveryCache) get(key string) (val *discovered, failed, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, false, false
	}
	if !c.now().Before(e.expires) {
		delete(c.entries, key)
		return nil, false, false
	}
	return e.val, e.failed, true
}

func (c *discoveryCache) put(key string, val *discovered) {
	c.store(key, cacheEntry{val: val}, c.ttl)
}

func (c *discoveryCache) putFailure(key string) {
	c.store(key, cacheEntry{failed: true}, c.failTTL)
}

func (c *discoveryCache) store(key string, e cacheEntry, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.max {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			var oldest string
			var oldestAt time.Time
			for k, e := range c.entries {
				if oldest == "" || e.stored.Before(oldestAt) {
					oldest, oldestAt = k, e.stored
				}
			}
			delete(c.entries, oldest)
		}
	}
	e.stored, e.expires = now, now.Add(ttl)
	c.entries[key] = e
}
