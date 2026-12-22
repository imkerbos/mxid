package externalidp

import (
	"fmt"
	"sort"
	"sync"
)

// Registry maps Provider Type → Factory. Concrete provider files register
// themselves into the package-default registry via init().
//
// Each type also carries whether it needs the external_idp license feature.
// The flag lives here, next to the factory, so the license rule never has to
// keep its own list of type names in step with what a binary registers.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]registration
}

type registration struct {
	factory  Factory
	licensed bool
}

// TypeInfo describes one registered provider type for the admin UI.
type TypeInfo struct {
	Type            string `json:"type"`
	RequiresLicense bool   `json:"requires_license"`
}

// NewRegistry returns an empty registry. Tests use this to keep the global
// registry pristine.
func NewRegistry() *Registry {
	return &Registry{factories: make(map[string]registration)}
}

// Register adds a factory for a type that needs no license. Panics on
// duplicate type so wiring bugs surface at process start.
func (r *Registry) Register(t string, f Factory) {
	r.add(t, f, false)
}

// RegisterLicensed adds a factory for a type whose IdPs may only be created or
// enabled while the external_idp license feature is active.
func (r *Registry) RegisterLicensed(t string, f Factory) {
	r.add(t, f, true)
}

func (r *Registry) add(t string, f Factory, licensed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.factories[t]; ok {
		panic(fmt.Sprintf("externalidp: factory for %q already registered", t))
	}
	r.factories[t] = registration{factory: f, licensed: licensed}
}

// Build instantiates a Provider for the given IdP row.
func (r *Registry) Build(idp *ExternalIDP) (Provider, error) {
	r.mu.RLock()
	reg, ok := r.factories[idp.Type]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownProvider, idp.Type)
	}
	return reg.factory(idp)
}

// Has reports whether this binary can serve the type.
func (r *Registry) Has(t string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.factories[t]
	return ok
}

// RequiresLicense reports whether the type was registered as licensed. An
// unregistered type reports false; callers reject it through Build.
func (r *Registry) RequiresLicense(t string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.factories[t].licensed
}

// Types returns the registered provider type identifiers. Useful for admin
// UI dropdowns.
func (r *Registry) Types() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.factories))
	for k := range r.factories {
		out = append(out, k)
	}
	return out
}

// TypeInfos returns every registered type with its license flag, sorted by
// type so the response is stable.
func (r *Registry) TypeInfos() []TypeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TypeInfo, 0, len(r.factories))
	for k, reg := range r.factories {
		out = append(out, TypeInfo{Type: k, RequiresLicense: reg.licensed})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

// DefaultRegistry is the global registry used by the gateway. Provider
// files attach themselves to it via init().
var DefaultRegistry = NewRegistry()
