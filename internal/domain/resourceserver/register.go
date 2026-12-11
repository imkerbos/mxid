package resourceserver

import (
	"context"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

// Module exposes the wired registry to other modules.
type Module struct {
	Repo    Repository
	Service *Service
}

// Register wires the registry and mounts its console routes.
func Register(a *bootstrap.App, clientTaken ClientIDChecker) *Module {
	repo := NewRepository(a.DB)
	svc := NewService(repo, a.IDGen, clientTaken)
	NewHandler(svc, a.Config.Tenant.DefaultID).RegisterRoutes(a.ConsoleGroup)
	return &Module{Repo: repo, Service: svc}
}

// ProtocolResolver adapts the registry to the OIDC engine's
// oidcop.ResourceServerResolver.
type ProtocolResolver struct{ Repo Repository }

func (p ProtocolResolver) ResourceServersByIDs(ctx context.Context, ids []int64) ([]resolver.ResourceServer, error) {
	rows, err := p.Repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]resolver.ResourceServer, 0, len(rows))
	for _, r := range rows {
		out = append(out, resolver.ResourceServer{
			ID:         r.ID,
			TenantID:   r.TenantID,
			Identifier: r.Identifier,
			Name:       r.Name,
			Enabled:    r.Status == StatusEnabled,
		})
	}
	return out, nil
}
