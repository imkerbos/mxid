package app

import (
	"sort"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/bootstrap"
)

// auditBodyLimitRoutes logs an error for every body-limit exception that no
// longer names a registered route. A renamed avatar or upload route silently
// falls back to the default cap and starts refusing legitimate bodies with
// 413; this makes that visible at boot instead.
func auditBodyLimitRoutes(a *bootstrap.App) {
	for _, key := range missingBodyLimitRoutes(a.Router.Routes(), bootstrap.BodyLimits.Routes) {
		a.Logger.Error("body limit: exception names no registered route — "+
			"it falls back to the default cap; update bootstrap.BodyLimits",
			zap.String("route", key))
	}
}

// missingBodyLimitRoutes returns the exception keys that match no route.
func missingBodyLimitRoutes(routes gin.RoutesInfo, limits map[string]int64) []string {
	registered := make(map[string]bool, len(routes))
	for _, ri := range routes {
		registered[ri.Method+" "+ri.Path] = true
	}
	var missing []string
	for key := range limits {
		if !registered[key] {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	return missing
}
