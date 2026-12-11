package app

import (
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestMissingBodyLimitRoutes(t *testing.T) {
	routes := gin.RoutesInfo{
		{Method: "PUT", Path: "/api/v1/console/users/:id"},
		{Method: "POST", Path: "/api/v1/console/upload/app-icon"},
	}
	limits := map[string]int64{
		"PUT /api/v1/console/users/:id":        1,
		"POST /api/v1/console/upload/app-icon": 1,
		"POST /api/v1/console/users/:id":       1, // right path, wrong method
		"PUT /api/v1/console/users/:uid":       1, // renamed parameter
	}
	got := missingBodyLimitRoutes(routes, limits)
	want := []string{"POST /api/v1/console/users/:id", "PUT /api/v1/console/users/:uid"}
	if !slices.Equal(got, want) {
		t.Fatalf("missing = %v, want %v", got, want)
	}
}
