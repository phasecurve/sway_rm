package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/registry"
	"github.com/stretchr/testify/assert"
)

func TestNewServer_WithRegistry_SetsRegistry(t *testing.T) {
	reg := registry.NewRegistry()

	server := NewServer(WithRegistry(reg))

	assert.Equal(t, reg, server.registry)
}

func TestSetupRoutes_RegistersFeatureRoutes(t *testing.T) {
	reg := registry.NewRegistry()
	fakeFeature := &fakeFeature{}
	reg.Register(fakeFeature)

	server := NewServer(WithRegistry(reg))
	router := gin.Default()
	server.SetupRoutes(router)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/test", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, fakeFeature.routesRegistered)
}

func TestServer_RegisterFeature_AddsFeatureToRegistry(t *testing.T) {
	server := NewServer()
	fakeFeature := &fakeFeature{}

	err := server.RegisterFeature(fakeFeature)

	assert.NoError(t, err)

	router := gin.Default()
	server.SetupRoutes(router)

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/test", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, fakeFeature.routesRegistered)
}

type fakeFeature struct {
	routesRegistered bool
}

func (f *fakeFeature) GetName() string {
	return "test"
}

func (f *fakeFeature) Init(ctx context.Context) error {
	return nil
}

func (f *fakeFeature) Shutdown(ctx context.Context) error {
	return nil
}

func (f *fakeFeature) RegisterRoutes(router *gin.Engine) {
	f.routesRegistered = true
	router.POST("/api/test", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
}
