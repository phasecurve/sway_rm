package registry_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	c "github.com/phasecurve/sway_rm/internal/context"
	m "github.com/phasecurve/sway_rm/internal/mocks"
	r "github.com/phasecurve/sway_rm/internal/registry"
)

func TestNewRegistry(t *testing.T) {
	registry := r.NewRegistry()

	assert.NotNil(t, registry, "should initialise the registry as something, not nil")
}

func TestRegister_AddsFeature(t *testing.T) {
	registry := r.NewRegistry()
	mockFeature := new(m.MockFeature).WithName("test")
	feature := mockFeature

	err := registry.Register(feature)

	assert.NoError(t, err)
}

func TestRegister_FeatureCanBeRetrieved(t *testing.T) {
	registry := r.NewRegistry()
	mockFeature := new(m.MockFeature).WithName("test-feature")

	registry.Register(mockFeature)
	retrieved, found := registry.Get("test-feature")

	assert.True(t, found)
	assert.Equal(t, mockFeature, retrieved)
}

func TestGet_ReturnsFalseForNonExistentFeature(t *testing.T) {
	registry := r.NewRegistry()

	retrieved, found := registry.Get("non-existent")

	assert.False(t, found)
	assert.Nil(t, retrieved)
}

func TestFeature_CanBeInitialized(t *testing.T) {
	feature := new(m.MockFeature).WithName("test")

	err := feature.Init(context.Background())

	assert.NoError(t, err)
}

func TestInitAll_CallsInitOnAllFeatures(t *testing.T) {
	registry := r.NewRegistry()
	feature1 := new(m.MockFeature).WithName("feature1")
	feature2 := new(m.MockFeature).WithName("feature2")

	registry.Register(feature1)
	registry.Register(feature2)
	err := registry.InitAll(context.Background())

	assert.NoError(t, err)
}

func TestFeature_CanBeShutdown(t *testing.T) {
	feature := new(m.MockFeature).WithName("test")

	err := feature.Shutdown(context.Background())

	assert.NoError(t, err)
}

func TestShutdownAll_CallsShutdownOnAllFeatures(t *testing.T) {
	registry := r.NewRegistry()
	feature1 := new(m.MockFeature).WithName("feature1")
	feature2 := new(m.MockFeature).WithName("feature2")

	registry.Register(feature1)
	registry.Register(feature2)
	err := registry.ShutdownAll(context.Background())

	assert.NoError(t, err)
}

func TestContext_GetFeature_ReturnsFeatureFromRegistry(t *testing.T) {
	logger := &m.MockLogger{}
	keyStore := &m.MockKeyStore{}
	registry := r.NewRegistry()
	feature := new(m.MockFeature).WithName("test-feature")
	registry.Register(feature)

	ctx := c.NewContext(logger, keyStore, registry)
	retrieved, found := ctx.GetFeature("test-feature")

	assert.True(t, found)
	assert.Equal(t, feature, retrieved)
}

func TestGetAll_ReturnsAllRegisteredFeatures(t *testing.T) {
	registry := r.NewRegistry()
	feature1 := new(m.MockFeature).WithName("feature-1")
	feature2 := new(m.MockFeature).WithName("feature-2")
	registry.Register(feature1)
	registry.Register(feature2)

	allFeatures := registry.GetAll()

	assert.Len(t, allFeatures, 2)
	assert.Contains(t, allFeatures, feature1)
	assert.Contains(t, allFeatures, feature2)
}

func TestGetAll_ReturnsEmptySliceWhenNoFeatures(t *testing.T) {
	registry := r.NewRegistry()

	allFeatures := registry.GetAll()

	assert.Empty(t, allFeatures)
	assert.NotNil(t, allFeatures)
}
