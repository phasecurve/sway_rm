package plugin

import (
	"context"
	"testing"

	mk "github.com/phasecurve/sway_rm/internal/mocks"
	"github.com/stretchr/testify/assert"
)

func TestNewRegistry(t *testing.T) {
	registry := NewRegistry()

	assert.NotNil(t, registry, "should initialise the registry as something, not nil")
}

func TestRegister_AddsFeature(t *testing.T) {
	registry := NewRegistry()
	mockFeature := new(mk.MockFeature).WithName("test")
	feature := mockFeature

	err := registry.Register(feature)

	assert.NoError(t, err)
}

func TestRegister_FeatureCanBeRetrieved(t *testing.T) {
	registry := NewRegistry()
	mockFeature := new(mk.MockFeature).WithName("test-feature")

	registry.Register(mockFeature)
	retrieved, found := registry.Get("test-feature")

	assert.True(t, found)
	assert.Equal(t, mockFeature, retrieved)
}

func TestGet_ReturnsFalseForNonExistentFeature(t *testing.T) {
	registry := NewRegistry()

	retrieved, found := registry.Get("non-existent")

	assert.False(t, found)
	assert.Nil(t, retrieved)
}

func TestFeature_CanBeInitialized(t *testing.T) {
	feature := new(mk.MockFeature).WithName("test")

	err := feature.Init(context.Background())

	assert.NoError(t, err)
}

func TestInitAll_CallsInitOnAllFeatures(t *testing.T) {
	registry := NewRegistry()
	feature1 := new(mk.MockFeature).WithName("feature1")
	feature2 := new(mk.MockFeature).WithName("feature2")

	registry.Register(feature1)
	registry.Register(feature2)
	err := registry.InitAll(context.Background())

	assert.NoError(t, err)
}

func TestFeature_CanBeShutdown(t *testing.T) {
	feature := new(mk.MockFeature).WithName("test")

	err := feature.Shutdown(context.Background())

	assert.NoError(t, err)
}

func TestShutdownAll_CallsShutdownOnAllFeatures(t *testing.T) {
	registry := NewRegistry()
	feature1 := new(mk.MockFeature).WithName("feature1")
	feature2 := new(mk.MockFeature).WithName("feature2")

	registry.Register(feature1)
	registry.Register(feature2)
	err := registry.ShutdownAll(context.Background())

	assert.NoError(t, err)
}

func TestContext_GetFeature_ReturnsFeatureFromRegistry(t *testing.T) {
	logger := &mk.MockLogger{}
	keyStore := &mk.MockKeyStore{}
	registry := NewRegistry()
	feature := new(mk.MockFeature).WithName("test-feature")
	registry.Register(feature)

	ctx := NewContext(logger, keyStore, registry)
	retrieved, found := ctx.GetFeature("test-feature")

	assert.True(t, found)
	assert.Equal(t, feature, retrieved)
}
