package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	m "github.com/phasecurve/sway_rm/internal/mocks"
)

func TestSetupPlugins_LoadsConfig(t *testing.T) {
	ctx := context.Background()
	logger := &m.MockLogger{}
	keyStore := &m.MockKeyStore{}
	registry := &m.MockRegistry{}
	cfg := &m.MockConfig{}

	err := setupPlugins(ctx, logger, keyStore, registry, cfg)

	assert.NoError(t, err)
	assert.True(t, cfg.LoadCalled, "should load config")
}

func TestSetupPlugins_LoadsConfigAndInitializesPlugins(t *testing.T) {
	// Arrange
	ctx := context.Background()
	logger := &m.MockLogger{}
	keyStore := &m.MockKeyStore{}
	registry := &m.MockRegistry{}
	config := &m.MockConfig{}

	// Act
	err := setupPlugins(ctx, logger, keyStore, registry, config)

	// Assert
	assert.NoError(t, err)
	assert.True(t, config.LoadCalled, "it should call Load on the config")
	assert.True(t, registry.InitAllCalled, "it should call InitAll on the registry")
}

func TestGracefulShutdown_CallsShutdownAll(t *testing.T) {
	ctx := context.Background()
	logger := &m.MockLogger{}
	registry := &m.MockRegistry{}

	err := gracefulShutdown(ctx, registry, logger)

	assert.NoError(t, err)
	assert.True(t, registry.ShutdownAllCalled, "should call ShutdownAll on registry")
}
