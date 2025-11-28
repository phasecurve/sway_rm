package plugin

import (
	"context"

	logger "github.com/phasecurve/sway_rm/internal/logger"
	"github.com/phasecurve/sway_rm/internal/security"
)

type Feature interface {
	GetName() string
	Init(ctx context.Context) error
	Shutdown(ctx context.Context) error
}

type Context struct {
	Logger   logger.Logger
	KeyStore security.KeyStorer
	Registry FeatureRegistry
}

func NewContext(logger logger.Logger, keyStore security.KeyStorer, registry FeatureRegistry) *Context {
	return &Context{
		Logger:   logger,
		KeyStore: keyStore,
		Registry: registry,
	}
}

func (c *Context) GetFeature(featureName string) (Feature, bool) {
	return c.Registry.Get(featureName)
}
