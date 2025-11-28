package context

import (
	l "github.com/phasecurve/sway_rm/internal/logger"
	p "github.com/phasecurve/sway_rm/internal/plugins"
	r "github.com/phasecurve/sway_rm/internal/registry"
	s "github.com/phasecurve/sway_rm/internal/security"
)

func NewContext(logger l.Logger, keyStore s.KeyStorer, registry r.FeatureRegistry) *Context {
	return &Context{
		Logger:   logger,
		KeyStore: keyStore,
		Registry: registry,
	}
}

func (c *Context) GetFeature(featureName string) (p.Feature, bool) {
	return c.Registry.Get(featureName)
}
