package main

import (
	"context"

	c "github.com/phasecurve/sway_rm/internal/config"
	l "github.com/phasecurve/sway_rm/internal/logger"
	r "github.com/phasecurve/sway_rm/internal/registry"
	s "github.com/phasecurve/sway_rm/internal/security"
)

func setupPlugins(ctx context.Context, logger l.Logger, keyStore s.KeyStorer, registry r.FeatureRegistry, config c.Configuration) error {
	config.Load()
	registry.InitAll(ctx)
	return nil
}

func gracefulShutdown(ctx context.Context, registry r.FeatureRegistry, logger l.Logger) error {
	registry.ShutdownAll(ctx)
	return nil
}
