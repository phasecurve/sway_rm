package context

import (
	"github.com/phasecurve/sway_rm/internal/logger"
	"github.com/phasecurve/sway_rm/internal/registry"
	"github.com/phasecurve/sway_rm/internal/security"
)

type Context struct {
	Logger   logger.Logger
	KeyStore security.KeyStorer
	Registry registry.FeatureRegistry
}
