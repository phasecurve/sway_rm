package registry

import (
	"context"

	p "github.com/phasecurve/sway_rm/internal/plugins"
)

type FeatureRegistry interface {
	Register(p.Feature) error
	GetAll() []p.Feature
	Get(string) (p.Feature, bool)
	InitAll(ctx context.Context) error
	ShutdownAll(ctx context.Context) error
}

type Registry struct {
	features map[string]p.Feature
}
