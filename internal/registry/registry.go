package registry

import (
	"context"
	"errors"
	"fmt"

	p "github.com/phasecurve/sway_rm/internal/plugins"
)

func NewRegistry() *Registry {
	return &Registry{
		features: make(map[string]p.Feature),
	}
}

func (r *Registry) Register(feature p.Feature) error {
	r.features[feature.GetName()] = feature
	return nil
}

func (r *Registry) GetAll() []p.Feature {
	features := []p.Feature{}
	for _, f := range r.features {
		features = append(features, f)
	}
	return features
}

func (r *Registry) Get(featureName string) (p.Feature, bool) {
	feature, found := r.features[featureName]
	return feature, found
}

func (r *Registry) InitAll(ctx context.Context) error {
	var errs []error
	for _, f := range r.features {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := f.Init(ctx); err != nil {
			errs = append(errs, fmt.Errorf("failed to init %s: %w", f.GetName(), err))
		}
	}
	return errors.Join(errs...)
}

func (r *Registry) ShutdownAll(ctx context.Context) error {
	var errs []error
	for _, f := range r.features {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := f.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("failed to shutdown %s: %w", f.GetName(), err))
		}
	}
	return errors.Join(errs...)
}
