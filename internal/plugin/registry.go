package plugin

import (
	"context"
	"errors"
	"fmt"
)

type FeatureRegistry interface {
	Register(Feature) error
	Get(string) (Feature, bool)
	InitAll(ctx context.Context) error
	ShutdownAll(ctx context.Context) error
}

type Registry struct {
	features map[string]Feature
}

func NewRegistry() *Registry {
	return &Registry{
		features: make(map[string]Feature),
	}
}

func (r *Registry) Register(feature Feature) error {
	r.features[feature.GetName()] = feature
	return nil
}

func (r *Registry) Get(featureName string) (Feature, bool) {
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
