package plugin

import (
	"errors"
	"fmt"
	"strings"
)

type FeatureRegistry interface {
	Register(Feature) error
	Get(string) (Feature, bool)
	InitAll() error
	ShutdownAll() error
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

func (r *Registry) InitAll() error {
	errs := strings.Builder{}
	for _, f := range r.features {
		if err := f.Init(); err != nil {
			errs.WriteString(fmt.Sprintf("failed to init %s: %v\n", f.GetName(), err))
		}
	}
	if errs.Len() > 0 {
		return errors.New(errs.String())
	}
	return nil
}

func (r *Registry) ShutdownAll() error {
	errs := strings.Builder{}
	for _, f := range r.features {
		if err := f.Shutdown(); err != nil {
			errs.WriteString(fmt.Sprintf("failed to shutdown %s: %v\n", f.GetName(), err))
		}
	}
	if errs.Len() > 0 {
		return errors.New(errs.String())
	}
	return nil
}
