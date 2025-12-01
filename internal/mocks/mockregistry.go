package mocks

import (
	"context"

	p "github.com/phasecurve/sway_rm/internal/plugins"
)

type MockRegistry struct {
	ShutdownAllCalled bool
	InitAllCalled     bool
}

func (m *MockRegistry) Register(f p.Feature) error {
	return nil
}

func (m *MockRegistry) GetAll() []p.Feature {
	return []p.Feature{}
}

func (m *MockRegistry) Get(name string) (p.Feature, bool) {
	return nil, false
}

func (m *MockRegistry) InitAll(ctx context.Context) error {
	m.InitAllCalled = true
	return nil
}

func (m *MockRegistry) ShutdownAll(ctx context.Context) error {
	m.ShutdownAllCalled = true
	return nil
}

type MockRegistryWithError struct {
	Err error
}

func (m *MockRegistryWithError) Register(f p.Feature) error {
	return m.Err
}

func (m *MockRegistryWithError) Get(name string) (p.Feature, bool) {
	return nil, false
}

func (m *MockRegistryWithError) InitAll(ctx context.Context) error {
	return m.Err
}

func (m *MockRegistryWithError) ShutdownAll(ctx context.Context) error {
	return m.Err
}
