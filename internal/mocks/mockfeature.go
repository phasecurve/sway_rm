package mocks

import (
	"context"

	"github.com/gin-gonic/gin"
)

type MockFeature struct {
	name string
}

func (m *MockFeature) WithName(name string) *MockFeature {
	m.name = name

	return m
}

func (m *MockFeature) GetName() string {
	return m.name
}

func (m *MockFeature) Init(ctx context.Context) error {

	return nil
}

func (m *MockFeature) Shutdown(ctx context.Context) error {
	return nil
}

func (m *MockFeature) RegisterRoutes(router *gin.Engine) {
}
