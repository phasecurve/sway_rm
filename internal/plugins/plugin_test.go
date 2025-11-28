package plugins_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	c "github.com/phasecurve/sway_rm/internal/context"
	m "github.com/phasecurve/sway_rm/internal/mocks"
)

func TestNewContext(t *testing.T) {
	logger := &m.MockLogger{}
	keyStore := &m.MockKeyStore{}
	registry := &m.MockRegistry{}

	ctx := c.NewContext(logger, keyStore, registry)

	assert.NotNil(t, ctx)
}

func TestContext_ProvidesAccessToLogger(t *testing.T) {
	logger := &m.MockLogger{}
	keyStore := &m.MockKeyStore{}
	registry := &m.MockRegistry{}

	ctx := c.NewContext(logger, keyStore, registry)

	assert.Equal(t, logger, ctx.Logger)
}
