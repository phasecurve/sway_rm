package plugin

import (
	"testing"

	"github.com/stretchr/testify/assert"

	mocks "github.com/phasecurve/sway_rm/internal/mocks"
)

func TestNewContext(t *testing.T) {
	logger := &mocks.MockLogger{}
	keyStore := &mocks.MockKeyStore{}
	registry := NewRegistry()

	ctx := NewContext(logger, keyStore, registry)

	assert.NotNil(t, ctx)
}

func TestContext_ProvidesAccessToLogger(t *testing.T) {
	logger := &mocks.MockLogger{}
	keyStore := &mocks.MockKeyStore{}
	registry := NewRegistry()

	ctx := NewContext(logger, keyStore, registry)

	assert.Equal(t, logger, ctx.Logger)
}
