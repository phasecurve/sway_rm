package focus

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/sway"
	"github.com/stretchr/testify/assert"
)

func TestFocusAPIRegistersRoutes(t *testing.T) {
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/left", nil)
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestFocusLeftOutputsTraceMessage(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/left", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.Contains(logOutput.String(), "focus left"))
}

func TestFocusFeatureGetName(t *testing.T) {
	p := NewFocusFeature(nil, nil)

	assert.Equal(t, "focus", p.GetName())
}

func TestFocusLeftHandler_CallsSwayClient(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/left", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, mockSwayClient.focusCalled, "Focus should have been called on sway client")
	assert.Equal(t, "left", mockSwayClient.direction)
}

func TestFocusRightHandler_CallsSwayClient(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/right", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, mockSwayClient.focusCalled, "Focus should have been called on sway client")
	assert.Equal(t, "right", mockSwayClient.direction)
}

func TestFocusUpHandler_CallsSwayClient(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/up", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, mockSwayClient.focusCalled, "Focus should have been called on sway client")
	assert.Equal(t, "up", mockSwayClient.direction)
}

func TestFocusDownHandler_CallsSwayClient(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	mockSwayClient := &mockSwayClient{}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/down", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger, mockSwayClient)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, mockSwayClient.focusCalled, "Focus should have been called on sway client")
	assert.Equal(t, "down", mockSwayClient.direction)
}

type mockSwayClient struct {
	focusCalled bool
	direction   string
}

func (m *mockSwayClient) Focus(ctx context.Context, direction sway.Direction) error {
	m.focusCalled = true
	m.direction = string(direction)
	return nil
}
