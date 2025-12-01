package focus

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestFocusAPIRegistersRoutes(t *testing.T) {
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/left", nil)

	router := gin.Default()
	p := NewFocusFeature(nil)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

func TestFocusLeftOutputsTraceMessage(t *testing.T) {
	var logOutput bytes.Buffer
	testLogger := log.New(&logOutput, "", 0)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/api/focus/left", nil)

	router := gin.Default()
	p := NewFocusFeature(testLogger)
	p.RegisterRoutes(router)

	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.Contains(logOutput.String(), "focus left"))
}

func TestFocusFeatureGetName(t *testing.T) {
	p := NewFocusFeature(nil)

	assert.Equal(t, "focus", p.GetName())
}
