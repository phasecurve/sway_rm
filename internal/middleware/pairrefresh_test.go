package middleware

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/mocks"
	"github.com/phasecurve/sway_rm/internal/security"
	"github.com/stretchr/testify/assert"
)

func TestPairRefresh_NoCookie_PassesThrough(t *testing.T) {
	keyStore := &mocks.MockKeyStore{}
	logger := &mocks.MockLogger{}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, router := gin.CreateTestContext(w)

	nextCalled := false
	router.Use(PairRefresh(keyStore, logger))
	router.GET("/test", func(c *gin.Context) {
		nextCalled = true
		c.String(http.StatusOK, "ok")
	})

	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	router.ServeHTTP(w, c.Request)

	assert.True(t, nextCalled, "Next handler should be called when no cookie present")
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestPairRefresh_UnknownAPIKey_PassesThrough(t *testing.T) {
	keyStore := &mocks.MockKeyStoreWithError{Err: assert.AnError}
	logger := &mocks.MockLogger{}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, router := gin.CreateTestContext(w)

	nextCalled := false
	router.Use(PairRefresh(keyStore, logger))
	router.GET("/test", func(c *gin.Context) {
		nextCalled = true
		c.String(http.StatusOK, "ok")
	})

	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.AddCookie(&http.Cookie{Name: "api-key", Value: "unknown-key"})
	router.ServeHTTP(w, c.Request)

	assert.True(t, nextCalled, "Next handler should be called for unknown API key")
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestPairRefresh_ExpiredKey_PassesThrough(t *testing.T) {
	expiredKey := &security.APIKey{
		Key: "expired-key",
		TTL: time.Now().Add(-1 * time.Hour),
	}
	keyStore := &mocks.MockKeyStoreWithKey{Key: expiredKey}
	logger := &mocks.MockLogger{}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, router := gin.CreateTestContext(w)

	nextCalled := false
	router.Use(PairRefresh(keyStore, logger))
	router.GET("/test", func(c *gin.Context) {
		nextCalled = true
		c.String(http.StatusOK, "ok")
	})

	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.AddCookie(&http.Cookie{Name: "api-key", Value: "expired-key"})
	router.ServeHTTP(w, c.Request)

	assert.True(t, nextCalled, "Next handler should be called for expired key")
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestPairRefresh_ValidKey_RefreshesTTL(t *testing.T) {
	validKey := &security.APIKey{
		Key: "valid-key",
		TTL: time.Now().Add(1 * time.Hour),
	}
	keyStore := &mocks.MockKeyStoreWithKey{Key: validKey}
	logger := &mocks.MockLogger{}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, router := gin.CreateTestContext(w)

	router.Use(PairRefresh(keyStore, logger))
	router.GET("/test", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.AddCookie(&http.Cookie{Name: "api-key", Value: "valid-key"})
	router.ServeHTTP(w, c.Request)

	assert.True(t, keyStore.StoreWasCalled, "StoreAPIKey should be called to refresh TTL")
	assert.Equal(t, "valid-key", keyStore.LastStoredKey)
	assert.WithinDuration(t, validKey.TTL.Add(30*time.Minute), keyStore.LastStoredExpiry, 1*time.Second)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestPairRefresh_StoreError_LogsWarningAndContinues(t *testing.T) {
	validKey := &security.APIKey{
		Key: "valid-key",
		TTL: time.Now().Add(1 * time.Hour),
	}
	keyStore := &mocks.MockKeyStoreWithStoreError{
		Key:      validKey,
		StoreErr: assert.AnError,
	}

	var buf bytes.Buffer
	logger := &mocks.MockLoggerWithBuffer{Buffer: &buf}

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, router := gin.CreateTestContext(w)

	router.Use(PairRefresh(keyStore, logger))
	router.GET("/test", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.AddCookie(&http.Cookie{Name: "api-key", Value: "valid-key"})
	router.ServeHTTP(w, c.Request)

	assert.Contains(t, buf.String(), "failed to refresh API key TTL")
	assert.Equal(t, http.StatusOK, w.Code, "Should continue despite store error")
}
