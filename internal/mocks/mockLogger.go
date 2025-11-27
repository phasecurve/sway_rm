package internal

import (
	"time"

	"github.com/phasecurve/sway_rm/internal/security"
)

type MockLogger struct{}

func (m *MockLogger) Printf(format string, v ...any) {}

type MockKeyStore struct{}

func (m *MockKeyStore) StoreAPIKey(apiKey string, expiry time.Time) error {
	return nil
}
func (m *MockKeyStore) ValidateAPIKey(apiKey string) bool {
	return true
}
func (m *MockKeyStore) GetAPIKey(apiKey string) (*security.APIKey, error) {
	ak := &security.APIKey{
		Key: "123495",
		TTL: time.Now().Add(1 * time.Hour),
	}
	return ak, nil
}
