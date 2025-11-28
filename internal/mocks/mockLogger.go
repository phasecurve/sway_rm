package mocks

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/phasecurve/sway_rm/internal/security"
)

type MockLogger struct{}

func (m *MockLogger) Printf(format string, v ...any) {}

type MockLoggerWithBuffer struct {
	Buffer *bytes.Buffer
}

func (m *MockLoggerWithBuffer) Printf(format string, v ...any) {
	fmt.Fprintf(m.Buffer, format, v...)
}

type MockKeyStore struct{}

func (m *MockKeyStore) StoreAPIKey(ctx context.Context, apiKey string, expiry time.Time) error {
	return nil
}
func (m *MockKeyStore) ValidateAPIKey(ctx context.Context, apiKey string) bool {
	return true
}
func (m *MockKeyStore) GetAPIKey(ctx context.Context, apiKey string) (*security.APIKey, error) {
	ak := &security.APIKey{
		Key: "123495",
		TTL: time.Now().Add(1 * time.Hour),
	}
	return ak, nil
}

type MockKeyStoreWithError struct {
	Err error
}

func (m *MockKeyStoreWithError) StoreAPIKey(ctx context.Context, apiKey string, expiry time.Time) error {
	return m.Err
}

func (m *MockKeyStoreWithError) ValidateAPIKey(ctx context.Context, apiKey string) bool {
	return false
}

func (m *MockKeyStoreWithError) GetAPIKey(ctx context.Context, apiKey string) (*security.APIKey, error) {
	return nil, m.Err
}

type MockKeyStoreWithKey struct {
	Key              *security.APIKey
	StoreWasCalled   bool
	LastStoredKey    string
	LastStoredExpiry time.Time
}

func (m *MockKeyStoreWithKey) StoreAPIKey(ctx context.Context, apiKey string, expiry time.Time) error {
	m.StoreWasCalled = true
	m.LastStoredKey = apiKey
	m.LastStoredExpiry = expiry
	return nil
}

func (m *MockKeyStoreWithKey) ValidateAPIKey(ctx context.Context, apiKey string) bool {
	return true
}

func (m *MockKeyStoreWithKey) GetAPIKey(ctx context.Context, apiKey string) (*security.APIKey, error) {
	return m.Key, nil
}

type MockKeyStoreWithStoreError struct {
	Key      *security.APIKey
	StoreErr error
}

func (m *MockKeyStoreWithStoreError) StoreAPIKey(ctx context.Context, apiKey string, expiry time.Time) error {
	return m.StoreErr
}

func (m *MockKeyStoreWithStoreError) ValidateAPIKey(ctx context.Context, apiKey string) bool {
	return true
}

func (m *MockKeyStoreWithStoreError) GetAPIKey(ctx context.Context, apiKey string) (*security.APIKey, error) {
	return m.Key, nil
}
