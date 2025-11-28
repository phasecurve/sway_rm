package security

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const apiKeysBucketName = "apiKeys"

type APIKey struct {
	Key string
	TTL time.Time
}

type KeyStorer interface {
	GetAPIKey(ctx context.Context, apiKey string) (*APIKey, error)
	ValidateAPIKey(ctx context.Context, apiKey string) bool
	StoreAPIKey(ctx context.Context, apiKey string, expiresAt time.Time) error
}

type KeyStore struct {
	db *bolt.DB
}

func (k *KeyStore) GetAPIKey(ctx context.Context, apiKey string) (*APIKey, error) {
	var expiresAt time.Time

	if err := k.db.View(func(tx *bolt.Tx) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b := tx.Bucket([]byte(apiKeysBucketName))
		if b == nil {
			return nil
		}
		expiryBytes := b.Get([]byte(apiKey))
		if expiryBytes == nil {
			return nil
		}

		if err := expiresAt.UnmarshalBinary(expiryBytes); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to get API key: %w", err)
	}
	return &APIKey{Key: apiKey, TTL: expiresAt}, nil
}

func NewKeyStore(db *bolt.DB) *KeyStore {
	return &KeyStore{db: db}
}

func (k *KeyStore) ValidateAPIKey(ctx context.Context, apiKey string) bool {
	var isValid bool
	if err := k.db.View(func(tx *bolt.Tx) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b := tx.Bucket([]byte(apiKeysBucketName))
		if b == nil {
			return nil
		}
		expiryBytes := b.Get([]byte(apiKey))
		if expiryBytes == nil {
			return nil
		}

		var expiresAt time.Time
		if err := expiresAt.UnmarshalBinary(expiryBytes); err != nil {
			return err
		}

		isValid = time.Now().Before(expiresAt)
		return nil
	}); err != nil {
		return false
	}

	return isValid
}

func (k *KeyStore) StoreAPIKey(ctx context.Context, apiKey string, expiresAt time.Time) error {
	return k.db.Update(func(tx *bolt.Tx) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		b, err := tx.CreateBucketIfNotExists([]byte(apiKeysBucketName))
		if err != nil {
			return err
		}
		expiresAtBin, err := expiresAt.MarshalBinary()
		if err != nil {
			return err
		}
		return b.Put([]byte(apiKey), expiresAtBin)
	})
}

func GenerateShortCode() string {
	bytes := make([]byte, 3)
	rand.Read(bytes)
	shortCode := hex.EncodeToString(bytes)
	return strings.ToUpper(shortCode)
}

func GenerateAPIKey() string {
	bytes := make([]byte, 6)
	rand.Read(bytes)
	apiKey := hex.EncodeToString(bytes)
	return strings.ToLower(apiKey)
}
