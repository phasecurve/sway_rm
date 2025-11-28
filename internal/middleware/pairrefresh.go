package middleware

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/logger"
	"github.com/phasecurve/sway_rm/internal/security"
)

func PairRefresh(keyStore security.KeyStorer, log logger.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		apiKey, err := c.Cookie("api-key")
		if err != nil {
			c.Next()
			return
		}

		existingKey, err := keyStore.GetAPIKey(c.Request.Context(), apiKey)
		if err != nil {
			c.Next()
			return
		}

		if existingKey.TTL.Before(time.Now()) {
			c.Next()
			return
		}

		newExpiry := existingKey.TTL.Add(30 * time.Minute)
		if err := keyStore.StoreAPIKey(c.Request.Context(), apiKey, newExpiry); err != nil {
			log.Printf("failed to refresh API key TTL: %v", err)
		}

		c.Next()
	}
}
