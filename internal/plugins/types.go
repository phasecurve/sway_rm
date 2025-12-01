package plugins

import (
	"context"

	"github.com/gin-gonic/gin"
)

type Feature interface {
	GetName() string
	Init(ctx context.Context) error
	Shutdown(ctx context.Context) error
	RegisterRoutes(router *gin.Engine)
}
