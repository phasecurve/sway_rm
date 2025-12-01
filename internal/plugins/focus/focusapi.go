package focus

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/logger"
)

type FocusFeature struct {
	logger logger.Logger
}

func NewFocusFeature(l logger.Logger) *FocusFeature {
	if l == nil {
		l = log.New(os.Stderr, "", log.LstdFlags)
	}
	return &FocusFeature{
		logger: l,
	}
}

func (f *FocusFeature) RegisterRoutes(router *gin.Engine) {
	api := router.Group("/api/focus")
	api.POST("/left", func(ctx *gin.Context) {
		f.logger.Printf("focus left")
		ctx.Status(http.StatusOK)
	})
}

func (f *FocusFeature) GetName() string {
	return "focus"
}

func (f *FocusFeature) Init(ctx context.Context) error {
	return nil
}

func (f *FocusFeature) Shutdown(ctx context.Context) error {
	return nil
}
