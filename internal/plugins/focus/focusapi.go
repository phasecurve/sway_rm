package focus

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/phasecurve/sway_rm/internal/logger"
	"github.com/phasecurve/sway_rm/internal/sway"
)

type FocusFeature struct {
	logger     logger.Logger
	swayClient sway.Client
}

func NewFocusFeature(l logger.Logger, swayClient sway.Client) *FocusFeature {
	if l == nil {
		l = log.New(os.Stderr, "", log.LstdFlags)
	}
	return &FocusFeature{
		logger:     l,
		swayClient: swayClient,
	}
}

func (f *FocusFeature) RegisterRoutes(router *gin.Engine) {
	api := router.Group("/api/focus")
	api.POST("/:direction", func(ctx *gin.Context) {
		direction := ctx.Param("direction")
		f.logger.Printf("focus %s", direction)
		f.swayClient.Focus(ctx, sway.Direction(direction))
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
