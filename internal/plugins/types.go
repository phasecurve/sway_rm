package plugins

import (
	"context"
)

type Feature interface {
	GetName() string
	Init(ctx context.Context) error
	Shutdown(ctx context.Context) error
}
