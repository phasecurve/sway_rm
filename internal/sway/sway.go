package sway

import (
	"context"
	"fmt"
	"os/exec"
)

type Direction string

const (
	DirectionLeft  Direction = "left"
	DirectionRight Direction = "right"
	DirectionUp    Direction = "up"
	DirectionDown  Direction = "down"
)

type Client interface {
	Focus(ctx context.Context, direction Direction) error
}

type swayClient struct {
}

func NewClient() Client {
	return &swayClient{}
}

func (s *swayClient) Focus(ctx context.Context, direction Direction) error {
	if direction != DirectionLeft && direction != DirectionRight &&
		direction != DirectionUp && direction != DirectionDown {
		return fmt.Errorf("invalid direction %v provided when attempting to change focus", direction)
	}
	cmd := exec.Command("swaymsg", "focus", string(direction))
	cmd.Output()
	return nil
}
