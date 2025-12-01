//go:build integration
// +build integration

package sway_test

import (
	"context"
	"encoding/json"
	"os/exec"
	"testing"

	"github.com/phasecurve/sway_rm/internal/sway"
	"github.com/stretchr/testify/assert"
)

func TestSwayClient_Focus_ChangesFocusedWindow(t *testing.T) {
	if _, err := exec.LookPath("swaymsg"); err != nil {
		t.Skip("swaymsg not available, skipping integration test")
	}

	initialWindow := getCurrentFocusedWindowID(t)
	if initialWindow == 0 {
		t.Skip("No focused window or only one window available")
	}

	client := sway.NewClient()
	ctx := context.Background()

	err := client.Focus(ctx, sway.DirectionLeft)
	assert.NoError(t, err)

	newWindow := getCurrentFocusedWindowID(t)
	assert.NotEqual(t, initialWindow, newWindow, "focus should have changed to a different window")
}

func TestSwayClient_Focus_InvalidDirection_ReturnsError(t *testing.T) {
	if _, err := exec.LookPath("swaymsg"); err != nil {
		t.Skip("swaymsg not available, skipping integration test")
	}

	client := sway.NewClient()
	ctx := context.Background()

	err := client.Focus(ctx, sway.Direction("invalid-direction"))

	assert.Error(t, err, "should return error when swaymsg fails with invalid direction")
}

func TestSwayClient_Focus_LeftThenRight_ReturnsToOriginalWindow(t *testing.T) {
	if _, err := exec.LookPath("swaymsg"); err != nil {
		t.Skip("swaymsg not available, skipping integration test")
	}

	initialWindow := getCurrentFocusedWindowID(t)
	if initialWindow == 0 {
		t.Skip("No focused window available")
	}

	client := sway.NewClient()
	ctx := context.Background()

	err := client.Focus(ctx, sway.DirectionLeft)
	assert.NoError(t, err)
	leftWindow := getCurrentFocusedWindowID(t)
	assert.NotEqual(t, initialWindow, leftWindow, "focus should have moved left to a different window")

	err = client.Focus(ctx, sway.DirectionRight)
	assert.NoError(t, err)
	returnedWindow := getCurrentFocusedWindowID(t)
	assert.Equal(t, initialWindow, returnedWindow, "focus should have returned to original window")
}

func TestSwayClient_Focus_UpThenDown_ReturnsToOriginalWindow(t *testing.T) {
	if _, err := exec.LookPath("swaymsg"); err != nil {
		t.Skip("swaymsg not available, skipping integration test")
	}

	initialWindow := getCurrentFocusedWindowID(t)
	if initialWindow == 0 {
		t.Skip("No focused window available")
	}

	client := sway.NewClient()
	ctx := context.Background()

	err := client.Focus(ctx, sway.DirectionUp)
	assert.NoError(t, err)
	upWindow := getCurrentFocusedWindowID(t)
	assert.NotEqual(t, initialWindow, upWindow, "focus should have moved up to a different window")

	err = client.Focus(ctx, sway.DirectionDown)
	assert.NoError(t, err)
	returnedWindow := getCurrentFocusedWindowID(t)
	assert.Equal(t, initialWindow, returnedWindow, "focus should have returned to original window")
}

func getCurrentFocusedWindowID(t *testing.T) int64 {
	t.Helper()
	cmd := exec.Command("swaymsg", "-t", "get_tree")
	output, err := cmd.Output()
	if err != nil {
		return 0
	}

	var result map[string]any
	if err := json.Unmarshal(output, &result); err != nil {
		return 0
	}

	focused := findFocused(result)
	if id, ok := focused["id"].(float64); ok {
		return int64(id)
	}
	return 0
}

func findFocused(node map[string]any) map[string]any {
	if focused, ok := node["focused"].(bool); ok && focused {
		return node
	}
	if nodes, ok := node["nodes"].([]any); ok {
		for _, n := range nodes {
			if child, ok := n.(map[string]any); ok {
				if result := findFocused(child); result != nil {
					return result
				}
			}
		}
	}
	return nil
}
