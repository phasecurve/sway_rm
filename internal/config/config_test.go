package config

import (
	"bytes"
	"log"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLoad(t *testing.T) {
	cfg := &Config{}
	cfg.Load()

	assert.NotNil(t, cfg)
}

func TestIsEnabled_ReturnsTrueByDefault(t *testing.T) {
	cfg := &Config{}
	cfg.Load()

	enabled := cfg.IsEnabled("mpv")

	assert.True(t, enabled)
}

func TestIsEnabled_ReturnsFalseWhenDisabledViaEnv(t *testing.T) {
	t.Setenv("SWAY_RM_MPV_ENABLED", "false")

	cfg := &Config{}
	cfg.Load()

	assert.False(t, cfg.IsEnabled("mpv"))
}

func TestLoad_LogsWarningForInvalidBoolValue(t *testing.T) {
	t.Setenv("SWAY_RM_MPV_ENABLED", "invalid")

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	cfg := &Config{}
	cfg.Load()

	assert.True(t, cfg.IsEnabled("mpv"))

	assert.Contains(t, buf.String(), "WARNING")
	assert.Contains(t, buf.String(), "SWAY_RM_MPV_ENABLED")
	assert.Contains(t, buf.String(), "invalid")
}

func TestGetFeatureConfig_ReturnsFeatureSpecificConfig(t *testing.T) {
	t.Setenv("SWAY_RM_MPV_SOCKET_PATH", "/tmp/mpv-test")
	t.Setenv("SWAY_RM_MPV_TIMEOUT", "30")

	cfg := &Config{}
	cfg.Load()
	mpvConfig := cfg.GetFeatureConfig("mpv")

	assert.Equal(t, "/tmp/mpv-test", mpvConfig["socket_path"])
	assert.Equal(t, "30", mpvConfig["timeout"])
}

func TestGetFeatureConfig_ReturnsEmptyMapWhenNoConfig(t *testing.T) {
	cfg := &Config{}
	cfg.Load()

	trackpadConfig := cfg.GetFeatureConfig("trackpad")

	assert.NotNil(t, trackpadConfig)
	assert.Empty(t, trackpadConfig)
}
