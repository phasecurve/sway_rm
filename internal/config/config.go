package config

import (
	"log"
	"os"
	"strconv"
	"strings"
)

const (
	swayRmPrefix = "SWAY_RM_"
)

type Configuration interface {
	Load()
	IsEnabled(featureName string) bool
	GetFeatureConfig(featureName string) map[string]string
}

type Config struct {
	settings map[string]map[string]string
}

func NewConfig() *Config {
	return &Config{}
}

func (c *Config) Load() {
	settings := make(map[string]map[string]string)

	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, swayRmPrefix) {
			continue
		}

		prefixStripped := strings.TrimPrefix(env, swayRmPrefix)
		keyValue := strings.SplitN(prefixStripped, "=", 2)
		if len(keyValue) != 2 {
			continue
		}

		key := keyValue[0]
		value := keyValue[1]

		parts := strings.SplitN(key, "_", 2)
		if len(parts) != 2 {
			continue
		}

		featureName := strings.ToLower(parts[0])
		settingName := strings.ToLower(parts[1])

		if settings[featureName] == nil {
			settings[featureName] = make(map[string]string)
		}
		settings[featureName][settingName] = value
	}

	c.settings = settings
}

func (c *Config) IsEnabled(featureName string) bool {
	if feature, ok := c.settings[featureName]; ok {
		if enabled, ok := feature["enabled"]; ok {
			if e, err := strconv.ParseBool(enabled); err == nil {
				return e
			}
			log.Printf("WARNING: Config could not parse SWAY_RM_%s_ENABLED=%s",
				strings.ToUpper(featureName), enabled)
		}
	}
	return true
}

func (c *Config) GetFeatureConfig(featureName string) map[string]string {
	if feature, ok := c.settings[featureName]; ok {
		return feature
	}
	return make(map[string]string)
}
