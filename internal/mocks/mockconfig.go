package mocks

type MockConfig struct{ LoadCalled bool }

func (m *MockConfig) Load() {
	m.LoadCalled = true
}

func (m *MockConfig) IsEnabled(featureName string) bool {
	return true
}

func (m *MockConfig) GetFeatureConfig(featureName string) map[string]string {
	return nil
}
