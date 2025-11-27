package internal

type MockFeature struct {
	name string
}

func (m *MockFeature) WithName(name string) *MockFeature {
	m.name = name

	return m
}

func (m *MockFeature) GetName() string {
	return m.name
}

func (m *MockFeature) Init() error {

	return nil
}

func (m *MockFeature) Shutdown() error {
	return nil
}
