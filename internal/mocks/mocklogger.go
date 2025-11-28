package mocks

import (
	"bytes"
	"fmt"
)

type MockLogger struct{}

func (m *MockLogger) Printf(format string, v ...any) {}

type MockLoggerWithBuffer struct {
	Buffer *bytes.Buffer
}

func (m *MockLoggerWithBuffer) Printf(format string, v ...any) {
	fmt.Fprintf(m.Buffer, format, v...)
}
