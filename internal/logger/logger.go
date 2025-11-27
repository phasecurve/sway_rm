package internal

type Logger interface {
	Printf(format string, v ...any)
}
