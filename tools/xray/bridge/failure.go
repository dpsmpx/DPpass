//go:build linux || windows

package bridge

import "fmt"

// Kind — вид отказа. Числа — договор с engine.xray.XrayFailure.Kind (Kotlin).
type Kind uint8

const (
	// KindConfig — конфигурация не собрана, не прошла политику моста или не принята ядром.
	KindConfig Kind = 1
	// KindStart — конфигурация принята, но ядро не запустилось (или не остановилось).
	KindStart Kind = 2
	// KindRunning — ядро уже запущено: сначала Stop.
	KindRunning Kind = 3
	// KindContract — нарушен договор вызова: fd, MTU, защитник, каталог геоданных.
	KindContract Kind = 4
	// KindCleanup — native retirement is unconfirmed (5 is JNI partial).
	KindCleanup Kind = 6
)

// Error — отказ моста. Текст ядра может содержать адреса и ключи из
// конфигурации: вызывающий редактирует его, прежде чем показать.
type Error struct {
	Kind Kind
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(kind Kind, format string, args ...any) *Error {
	return &Error{Kind: kind, Err: fmt.Errorf(format, args...)}
}
