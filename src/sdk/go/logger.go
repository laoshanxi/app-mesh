package appmesh

import (
	"log"
	"sync/atomic"
)

// Logf is the signature of the SDK's diagnostic sink: printf-style, no level.
type Logf func(format string, args ...any)

var logSink atomic.Value

func init() {
	logSink.Store(Logf(log.Printf))
}

// SetLogger routes the SDK's diagnostics to fn. Passing nil restores the
// default standard-library logger. Safe to call at any time.
func SetLogger(fn Logf) {
	if fn == nil {
		fn = Logf(log.Printf)
	}
	logSink.Store(fn)
}

func logf(format string, args ...any) {
	if fn, ok := logSink.Load().(Logf); ok && fn != nil {
		fn(format, args...)
	}
}
