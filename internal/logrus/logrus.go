// Package logrus is a no-op stand-in for github.com/sirupsen/logrus. The code
// copied from getsops/sops logs through it; a library should not log, and
// this keeps logrus out of the dependency tree without patching that code.
package logrus

// Fields mirrors logrus.Fields.
type Fields map[string]any

// Logger discards everything.
type Logger struct{}

// Entry discards everything.
type Entry struct{}

func (*Logger) WithField(string, any) *Entry { return &Entry{} }
func (*Logger) WithFields(Fields) *Entry     { return &Entry{} }
func (*Logger) Debug(...any)                 {}
func (*Logger) Info(...any)                  {}
func (*Logger) Warn(...any)                  {}
func (*Logger) Printf(string, ...any)        {}
func (*Logger) Println(...any)               {}
func (*Logger) Warnf(string, ...any)         {}
func (*Logger) Errorf(string, ...any)        {}
func (*Entry) WithField(string, any) *Entry  { return &Entry{} }
func (*Entry) Debug(...any)                  {}
func (*Entry) Info(...any)                   {}
func (*Entry) Warn(...any)                   {}
