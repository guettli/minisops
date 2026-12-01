// Package logging is a stand-in for github.com/getsops/sops/v3/logging.
package logging

import "github.com/guettli/minisops/internal/logrus"

// NewLogger returns a logger that discards everything.
func NewLogger(string) *logrus.Logger { return &logrus.Logger{} }
