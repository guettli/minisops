// Package audit is a no-op stand-in for github.com/getsops/sops/v3/audit
// (which writes audit events to PostgreSQL).
package audit

// EncryptEvent mirrors the upstream type.
type EncryptEvent struct{ File string }

// DecryptEvent mirrors the upstream type.
type DecryptEvent struct{ File string }

// SubmitEvent does nothing.
func SubmitEvent(any) {}
