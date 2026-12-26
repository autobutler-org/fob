// Package redact holds secret bytes in a type that never prints them. Values,
// tokens and keys are carried as a Value everywhere; reading the content takes
// a call to Reveal, which is easy to find in review.
//
// It does not erase memory: Go cannot promise that.
package redact

import (
	"fmt"
	"io"
	"log/slog"
)

const placeholder = "[redacted]"

// Value holds secret bytes. Every way of formatting, logging or marshaling it
// yields "[redacted]". The zero Value is empty.
//
// The bytes sit in a closure because fmt cannot call methods on a value in an
// unexported struct field. There it would print the content of a slice, and for
// some verbs of a pointer to one, but it only ever prints a func's address.
type Value struct{ content func() []byte }

// New returns a Value holding a copy of b.
func New(b []byte) Value {
	content := append([]byte(nil), b...)
	return Value{func() []byte { return content }}
}

// Reveal returns the secret bytes. The caller must not modify them.
func (v Value) Reveal() []byte {
	if v.content == nil {
		return nil
	}
	return v.content()
}

// Format implements fmt.Formatter for every verb.
func (v Value) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, placeholder) }

// String implements fmt.Stringer, for callers that do not go through fmt.
func (v Value) String() string { return placeholder }

// LogValue implements slog.LogValuer.
func (v Value) LogValue() slog.Value { return slog.StringValue(placeholder) }

// MarshalText implements encoding.TextMarshaler, which JSON, XML and most
// other encoders use.
func (v Value) MarshalText() ([]byte, error) { return []byte(placeholder), nil }

// MarshalJSON implements json.Marshaler.
func (v Value) MarshalJSON() ([]byte, error) { return []byte(`"` + placeholder + `"`), nil }
