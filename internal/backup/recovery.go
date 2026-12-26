package backup

import (
	"errors"
	"fmt"
	"slices"

	"filippo.io/age"
	"github.com/autobutler-org/fob/internal/redact"
)

// minRecipients is how many recovery keys a store needs, so that losing one
// does not lose the store.
const minRecipients = 2

// NewRecoveryKey makes a recovery key: an age key with ML-KEM-768 and X25519.
func NewRecoveryKey() (public string, private redact.Value, err error) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", redact.Value{}, fmt.Errorf("make a recovery key: %w", err)
	}
	return identity.Recipient().String(), redact.New([]byte(identity.String())), nil
}

// ParseRecipients reads the public halves of the recovery keys. There must be
// two different ones, and a quantum computer must not be able to break them. In
// development neither is asked, but one kind cannot be mixed with the other.
func ParseRecipients(public []string, development bool) ([]age.Recipient, error) {
	var errs []error
	var recipients []age.Recipient
	hybrid := 0
	for i, text := range public {
		if slices.Contains(public[:i], text) {
			errs = append(errs, fmt.Errorf("number %d is the same key as an earlier one: make another with `fob keys recovery`", i+1))
			continue
		}
		// No error quotes the text: someone may have pasted the private half.
		if key, err := age.ParseHybridRecipient(text); err == nil {
			recipients, hybrid = append(recipients, key), hybrid+1
		} else if key, err := age.ParseX25519Recipient(text); err != nil { //nolint:staticcheck // recognized so that it can be refused, or allowed in development
			errs = append(errs, fmt.Errorf("number %d is not the public half of a recovery key: use what `fob keys recovery` prints after \"public key:\"", i+1))
		} else if recipients = append(recipients, key); !development {
			errs = append(errs, fmt.Errorf("number %d is a classical age key, which a quantum computer could break: make one with `fob keys recovery`", i+1))
		}
	}
	if len(errs) == 0 && !development && len(recipients) < minRecipients {
		errs = append(errs, fmt.Errorf("there must be at least %d keys, so that one can be lost: make them with `fob keys recovery`, or set development: true for a server with no real secrets", minRecipients))
	}
	if len(errs) == 0 && hybrid > 0 && hybrid < len(recipients) {
		errs = append(errs, errors.New("the classical keys would undo the protection of the others: remove them"))
	}
	return recipients, errors.Join(errs...)
}
