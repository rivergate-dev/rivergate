// Package keyprovider defines the narrow key-wrapping boundary for local and future KMS/HSM adapters.
package keyprovider

import (
	"context"

	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
)

type Reference struct {
	ID      string
	Version uint32
}

// Provider wraps and unwraps child keys without exposing provider-held root keys.
type Provider interface {
	ActiveKey() Reference
	Wrap(context.Context, Reference, []byte, cryptography.KeyWrapContext) ([]byte, error)
	Unwrap(context.Context, Reference, []byte, cryptography.KeyWrapContext) ([]byte, error)
}
