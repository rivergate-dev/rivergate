// Package dynamiccredentials contains ANUBIS provider contracts and lease rules.
package dynamiccredentials

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const (
	DefaultLeaseDuration = time.Hour
	MaximumLeaseDuration = 24 * time.Hour
)

var ErrInvalidLease = errors.New("invalid dynamic credential lease")

type IssueRequest struct {
	LeaseID   string    `json:"lease_id"`
	Password  []byte    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (IssueRequest) String() string   { return "<dynamic credential request redacted>" }
func (IssueRequest) GoString() string { return "<dynamic credential request redacted>" }

type Target struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Database string `json:"database"`
}

// Provider implementations must make Issue and Renew safe to retry for the
// same lease ID. Password bytes are transient and must never be persisted or
// included in error text or logs.
type Provider interface {
	Target() Target
	Issue(context.Context, IssueRequest) error
	Renew(context.Context, IssueRequest) error
	Revoke(context.Context, string) error
}

func LeaseExpiry(now time.Time, requested time.Duration) (time.Time, error) {
	if requested == 0 {
		requested = DefaultLeaseDuration
	}
	if requested < time.Minute || requested > MaximumLeaseDuration {
		return time.Time{}, ErrInvalidLease
	}
	return now.UTC().Add(requested), nil
}

func GeneratePassword() ([]byte, error) {
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		return nil, errors.New("generate dynamic credential password")
	}
	password := make([]byte, base64.RawURLEncoding.EncodedLen(len(material)))
	base64.RawURLEncoding.Encode(password, material)
	clear(material)
	return password, nil
}

func ValidateIssueRequest(request IssueRequest, now time.Time) error {
	if len(request.LeaseID) != 32 || len(request.Password) < 43 || len(request.Password) > 128 ||
		request.ExpiresAt.IsZero() || !request.ExpiresAt.After(now) ||
		request.ExpiresAt.After(now.Add(MaximumLeaseDuration)) {
		return ErrInvalidLease
	}
	for _, r := range request.LeaseID {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return ErrInvalidLease
		}
	}
	for _, r := range request.Password {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return ErrInvalidLease
		}
	}
	return nil
}

type Credential struct {
	Target    Target    `json:"target"`
	Username  string    `json:"username"`
	Password  []byte    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (Credential) String() string   { return "<dynamic credential redacted>" }
func (Credential) GoString() string { return "<dynamic credential redacted>" }

func (t Target) String() string {
	return fmt.Sprintf("%s:%d/%s", t.Host, t.Port, t.Database)
}
