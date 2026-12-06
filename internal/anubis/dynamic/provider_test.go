package dynamiccredentials

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestLeaseExpiryUsesBoundedDefaults(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.FixedZone("test", 5*60*60+30*60))
	expires, err := LeaseExpiry(now, 0)
	if err != nil || !expires.Equal(now.UTC().Add(time.Hour)) {
		t.Fatalf("default lease expiry mismatch: expires=%v err=%v", expires, err)
	}
	expires, err = LeaseExpiry(now, MaximumLeaseDuration)
	if err != nil || !expires.Equal(now.UTC().Add(24*time.Hour)) {
		t.Fatalf("maximum lease expiry mismatch: expires=%v err=%v", expires, err)
	}
	for _, ttl := range []time.Duration{-time.Second, 30 * time.Second, 24*time.Hour + time.Second} {
		if _, err := LeaseExpiry(now, ttl); !errors.Is(err, ErrInvalidLease) {
			t.Fatalf("expected invalid lease duration %s, got %v", ttl, err)
		}
	}
}

func TestGeneratePasswordHasAtLeast256BitsAndSafeAlphabet(t *testing.T) {
	first, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(first)
	second, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(second)
	if len(first) != 43 || bytes.Equal(first, second) {
		t.Fatal("generated dynamic passwords must be unique 256-bit URL-safe values")
	}
	for _, r := range first {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			t.Fatal("generated dynamic password contains an unsupported character")
		}
	}
}

func TestValidateIssueRequestRejectsMalformedLeaseAndPassword(t *testing.T) {
	now := time.Now()
	password, err := GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	valid := IssueRequest{LeaseID: "0123456789abcdef0123456789abcdef", Password: password, ExpiresAt: now.Add(time.Hour)}
	if err := ValidateIssueRequest(valid, now); err != nil {
		t.Fatalf("valid issue request rejected: %v", err)
	}
	invalid := valid
	invalid.Password = []byte("password contains spaces")
	if err := ValidateIssueRequest(invalid, now); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("expected malformed password rejection, got %v", err)
	}
	invalid = valid
	invalid.ExpiresAt = now.Add(25 * time.Hour)
	if err := ValidateIssueRequest(invalid, now); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("expected excessive lease rejection, got %v", err)
	}
}
