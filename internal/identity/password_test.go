package identity

import (
	"context"
	"strings"
	"testing"
)

func TestPasswordHashVerificationAndBounds(t *testing.T) {
	ctx := context.Background()
	password := "correct horse battery staple"
	hash, err := HashPassword(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected password verifier format: %q", hash)
	}
	valid, err := VerifyPassword(ctx, hash, password)
	if err != nil || !valid {
		t.Fatalf("valid password was rejected: valid=%v err=%v", valid, err)
	}
	valid, err = VerifyPassword(ctx, hash, "a different password")
	if err != nil || valid {
		t.Fatalf("incorrect password was accepted: valid=%v err=%v", valid, err)
	}
	if _, err := HashPassword(ctx, "short"); err == nil {
		t.Fatal("short password was accepted")
	}
}

func TestPasswordVerifierRejectsUnboundedParameters(t *testing.T) {
	if _, _, _, err := parsePasswordHash("$argon2id$v=19$m=4294967295,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err == nil {
		t.Fatal("oversized Argon2 parameters were accepted")
	}
}
