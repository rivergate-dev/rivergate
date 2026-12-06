package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalSignerAndVerifier(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := New(private)
	message := []byte("checkpoint payload")
	signature := signer.Sign(message)
	if err := Verify(public, signer.KeyID(), message, signature); err != nil {
		t.Fatalf("Verify returned error for valid signature: %v", err)
	}
	if err := Verify(public, "wrong-key-id", message, signature); err == nil {
		t.Fatal("Verify accepted an unexpected key ID")
	}
	if err := Verify(public, signer.KeyID(), []byte("changed payload"), signature); err == nil {
		t.Fatal("Verify accepted a changed checkpoint")
	}
}

func TestGenerateCreatesRestrictedKeyAndRefusesOverwrite(t *testing.T) {
	privatePath := testPrivateKeyPath(t)
	if err := Generate(privatePath); err != nil {
		t.Fatalf("Generate returned error: %v", err)
	}
	info, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("private key permissions = %o, want no group/other access", info.Mode().Perm())
	}
	if _, err := os.Stat(privatePath + ".pub"); err != nil {
		t.Fatalf("public key was not created: %v", err)
	}
	if _, err := Load(privatePath); err != nil {
		t.Fatalf("Load rejected generated key: %v", err)
	}
	if err := Generate(privatePath); err == nil {
		t.Fatal("Generate overwrote existing key files")
	}
}

func TestLoadRejectsSymlinkedPrivateKey(t *testing.T) {
	dir := filepath.Dir(testPrivateKeyPath(t))
	privatePath := filepath.Join(dir, "audit-signing-key")
	if err := Generate(privatePath); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "key-link")
	if err := os.Symlink(privatePath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(linkPath); err == nil {
		t.Fatal("Load accepted a symlinked audit signing key")
	}
}

func testPrivateKeyPath(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "audit-signing-key")
}
