package keyprovider

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
)

func TestLocalKeyringRetainsVersionsAndWrapsWithoutExposingRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root-keys")
	v1, err := GenerateRootVersion(dir, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := GenerateRootVersion(dir, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if v1.ID == v2.ID || v2.Version != 2 {
		t.Fatal("root key versions do not have independent references")
	}
	ring, err := LoadLocalKeyring(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	if got := ring.ActiveKey(); got != v2 {
		t.Fatalf("active root key = %#v, want %#v", got, v2)
	}

	wrapContext := cryptography.KeyWrapContext{
		OrganizationID:   "org-a",
		ParentKeyID:      v1.ID,
		ParentKeyVersion: v1.Version,
		ChildKeyID:       "org-kek-v1",
		ChildKeyVersion:  1,
		Purpose:          "organization-kek",
	}
	child := bytes.Repeat([]byte{0x55}, 32)
	wrapped, err := ring.Wrap(context.Background(), v1, child, wrapContext)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := ring.Unwrap(context.Background(), v1, wrapped, wrapContext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unwrapped, child) {
		t.Fatal("unwrapped organization key does not match")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("root key directory has %d entries, want two versions and active pointer", len(entries))
	}
}

func TestGenerateRootVersionRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root-keys")
	if _, err := GenerateRootVersion(dir, 1, true); err != nil {
		t.Fatal(err)
	}
	rootInfo, err := os.Stat(filepath.Join(dir, rootFilename(1)))
	if err != nil {
		t.Fatal(err)
	}
	if rootInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("root key permissions = %o, want owner-only", rootInfo.Mode().Perm())
	}
	if _, err := GenerateRootVersion(dir, 1, false); err == nil {
		t.Fatal("root key generation overwrote an existing version")
	}
}

func TestLoadLocalKeyringRejectsSymlinkedRootFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root-keys")
	if _, err := GenerateRootVersion(dir, 1, true); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(dir, rootFilename(1))
	backupPath := filepath.Join(t.TempDir(), "root-key-backup")
	if err := os.Rename(rootPath, backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backupPath, rootPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocalKeyring(dir); err == nil {
		t.Fatal("keyring loaded a symlinked root key")
	}
}
