// Package signing holds the audit checkpoint signing key outside the database.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type Signer interface {
	KeyID() string
	Sign([]byte) []byte
}

type Local struct {
	private ed25519.PrivateKey
	id      string
}

func Load(path string) (*Local, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) || info.Size() == 0 || info.Size() > 16*1024 {
		return nil, errors.New("audit signing key file is unavailable or invalid")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("audit signing key file cannot be read")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" {
		return nil, errors.New("audit signing key must be a PKCS#8 PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("audit signing key is invalid")
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("audit signing key must use Ed25519")
	}
	return New(private), nil
}

func ownedByEffectiveUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == syscall.Geteuid()
}

func New(private ed25519.PrivateKey) *Local {
	public := private.Public().(ed25519.PublicKey)
	return &Local{private: append(ed25519.PrivateKey(nil), private...), id: KeyIDForPublicKey(public)}
}

func (s *Local) KeyID() string { return s.id }
func (s *Local) Sign(message []byte) []byte {
	return ed25519.Sign(s.private, message)
}
func (s *Local) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.private.Public().(ed25519.PublicKey)...)
}

func KeyIDForPublicKey(public ed25519.PublicKey) string {
	hash := sha256.Sum256(public)
	return hex.EncodeToString(hash[:])
}

// Verify checks both the signer identity and an Ed25519 checkpoint signature.
func Verify(public ed25519.PublicKey, expectedKeyID string, message, signature []byte) error {
	if len(public) != ed25519.PublicKeySize || KeyIDForPublicKey(public) != expectedKeyID {
		return errors.New("audit checkpoint signer key ID mismatch")
	}
	if !ed25519.Verify(public, message, signature) {
		return errors.New("audit checkpoint signature is invalid")
	}
	return nil
}

// Generate writes a new keypair without overwriting existing files.
func Generate(privatePath string) error {
	privatePath = filepath.Clean(privatePath)
	if _, err := os.Lstat(privatePath); err == nil {
		return errors.New("audit signing key already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check audit signing key path: %w", err)
	}
	publicPath := privatePath + ".pub"
	if _, err := os.Lstat(publicPath); err == nil {
		return errors.New("audit public key already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check audit public key path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(privatePath), 0o700); err != nil {
		return fmt.Errorf("create audit key directory: %w", err)
	}
	if err := validateKeyDirectory(filepath.Dir(privatePath)); err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate audit signing key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return fmt.Errorf("encode audit signing key: %w", err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return fmt.Errorf("encode audit public key: %w", err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if err := writeExclusive(privatePath, privatePEM, 0o600); err != nil {
		return err
	}
	if err := writeExclusive(publicPath, publicPEM, 0o644); err != nil {
		_ = os.Remove(privatePath)
		_ = syncDirectory(filepath.Dir(privatePath))
		return err
	}
	return syncDirectory(filepath.Dir(privatePath))
}

func validateKeyDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) {
		return errors.New("audit key directory must be a real directory with owner-only permissions")
	}
	return nil
}

func writeExclusive(path string, contents []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create audit key file: %w", err)
	}
	_, writeErr := f.Write(contents)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		removeErr := os.Remove(path)
		return errors.Join(fmt.Errorf("write audit key file: %w", err), removeErr)
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open audit key directory for sync: %w", err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	return errors.Join(syncErr, closeErr)
}

// CopyPublicKey writes the trust anchor to an operator-selected destination.
func CopyPublicKey(w io.Writer, public ed25519.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return err
	}
	return pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
