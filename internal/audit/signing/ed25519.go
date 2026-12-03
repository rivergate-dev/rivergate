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
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() == 0 || info.Size() > 16*1024 {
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

func New(private ed25519.PrivateKey) *Local {
	public := private.Public().(ed25519.PublicKey)
	hash := sha256.Sum256(public)
	return &Local{private: append(ed25519.PrivateKey(nil), private...), id: hex.EncodeToString(hash[:])}
}

func (s *Local) KeyID() string { return s.id }
func (s *Local) Sign(message []byte) []byte {
	return ed25519.Sign(s.private, message)
}
func (s *Local) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.private.Public().(ed25519.PublicKey)...)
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
		return err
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
	return errors.Join(writeErr, syncErr, closeErr)
}

// CopyPublicKey writes the trust anchor to an operator-selected destination.
func CopyPublicKey(w io.Writer, public ed25519.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return err
	}
	return pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
