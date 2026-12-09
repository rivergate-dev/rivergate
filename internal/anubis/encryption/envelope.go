// Package cryptography implements Rivergate's versioned AES-GCM envelope format.
package cryptography

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
)

const (
	AlgorithmAES256GCM                  = "AES-256-GCM"
	AES256KeySize                       = 32
	MaxPlaintextSize                    = 1 << 20
	EnvelopeFormatVersion        uint16 = 1 // Legacy classical envelope format.
	QuantumEnvelopeFormatVersion uint16 = 2
)

var ErrEnvelopeAuthentication = errors.New("secret envelope authentication failed")

// Envelope contains ciphertext and wrapped key material only. It contains no plaintext.
type Envelope struct {
	FormatVersion      uint16
	AADVersion         uint16
	Algorithm          string
	CryptoMode         string
	CryptoSuiteVersion uint16
	KeyWrapAlgorithm   string
	KeyWrapVersion     uint16
	KDFAlgorithm       string
	KDFVersion         uint16
	KEMAlgorithm       string
	KEMVersion         uint16
	KEMCiphertext      []byte
	WrappedKEMSeed     []byte
	KEMSeedKeyType     string
	KEMSeedKeyID       string
	KEMSeedKeyVersion  uint32
	ProjectKeyID       string
	ProjectKeyVersion  uint32
	DEKID              string
	DEKVersion         uint32
	Nonce              []byte
	Ciphertext         []byte
	WrappedDEK         []byte
}

// Encrypt creates a fresh DEK and nonce for one logical secret version.
func Encrypt(plaintext []byte, resource ResourceContext, projectKey []byte, projectKeyID string, projectKeyVersion uint32) (Envelope, error) {
	return encrypt(rand.Reader, plaintext, resource, projectKey, projectKeyID, projectKeyVersion)
}

func encrypt(random io.Reader, plaintext []byte, resource ResourceContext, projectKey []byte, projectKeyID string, projectKeyVersion uint32) (Envelope, error) {
	if len(plaintext) > MaxPlaintextSize || len(projectKey) != AES256KeySize || !validID(projectKeyID) || projectKeyVersion == 0 {
		return Envelope{}, errors.New("invalid encryption input")
	}
	if resource.FormatVersion == 0 {
		resource.FormatVersion = EnvelopeFormatVersion
	}
	if resource.FormatVersion != EnvelopeFormatVersion {
		return Envelope{}, errors.New("unsupported secret envelope format")
	}
	aad, err := CanonicalAAD(resource)
	if err != nil {
		return Envelope{}, err
	}
	dek := make([]byte, AES256KeySize)
	defer clear(dek)
	if _, err := io.ReadFull(random, dek); err != nil {
		return Envelope{}, errors.New("generate data encryption key")
	}
	dekBlock, err := aes.NewCipher(dek)
	if err != nil {
		return Envelope{}, errors.New("configure secret encryption cipher")
	}
	aead, err := cipher.NewGCM(dekBlock)
	if err != nil {
		return Envelope{}, errors.New("configure secret encryption authentication")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return Envelope{}, errors.New("generate secret encryption nonce")
	}
	var dekIDBytes [16]byte
	if _, err := io.ReadFull(random, dekIDBytes[:]); err != nil {
		return Envelope{}, errors.New("generate data key identifier")
	}
	dekID := hex.EncodeToString(dekIDBytes[:])
	wrapContext := KeyWrapContext{
		OrganizationID:   resource.OrganizationID,
		ProjectID:        resource.ProjectID,
		ParentKeyID:      projectKeyID,
		ParentKeyVersion: projectKeyVersion,
		ChildKeyID:       dekID,
		ChildKeyVersion:  1,
		Purpose:          "secret-version-dek",
	}
	wrappedDEK, err := wrapKey(random, projectKey, dek, wrapContext)
	if err != nil {
		return Envelope{}, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	return Envelope{
		FormatVersion:     EnvelopeFormatVersion,
		AADVersion:        AADSchemaVersion,
		Algorithm:         AlgorithmAES256GCM,
		ProjectKeyID:      projectKeyID,
		ProjectKeyVersion: projectKeyVersion,
		DEKID:             dekID,
		DEKVersion:        1,
		Nonce:             nonce,
		Ciphertext:        ciphertext,
		WrappedDEK:        wrappedDEK,
	}, nil
}

// Decrypt validates format and key references before authenticating AAD/ciphertext.
func Decrypt(envelope Envelope, resource ResourceContext, projectKey []byte, projectKeyID string, projectKeyVersion uint32) ([]byte, error) {
	return DecryptWithSeedProtector(envelope, resource, projectKey,
		KEMSeedProtector{Type: "project_key", ID: projectKeyID, Version: projectKeyVersion, Key: projectKey}, projectKeyID, projectKeyVersion)
}

// DecryptWithSeedProtector decrypts an envelope using the independently
// referenced key that protects its ML-KEM private seed.
func DecryptWithSeedProtector(envelope Envelope, resource ResourceContext, projectKey []byte,
	protector KEMSeedProtector, projectKeyID string, projectKeyVersion uint32) ([]byte, error) {
	if (envelope.FormatVersion != EnvelopeFormatVersion && envelope.FormatVersion != QuantumEnvelopeFormatVersion) || envelope.AADVersion != AADSchemaVersion || envelope.Algorithm != AlgorithmAES256GCM || envelope.ProjectKeyID != projectKeyID || envelope.ProjectKeyVersion != projectKeyVersion || envelope.DEKVersion != 1 || len(envelope.Nonce) != 12 || len(envelope.Ciphertext) < 16 || len(envelope.Ciphertext) > MaxPlaintextSize+16 || len(envelope.WrappedDEK) < 1+12+32+16 || len(envelope.WrappedDEK) > 1+12+61+16 || len(projectKey) != AES256KeySize {
		return nil, errors.New("invalid secret envelope")
	}
	if resource.FormatVersion == 0 {
		resource.FormatVersion = envelope.FormatVersion
	}
	if resource.FormatVersion != envelope.FormatVersion {
		return nil, errors.New("secret envelope format context mismatch")
	}
	aad, err := CanonicalAAD(resource)
	if err != nil {
		return nil, err
	}
	wrapContext := KeyWrapContext{
		OrganizationID:   resource.OrganizationID,
		ProjectID:        resource.ProjectID,
		ParentKeyID:      envelope.ProjectKeyID,
		ParentKeyVersion: envelope.ProjectKeyVersion,
		ChildKeyID:       envelope.DEKID,
		ChildKeyVersion:  envelope.DEKVersion,
		Purpose:          "secret-version-dek",
	}
	dek, err := unwrapEnvelopeDEK(envelope, resource, projectKey, protector, wrapContext)
	if err != nil || len(dek) != AES256KeySize {
		clear(dek)
		return nil, ErrEnvelopeAuthentication
	}
	defer clear(dek)
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	plaintext, err := aead.Open(nil, envelope.Nonce, envelope.Ciphertext, aad)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	return plaintext, nil
}
