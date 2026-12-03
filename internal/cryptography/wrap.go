package cryptography

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

const wrappedKeyFormatVersion byte = 1

// WrapKey encrypts a child key using AES-256-GCM under its parent key.
func WrapKey(parentKey, childKey []byte, context KeyWrapContext) ([]byte, error) {
	return wrapKey(rand.Reader, parentKey, childKey, context)
}

func wrapKey(random io.Reader, parentKey, childKey []byte, context KeyWrapContext) ([]byte, error) {
	if len(parentKey) != 32 || len(childKey) == 0 || len(childKey) > 64*1024 {
		return nil, errors.New("invalid key material length")
	}
	aad, err := canonicalKeyWrapAAD(context)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(parentKey)
	if err != nil {
		return nil, errors.New("configure key wrapping cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("configure key wrapping authentication")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, errors.New("generate key wrapping nonce")
	}
	wrapped := make([]byte, 1, 1+len(nonce)+len(childKey)+aead.Overhead())
	wrapped[0] = wrappedKeyFormatVersion
	wrapped = append(wrapped, nonce...)
	wrapped = aead.Seal(wrapped, nonce, childKey, aad)
	return wrapped, nil
}

// UnwrapKey authenticates the scope/version context before releasing child key bytes.
func UnwrapKey(parentKey, wrapped []byte, context KeyWrapContext) ([]byte, error) {
	if len(parentKey) != 32 || len(wrapped) < 1+12+16 || len(wrapped) > 1+12+64*1024+16 || wrapped[0] != wrappedKeyFormatVersion {
		return nil, errors.New("invalid wrapped key format")
	}
	aad, err := canonicalKeyWrapAAD(context)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(parentKey)
	if err != nil {
		return nil, errors.New("configure key unwrapping cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("configure key unwrapping authentication")
	}
	nonceSize := aead.NonceSize()
	if len(wrapped) < 1+nonceSize+aead.Overhead() {
		return nil, errors.New("invalid wrapped key format")
	}
	nonce := wrapped[1 : 1+nonceSize]
	plaintext, err := aead.Open(nil, nonce, wrapped[1+nonceSize:], aad)
	if err != nil {
		return nil, errors.New("wrapped key authentication failed")
	}
	return plaintext, nil
}
