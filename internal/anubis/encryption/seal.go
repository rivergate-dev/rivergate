package cryptography

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

func Seal(key, plaintext, associatedData []byte) ([]byte, []byte, error) {
	if len(key) != AES256KeySize || len(plaintext) > MaxPlaintextSize {
		return nil, nil, errors.New("invalid authenticated-encryption input")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errors.New("configure authenticated-encryption cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errors.New("configure authenticated-encryption mode")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, errors.New("generate authenticated-encryption nonce")
	}
	return nonce, aead.Seal(nil, nonce, plaintext, associatedData), nil
}

func Open(key, nonce, ciphertext, associatedData []byte) ([]byte, error) {
	if len(key) != AES256KeySize || len(nonce) != 12 || len(ciphertext) < 16 || len(ciphertext) > MaxPlaintextSize+16 {
		return nil, errors.New("invalid authenticated-encryption envelope")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("configure authenticated-encryption cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("configure authenticated-encryption mode")
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, associatedData)
	if err != nil {
		return nil, errors.New("authenticated-encryption verification failed")
	}
	return plaintext, nil
}
