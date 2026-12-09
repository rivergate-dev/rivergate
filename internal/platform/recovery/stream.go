package recovery

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	chunkSize = 1 << 20
	maxChunks = uint64(^uint32(0))
)

var backupMagic = []byte("RIVERGATE-PLATFORM-BACKUP\x00\x01")

func encryptStream(source io.Reader, destination io.Writer, key []byte, context string) (int64, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, errors.New("configure backup encryption")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, errors.New("configure backup authentication")
	}
	prefix := make([]byte, 8)
	if _, err := rand.Read(prefix); err != nil {
		return 0, errors.New("generate backup nonce")
	}
	header := append(append([]byte(nil), backupMagic...), prefix...)
	if _, err := destination.Write(header); err != nil {
		return 0, errors.New("write backup header")
	}
	buffer := make([]byte, chunkSize)
	var index uint64
	var written int64
	for {
		n, readErr := io.ReadFull(source, buffer)
		if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
			return written, errors.New("read backup source")
		}
		if n > 0 {
			index++
			if index > maxChunks {
				return written, errors.New("backup exceeds encrypted stream limit")
			}
			sealed := aead.Seal(nil, nonce(prefix, uint32(index)), buffer[:n], chunkAAD(header, context, uint32(index)))
			if err := writeRecord(destination, uint32(n), sealed); err != nil {
				return written, err
			}
			written += int64(n)
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}
	final := aead.Seal(nil, nonce(prefix, 0), nil, chunkAAD(header, context, 0))
	if err := writeRecord(destination, 0, final); err != nil {
		return written, err
	}
	return written, nil
}

func decryptStream(source io.Reader, destination io.Writer, key []byte, context string) (int64, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, errors.New("configure backup decryption")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, errors.New("configure backup authentication")
	}
	header := make([]byte, len(backupMagic)+8)
	if _, err := io.ReadFull(source, header); err != nil || string(header[:len(backupMagic)]) != string(backupMagic) {
		return 0, errors.New("backup format is invalid")
	}
	prefix := header[len(backupMagic):]
	var total int64
	var expected uint64 = 1
	for {
		var lengthBytes [4]byte
		if _, err := io.ReadFull(source, lengthBytes[:]); err != nil {
			return total, errors.New("backup is truncated")
		}
		length := binary.BigEndian.Uint32(lengthBytes[:])
		if length == 0 {
			var tag [16]byte
			if _, err := io.ReadFull(source, tag[:]); err != nil {
				return total, errors.New("backup is truncated")
			}
			if _, err := aead.Open(nil, nonce(prefix, 0), tag[:], chunkAAD(header, context, 0)); err != nil {
				return total, errors.New("backup authentication failed")
			}
			var extra [1]byte
			if n, err := source.Read(extra[:]); n != 0 || err != io.EOF {
				return total, errors.New("backup has trailing data")
			}
			return total, nil
		}
		if length > chunkSize || expected > maxChunks {
			return total, errors.New("backup record size is invalid")
		}
		ciphertext := make([]byte, int(length)+aead.Overhead())
		if _, err := io.ReadFull(source, ciphertext); err != nil {
			return total, errors.New("backup is truncated")
		}
		plain, err := aead.Open(nil, nonce(prefix, uint32(expected)), ciphertext, chunkAAD(header, context, uint32(expected)))
		if err != nil || len(plain) != int(length) {
			return total, errors.New("backup authentication failed")
		}
		n, err := destination.Write(plain)
		clear(plain)
		if err != nil || n != int(length) {
			return total, errors.New("write restored backup data")
		}
		total += int64(n)
		expected++
	}
}

func writeRecord(destination io.Writer, length uint32, ciphertext []byte) error {
	var lengthBytes [4]byte
	binary.BigEndian.PutUint32(lengthBytes[:], length)
	if _, err := destination.Write(lengthBytes[:]); err != nil {
		return errors.New("write encrypted backup record")
	}
	if _, err := destination.Write(ciphertext); err != nil {
		return errors.New("write encrypted backup record")
	}
	return nil
}

func nonce(prefix []byte, counter uint32) []byte {
	result := make([]byte, 12)
	copy(result, prefix)
	binary.BigEndian.PutUint32(result[8:], counter)
	return result
}

func chunkAAD(header []byte, context string, counter uint32) []byte {
	result := make([]byte, 0, len(header)+len(context)+4)
	result = append(result, header...)
	result = append(result, context...)
	var value [4]byte
	binary.BigEndian.PutUint32(value[:], counter)
	return append(result, value[:]...)
}

func manifestMAC(key, data []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return fmt.Sprintf("%x", mac.Sum(nil))
}

func verifyManifestMAC(key, data []byte, expected string) bool {
	actual := manifestMAC(key, data)
	return hmac.Equal([]byte(actual), []byte(expected))
}
