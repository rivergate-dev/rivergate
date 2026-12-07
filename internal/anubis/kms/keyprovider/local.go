package keyprovider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
)

var rootFileMagic = []byte("RIVRGK01")

type rootKey struct {
	reference Reference
	material  []byte
}

// LocalKeyring loads versioned root keys from a protected directory. Only wrapped
// child keys cross this interface; root key bytes remain private to this provider.
type LocalKeyring struct {
	keys   map[string]rootKey
	active Reference
}

func LoadLocalKeyring(dir string) (*LocalKeyring, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) {
		return nil, errors.New("root key directory is unavailable or has unsafe permissions")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("root key directory cannot be read")
	}
	keyring := &LocalKeyring{keys: make(map[string]rootKey)}
	var activeVersion uint32
	for _, entry := range entries {
		name := entry.Name()
		if name == "active" {
			activeVersion, err = readActiveVersion(filepath.Join(dir, name))
			if err != nil {
				keyring.Close()
				return nil, err
			}
			continue
		}
		version, ok := parseRootFilename(name)
		if !ok {
			keyring.Close()
			return nil, fmt.Errorf("unexpected entry in root key directory: %s", name)
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			keyring.Close()
			return nil, errors.New("root key entry must be a regular file")
		}
		material, fileVersion, err := readRootFile(filepath.Join(dir, name))
		if err != nil || fileVersion != version {
			clear(material)
			keyring.Close()
			return nil, errors.New("root key file is invalid")
		}
		reference := Reference{ID: rootKeyID(version, material), Version: version}
		keyring.keys[reference.ID] = rootKey{reference: reference, material: material}
	}
	if activeVersion == 0 || len(keyring.keys) == 0 {
		keyring.Close()
		return nil, errors.New("active root key version is not configured")
	}
	for _, key := range keyring.keys {
		if key.reference.Version == activeVersion {
			keyring.active = key.reference
			return keyring, nil
		}
	}
	keyring.Close()
	return nil, errors.New("active root key version is missing")
}

func (k *LocalKeyring) ActiveKey() Reference { return k.active }

func (k *LocalKeyring) Wrap(ctx context.Context, parent Reference, child []byte, wrapContext cryptography.KeyWrapContext) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(child) != 32 {
		return nil, errors.New("root provider only wraps 256-bit child keys")
	}
	key, ok := k.keys[parent.ID]
	if !ok || key.reference != parent || wrapContext.ParentKeyID != parent.ID || wrapContext.ParentKeyVersion != parent.Version {
		return nil, errors.New("root key reference does not match wrapping context")
	}
	return cryptography.WrapKey(key.material, child, wrapContext)
}

func (k *LocalKeyring) Unwrap(ctx context.Context, parent Reference, wrapped []byte, wrapContext cryptography.KeyWrapContext) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, ok := k.keys[parent.ID]
	if !ok || key.reference != parent || wrapContext.ParentKeyID != parent.ID || wrapContext.ParentKeyVersion != parent.Version {
		return nil, errors.New("root key reference does not match wrapping context")
	}
	child, err := cryptography.UnwrapKey(key.material, wrapped, wrapContext)
	if err != nil {
		return nil, err
	}
	if len(child) != 32 {
		clear(child)
		return nil, errors.New("root provider unwrapped an invalid child key size")
	}
	return child, nil
}

// Close clears loaded root-key slices on a best-effort basis.
func (k *LocalKeyring) Close() {
	for id, key := range k.keys {
		clear(key.material)
		delete(k.keys, id)
	}
	k.active = Reference{}
}

// GenerateRootVersion creates one versioned root-key file and optionally switches
// the active pointer. It never replaces an existing key version.
func GenerateRootVersion(dir string, version uint32, activate bool) (Reference, error) {
	if version == 0 || version > 999999 {
		return Reference{}, errors.New("root key version is out of range")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Reference{}, errors.New("create root key directory")
	}
	if err := validateDirectory(dir); err != nil {
		return Reference{}, err
	}
	filename := filepath.Join(dir, rootFilename(version))
	if _, err := os.Lstat(filename); err == nil {
		return Reference{}, errors.New("root key version already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Reference{}, errors.New("cannot inspect root key version path")
	}
	material := make([]byte, 32)
	defer clear(material)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		return Reference{}, errors.New("generate root key material")
	}
	encoded := make([]byte, len(rootFileMagic)+4+len(material))
	copy(encoded, rootFileMagic)
	binary.BigEndian.PutUint32(encoded[len(rootFileMagic):], version)
	copy(encoded[len(rootFileMagic)+4:], material)
	if err := writeAtomicExclusive(dir, filename, encoded); err != nil {
		return Reference{}, err
	}
	if activate {
		if err := writeActiveVersion(dir, version); err != nil {
			return Reference{}, err
		}
	}
	return Reference{ID: rootKeyID(version, material), Version: version}, nil
}

func validateDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) {
		return errors.New("root key directory must be a real directory with owner-only permissions")
	}
	return nil
}

func readActiveVersion(path string) (uint32, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) || info.Size() == 0 || info.Size() > 16 {
		return 0, errors.New("root key active-version file is unavailable or unsafe")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, errors.New("root key active-version file cannot be read")
	}
	version, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || version == 0 {
		return 0, errors.New("root key active version is invalid")
	}
	return uint32(version), nil
}

func readRootFile(path string) ([]byte, uint32, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ownedByEffectiveUser(info) || info.Size() != int64(len(rootFileMagic)+4+32) {
		return nil, 0, errors.New("root key file is unavailable or unsafe")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != len(rootFileMagic)+4+32 || !bytes.Equal(data[:len(rootFileMagic)], rootFileMagic) {
		return nil, 0, errors.New("root key file format is invalid")
	}
	version := binary.BigEndian.Uint32(data[len(rootFileMagic):])
	material := append([]byte(nil), data[len(rootFileMagic)+4:]...)
	return material, version, nil
}

func rootKeyID(version uint32, material []byte) string {
	hash := sha256.Sum256(material)
	return fmt.Sprintf("local-root-v%06d-%s", version, hex.EncodeToString(hash[:]))
}

func rootFilename(version uint32) string { return fmt.Sprintf("root-v%06d.rgk", version) }

func parseRootFilename(name string) (uint32, bool) {
	if len(name) != len("root-v000001.rgk") || !strings.HasPrefix(name, "root-v") || !strings.HasSuffix(name, ".rgk") {
		return 0, false
	}
	value, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(name, "root-v"), ".rgk"), 10, 32)
	return uint32(value), err == nil && value > 0
}

func ownedByEffectiveUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == syscall.Geteuid()
}

func writeAtomicExclusive(dir, target string, contents []byte) error {
	temporary, file, err := createTempFile(dir)
	if err != nil {
		return errors.New("create temporary root key file")
	}
	_, writeErr := file.Write(contents)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(temporary)
		return errors.New("write temporary root key file")
	}
	if err := os.Link(temporary, target); err != nil {
		_ = os.Remove(temporary)
		return errors.New("root key version already exists or cannot be installed")
	}
	if err := os.Remove(temporary); err != nil {
		_ = os.Remove(target)
		_ = os.Remove(temporary)
		_ = syncDirectory(dir)
		return errors.New("remove temporary root key file")
	}
	return syncDirectory(dir)
}

func writeActiveVersion(dir string, version uint32) error {
	path := filepath.Join(dir, "active")
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("root key active pointer is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot inspect root key active pointer")
	}
	temporary, file, err := createTempFile(dir)
	if err != nil {
		return errors.New("create temporary root key active pointer")
	}
	_, writeErr := fmt.Fprintf(file, "%d\n", version)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(temporary)
		return errors.New("write temporary root key active pointer")
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return errors.New("activate root key version")
	}
	return syncDirectory(dir)
}

func createTempFile(dir string) (string, *os.File, error) {
	var suffix [8]byte
	if _, err := io.ReadFull(rand.Reader, suffix[:]); err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, ".root-key-"+hex.EncodeToString(suffix[:]))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, err
	}
	return path, file, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return errors.New("open root key directory for sync")
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return errors.New("sync root key directory")
	}
	return nil
}
