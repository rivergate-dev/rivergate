package cryptography

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

const (
	CryptoModeClassical   = "classical"
	CryptoModePostQuantum = "post-quantum"
	CryptoModeHybrid      = "hybrid"
	KDFHKDFSHA256         = "HKDF-SHA-256"
	KEMMLKEM768           = "ML-KEM-768"
	keyWrapAES256GCM      = "AES-256-GCM"
	cryptoSuiteVersion    = 1
	keyWrapVersion        = 1
	kdfVersion            = 1
	kemVersion            = 1
)

// EncryptWithMode creates a format-v2 AES-256-GCM secret envelope. PQ modes
// encapsulate a shared secret with ML-KEM-768 and use HKDF-SHA-256 to derive
// the DEK wrapping key. The ML-KEM private seed is itself protected by the
// versioned project key; it is never stored in plaintext.
func EncryptWithMode(plaintext []byte, resource ResourceContext, projectKey []byte, projectKeyID string,
	projectKeyVersion uint32, mode string) (Envelope, error) {
	if len(plaintext) > MaxPlaintextSize || len(projectKey) != AES256KeySize || !validID(projectKeyID) || projectKeyVersion == 0 {
		return Envelope{}, errors.New("invalid encryption input")
	}
	if mode != CryptoModeClassical && mode != CryptoModePostQuantum && mode != CryptoModeHybrid {
		return Envelope{}, errors.New("unsupported ANUBIS crypto mode")
	}
	resource.FormatVersion = QuantumEnvelopeFormatVersion
	aad, err := CanonicalAAD(resource)
	if err != nil {
		return Envelope{}, err
	}
	dek := make([]byte, AES256KeySize)
	defer clear(dek)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return Envelope{}, errors.New("generate data encryption key")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return Envelope{}, errors.New("configure secret encryption cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, errors.New("configure secret encryption authentication")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Envelope{}, errors.New("generate secret encryption nonce")
	}
	var dekIDBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, dekIDBytes[:]); err != nil {
		return Envelope{}, errors.New("generate data key identifier")
	}
	dekID := hex.EncodeToString(dekIDBytes[:])
	envelope := Envelope{
		FormatVersion: QuantumEnvelopeFormatVersion, AADVersion: AADSchemaVersion,
		Algorithm: AlgorithmAES256GCM, CryptoMode: mode, CryptoSuiteVersion: cryptoSuiteVersion,
		KeyWrapAlgorithm: keyWrapAES256GCM, KeyWrapVersion: keyWrapVersion,
		KDFAlgorithm: "none", KEMAlgorithm: "none",
		ProjectKeyID: projectKeyID, ProjectKeyVersion: projectKeyVersion,
		DEKID: dekID, DEKVersion: 1, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, aad),
	}
	wrapContext := KeyWrapContext{
		OrganizationID: resource.OrganizationID, ProjectID: resource.ProjectID,
		ParentKeyID: projectKeyID, ParentKeyVersion: projectKeyVersion,
		ChildKeyID: dekID, ChildKeyVersion: 1, Purpose: "secret-version-dek",
	}
	if mode == CryptoModeClassical {
		envelope.WrappedDEK, err = WrapKey(projectKey, dek, wrapContext)
		if err != nil {
			return Envelope{}, err
		}
		return envelope, nil
	}

	decapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		return Envelope{}, errors.New("generate ML-KEM-768 key")
	}
	seed := decapsulationKey.Bytes()
	defer clear(seed)
	sharedSecret, kemCiphertext := decapsulationKey.EncapsulationKey().Encapsulate()
	defer clear(sharedSecret)
	if len(kemCiphertext) != mlkem.CiphertextSize768 {
		return Envelope{}, errors.New("ML-KEM-768 returned an invalid ciphertext")
	}
	envelope.KEMAlgorithm = KEMMLKEM768
	envelope.KEMVersion = kemVersion
	envelope.KEMCiphertext = kemCiphertext
	envelope.KDFAlgorithm = KDFHKDFSHA256
	envelope.KDFVersion = kdfVersion
	kemKeyID := kemKeyID(dekID)
	seedContext := kemSeedWrapContext(resource, projectKeyID, projectKeyVersion, kemKeyID)
	envelope.WrappedKEMSeed, err = WrapKey(projectKey, seed, seedContext)
	if err != nil {
		return Envelope{}, err
	}
	wrappingSecret := sharedSecret
	if mode == CryptoModeHybrid {
		wrappingSecret = make([]byte, 0, len(projectKey)+len(sharedSecret))
		wrappingSecret = append(wrappingSecret, projectKey...)
		wrappingSecret = append(wrappingSecret, sharedSecret...)
		defer clear(wrappingSecret)
	}
	wrappingKey, err := deriveDEKWrappingKey(wrappingSecret, aad, mode)
	if err != nil {
		return Envelope{}, err
	}
	defer clear(wrappingKey)
	kemWrapContext := kemDEKWrapContext(resource, kemKeyID, dekID)
	envelope.WrappedDEK, err = WrapKey(wrappingKey, dek, kemWrapContext)
	if err != nil {
		return Envelope{}, err
	}
	return envelope, nil
}

// RewrapDEK changes the project-key protection of a secret envelope without
// changing its ciphertext or crypto mode. It is used by project-key rotation.
func RewrapDEK(envelope Envelope, resource ResourceContext, oldProjectKey []byte,
	newProjectKeyID string, newProjectKeyVersion uint32, newProjectKey []byte) ([]byte, []byte, error) {
	if envelope.ProjectKeyID == "" || envelope.ProjectKeyVersion == 0 || len(oldProjectKey) != AES256KeySize ||
		!validID(newProjectKeyID) || newProjectKeyVersion == 0 || len(newProjectKey) != AES256KeySize {
		return nil, nil, errors.New("invalid DEK rewrap input")
	}
	resource.FormatVersion = envelope.FormatVersion
	oldContext := KeyWrapContext{
		OrganizationID: resource.OrganizationID, ProjectID: resource.ProjectID,
		ParentKeyID: envelope.ProjectKeyID, ParentKeyVersion: envelope.ProjectKeyVersion,
		ChildKeyID: envelope.DEKID, ChildKeyVersion: envelope.DEKVersion,
		Purpose: "secret-version-dek",
	}
	dek, err := unwrapEnvelopeDEK(envelope, resource, oldProjectKey, oldContext)
	if err != nil {
		return nil, nil, ErrEnvelopeAuthentication
	}
	defer clear(dek)

	if envelope.FormatVersion == EnvelopeFormatVersion || envelope.CryptoMode == CryptoModeClassical {
		newContext := oldContext
		newContext.ParentKeyID, newContext.ParentKeyVersion = newProjectKeyID, newProjectKeyVersion
		wrapped, err := WrapKey(newProjectKey, dek, newContext)
		if err != nil {
			return nil, nil, errors.New("wrap DEK with rotated project key")
		}
		return wrapped, nil, nil
	}

	kemKeyIDValue := kemKeyID(envelope.DEKID)
	seed, err := UnwrapKey(oldProjectKey, envelope.WrappedKEMSeed,
		kemSeedWrapContext(resource, envelope.ProjectKeyID, envelope.ProjectKeyVersion, kemKeyIDValue))
	if err != nil {
		return nil, nil, ErrEnvelopeAuthentication
	}
	defer clear(seed)
	decapsulationKey, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, nil, ErrEnvelopeAuthentication
	}
	sharedSecret, err := decapsulationKey.Decapsulate(envelope.KEMCiphertext)
	if err != nil {
		return nil, nil, ErrEnvelopeAuthentication
	}
	defer clear(sharedSecret)
	newSeedContext := kemSeedWrapContext(resource, newProjectKeyID, newProjectKeyVersion, kemKeyIDValue)
	wrappedSeed, err := WrapKey(newProjectKey, seed, newSeedContext)
	if err != nil {
		return nil, nil, errors.New("rewrap ML-KEM private seed")
	}
	if envelope.CryptoMode == CryptoModePostQuantum {
		return append([]byte(nil), envelope.WrappedDEK...), wrappedSeed, nil
	}
	if envelope.CryptoMode != CryptoModeHybrid {
		clear(wrappedSeed)
		return nil, nil, errors.New("unsupported envelope crypto mode")
	}
	aad, err := CanonicalAAD(resource)
	if err != nil {
		clear(wrappedSeed)
		return nil, nil, err
	}
	wrappingSecret := make([]byte, 0, len(newProjectKey)+len(sharedSecret))
	wrappingSecret = append(wrappingSecret, newProjectKey...)
	wrappingSecret = append(wrappingSecret, sharedSecret...)
	defer clear(wrappingSecret)
	wrappingKey, err := deriveDEKWrappingKey(wrappingSecret, aad, envelope.CryptoMode)
	if err != nil {
		clear(wrappedSeed)
		return nil, nil, err
	}
	defer clear(wrappingKey)
	wrappedDEK, err := WrapKey(wrappingKey, dek, kemDEKWrapContext(resource, kemKeyIDValue, envelope.DEKID))
	if err != nil {
		clear(wrappedSeed)
		return nil, nil, errors.New("rewrap hybrid DEK")
	}
	return wrappedDEK, wrappedSeed, nil
}

func unwrapEnvelopeDEK(envelope Envelope, resource ResourceContext, projectKey []byte, classicalContext KeyWrapContext) ([]byte, error) {
	if envelope.FormatVersion == EnvelopeFormatVersion {
		if envelope.CryptoMode != "" && envelope.CryptoMode != CryptoModeClassical {
			return nil, ErrEnvelopeAuthentication
		}
		return UnwrapKey(projectKey, envelope.WrappedDEK, classicalContext)
	}
	if envelope.FormatVersion != QuantumEnvelopeFormatVersion || envelope.CryptoSuiteVersion != cryptoSuiteVersion ||
		envelope.KeyWrapAlgorithm != keyWrapAES256GCM || envelope.KeyWrapVersion != keyWrapVersion {
		return nil, ErrEnvelopeAuthentication
	}
	if envelope.CryptoMode == CryptoModeClassical {
		if envelope.KDFAlgorithm != "none" || envelope.KDFVersion != 0 || envelope.KEMAlgorithm != "none" || envelope.KEMVersion != 0 ||
			len(envelope.KEMCiphertext) != 0 || len(envelope.WrappedKEMSeed) != 0 {
			return nil, ErrEnvelopeAuthentication
		}
		return UnwrapKey(projectKey, envelope.WrappedDEK, classicalContext)
	}
	if (envelope.CryptoMode != CryptoModePostQuantum && envelope.CryptoMode != CryptoModeHybrid) ||
		envelope.KDFAlgorithm != KDFHKDFSHA256 || envelope.KDFVersion != kdfVersion ||
		envelope.KEMAlgorithm != KEMMLKEM768 || envelope.KEMVersion != kemVersion ||
		len(envelope.KEMCiphertext) != mlkem.CiphertextSize768 || len(envelope.WrappedKEMSeed) != 1+12+mlkem.SeedSize+16 {
		return nil, ErrEnvelopeAuthentication
	}
	kemKeyIDValue := kemKeyID(envelope.DEKID)
	seed, err := UnwrapKey(projectKey, envelope.WrappedKEMSeed,
		kemSeedWrapContext(resource, envelope.ProjectKeyID, envelope.ProjectKeyVersion, kemKeyIDValue))
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	defer clear(seed)
	decapsulationKey, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	sharedSecret, err := decapsulationKey.Decapsulate(envelope.KEMCiphertext)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	defer clear(sharedSecret)
	wrappingSecret := sharedSecret
	if envelope.CryptoMode == CryptoModeHybrid {
		wrappingSecret = make([]byte, 0, len(projectKey)+len(sharedSecret))
		wrappingSecret = append(wrappingSecret, projectKey...)
		wrappingSecret = append(wrappingSecret, sharedSecret...)
		defer clear(wrappingSecret)
	}
	aad, err := CanonicalAAD(resource)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	wrappingKey, err := deriveDEKWrappingKey(wrappingSecret, aad, envelope.CryptoMode)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	defer clear(wrappingKey)
	return UnwrapKey(wrappingKey, envelope.WrappedDEK, kemDEKWrapContext(resource, kemKeyIDValue, envelope.DEKID))
}

func deriveDEKWrappingKey(secret, aad []byte, mode string) ([]byte, error) {
	salt := sha256.Sum256(aad)
	info := "RIVERGATE-ANUBIS-DEK-WRAP\x00v1\x00" + mode + "\x00" + KEMMLKEM768 + "\x00" + KDFHKDFSHA256
	return hkdf.Key(sha256.New, secret, salt[:], info, AES256KeySize)
}

func kemKeyID(dekID string) string { return "mlkem768-" + dekID }

func kemSeedWrapContext(resource ResourceContext, parentID string, parentVersion uint32, kemID string) KeyWrapContext {
	return KeyWrapContext{OrganizationID: resource.OrganizationID, ProjectID: resource.ProjectID,
		ParentKeyID: parentID, ParentKeyVersion: parentVersion, ChildKeyID: kemID,
		ChildKeyVersion: 1, Purpose: "secret-version-mlkem768-seed-v1"}
}

func kemDEKWrapContext(resource ResourceContext, kemID, dekID string) KeyWrapContext {
	return KeyWrapContext{OrganizationID: resource.OrganizationID, ProjectID: resource.ProjectID,
		ParentKeyID: kemID, ParentKeyVersion: 1, ChildKeyID: dekID,
		ChildKeyVersion: 1, Purpose: "secret-version-dek-mlkem768-v1"}
}
