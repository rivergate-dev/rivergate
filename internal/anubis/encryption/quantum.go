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
	CryptoModeClassical      = "classical"
	CryptoModePostQuantum    = "post-quantum"
	CryptoModeHybrid         = "hybrid"
	KDFHKDFSHA256            = "HKDF-SHA-256"
	KEMMLKEM768              = "ML-KEM-768"
	keyWrapAES256GCM         = "AES-256-GCM"
	cryptoSuiteVersion       = 2
	legacyCryptoSuiteVersion = 1
	keyWrapVersion           = 1
	kdfVersion               = 1
	kemVersion               = 1
)

type KEMSeedProtector struct {
	Type    string
	ID      string
	Version uint32
	Key     []byte
}

// EncryptWithMode is the suite-1 compatibility writer for callers that only
// have a project key. New secret writes must use EncryptWithModeAndSeedProtector
// so the ML-KEM seed is protected by the organization KEK.
func EncryptWithMode(plaintext []byte, resource ResourceContext, projectKey []byte, projectKeyID string,
	projectKeyVersion uint32, mode string) (Envelope, error) {
	return encryptWithMode(plaintext, resource, projectKey, projectKeyID, projectKeyVersion, mode,
		legacyCryptoSuiteVersion, KEMSeedProtector{Type: "project_key", ID: projectKeyID, Version: projectKeyVersion, Key: projectKey})
}

// EncryptWithModeAndSeedProtector uses a separately scoped KEK to protect the
// ML-KEM private seed. Hybrid suite v2 applies two independent authenticated
// wraps to the DEK instead of combining the project key and KEM secret.
func EncryptWithModeAndSeedProtector(plaintext []byte, resource ResourceContext, projectKey []byte,
	projectKeyID string, projectKeyVersion uint32, mode string, protector KEMSeedProtector) (Envelope, error) {
	return encryptWithMode(plaintext, resource, projectKey, projectKeyID, projectKeyVersion, mode,
		cryptoSuiteVersion, protector)
}

func encryptWithMode(plaintext []byte, resource ResourceContext, projectKey []byte, projectKeyID string,
	projectKeyVersion uint32, mode string, suiteVersion int, protector KEMSeedProtector) (Envelope, error) {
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
		Algorithm: AlgorithmAES256GCM, CryptoMode: mode, CryptoSuiteVersion: uint16(suiteVersion),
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
	if len(protector.Key) != AES256KeySize || !validID(protector.ID) || protector.Version == 0 ||
		(protector.Type != "project_key" && protector.Type != "organization_kek") {
		return Envelope{}, errors.New("invalid ML-KEM seed protector")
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
	seedContext := kemSeedWrapContext(resource, protector.ID, protector.Version, kemKeyID)
	envelope.WrappedKEMSeed, err = WrapKey(protector.Key, seed, seedContext)
	if err != nil {
		return Envelope{}, err
	}
	envelope.KEMSeedKeyType, envelope.KEMSeedKeyID, envelope.KEMSeedKeyVersion = protector.Type, protector.ID, protector.Version
	wrappingKey, err := deriveDEKWrappingKey(sharedSecret, aad, mode, suiteVersion)
	if err != nil {
		return Envelope{}, err
	}
	defer clear(wrappingKey)
	kemWrapContext := kemDEKWrapContext(resource, kemKeyID, dekID)
	if mode == CryptoModeHybrid && suiteVersion == cryptoSuiteVersion {
		classicalWrapped, wrapErr := WrapKey(projectKey, dek, wrapContext)
		if wrapErr != nil {
			return Envelope{}, wrapErr
		}
		defer clear(classicalWrapped)
		envelope.WrappedDEK, err = WrapKey(wrappingKey, classicalWrapped, kemWrapContext)
	} else {
		envelope.WrappedDEK, err = WrapKey(wrappingKey, dek, kemWrapContext)
	}
	if err != nil {
		return Envelope{}, err
	}
	return envelope, nil
}

// RewrapDEK changes the project-key protection of a secret envelope without
// changing its ciphertext or crypto mode. It is used by project-key rotation.
func RewrapDEK(envelope Envelope, resource ResourceContext, oldProjectKey []byte,
	newProjectKeyID string, newProjectKeyVersion uint32, newProjectKey []byte) ([]byte, []byte, error) {
	protector := KEMSeedProtector{Type: "project_key", ID: envelope.ProjectKeyID, Version: envelope.ProjectKeyVersion, Key: oldProjectKey}
	return RewrapDEKWithSeedProtector(envelope, resource, oldProjectKey, protector,
		newProjectKeyID, newProjectKeyVersion, newProjectKey)
}

func RewrapDEKWithSeedProtector(envelope Envelope, resource ResourceContext, oldProjectKey []byte,
	protector KEMSeedProtector, newProjectKeyID string, newProjectKeyVersion uint32,
	newProjectKey []byte) ([]byte, []byte, error) {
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
	dek, err := unwrapEnvelopeDEK(envelope, resource, oldProjectKey, protector, oldContext)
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

	seedKey := protector.Key
	if envelope.CryptoSuiteVersion == legacyCryptoSuiteVersion {
		seedKey = oldProjectKey
		protector = KEMSeedProtector{Type: "project_key", ID: envelope.ProjectKeyID, Version: envelope.ProjectKeyVersion, Key: oldProjectKey}
	}
	if protector.Type != envelope.KEMSeedKeyType || protector.ID != envelope.KEMSeedKeyID || protector.Version != envelope.KEMSeedKeyVersion || len(seedKey) != AES256KeySize {
		return nil, nil, errors.New("invalid ML-KEM seed key reference during rotation")
	}
	kemKeyIDValue := kemKeyID(envelope.DEKID)
	seed, err := UnwrapKey(seedKey, envelope.WrappedKEMSeed,
		kemSeedWrapContext(resource, envelope.KEMSeedKeyID, envelope.KEMSeedKeyVersion, kemKeyIDValue))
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
	var wrappedSeed []byte
	if envelope.KEMSeedKeyType == "project_key" {
		newSeedContext := kemSeedWrapContext(resource, newProjectKeyID, newProjectKeyVersion, kemKeyIDValue)
		wrappedSeed, err = WrapKey(newProjectKey, seed, newSeedContext)
		if err != nil {
			return nil, nil, errors.New("rewrap ML-KEM private seed")
		}
	} else {
		wrappedSeed = append([]byte(nil), envelope.WrappedKEMSeed...)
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
	wrappingKey, err := deriveDEKWrappingKey(sharedSecret, aad, envelope.CryptoMode, int(envelope.CryptoSuiteVersion))
	if err != nil {
		clear(wrappedSeed)
		return nil, nil, err
	}
	defer clear(wrappingKey)
	var wrappedDEK []byte
	if envelope.CryptoSuiteVersion == cryptoSuiteVersion {
		classicalContext := oldContext
		classicalContext.ParentKeyID, classicalContext.ParentKeyVersion = newProjectKeyID, newProjectKeyVersion
		classicalWrapped, wrapErr := WrapKey(newProjectKey, dek, classicalContext)
		if wrapErr != nil {
			clear(wrappedSeed)
			return nil, nil, errors.New("rewrap hybrid DEK with rotated project key")
		}
		defer clear(classicalWrapped)
		wrappedDEK, err = WrapKey(wrappingKey, classicalWrapped, kemDEKWrapContext(resource, kemKeyIDValue, envelope.DEKID))
	} else {
		wrappingSecret := make([]byte, 0, len(newProjectKey)+len(sharedSecret))
		wrappingSecret = append(wrappingSecret, newProjectKey...)
		wrappingSecret = append(wrappingSecret, sharedSecret...)
		defer clear(wrappingSecret)
		legacyWrappingKey, deriveErr := deriveDEKWrappingKey(wrappingSecret, aad, envelope.CryptoMode, legacyCryptoSuiteVersion)
		if deriveErr != nil {
			clear(wrappedSeed)
			return nil, nil, deriveErr
		}
		defer clear(legacyWrappingKey)
		wrappedDEK, err = WrapKey(legacyWrappingKey, dek, kemDEKWrapContext(resource, kemKeyIDValue, envelope.DEKID))
	}
	if err != nil {
		clear(wrappedSeed)
		return nil, nil, errors.New("rewrap hybrid DEK")
	}
	return wrappedDEK, wrappedSeed, nil
}

func unwrapEnvelopeDEK(envelope Envelope, resource ResourceContext, projectKey []byte,
	protector KEMSeedProtector, classicalContext KeyWrapContext) ([]byte, error) {
	if envelope.FormatVersion == EnvelopeFormatVersion {
		if envelope.CryptoMode != "" && envelope.CryptoMode != CryptoModeClassical {
			return nil, ErrEnvelopeAuthentication
		}
		return UnwrapKey(projectKey, envelope.WrappedDEK, classicalContext)
	}
	if envelope.FormatVersion != QuantumEnvelopeFormatVersion ||
		(envelope.CryptoSuiteVersion != cryptoSuiteVersion && envelope.CryptoSuiteVersion != legacyCryptoSuiteVersion) ||
		envelope.KeyWrapAlgorithm != keyWrapAES256GCM || envelope.KeyWrapVersion != keyWrapVersion {
		return nil, ErrEnvelopeAuthentication
	}
	if envelope.CryptoMode == CryptoModeClassical {
		if envelope.KDFAlgorithm != "none" || envelope.KDFVersion != 0 || envelope.KEMAlgorithm != "none" || envelope.KEMVersion != 0 ||
			len(envelope.KEMCiphertext) != 0 || len(envelope.WrappedKEMSeed) != 0 || envelope.KEMSeedKeyType != "" ||
			envelope.KEMSeedKeyID != "" || envelope.KEMSeedKeyVersion != 0 || len(envelope.WrappedDEK) != 1+12+32+16 {
			return nil, ErrEnvelopeAuthentication
		}
		return UnwrapKey(projectKey, envelope.WrappedDEK, classicalContext)
	}
	if (envelope.CryptoMode != CryptoModePostQuantum && envelope.CryptoMode != CryptoModeHybrid) ||
		envelope.KDFAlgorithm != KDFHKDFSHA256 || envelope.KDFVersion != kdfVersion ||
		envelope.KEMAlgorithm != KEMMLKEM768 || envelope.KEMVersion != kemVersion ||
		len(envelope.KEMCiphertext) != mlkem.CiphertextSize768 || len(envelope.WrappedKEMSeed) != 1+12+mlkem.SeedSize+16 ||
		(envelope.CryptoSuiteVersion == legacyCryptoSuiteVersion && (envelope.KEMSeedKeyType != "project_key" ||
			envelope.KEMSeedKeyID != envelope.ProjectKeyID || envelope.KEMSeedKeyVersion != envelope.ProjectKeyVersion)) ||
		(envelope.CryptoSuiteVersion == cryptoSuiteVersion && (envelope.KEMSeedKeyType != "organization_kek" ||
			envelope.KEMSeedKeyID == "" || envelope.KEMSeedKeyVersion == 0)) ||
		len(protector.Key) != AES256KeySize || protector.Type != envelope.KEMSeedKeyType ||
		protector.ID != envelope.KEMSeedKeyID || protector.Version != envelope.KEMSeedKeyVersion {
		return nil, ErrEnvelopeAuthentication
	}
	kemKeyIDValue := kemKeyID(envelope.DEKID)
	seed, err := UnwrapKey(protector.Key, envelope.WrappedKEMSeed,
		kemSeedWrapContext(resource, envelope.KEMSeedKeyID, envelope.KEMSeedKeyVersion, kemKeyIDValue))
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
	aad, err := CanonicalAAD(resource)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	wrappingKey, err := deriveDEKWrappingKey(sharedSecret, aad, envelope.CryptoMode, int(envelope.CryptoSuiteVersion))
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	defer clear(wrappingKey)
	kemContext := kemDEKWrapContext(resource, kemKeyIDValue, envelope.DEKID)
	if envelope.CryptoMode == CryptoModeHybrid && envelope.CryptoSuiteVersion == cryptoSuiteVersion {
		classicalWrapped, err := UnwrapKey(wrappingKey, envelope.WrappedDEK, kemContext)
		if err != nil {
			return nil, ErrEnvelopeAuthentication
		}
		defer clear(classicalWrapped)
		return UnwrapKey(projectKey, classicalWrapped, classicalContext)
	}
	if envelope.CryptoMode == CryptoModeHybrid {
		wrappingSecret := make([]byte, 0, len(projectKey)+len(sharedSecret))
		wrappingSecret = append(wrappingSecret, projectKey...)
		wrappingSecret = append(wrappingSecret, sharedSecret...)
		defer clear(wrappingSecret)
		legacyWrappingKey, err := deriveDEKWrappingKey(wrappingSecret, aad, envelope.CryptoMode, legacyCryptoSuiteVersion)
		if err != nil {
			return nil, ErrEnvelopeAuthentication
		}
		defer clear(legacyWrappingKey)
		return UnwrapKey(legacyWrappingKey, envelope.WrappedDEK, kemContext)
	}
	return UnwrapKey(wrappingKey, envelope.WrappedDEK, kemContext)
}

func deriveDEKWrappingKey(secret, aad []byte, mode string, suiteVersion int) ([]byte, error) {
	salt := sha256.Sum256(aad)
	infoVersion := suiteVersion
	info := "RIVERGATE-ANUBIS-DEK-WRAP\x00v1\x00" + mode + "\x00" + KEMMLKEM768 + "\x00" + KDFHKDFSHA256
	if infoVersion == cryptoSuiteVersion {
		info = "RIVERGATE-ANUBIS-DEK-WRAP\x00v2\x00" + mode + "\x00" + KEMMLKEM768 + "\x00" + KDFHKDFSHA256
	}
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
