package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
)

const (
	OIDCFlowTTL    = 5 * time.Minute
	maxOIDCFlowTTL = 10 * time.Minute
)

var ErrOIDCFlowUnavailable = errors.New("OIDC login flow is unavailable or expired")

type FlowCache interface {
	SetNX(context.Context, string, []byte, time.Duration) (bool, error)
	GetDel(context.Context, string) ([]byte, error)
}

type FlowStore struct {
	cache FlowCache
	root  keyprovider.Provider
}

type FlowCredentials struct {
	State           string
	Nonce           string
	Verifier        string
	ProviderVersion uint32
}

type encryptedFlow struct {
	RootKeyID      string `json:"root_key_id"`
	RootKeyVersion uint32 `json:"root_key_version"`
	WrappedKey     []byte `json:"wrapped_key"`
	Nonce          []byte `json:"nonce"`
	Ciphertext     []byte `json:"ciphertext"`
}

type flowPayload struct {
	Nonce              string `json:"nonce"`
	Verifier           string `json:"verifier"`
	BrowserBindingHash string `json:"browser_binding_hash"`
	ProviderVersion    uint32 `json:"provider_version"`
}

func NewFlowStore(cache FlowCache, root keyprovider.Provider) (*FlowStore, error) {
	if cache == nil || root == nil {
		return nil, errors.New("auth-flow cache and root key provider are required")
	}
	return &FlowStore{cache: cache, root: root}, nil
}

func (s *FlowStore) Create(ctx context.Context, browserBinding string, ttl time.Duration) (FlowCredentials, error) {
	return s.CreateForProvider(ctx, browserBinding, ttl, 0)
}

func (s *FlowStore) CreateForProvider(ctx context.Context, browserBinding string, ttl time.Duration, providerVersion uint32) (FlowCredentials, error) {
	if !validOpaque(browserBinding) || ttl <= 0 || ttl > maxOIDCFlowTTL {
		return FlowCredentials{}, errors.New("invalid OIDC flow parameters")
	}
	state, err := randomOpaque(32)
	if err != nil {
		return FlowCredentials{}, err
	}
	nonce, err := randomOpaque(32)
	if err != nil {
		return FlowCredentials{}, err
	}
	verifier, err := randomOpaque(32)
	if err != nil {
		return FlowCredentials{}, err
	}
	stateHash := hashHex(state)
	payload, err := json.Marshal(flowPayload{
		Nonce: nonce, Verifier: verifier, BrowserBindingHash: hashHex(browserBinding), ProviderVersion: providerVersion,
	})
	if err != nil {
		return FlowCredentials{}, errors.New("encode OIDC flow")
	}
	flowKey, err := randomKey()
	if err != nil {
		return FlowCredentials{}, err
	}
	defer clear(flowKey)
	rootRef := s.root.ActiveKey()
	flowKeyID := "oidc-flow-" + stateHash
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: "rivergate-system", ParentKeyID: rootRef.ID,
		ParentKeyVersion: rootRef.Version, ChildKeyID: flowKeyID,
		ChildKeyVersion: 1, Purpose: "oidc-login-flow",
	}
	wrappedKey, err := s.root.Wrap(ctx, rootRef, flowKey, wrapContext)
	if err != nil {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	associatedData := []byte("RIVERGATE-OIDC-FLOW\x00" + stateHash)
	nonceBytes, ciphertext, err := cryptography.Seal(flowKey, payload, associatedData)
	clear(payload)
	if err != nil {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	serialized, err := json.Marshal(encryptedFlow{
		RootKeyID: rootRef.ID, RootKeyVersion: rootRef.Version,
		WrappedKey: wrappedKey, Nonce: nonceBytes, Ciphertext: ciphertext,
	})
	if err != nil || len(serialized) > 16*1024 {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	stored, err := s.cache.SetNX(ctx, "auth:oidc:"+stateHash, serialized, ttl)
	if err != nil || !stored {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	return FlowCredentials{State: state, Nonce: nonce, Verifier: verifier, ProviderVersion: providerVersion}, nil
}

// Consume atomically deletes the flow before decoding it, so replay cannot retry a callback.
func (s *FlowStore) Consume(ctx context.Context, state, browserBinding string) (FlowCredentials, error) {
	if !validOpaque(state) || !validOpaque(browserBinding) {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	stateHash := hashHex(state)
	serialized, err := s.cache.GetDel(ctx, "auth:oidc:"+stateHash)
	if err != nil || len(serialized) == 0 || len(serialized) > 16*1024 {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	var encrypted encryptedFlow
	decoder := json.NewDecoder(bytes.NewReader(serialized))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&encrypted); err != nil || decoder.Decode(new(any)) != io.EOF {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	if encrypted.RootKeyID == "" || encrypted.RootKeyVersion == 0 || len(encrypted.Nonce) != 12 || len(encrypted.Ciphertext) < 16 {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	rootRef := keyprovider.Reference{ID: encrypted.RootKeyID, Version: encrypted.RootKeyVersion}
	flowKeyID := "oidc-flow-" + stateHash
	wrapContext := cryptography.KeyWrapContext{
		OrganizationID: "rivergate-system", ParentKeyID: rootRef.ID,
		ParentKeyVersion: rootRef.Version, ChildKeyID: flowKeyID,
		ChildKeyVersion: 1, Purpose: "oidc-login-flow",
	}
	flowKey, err := s.root.Unwrap(ctx, rootRef, encrypted.WrappedKey, wrapContext)
	if err != nil || len(flowKey) != 32 {
		clear(flowKey)
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	defer clear(flowKey)
	payloadBytes, err := cryptography.Open(flowKey, encrypted.Nonce, encrypted.Ciphertext, []byte("RIVERGATE-OIDC-FLOW\x00"+stateHash))
	if err != nil {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	defer clear(payloadBytes)
	var payload flowPayload
	payloadDecoder := json.NewDecoder(bytes.NewReader(payloadBytes))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&payload); err != nil || payloadDecoder.Decode(new(any)) != io.EOF ||
		!validOpaque(payload.Nonce) || !validOpaque(payload.Verifier) || len(payload.BrowserBindingHash) != sha256.Size*2 {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	wantBinding := hashHex(browserBinding)
	if subtle.ConstantTimeCompare([]byte(payload.BrowserBindingHash), []byte(wantBinding)) != 1 {
		return FlowCredentials{}, ErrOIDCFlowUnavailable
	}
	return FlowCredentials{State: state, Nonce: payload.Nonce, Verifier: payload.Verifier, ProviderVersion: payload.ProviderVersion}, nil
}

func randomOpaque(size int) (string, error) {
	data := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, data); err != nil {
		clear(data)
		return "", errors.New("generate OIDC flow token")
	}
	value := base64.RawURLEncoding.EncodeToString(data)
	clear(data)
	return value, nil
}

func randomKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		clear(key)
		return nil, errors.New("generate OIDC flow encryption key")
	}
	return key, nil
}

func hashHex(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
