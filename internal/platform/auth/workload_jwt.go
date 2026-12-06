package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	maxWorkloadJWTBytes = 16 * 1024
	maxJWKSBytes        = 64 * 1024
	maxJWKSKeys         = 128
)

type workloadJWTHeader struct {
	Algorithm string   `json:"alg"`
	KeyID     string   `json:"kid"`
	Type      string   `json:"typ"`
	Critical  []string `json:"crit"`
}

type workloadJWTClaims struct {
	Issuer     string          `json:"iss"`
	Subject    string          `json:"sub"`
	Audience   json.RawMessage `json:"aud"`
	ExpiresAt  json.Number     `json:"exp"`
	NotBefore  json.Number     `json:"nbf"`
	IssuedAt   json.Number     `json:"iat"`
	Kubernetes struct {
		Namespace      string `json:"namespace"`
		ServiceAccount struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
	} `json:"kubernetes.io"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KeyID     string `json:"kid"`
	KeyType   string `json:"kty"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
	Curve     string `json:"crv"`
	X         string `json:"x"`
	Y         string `json:"y"`
}

type jwksCacheEntry struct {
	keys      map[string]jwk
	expiresAt time.Time
	fetchedAt time.Time
}

var workloadJWKSCache = struct {
	sync.Mutex
	entries map[string]jwksCacheEntry
}{entries: make(map[string]jwksCacheEntry)}

var jwksHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type verifiedWorkload struct {
	Namespace          string
	ServiceAccountName string
	ServiceAccountUID  string
}

func validateProjectedServiceAccountJWT(ctx context.Context, issuer, jwksURL, audience, raw string) (verifiedWorkload, error) {
	if len(raw) == 0 || len(raw) > maxWorkloadJWTBytes {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	parts := splitJWT(raw)
	if len(parts) != 3 {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerBytes) > 4096 {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	var header workloadJWTHeader
	if json.Unmarshal(headerBytes, &header) != nil || header.KeyID == "" || header.Type != "JWT" || len(header.Critical) != 0 {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(claimsBytes) > 8192 {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(claimsBytes))
	decoder.UseNumber()
	var claims workloadJWTClaims
	if decoder.Decode(&claims) != nil || decoder.Decode(new(any)) != io.EOF {
		return verifiedWorkload{}, errors.New("workload JWT is invalid")
	}
	if claims.Issuer != issuer || claims.Subject == "" || claims.Kubernetes.Namespace == "" ||
		claims.Kubernetes.ServiceAccount.Name == "" || claims.Kubernetes.ServiceAccount.UID == "" {
		return verifiedWorkload{}, errors.New("workload JWT claims are invalid")
	}
	const subjectPrefix = "system:serviceaccount:"
	wantSubject := subjectPrefix + claims.Kubernetes.Namespace + ":" + claims.Kubernetes.ServiceAccount.Name
	if claims.Subject != wantSubject || !workloadAudienceMatches(claims.Audience, audience) {
		return verifiedWorkload{}, errors.New("workload JWT identity is invalid")
	}
	now := time.Now().UTC()
	exp, err := claims.ExpiresAt.Int64()
	if err != nil || time.Unix(exp, 0).Before(now.Add(-30*time.Second)) {
		return verifiedWorkload{}, errors.New("workload JWT has expired")
	}
	nbf, err := claims.NotBefore.Int64()
	if err != nil || time.Unix(nbf, 0).After(now.Add(30*time.Second)) {
		return verifiedWorkload{}, errors.New("workload JWT is not yet valid")
	}
	iat, err := claims.IssuedAt.Int64()
	if err != nil || time.Unix(iat, 0).After(now.Add(30*time.Second)) || exp <= iat || time.Unix(exp, 0).Sub(time.Unix(iat, 0)) > time.Hour {
		return verifiedWorkload{}, errors.New("workload JWT lifetime is invalid")
	}
	key, err := workloadJWK(ctx, jwksURL, header.KeyID, header.Algorithm)
	if err != nil || verifyWorkloadJWTSignature(header.Algorithm, key, parts[0]+"."+parts[1], parts[2]) != nil {
		return verifiedWorkload{}, errors.New("workload JWT signature is invalid")
	}
	return verifiedWorkload{Namespace: claims.Kubernetes.Namespace,
		ServiceAccountName: claims.Kubernetes.ServiceAccount.Name,
		ServiceAccountUID:  claims.Kubernetes.ServiceAccount.UID}, nil
}

func splitJWT(raw string) []string {
	first := -1
	second := -1
	for i := 0; i < len(raw); i++ {
		if raw[i] == '.' {
			if first < 0 {
				first = i
			} else if second < 0 {
				second = i
			} else {
				return nil
			}
		}
	}
	if first <= 0 || second <= first+1 || second == len(raw)-1 {
		return nil
	}
	return []string{raw[:first], raw[first+1 : second], raw[second+1:]}
}

func workloadAudienceMatches(raw json.RawMessage, expected string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == expected
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || len(many) != 1 {
		return false
	}
	return many[0] == expected
}

func workloadJWK(ctx context.Context, endpoint, kid, algorithm string) (jwk, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return jwk{}, errors.New("JWKS endpoint is invalid")
	}
	now := time.Now().UTC()
	workloadJWKSCache.Lock()
	entry, ok := workloadJWKSCache.entries[endpoint]
	refresh := !ok || !now.Before(entry.expiresAt)
	if ok && !refresh {
		if key, found := entry.keys[kid]; found && (key.Algorithm == "" || key.Algorithm == algorithm) &&
			(key.Use == "" || key.Use == "sig") {
			workloadJWKSCache.Unlock()
			return key, nil
		}
		if now.Sub(entry.fetchedAt) < 15*time.Second {
			workloadJWKSCache.Unlock()
			return jwk{}, errors.New("JWKS signing key is unavailable")
		}
		refresh = true
	}
	workloadJWKSCache.Unlock()
	if refresh {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return jwk{}, errors.New("JWKS request is invalid")
		}
		request.Header.Set("Accept", "application/json")
		response, err := jwksHTTPClient.Do(request)
		if err != nil {
			return jwk{}, errors.New("JWKS endpoint is unavailable")
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || response.ContentLength > maxJWKSBytes {
			return jwk{}, errors.New("JWKS endpoint returned an invalid response")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxJWKSBytes+1))
		if err != nil || len(body) > maxJWKSBytes {
			return jwk{}, errors.New("JWKS response is too large")
		}
		var document jwksDocument
		if json.Unmarshal(body, &document) != nil ||
			len(document.Keys) == 0 || len(document.Keys) > maxJWKSKeys {
			return jwk{}, errors.New("JWKS document is invalid")
		}
		keys := make(map[string]jwk, len(document.Keys))
		for _, key := range document.Keys {
			if key.KeyID == "" || (key.Use != "" && key.Use != "sig") {
				continue
			}
			if _, exists := keys[key.KeyID]; exists {
				return jwk{}, errors.New("JWKS contains duplicate signing key identifiers")
			}
			keys[key.KeyID] = key
		}
		entry = jwksCacheEntry{keys: keys, fetchedAt: now, expiresAt: now.Add(5 * time.Minute)}
		workloadJWKSCache.Lock()
		if len(workloadJWKSCache.entries) >= 256 {
			for cachedURL, cached := range workloadJWKSCache.entries {
				if !now.Before(cached.expiresAt) {
					delete(workloadJWKSCache.entries, cachedURL)
				}
			}
		}
		if len(workloadJWKSCache.entries) < 256 {
			workloadJWKSCache.entries[endpoint] = entry
		}
		workloadJWKSCache.Unlock()
	}
	key, ok := entry.keys[kid]
	if !ok || (key.Algorithm != "" && key.Algorithm != algorithm) || (key.Use != "" && key.Use != "sig") {
		return jwk{}, errors.New("JWKS signing key is unavailable")
	}
	return key, nil
}

func verifyWorkloadJWTSignature(algorithm string, key jwk, signed, encodedSignature string) error {
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) == 0 || len(signature) > 2048 {
		return errors.New("JWT signature encoding is invalid")
	}
	message := []byte(signed)
	switch algorithm {
	case "RS256":
		publicKey, err := parseRSAJWK(key)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature)
	case "ES256":
		publicKey, err := parseECJWK(key)
		if err != nil || len(signature) != 64 {
			return errors.New("JWT EC key is invalid")
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		digest := sha256.Sum256(message)
		if !ecdsa.Verify(publicKey, digest[:], r, s) {
			return errors.New("JWT signature verification failed")
		}
		return nil
	case "EdDSA":
		if key.KeyType != "OKP" || key.Curve != "Ed25519" {
			return errors.New("JWT EdDSA key is invalid")
		}
		publicBytes, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil || len(publicBytes) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(publicBytes), message, signature) {
			return errors.New("JWT signature verification failed")
		}
		return nil
	default:
		return errors.New("JWT signature algorithm is not supported")
	}
}

func parseRSAJWK(key jwk) (*rsa.PublicKey, error) {
	if key.KeyType != "RSA" {
		return nil, errors.New("JWT RSA key is invalid")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(key.Modulus)
	if err != nil || len(nBytes) < 256 || len(nBytes) > 1024 {
		return nil, errors.New("JWT RSA modulus is invalid")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.Exponent)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, errors.New("JWT RSA exponent is invalid")
	}
	exponent := new(big.Int).SetBytes(eBytes)
	if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64()%2 == 0 {
		return nil, errors.New("JWT RSA exponent is invalid")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(exponent.Int64())}, nil
}

func parseECJWK(key jwk) (*ecdsa.PublicKey, error) {
	if key.KeyType != "EC" || key.Curve != "P-256" {
		return nil, errors.New("JWT EC key is invalid")
	}
	xBytes, errX := base64.RawURLEncoding.DecodeString(key.X)
	yBytes, errY := base64.RawURLEncoding.DecodeString(key.Y)
	if errX != nil || errY != nil || len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("JWT EC key is invalid")
	}
	x, y := new(big.Int).SetBytes(xBytes), new(big.Int).SetBytes(yBytes)
	public := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !public.Curve.IsOnCurve(x, y) {
		return nil, errors.New("JWT EC point is invalid")
	}
	return public, nil
}
