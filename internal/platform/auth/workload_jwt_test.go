package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWorkloadAudienceRequiresOnlyRivergateAudience(t *testing.T) {
	if !workloadAudienceMatches(json.RawMessage(`"rivergate"`), "rivergate") {
		t.Fatal("single audience was rejected")
	}
	if !workloadAudienceMatches(json.RawMessage(`["rivergate"]`), "rivergate") {
		t.Fatal("single-element audience array was rejected")
	}
	if workloadAudienceMatches(json.RawMessage(`["rivergate","kubernetes.default.svc"]`), "rivergate") {
		t.Fatal("token with an extra audience was accepted")
	}
	if workloadAudienceMatches(json.RawMessage(`[]`), "rivergate") {
		t.Fatal("empty audience was accepted")
	}
}

func TestSplitJWT(t *testing.T) {
	for _, value := range []string{"", "a.b", ".b.c", "a..c", "a.b.", "a.b.c.d"} {
		if parts := splitJWT(value); parts != nil {
			t.Fatalf("splitJWT(%q) = %#v, want nil", value, parts)
		}
	}
	parts := splitJWT("header.payload.signature")
	if len(parts) != 3 || parts[0] != "header" || parts[1] != "payload" || parts[2] != "signature" {
		t.Fatalf("unexpected JWT parts: %#v", parts)
	}
}

func TestVerifyWorkloadJWTSignatures(t *testing.T) {
	t.Run("RS256", func(t *testing.T) {
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("header.payload")
		digest := sha256.Sum256(message)
		signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		key := jwk{KeyType: "RSA", Modulus: base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
			Exponent: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())}
		if err := verifyWorkloadJWTSignature("RS256", key, string(message), base64.RawURLEncoding.EncodeToString(signature)); err != nil {
			t.Fatalf("valid RS256 signature rejected: %v", err)
		}
	})

	t.Run("ES256", func(t *testing.T) {
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("header.payload")
		digest := sha256.Sum256(message)
		r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature := make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
		key := jwk{KeyType: "EC", Curve: "P-256", X: base64.RawURLEncoding.EncodeToString(privateKey.X.Bytes()),
			Y: base64.RawURLEncoding.EncodeToString(privateKey.Y.Bytes())}
		key.X = base64.RawURLEncoding.EncodeToString(pad32(privateKey.X.Bytes()))
		key.Y = base64.RawURLEncoding.EncodeToString(pad32(privateKey.Y.Bytes()))
		if err := verifyWorkloadJWTSignature("ES256", key, string(message), base64.RawURLEncoding.EncodeToString(signature)); err != nil {
			t.Fatalf("valid ES256 signature rejected: %v", err)
		}
	})

	t.Run("EdDSA", func(t *testing.T) {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("header.payload")
		signature := ed25519.Sign(privateKey, message)
		key := jwk{KeyType: "OKP", Curve: "Ed25519", X: base64.RawURLEncoding.EncodeToString(publicKey)}
		if err := verifyWorkloadJWTSignature("EdDSA", key, string(message), base64.RawURLEncoding.EncodeToString(signature)); err != nil {
			t.Fatalf("valid EdDSA signature rejected: %v", err)
		}
	})
}

func TestValidateProjectedServiceAccountJWT(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "cluster-key-1"
	jwks := jwksDocument{Keys: []jwk{{KeyID: kid, KeyType: "RSA", Algorithm: "RS256", Use: "sig",
		Modulus:  base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes()),
		Exponent: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())}}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer server.Close()
	previousClient := jwksHTTPClient
	previousCache := workloadJWKSCache.entries
	jwksHTTPClient = server.Client()
	workloadJWKSCache.Lock()
	workloadJWKSCache.entries = make(map[string]jwksCacheEntry)
	workloadJWKSCache.Unlock()
	t.Cleanup(func() {
		jwksHTTPClient = previousClient
		workloadJWKSCache.Lock()
		workloadJWKSCache.entries = previousCache
		workloadJWKSCache.Unlock()
	})

	now := time.Now().UTC()
	claims := map[string]any{
		"iss": "https://cluster.example.com",
		"sub": "system:serviceaccount:payments:rivergate-operator",
		"aud": []string{"rivergate"},
		"exp": now.Add(20 * time.Minute).Unix(),
		"nbf": now.Add(-time.Second).Unix(),
		"iat": now.Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      "payments",
			"serviceaccount": map[string]string{"name": "rivergate-operator", "uid": "service-account-uid"},
		},
	}
	token := signTestWorkloadJWT(t, privateKey, kid, claims)
	verified, err := validateProjectedServiceAccountJWT(t.Context(), "https://cluster.example.com", server.URL, "rivergate", token)
	if err != nil {
		t.Fatalf("valid projected token rejected: %v", err)
	}
	if verified.Namespace != "payments" || verified.ServiceAccountName != "rivergate-operator" || verified.ServiceAccountUID != "service-account-uid" {
		t.Fatalf("unexpected workload identity: %#v", verified)
	}

	if _, err := validateProjectedServiceAccountJWT(t.Context(), "https://other.example.com", server.URL, "rivergate", token); err == nil {
		t.Fatal("token with the wrong configured issuer was accepted")
	}
	claims["aud"] = []string{"rivergate", "kubernetes.default.svc"}
	if _, err := validateProjectedServiceAccountJWT(t.Context(), "https://cluster.example.com", server.URL, "rivergate", signTestWorkloadJWT(t, privateKey, kid, claims)); err == nil {
		t.Fatal("token with extra audience was accepted")
	}
}

func signTestWorkloadJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(workloadJWTHeader{Algorithm: "RS256", KeyID: kid, Type: "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s.%s", message, base64.RawURLEncoding.EncodeToString(signature))
}

func pad32(value []byte) []byte {
	if len(value) >= 32 {
		return value
	}
	return append(make([]byte, 32-len(value)), value...)
}
