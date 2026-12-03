// Package identity implements human OIDC authentication. Machine identities are separate.
package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type OIDCSettings struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

type OIDCClient struct {
	issuer   string
	clientID string
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

type Identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

func NewOIDCClient(ctx context.Context, settings OIDCSettings) (*OIDCClient, error) {
	if settings.Issuer == "" || settings.ClientID == "" || settings.ClientSecret == "" || settings.RedirectURL == "" {
		return nil, errors.New("OIDC settings are incomplete")
	}
	provider, err := oidc.NewProvider(ctx, settings.Issuer)
	if err != nil {
		return nil, errors.New("discover configured OIDC issuer")
	}
	return &OIDCClient{
		issuer:   settings.Issuer,
		clientID: settings.ClientID,
		oauth: oauth2.Config{
			ClientID:     settings.ClientID,
			ClientSecret: settings.ClientSecret,
			RedirectURL:  settings.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		// The verifier may refresh discovery keys for the process lifetime. It must
		// not inherit the short-lived startup discovery context.
		verifier: provider.VerifierContext(context.Background(), &oidc.Config{ClientID: settings.ClientID}),
	}, nil
}

func (c *OIDCClient) AuthorizationURL(state, nonce, verifier string) (string, error) {
	if c == nil || !validOpaque(state) || !validOpaque(nonce) || !validOpaque(verifier) {
		return "", errors.New("invalid OIDC authorization flow state")
	}
	return c.oauth.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(verifier),
	), nil
}

// Exchange validates issuer/signature/audience/expiry using go-oidc, then checks
// the OIDC nonce here because the library assigns nonce validation to the caller.
func (c *OIDCClient) Exchange(ctx context.Context, code, verifier, expectedNonce string) (Identity, error) {
	if c == nil || strings.TrimSpace(code) == "" || len(code) > 4096 || !validOpaque(verifier) || !validOpaque(expectedNonce) {
		return Identity{}, errors.New("invalid OIDC callback")
	}
	token, err := c.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Identity{}, errors.New("OIDC code exchange failed")
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return Identity{}, errors.New("OIDC response has no ID token")
	}
	idToken, err := c.verifier.Verify(ctx, rawIDToken)
	if err != nil || idToken.Issuer != c.issuer || idToken.Subject == "" {
		return Identity{}, errors.New("OIDC ID token validation failed")
	}
	var claims struct {
		Nonce         string `json:"nonce"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return Identity{}, errors.New("OIDC ID token nonce validation failed")
	}
	return Identity{
		Issuer:        idToken.Issuer,
		Subject:       idToken.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          claims.Name,
	}, nil
}

func validOpaque(value string) bool {
	if len(value) < 32 || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
