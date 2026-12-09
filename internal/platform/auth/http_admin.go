package identity

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type systemAdminSessionKey struct{}

func SystemAdminPrincipal(ctx context.Context) string {
	session, _ := ctx.Value(systemAdminSessionKey{}).(Session)
	return session.PrincipalID
}

func (h *AuthHandler) oidcStatus(w http.ResponseWriter, r *http.Request) {
	_, err := h.store.OIDCProviderMetadata(r.Context())
	if errors.Is(err, ErrOIDCNotConfigured) {
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"configured": false})
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in provider status is unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"configured": true})
}

func (h *AuthHandler) getOIDCProvider(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, false)
	if !ok {
		return
	}
	_ = session
	provider, err := h.store.OIDCProviderMetadata(r.Context())
	if errors.Is(err, ErrOIDCNotConfigured) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "provider configuration could not be read")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"configured": true, "provider": provider})
}

func (h *AuthHandler) putOIDCProvider(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Issuer       string `json:"issuer"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RedirectURL  string `json:"redirect_url"`
	}
	if ReadBodyStrict(w, r, &body) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "OIDC provider configuration is invalid")
		return
	}
	config := OIDCProviderConfig{Issuer: body.Issuer, ClientID: body.ClientID, RedirectURL: body.RedirectURL}
	if err := validateOIDCProviderConfig(config, body.ClientSecret, h.secure); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "OIDC provider configuration is invalid")
		return
	}
	discoveryCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	_, err := NewOIDCClient(discoveryCtx, OIDCSettings{Issuer: body.Issuer, ClientID: body.ClientID,
		ClientSecret: body.ClientSecret, RedirectURL: body.RedirectURL})
	cancel()
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "provider_unavailable", "OIDC provider validation failed")
		return
	}
	provider, err := h.store.SaveOIDCProvider(r.Context(), session.PrincipalID, config, body.ClientSecret,
		h.root, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "OIDC provider configuration could not be saved")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"configured": true, "provider": provider})
}

func (h *AuthHandler) listIdentities(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, false)
	if !ok {
		return
	}
	items, err := h.store.ListIdentities(r.Context(), session.PrincipalID, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "identity_unavailable", "identities could not be listed")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *AuthHandler) grantSystemAdmin(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	principalID := chi.URLParam(r, "principal")
	if err := h.store.GrantSystemAdministrator(r.Context(), session.PrincipalID, principalID,
		httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "grant_unavailable", "system administrator access could not be granted")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) setOIDCIdentityStatus(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if ReadBodyStrict(w, r, &body) != nil || (body.Status != "active" && body.Status != "disabled") {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "identity status must be active or disabled")
		return
	}
	if err := h.store.SetOIDCIdentityStatus(r.Context(), session.PrincipalID, chi.URLParam(r, "principal"), body.Status,
		httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "identity_status_unavailable", "identity status could not be changed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) requireSystemAdmin(w http.ResponseWriter, r *http.Request, csrf bool) (Session, bool) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return Session{}, false
	}
	allowed, err := h.store.AuthorizeSystem(r.Context(), session.PrincipalID, authorization.ManageIdentity)
	if err != nil || !allowed {
		httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "system administrator access required")
		return Session{}, false
	}
	if csrf && !h.validSessionCSRF(r) {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return Session{}, false
	}
	return session, true
}

// SystemAdminOnly protects operational views that can reveal service-level
// telemetry. It intentionally requires a human system administrator session.
func (h *AuthHandler) SystemAdminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := h.requireSystemAdmin(w, r, false)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), systemAdminSessionKey{}, session)))
	})
}

// SystemAdminWrite requires a human system administrator session and CSRF validation.
func (h *AuthHandler) SystemAdminWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := h.requireSystemAdmin(w, r, true)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), systemAdminSessionKey{}, session)))
	})
}
