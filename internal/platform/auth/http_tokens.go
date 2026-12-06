package identity

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func (h *AuthHandler) listAPITokens(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	items, err := h.store.ListAPITokens(r.Context(), session.PrincipalID)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "tokens could not be listed")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *AuthHandler) createAPIToken(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	if !h.validSessionCSRF(r) {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return
	}
	var body struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if ReadBodyStrict(w, r, &body) != nil || body.ExpiresInDays < 1 || body.ExpiresInDays > 90 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "token request is invalid")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 80 || strings.IndexFunc(body.Name, unicode.IsControl) >= 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "token request is invalid")
		return
	}
	metadata, token, err := h.store.CreateAPIToken(r.Context(), session.PrincipalID, body.Name,
		time.Now().UTC().Add(time.Duration(body.ExpiresInDays)*24*time.Hour), httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "token_unavailable", "token could not be created")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"token": token, "item": metadata})
}

func (h *AuthHandler) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	if !h.validSessionCSRF(r) {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return
	}
	if tokenID := chi.URLParam(r, "token"); len(tokenID) != 32 {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "token not found")
		return
	} else if _, err := hex.DecodeString(tokenID); err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "token not found")
		return
	}
	if err := h.store.RevokeAPIToken(r.Context(), session.PrincipalID, chi.URLParam(r, "token"),
		httpx.RequestIDFromContext(r.Context())); errors.Is(err, ErrAPITokenNotFound) {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "token not found")
		return
	} else if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "token_unavailable", "token could not be revoked")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) validSessionCSRF(r *http.Request) bool {
	raw, err := r.Cookie(sessionCookieName)
	csrf, csrfErr := r.Cookie(csrfCookieName)
	return err == nil && csrfErr == nil && csrf.Value != "" &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrf.Value)) == 1 &&
		h.store.ValidateCSRF(r.Context(), raw.Value, csrf.Value) == nil
}
