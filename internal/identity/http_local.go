package identity

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func (h *AuthHandler) localLogin(w http.ResponseWriter, r *http.Request) {
	if !h.validAuthOrigin(r) {
		httpx.WriteError(w, r, http.StatusForbidden, "invalid_origin", "request could not be verified")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if ReadBodyStrict(w, r, &body) != nil || len(body.Password) > passwordMaxBytes {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "sign-in could not be completed")
		return
	}
	requestID := httpx.RequestIDFromContext(r.Context())
	allowed, err := h.store.ReserveLocalLoginAttempt(r.Context(), body.Username, r.RemoteAddr)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	if !allowed {
		httpx.WriteError(w, r, http.StatusUnauthorized, "authentication_failed", "username or password is incorrect")
		return
	}
	candidate := h.store.LocalLoginCandidate(r.Context(), body.Username)
	verified, verifyErr := VerifyPassword(r.Context(), candidate.PasswordHash, body.Password)
	if verifyErr != nil || !verified || candidate.PrincipalID == "" || !candidate.LoginAllowed {
		if err := h.store.RecordLocalLoginFailure(r.Context(), body.Username, r.RemoteAddr, requestID); err != nil {
			httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
			return
		}
		httpx.WriteError(w, r, http.StatusUnauthorized, "authentication_failed", "username or password is incorrect")
		return
	}
	session, rawSession, csrf, err := h.store.CreateLocalSession(r.Context(), candidate, requestID)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			httpx.WriteError(w, r, http.StatusUnauthorized, "authentication_failed", "username or password is incorrect")
			return
		}
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	h.setSessionCookies(w, session, rawSession, csrf)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"principal_id":             session.PrincipalID,
		"password_change_required": session.PasswordChangeRequired,
	})
}

func (h *AuthHandler) changeLocalPassword(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSessionAny(r)
	if err != nil || session.Issuer != localIssuer {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "local administrator session required")
		return
	}
	if !h.validSessionCSRF(r) {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if ReadBodyStrict(w, r, &body) != nil || len(body.CurrentPassword) > passwordMaxBytes ||
		len(body.NewPassword) < passwordMinBytes || len(body.NewPassword) > passwordMaxBytes || body.CurrentPassword == body.NewPassword {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "password change request is invalid")
		return
	}
	rawSession, _ := r.Cookie(sessionCookieName)
	if err := h.store.ChangeLocalPassword(r.Context(), session, rawSession.Value, body.CurrentPassword,
		body.NewPassword, httpx.RequestIDFromContext(r.Context())); err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			httpx.WriteError(w, r, http.StatusUnauthorized, "authentication_failed", "password change could not be completed")
			return
		}
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "password change could not be completed")
		return
	}
	clearCookie(w, sessionCookieName, "/", h.secure)
	clearCookie(w, csrfCookieName, "/", h.secure)
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) validAuthOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	requestScheme := "http"
	if h.secure {
		requestScheme = "https"
	}
	if strings.EqualFold(parsed.Host, r.Host) && parsed.Scheme == requestScheme {
		return true
	}
	dashboard, err := url.Parse(h.dashboardURL)
	return err == nil && parsed.Scheme == dashboard.Scheme && strings.EqualFold(parsed.Host, dashboard.Host)
}

func (h *AuthHandler) setSessionCookies(w http.ResponseWriter, session Session, rawSession, csrf string) {
	maxAge := int(session.ExpiresAt.Sub(time.Now().UTC()).Seconds())
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: rawSession, Path: "/", Expires: session.ExpiresAt,
		MaxAge: maxAge, HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/", Expires: session.ExpiresAt,
		MaxAge: maxAge, Secure: h.secure, SameSite: http.SameSiteLaxMode})
}
