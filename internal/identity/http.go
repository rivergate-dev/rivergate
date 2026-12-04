package identity

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/audit"
	"github.com/rivergate-dev/rivergate/internal/config"
	"github.com/rivergate-dev/rivergate/internal/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

const (
	sessionCookieName = "rivergate_session"
	flowCookieName    = "rivergate_oidc_binding"
	csrfCookieName    = "rivergate_csrf"
	maxAuthBody       = 4096
)

type Cache interface {
	FlowCache
}

type AuthHandler struct {
	store        *Store
	audit        *audit.PostgresStore
	flow         *FlowStore
	oidc         *OIDCClient
	secure       bool
	callbackHost string
	callbackPath string
	dashboardURL string
}

func NewAuthHandler(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, cache Cache, root keyprovider.Provider) (*AuthHandler, error) {
	auditStore, err := audit.NewPostgresStore(pool)
	if err != nil {
		return nil, err
	}
	store, err := NewStore(pool, auditStore)
	if err != nil {
		return nil, err
	}
	h := &AuthHandler{store: store, audit: auditStore, secure: cfg.Environment == "production", dashboardURL: cfg.DashboardURL}
	if cfg.OIDC.Enabled() {
		if cache == nil || root == nil {
			return nil, errors.New("OIDC requires Redis and the root key provider")
		}
		h.flow, err = NewFlowStore(cache, root)
		if err != nil {
			return nil, err
		}
		discoveryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		h.oidc, err = NewOIDCClient(discoveryCtx, OIDCSettings{
			Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.ClientID,
			ClientSecret: cfg.OIDC.ClientSecret(), RedirectURL: cfg.OIDC.RedirectURL,
		})
		cancel()
		if err != nil {
			return nil, err
		}
		callback, err := url.Parse(cfg.OIDC.RedirectURL)
		if err != nil {
			return nil, errors.New("invalid configured OIDC callback URL")
		}
		h.callbackHost = callback.Host
		h.callbackPath = callback.Path
	}
	return h, nil
}

func (h *AuthHandler) Register(r chi.Router) {
	r.Get("/auth/oidc/login", authResponseHeaders(h.login))
	r.Get("/auth/oidc/callback", authResponseHeaders(h.callback))
	r.Get("/auth/session", authResponseHeaders(h.session))
	r.Post("/auth/logout", authResponseHeaders(h.logout))
	r.Post("/auth/bootstrap/claim", authResponseHeaders(h.claimBootstrap))
	r.Get("/auth/tokens", authResponseHeaders(h.listAPITokens))
	r.Post("/auth/tokens", authResponseHeaders(h.createAPIToken))
	r.Delete("/auth/tokens/{token}", authResponseHeaders(h.revokeAPIToken))
}

func authResponseHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next(w, r)
	}
}

func (h *AuthHandler) login(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil || h.flow == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "human sign-in is not configured")
		return
	}
	if !strings.EqualFold(r.Host, h.callbackHost) {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_origin", "start sign-in using the configured OIDC callback host")
		return
	}
	binding, err := randomOpaque(32)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	credentials, err := h.flow.Create(r.Context(), binding, OIDCFlowTTL)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	url, err := h.oidc.AuthorizationURL(credentials.State, credentials.Nonce, credentials.Verifier)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookieName, Value: binding, Path: "/auth/oidc", MaxAge: int(OIDCFlowTTL.Seconds()),
		Expires: time.Now().Add(OIDCFlowTTL), HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, url, http.StatusFound)
}

func (h *AuthHandler) callback(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, flowCookieName, "/auth/oidc", h.secure)
	if h.oidc == nil || h.flow == nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	if !strings.EqualFold(r.Host, h.callbackHost) || r.URL.Path != h.callbackPath {
		h.rejectLogin(w, r)
		return
	}
	binding, err := r.Cookie(flowCookieName)
	if err != nil {
		h.rejectLogin(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	credentials, err := h.flow.Consume(r.Context(), state, binding.Value)
	if err != nil || subtle.ConstantTimeCompare([]byte(state), []byte(credentials.State)) != 1 {
		h.rejectLogin(w, r)
		return
	}
	if r.URL.Query().Get("error") != "" {
		h.rejectLogin(w, r)
		return
	}
	exchangeCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	principal, err := h.oidc.Exchange(exchangeCtx, r.URL.Query().Get("code"), credentials.Verifier, credentials.Nonce)
	cancel()
	if err != nil {
		h.rejectLogin(w, r)
		return
	}
	session, sessionToken, csrf, err := h.store.CreateSession(r.Context(), principal, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		// Fail closed: no browser session is issued if the durable login event did not commit.
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/", Expires: session.ExpiresAt,
		MaxAge: int(time.Until(session.ExpiresAt).Seconds()), HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/", Expires: session.ExpiresAt,
		MaxAge: int(time.Until(session.ExpiresAt).Seconds()), Secure: h.secure, SameSite: http.SameSiteLaxMode})
	destination := h.dashboardURL
	if destination == "" {
		destination = "/"
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func (h *AuthHandler) session(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"principal_id": session.PrincipalID, "email": session.Email,
		"name": session.Name, "expires_at": session.ExpiresAt,
	})
}

func (h *AuthHandler) logout(w http.ResponseWriter, r *http.Request) {
	raw, err := r.Cookie(sessionCookieName)
	csrf, csrfCookieErr := r.Cookie(csrfCookieName)
	csrfHeader := r.Header.Get("X-CSRF-Token")
	if err != nil || csrfCookieErr != nil || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrf.Value)) != 1 ||
		h.store.ValidateCSRF(r.Context(), raw.Value, csrf.Value) != nil {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return
	}
	if err := h.store.RevokeSession(r.Context(), raw.Value, httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-out could not be completed")
		return
	}
	clearCookie(w, sessionCookieName, "/", h.secure)
	clearCookie(w, csrfCookieName, "/", h.secure)
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) claimBootstrap(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSession(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	rawSession, _ := r.Cookie(sessionCookieName)
	csrf, csrfCookieErr := r.Cookie(csrfCookieName)
	csrfHeader := r.Header.Get("X-CSRF-Token")
	if csrfCookieErr != nil || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrf.Value)) != 1 ||
		h.store.ValidateCSRF(r.Context(), rawSession.Value, csrf.Value) != nil {
		httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil || !validOpaque(body.Token) || decoder.Decode(new(any)) != io.EOF {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "bootstrap request is invalid")
		return
	}
	if err := h.store.ClaimBootstrap(r.Context(), session.PrincipalID, body.Token, httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "bootstrap_unavailable", "bootstrap credential could not be claimed")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"role": "system_admin"})
}

func (h *AuthHandler) currentSession(r *http.Request) (Session, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return Session{}, ErrUnauthenticated
	}
	return h.store.LookupSession(r.Context(), cookie.Value)
}

func (h *AuthHandler) rejectLogin(w http.ResponseWriter, r *http.Request) {
	err := h.audit.Append(r.Context(), audit.Event{
		Organization: SystemOrganization, ActorType: "oidc-provider", ActorID: "configured-issuer",
		Action: "auth.login.failure", ResourceType: "authentication", ResourceID: "oidc",
		Outcome: "failure", RequestID: httpx.RequestIDFromContext(r.Context()),
	})
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	httpx.WriteError(w, r, http.StatusUnauthorized, "authentication_failed", "sign-in could not be completed")
}

func clearCookie(w http.ResponseWriter, name, path string, secure bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1,
		Expires: time.Unix(1, 0), HttpOnly: name != csrfCookieName, Secure: secure, SameSite: http.SameSiteLaxMode})
}

// ReadBodyStrict is exposed for any future auth request bodies and prevents
// unbounded JSON input, unknown fields, and trailing documents.
func ReadBodyStrict(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON document")
	}
	return nil
}
