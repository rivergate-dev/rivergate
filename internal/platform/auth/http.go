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
	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

const (
	sessionCookieName = "rivergate_session"
	flowCookieName    = "rivergate_oidc_binding"
	csrfCookieName    = "rivergate_csrf"
	maxAuthBody       = 20 * 1024
)

type Cache interface {
	FlowCache
}

type AuthHandler struct {
	store        *Store
	audit        *audit.PostgresStore
	flow         *FlowStore
	root         keyprovider.Provider
	secure       bool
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
	if cache == nil || root == nil {
		return nil, errors.New("authentication requires Redis and the root key provider")
	}
	flow, err := NewFlowStore(cache, root)
	if err != nil {
		return nil, err
	}
	h := &AuthHandler{store: store, audit: auditStore, flow: flow, root: root,
		secure: cfg.Environment == "production", dashboardURL: cfg.DashboardURL}
	return h, nil
}

func (h *AuthHandler) Register(r chi.Router) {
	r.Post("/auth/local/login", authResponseHeaders(h.localLogin))
	r.Post("/auth/local/password", authResponseHeaders(h.changeLocalPassword))
	r.Get("/auth/oidc/status", authResponseHeaders(h.oidcStatus))
	r.Get("/auth/oidc/login", authResponseHeaders(h.login))
	r.Get("/auth/oidc/callback", authResponseHeaders(h.callback))
	r.Get("/auth/oidc/provider", authResponseHeaders(h.getOIDCProvider))
	r.Put("/auth/oidc/provider", authResponseHeaders(h.putOIDCProvider))
	r.Get("/auth/identities", authResponseHeaders(h.listIdentities))
	r.Post("/auth/identities/{principal}/system-admin", authResponseHeaders(h.grantSystemAdmin))
	r.Put("/auth/identities/{principal}/status", authResponseHeaders(h.setOIDCIdentityStatus))
	r.Get("/auth/session", authResponseHeaders(h.session))
	r.Post("/auth/logout", authResponseHeaders(h.logout))
	r.Get("/auth/tokens", authResponseHeaders(h.listAPITokens))
	r.Post("/auth/tokens", authResponseHeaders(h.createAPIToken))
	r.Delete("/auth/tokens/{token}", authResponseHeaders(h.revokeAPIToken))
	r.Post("/auth/workload/token-exchange", authResponseHeaders(h.exchangeWorkloadToken))
	r.Get("/auth/workload/clusters", authResponseHeaders(h.listWorkloadClusters))
	r.Put("/auth/workload/clusters/{cluster}", authResponseHeaders(h.saveWorkloadCluster))
	r.Delete("/auth/workload/clusters/{cluster}", authResponseHeaders(h.disableWorkloadCluster))
	r.Get("/auth/workload/clusters/{cluster}/mappings", authResponseHeaders(h.listWorkloadMappings))
	r.Post("/auth/workload/clusters/{cluster}/mappings", authResponseHeaders(h.saveWorkloadMapping))
	r.Delete("/auth/workload/clusters/{cluster}/mappings/{mapping}", authResponseHeaders(h.disableWorkloadMapping))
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
	provider, err := h.store.LoadOIDCProvider(r.Context(), h.root)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "human sign-in is not configured")
		return
	}
	if err := validateOIDCProviderConfig(provider.OIDCProviderConfig, provider.ClientSecret, h.secure); err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "human sign-in is not configured")
		return
	}
	callback, _ := url.Parse(provider.RedirectURL)
	if !strings.EqualFold(r.Host, callback.Host) {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_origin", "start sign-in using the configured OIDC callback host")
		return
	}
	binding, err := randomOpaque(32)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	credentials, err := h.flow.CreateForProvider(r.Context(), binding, OIDCFlowTTL, provider.Version)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	discoveryCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	oidc, err := NewOIDCClient(discoveryCtx, OIDCSettings{Issuer: provider.Issuer, ClientID: provider.ClientID,
		ClientSecret: provider.ClientSecret, RedirectURL: provider.RedirectURL})
	cancel()
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	authorizationURL, err := oidc.AuthorizationURL(credentials.State, credentials.Nonce, credentials.Verifier)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be started")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookieName, Value: binding, Path: "/auth/oidc", MaxAge: int(OIDCFlowTTL.Seconds()),
		Expires: time.Now().Add(OIDCFlowTTL), HttpOnly: true, Secure: h.secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, authorizationURL, http.StatusFound)
}

func (h *AuthHandler) callback(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, flowCookieName, "/auth/oidc", h.secure)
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
	provider, err := h.store.LoadOIDCProvider(r.Context(), h.root)
	if err != nil || provider.Version != credentials.ProviderVersion {
		h.rejectLogin(w, r)
		return
	}
	callback, err := url.Parse(provider.RedirectURL)
	if err != nil || !strings.EqualFold(r.Host, callback.Host) || r.URL.Path != callback.Path {
		h.rejectLogin(w, r)
		return
	}
	discoveryCtx, discoveryCancel := context.WithTimeout(r.Context(), 10*time.Second)
	oidc, err := NewOIDCClient(discoveryCtx, OIDCSettings{Issuer: provider.Issuer, ClientID: provider.ClientID,
		ClientSecret: provider.ClientSecret, RedirectURL: provider.RedirectURL})
	discoveryCancel()
	if err != nil {
		h.rejectLogin(w, r)
		return
	}
	exchangeCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	principal, err := oidc.Exchange(exchangeCtx, r.URL.Query().Get("code"), credentials.Verifier, credentials.Nonce)
	cancel()
	if err != nil {
		h.rejectLogin(w, r)
		return
	}
	session, sessionToken, csrf, err := h.store.CreateSession(r.Context(), principal, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			h.rejectLogin(w, r)
			return
		}
		// Fail closed: no browser session is issued if the durable login event did not commit.
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "sign-in could not be completed")
		return
	}
	h.setSessionCookies(w, session, sessionToken, csrf)
	destination := h.dashboardURL
	if destination == "" {
		destination = "/"
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

func (h *AuthHandler) session(w http.ResponseWriter, r *http.Request) {
	session, err := h.currentSessionAny(r)
	if err != nil {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	systemAdmin, err := h.store.AuthorizeSystem(r.Context(), session.PrincipalID, authorization.ManageIdentity)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "session details could not be read")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"principal_id": session.PrincipalID, "email": session.Email,
		"name": session.Name, "expires_at": session.ExpiresAt,
		"auth_method": authMethod(session), "password_change_required": session.PasswordChangeRequired,
		"system_admin": systemAdmin,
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

func (h *AuthHandler) currentSession(r *http.Request) (Session, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return Session{}, ErrUnauthenticated
	}
	return h.store.LookupSession(r.Context(), cookie.Value)
}

func (h *AuthHandler) currentSessionAny(r *http.Request) (Session, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return Session{}, ErrUnauthenticated
	}
	return h.store.LookupSessionAny(r.Context(), cookie.Value)
}

func authMethod(session Session) string {
	if session.Issuer == localIssuer {
		return "local"
	}
	return "oidc"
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
