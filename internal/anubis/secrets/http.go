package secrets

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

const (
	apiSessionCookie = "rivergate_session"
	apiCSRFCookie    = "rivergate_csrf"
	maxSecretBody    = maxSecretSize*6 + 16*1024
)

type Handler struct {
	service    *Service
	identities *identity.Store
}

type principalContextKey struct{}

func NewHandler(service *Service, identities *identity.Store) (*Handler, error) {
	if service == nil || identities == nil {
		return nil, errors.New("secret service and identity store are required")
	}
	return &Handler{service: service, identities: identities}, nil
}

func (h *Handler) Register(r chi.Router) {
	r.Route("/api/v1", func(api chi.Router) {
		api.With(h.authenticate(false)).Get("/organizations", h.listOrganizations)
		api.With(h.authenticate(true)).Post("/organizations", h.createOrganization)
		api.With(h.authenticate(false)).Get("/organizations/{organization}", h.getOrganization)
		api.With(h.authenticate(true)).Put("/organizations/{organization}", h.updateOrganization)

		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects", h.listProjects)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects", h.createProject)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}", h.getProject)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}", h.updateProject)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}", h.deleteProject)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/key-rotations", h.startProjectKeyRotation)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/key-rotations/{job}", h.getProjectKeyRotation)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/kms/keys", h.listKMSKeys)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys", h.createKMSKey)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys/{key}/rotate", h.rotateKMSKey)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}/kms/keys/{key}", h.setKMSKeyStatus)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}/kms/keys/{key}", h.destroyKMSKey)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys/{key}/encrypt", h.encryptKMS)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys/{key}/decrypt", h.decryptKMS)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys/{key}/data-keys", h.generateKMSDataKey)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/kms/keys/{key}/data-keys/decrypt", h.decryptKMSDataKey)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/dynamic-credential-providers", h.listDynamicCredentialProviders)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/dynamic-credential-providers", h.registerDynamicCredentialProvider)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/dynamic-credential-providers/{provider}/leases", h.issueDynamicCredential)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/dynamic-credential-leases/{lease}", h.getDynamicCredentialLease)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/dynamic-credential-leases/{lease}/renew", h.renewDynamicCredential)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}/dynamic-credential-leases/{lease}", h.revokeDynamicCredential)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/members", h.listMembers)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/members", h.grantMember)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/members/{principal}", h.revokeMember)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/policies", h.listPolicyBindings)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/policies", h.grantPolicyBinding)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/policies/{binding}", h.revokePolicyBinding)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/keys", h.listKeyMetadata)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/key-rotations", h.startOrganizationKeyRotation)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/key-rotations/{job}", h.getOrganizationKeyRotation)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/audit", h.listAuditEvents)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments", h.listEnvironments)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/environments", h.createEnvironment)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}", h.getEnvironment)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}/environments/{environment}", h.updateEnvironment)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}/environments/{environment}", h.deleteEnvironment)

		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets", h.listSecrets)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/environments/{environment}/secrets", h.createSecret)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}", h.getSecret)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}", h.updateSecret)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}", h.deleteSecret)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/versions", h.listVersions)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/versions/{version}", h.readVersion)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/value", h.readCurrentValue)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/rollback", h.rollback)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/rotation-policy", h.getSecretRotationPolicy)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/rotation-policy", h.setSecretRotationPolicy)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/rotation-policy", h.deleteSecretRotationPolicy)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/environments/{environment}/secrets/{secret}/rotation-requests", h.listSecretRotationRequests)
	})
}

func (h *Handler) authenticate(write bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			var session identity.Session
			var err error
			var sessionCookieValue string
			bearer := false
			authorization := strings.TrimSpace(r.Header.Get("Authorization"))
			if authorization != "" {
				parts := strings.Fields(authorization)
				if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
					httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
					return
				}
				bearer = true
				session, err = h.identities.LookupAPIToken(r.Context(), parts[1])
			} else {
				cookie, err := r.Cookie(apiSessionCookie)
				if err == nil {
					sessionCookieValue = cookie.Value
					session, err = h.identities.LookupSession(r.Context(), cookie.Value)
				}
			}
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="rivergate"`)
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			if session.IdentityType == "machine" && !isMachineSecretValueRead(r) {
				if err := h.identities.RecordWorkloadOperationDenied(r.Context(), session.PrincipalID,
					httpx.RequestIDFromContext(r.Context())); err != nil {
					httpx.WriteError(w, r, http.StatusServiceUnavailable, "audit_unavailable", "request could not be durably recorded")
					return
				}
				httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "workload credentials may only retrieve authorized secret values")
				return
			}
			ctx := withRequestID(r.Context(), httpx.RequestIDFromContext(r.Context()))
			ctx = contextWithPrincipal(ctx, session.PrincipalID)
			if write && !bearer {
				csrfCookie, cookieErr := r.Cookie(apiCSRFCookie)
				csrfHeader := r.Header.Get("X-CSRF-Token")
				if cookieErr != nil || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrfCookie.Value)) != 1 ||
					h.identities.ValidateCSRF(r.Context(), sessionCookieValue, csrfCookie.Value) != nil {
					httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			observability.MarkOrganization(w, chi.URLParam(r, "organization"))
		})
	}
}

func isMachineSecretValueRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	parts := strings.Split(r.URL.Path, "/")
	base := len(parts) >= 11 && parts[1] == "api" && parts[2] == "v1" && parts[3] == "organizations" &&
		parts[5] == "projects" && parts[7] == "environments" && parts[9] == "secrets"
	return base && ((len(parts) == 11) || (len(parts) == 12 && parts[11] == "value"))
}
