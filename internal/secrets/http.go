package secrets

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/identity"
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
		api.With(h.authenticate(false)).Get("/organizations/{organization}/members", h.listMembers)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/members", h.grantMember)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/members/{principal}", h.revokeMember)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/policies", h.listPolicyBindings)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/policies", h.grantPolicyBinding)
		api.With(h.authenticate(true)).Delete("/organizations/{organization}/policies/{binding}", h.revokePolicyBinding)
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
	})
}

func (h *Handler) authenticate(write bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			cookie, err := r.Cookie(apiSessionCookie)
			if err != nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			session, err := h.identities.LookupSession(r.Context(), cookie.Value)
			if err != nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			ctx := withRequestID(r.Context(), httpx.RequestIDFromContext(r.Context()))
			ctx = contextWithPrincipal(ctx, session.PrincipalID)
			if write {
				csrfCookie, cookieErr := r.Cookie(apiCSRFCookie)
				csrfHeader := r.Header.Get("X-CSRF-Token")
				if cookieErr != nil || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrfCookie.Value)) != 1 ||
					h.identities.ValidateCSRF(r.Context(), cookie.Value, csrfCookie.Value) != nil {
					httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (h *Handler) listOrganizations(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListOrganizations(r.Context(), principal(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) createOrganization(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "organization request is invalid")
		return
	}
	item, err := h.service.CreateOrganization(r.Context(), principal(r), input.Slug, input.DisplayName, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) getOrganization(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GetOrganization(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) updateOrganization(w http.ResponseWriter, r *http.Request) {
	var input struct {
		DisplayName string `json:"display_name"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "organization request is invalid")
		return
	}
	item, err := h.service.UpdateOrganization(r.Context(), principal(r), chi.URLParam(r, "organization"),
		input.DisplayName, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) listProjects(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListProjects(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) createProject(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "project request is invalid")
		return
	}
	item, err := h.service.CreateProject(r.Context(), principal(r), chi.URLParam(r, "organization"), input.Slug,
		input.DisplayName, input.Description, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) getProject(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GetProject(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) updateProject(w http.ResponseWriter, r *http.Request) {
	var input struct {
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "project request is invalid")
		return
	}
	item, err := h.service.UpdateProject(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), input.DisplayName, input.Description, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) deleteProject(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DeleteProject(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), httpx.RequestIDFromContext(r.Context())); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listMembers(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListMembers(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) grantMember(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PrincipalID string `json:"principal_id"`
		Role        string `json:"role"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "membership request is invalid")
		return
	}
	if err := h.service.GrantMember(r.Context(), principal(r), chi.URLParam(r, "organization"), input.PrincipalID,
		input.Role, httpx.RequestIDFromContext(r.Context())); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) revokeMember(w http.ResponseWriter, r *http.Request) {
	if err := h.service.RevokeMember(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "principal"), httpx.RequestIDFromContext(r.Context())); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listPolicyBindings(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListPolicyBindings(r.Context(), principal(r), chi.URLParam(r, "organization"),
		r.URL.Query().Get("scope_type"), r.URL.Query().Get("scope_id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) grantPolicyBinding(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PrincipalID string `json:"principal_id"`
		ScopeType   string `json:"scope_type"`
		ScopeID     string `json:"scope_id"`
		Role        string `json:"role"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "policy binding request is invalid")
		return
	}
	item, err := h.service.GrantPolicyBinding(r.Context(), principal(r), chi.URLParam(r, "organization"),
		input.PrincipalID, input.ScopeType, input.ScopeID, input.Role, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) revokePolicyBinding(w http.ResponseWriter, r *http.Request) {
	if err := h.service.RevokePolicyBinding(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "binding"), httpx.RequestIDFromContext(r.Context())); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listEnvironments(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListEnvironments(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) createEnvironment(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Slug        string `json:"slug"`
		DisplayName string `json:"display_name"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "environment request is invalid")
		return
	}
	item, err := h.service.CreateEnvironment(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		input.Slug, input.DisplayName, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) getEnvironment(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GetEnvironment(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) updateEnvironment(w http.ResponseWriter, r *http.Request) {
	var input struct {
		DisplayName string `json:"display_name"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "environment request is invalid")
		return
	}
	item, err := h.service.UpdateEnvironment(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), input.DisplayName, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) deleteEnvironment(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DeleteEnvironment(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), httpx.RequestIDFromContext(r.Context())); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, next, err := h.service.ListSecrets(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), r.URL.Query().Get("cursor"), limit, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
}

func (h *Handler) createSecret(w http.ResponseWriter, r *http.Request) {
	var input SecretInput
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "secret request is invalid")
		return
	}
	item, err := h.service.CreateSecret(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), input, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) getSecret(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GetSecretMetadata(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) updateSecret(w http.ResponseWriter, r *http.Request) {
	var input SecretInput
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "secret request is invalid")
		return
	}
	item, err := h.service.UpdateSecret(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), input, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) deleteSecret(w http.ResponseWriter, r *http.Request) {
	err := h.service.DeleteSecret(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listVersions(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.Atoi(r.URL.Query().Get("before"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := h.service.ListVersions(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), before, limit, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) readVersion(w http.ResponseWriter, r *http.Request) {
	version, err := strconv.Atoi(chi.URLParam(r, "version"))
	if err != nil || version < 1 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "version is invalid")
		return
	}
	value, err := h.service.ReadVersion(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), version, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"value": value})
}

func (h *Handler) readCurrentValue(w http.ResponseWriter, r *http.Request) {
	metadata, err := h.service.GetSecretMetadata(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	value, err := h.service.ReadVersion(r.Context(), principal(r), metadata.OrganizationID, metadata.ProjectID,
		metadata.EnvironmentID, metadata.ID, metadata.Version, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"value": value})
}

func (h *Handler) rollback(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Version int `json:"version"`
	}
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "rollback request is invalid")
		return
	}
	item, err := h.service.Rollback(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"),
		chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), input.Version, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func readJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSecretBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request must contain exactly one JSON document")
	}
	return nil
}

func principal(r *http.Request) string {
	value, _ := r.Context().Value(principalContextKey{}).(string)
	return value
}

func contextWithPrincipal(ctx context.Context, principalID string) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principalID)
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request is invalid")
	case errors.Is(err, ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "operation is not authorized")
	case errors.Is(err, ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, ErrConflict):
		httpx.WriteError(w, r, http.StatusConflict, "conflict", "resource already exists or is unavailable")
	default:
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "service_unavailable", "request could not be completed")
	}
}
