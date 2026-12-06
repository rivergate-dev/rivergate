package secrets

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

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
