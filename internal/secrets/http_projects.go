package secrets

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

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
