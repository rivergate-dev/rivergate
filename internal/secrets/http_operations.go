package secrets

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func (h *Handler) listKeyMetadata(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListKeyMetadata(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) startProjectKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.StartProjectKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, job)
}

func (h *Handler) getProjectKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.GetProjectKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "job"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, job)
}

func (h *Handler) startOrganizationKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.StartOrganizationKeyRotation(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, job)
}

func (h *Handler) getOrganizationKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.GetOrganizationKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "job"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, job)
}

func (h *Handler) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	beforeValue := r.URL.Query().Get("before")
	before, err := strconv.ParseInt(beforeValue, 10, 64)
	if beforeValue == "" {
		before = 0
		err = nil
	}
	if err != nil || (beforeValue != "" && before < 1) {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "audit cursor is invalid")
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if r.URL.Query().Get("limit") == "" {
		limit = 50
		err = nil
	}
	if err != nil || limit < 1 || limit > 100 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "audit page size is invalid")
		return
	}
	items, next, err := h.service.ListAuditEvents(r.Context(), principal(r), chi.URLParam(r, "organization"), before, limit)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "next_before": next})
}
