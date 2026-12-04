package secrets

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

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
