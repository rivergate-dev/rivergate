package secrets

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type secretRotationPolicyInput struct {
	IntervalSeconds int `json:"interval_seconds"`
}

func (h *Handler) getSecretRotationPolicy(w http.ResponseWriter, r *http.Request) {
	policy, err := h.service.GetSecretRotationPolicy(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), chi.URLParam(r, "secret"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, policy)
}

func (h *Handler) setSecretRotationPolicy(w http.ResponseWriter, r *http.Request) {
	var input secretRotationPolicyInput
	if readJSON(w, r, &input) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "rotation policy is invalid")
		return
	}
	policy, err := h.service.SetSecretRotationPolicy(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), chi.URLParam(r, "secret"), input.IntervalSeconds)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, policy)
}

func (h *Handler) deleteSecretRotationPolicy(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DeleteSecretRotationPolicy(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), chi.URLParam(r, "secret")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listSecretRotationRequests(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListSecretRotationRequests(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "environment"), chi.URLParam(r, "secret"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
