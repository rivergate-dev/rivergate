package identity

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func (h *AuthHandler) exchangeWorkloadToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ClusterID string `json:"cluster_id"`
		Token     string `json:"service_account_token"`
	}
	if ReadBodyStrict(w, r, &body) != nil || body.Token == "" {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "workload token exchange request is invalid")
		return
	}
	accessToken, expiresAt, err := h.store.ExchangeWorkloadToken(r.Context(), body.ClusterID, body.Token,
		httpx.RequestIDFromContext(r.Context()))
	if errors.Is(err, ErrUnauthenticated) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="rivergate-workload"`)
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "workload authentication failed")
		return
	}
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "authentication_unavailable", "workload token could not be issued")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_at":   expiresAt,
		"expires_in":   int(workloadTokenTTL / time.Second),
	})
}

func (h *AuthHandler) listWorkloadClusters(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, false)
	if !ok {
		return
	}
	items, err := h.store.ListWorkloadClusters(r.Context(), session.PrincipalID, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "workload_identity_unavailable", "workload trust configuration could not be listed")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *AuthHandler) saveWorkloadCluster(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Issuer   string `json:"issuer"`
		JWKSURL  string `json:"jwks_url"`
		Audience string `json:"audience"`
	}
	if ReadBodyStrict(w, r, &body) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "workload trust configuration is invalid")
		return
	}
	cluster, err := h.store.SaveWorkloadCluster(r.Context(), session.PrincipalID, WorkloadCluster{
		ID: chi.URLParam(r, "cluster"), Issuer: body.Issuer, JWKSURL: body.JWKSURL, Audience: body.Audience,
	}, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "workload trust configuration could not be saved")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"cluster": cluster})
}

func (h *AuthHandler) disableWorkloadCluster(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	if err := h.store.SetWorkloadClusterStatus(r.Context(), session.PrincipalID, chi.URLParam(r, "cluster"),
		"disabled", httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "workload_identity_unavailable", "workload cluster could not be disabled")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandler) listWorkloadMappings(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, false)
	if !ok {
		return
	}
	items, err := h.store.ListWorkloadMappings(r.Context(), session.PrincipalID, chi.URLParam(r, "cluster"),
		httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "workload_identity_unavailable", "workload mappings could not be listed")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *AuthHandler) saveWorkloadMapping(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Namespace          string `json:"namespace"`
		ServiceAccountName string `json:"service_account_name"`
		ServiceAccountUID  string `json:"service_account_uid"`
	}
	if ReadBodyStrict(w, r, &body) != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "workload identity mapping is invalid")
		return
	}
	mapping, err := h.store.SaveWorkloadMapping(r.Context(), session.PrincipalID, chi.URLParam(r, "cluster"),
		body.Namespace, body.ServiceAccountName, body.ServiceAccountUID, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "workload_identity_unavailable", "workload identity mapping could not be saved")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"mapping": mapping})
}

func (h *AuthHandler) disableWorkloadMapping(w http.ResponseWriter, r *http.Request) {
	session, ok := h.requireSystemAdmin(w, r, true)
	if !ok {
		return
	}
	if err := h.store.DisableWorkloadMapping(r.Context(), session.PrincipalID, chi.URLParam(r, "cluster"),
		chi.URLParam(r, "mapping"), httpx.RequestIDFromContext(r.Context())); err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "workload_identity_unavailable", "workload identity mapping could not be disabled")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
