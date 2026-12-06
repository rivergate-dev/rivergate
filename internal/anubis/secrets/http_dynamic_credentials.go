package secrets

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/dynamiccredentials"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type dynamicProviderRequest struct {
	DSN string `json:"dsn"`
}

type dynamicLeaseRequest struct {
	DurationSeconds int64 `json:"duration_seconds"`
}

type dynamicCredentialResponse struct {
	Lease     dynamiccredentials.LeaseMetadata `json:"lease"`
	Target    dynamiccredentials.Target        `json:"target"`
	Username  string                           `json:"username"`
	Password  string                           `json:"password"`
	ExpiresAt time.Time                        `json:"expires_at"`
}

func (h *Handler) listDynamicCredentialProviders(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListDynamicCredentialProviders(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) registerDynamicCredentialProvider(w http.ResponseWriter, r *http.Request) {
	var input dynamicProviderRequest
	if err := readJSON(w, r, &input); err != nil || input.DSN == "" || len(input.DSN) > 8192 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "provider configuration is invalid")
		return
	}
	item, err := h.service.RegisterDynamicCredentialProvider(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"), input.DSN)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) issueDynamicCredential(w http.ResponseWriter, r *http.Request) {
	duration, ok := readDynamicDuration(w, r)
	if !ok {
		return
	}
	item, err := h.service.IssueDynamicCredential(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "provider"), r.Header.Get("Idempotency-Key"), duration)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	defer clear(item.Password)
	httpx.WriteJSON(w, http.StatusCreated, dynamicCredentialResponse{Lease: item.Lease, Target: item.Target,
		Username: item.Username, Password: string(item.Password), ExpiresAt: item.ExpiresAt})
}

func (h *Handler) getDynamicCredentialLease(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GetDynamicCredentialLease(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "lease"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) renewDynamicCredential(w http.ResponseWriter, r *http.Request) {
	duration, ok := readDynamicDuration(w, r)
	if !ok {
		return
	}
	item, err := h.service.RenewDynamicCredential(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "lease"), r.Header.Get("Idempotency-Key"), duration)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	defer clear(item.Password)
	httpx.WriteJSON(w, http.StatusOK, dynamicCredentialResponse{Lease: item.Lease, Target: item.Target,
		Username: item.Username, Password: string(item.Password), ExpiresAt: item.ExpiresAt})
}

func (h *Handler) revokeDynamicCredential(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.ContentLength > 0 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "revoke request does not accept a body")
		return
	}
	item, err := h.service.RevokeDynamicCredential(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "lease"), r.Header.Get("Idempotency-Key"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func readDynamicDuration(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	var input dynamicLeaseRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "lease request is invalid")
		return 0, false
	}
	if input.DurationSeconds < 0 || input.DurationSeconds > int64(dynamiccredentials.MaximumLeaseDuration/time.Second) {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "lease duration is invalid")
		return 0, false
	}
	if input.DurationSeconds == 0 {
		return 0, true
	}
	if input.DurationSeconds < 60 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "lease duration is invalid")
		return 0, false
	}
	return time.Duration(input.DurationSeconds) * time.Second, true
}
