package recovery

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	auth "github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) (*Handler, error) {
	if service == nil {
		return nil, errors.New("platform recovery service is required")
	}
	return &Handler{service: service}, nil
}

func (h *Handler) Register(router chi.Router, identities *auth.AuthHandler) {
	router.Route("/api/v1/system/recovery", func(r chi.Router) {
		r.With(identities.SystemAdminOnly).Get("/", h.status)
		r.With(identities.SystemAdminOnly).Get("/backups", h.listBackups)
		r.With(identities.SystemAdminOnly).Get("/jobs", h.listJobs)
		r.With(identities.SystemAdminWrite).Post("/backups", h.createBackup)
		r.With(identities.SystemAdminWrite).Post("/backups/{backup}/verify", h.verifyBackup)
		r.With(identities.SystemAdminWrite).Post("/backups/{backup}/restore-tests", h.restoreTest)
	})
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	status, err := h.service.Status(r.Context())
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "recovery_status_unavailable", "platform recovery status is unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, status)
}

func (h *Handler) listBackups(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListBackups(r.Context(), 50)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "backup_catalog_unavailable", "platform backup catalog is unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) listJobs(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListJobs(r.Context(), 50)
	if err != nil {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "recovery_jobs_unavailable", "platform recovery jobs are unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) createBackup(w http.ResponseWriter, r *http.Request) {
	h.enqueue(w, r, "backup", "")
}

func (h *Handler) verifyBackup(w http.ResponseWriter, r *http.Request) {
	h.enqueue(w, r, "verify", chi.URLParam(r, "backup"))
}

func (h *Handler) restoreTest(w http.ResponseWriter, r *http.Request) {
	h.enqueue(w, r, "restore_test", chi.URLParam(r, "backup"))
}

func (h *Handler) enqueue(w http.ResponseWriter, r *http.Request, kind, backupID string) {
	actor := auth.SystemAdminPrincipal(r.Context())
	job, err := h.service.Enqueue(r.Context(), kind, backupID, actor, httpx.RequestIDFromContext(r.Context()))
	if err != nil {
		httpx.WriteError(w, r, http.StatusConflict, "recovery_request_rejected", "platform recovery could not queue the requested operation")
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, job)
}
