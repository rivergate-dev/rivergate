package server

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/api"
	"github.com/rivergate-dev/rivergate/internal/anubis/secrets"
	"github.com/rivergate-dev/rivergate/internal/horus"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/recovery"
	"github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func NewHandler(logger *slog.Logger, database, redis httpx.Dependency, auth *identity.AuthHandler, secretAPI *secrets.Handler, horusAPI *horus.Handler, recoveryAPI *recovery.Handler, telemetry *observability.Telemetry, workerHealthURL string) http.Handler {
	r := chi.NewRouter()
	r.Use(httpx.RequestID)
	if telemetry != nil {
		r.Use(telemetry.Middleware)
	}
	r.Use(httpx.Recoverer(logger))
	httpx.HealthHandler{Database: database, Redis: redis, Telemetry: telemetry}.Register(r)
	r.Get("/openapi.yaml", api.OpenAPIHandler)
	if auth != nil {
		auth.Register(r)
		if telemetry != nil {
			r.With(auth.SystemAdminOnly).Get("/api/v1/system/observability", telemetry.OverviewHandler(database, redis, workerHealthURL))
		}
		if recoveryAPI != nil {
			recoveryAPI.Register(r, auth)
		}
	}
	if secretAPI != nil {
		secretAPI.Register(r)
		if telemetry != nil {
			secretAPI.RegisterOSIRIS(r, telemetry, redis, workerHealthURL)
		}
	}
	if horusAPI != nil {
		horusAPI.Register(r)
	}
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, req, http.StatusNotFound, "not_found", "route not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, req, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})
	return r
}
