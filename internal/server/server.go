package server

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/identity"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func NewHandler(logger *slog.Logger, database, redis httpx.Dependency, auth *identity.AuthHandler) http.Handler {
	r := chi.NewRouter()
	r.Use(httpx.RequestID)
	r.Use(httpx.Recoverer(logger))
	httpx.HealthHandler{Database: database, Redis: redis}.Register(r)
	if auth != nil {
		auth.Register(r)
	}
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, req, http.StatusNotFound, "not_found", "route not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, req, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})
	return r
}
