package server

import (
	"log/slog"
	"net/http"

	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func NewHandler(logger *slog.Logger, database, redis httpx.Dependency) http.Handler {
	return httpx.HealthHandler{Database: database, Redis: redis}.Router(logger)
}
