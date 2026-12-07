package observability

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

// RegisterHealthEndpoints exposes worker telemetry through the OSIRIS health surface.
func (t *Telemetry) RegisterHealthEndpoints(router chi.Router) {
	router.Get("/health/observability", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		httpx.WriteJSON(w, http.StatusOK, t.WorkerSnapshot())
	})
}
