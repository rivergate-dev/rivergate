package secrets

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

// RegisterOSIRIS adds the tenant-scoped OSIRIS read surface. Organization
// access is checked against the authenticated principal before constructing
// the trusted context used by the telemetry query layer.
func (h *Handler) RegisterOSIRIS(r chi.Router, telemetry *observability.Telemetry, redis interface{ Ping(context.Context) error }, workerHealthURL string) {
	if telemetry == nil {
		return
	}
	r.With(h.authenticate(false)).Get("/api/v1/organizations/{organization}/osiris/overview", func(w http.ResponseWriter, req *http.Request) {
		organization := chi.URLParam(req, "organization")
		allowed, err := h.identities.Authorize(req.Context(), principal(req), organization,
			authorization.Organization, organization, authorization.ReadObservability)
		if err != nil {
			httpx.WriteError(w, req, http.StatusServiceUnavailable, "authorization_unavailable", "organization observability access could not be checked")
			return
		}
		if !allowed {
			httpx.WriteError(w, req, http.StatusForbidden, "forbidden", "organization observability access is required")
			return
		}
		trusted := observability.WithTrustedOrganization(req.Context(), organization)
		telemetry.OrganizationOverviewHandler(redis, workerHealthURL).ServeHTTP(w, req.WithContext(trusted))
	})
}
