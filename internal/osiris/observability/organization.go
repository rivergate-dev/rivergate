package observability

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type organizationContextKey struct{}

// WithTrustedOrganization is for callers that have authenticated a principal
// and authorized access to the requested organization.
func WithTrustedOrganization(ctx context.Context, organization string) context.Context {
	return context.WithValue(ctx, organizationContextKey{}, organization)
}

type RequestSummary struct {
	Requests24Hours uint64  `json:"requests_24_hours"`
	AverageMS       float64 `json:"average_ms"`
	P95MS           float64 `json:"p95_ms"`
}

type DailyRequestSummary struct {
	Date      time.Time `json:"date"`
	Component string    `json:"component"`
	Requests  uint64    `json:"requests"`
}

type OperationSummary struct {
	Operations24Hours uint64 `json:"operations_24_hours"`
	Failures24Hours   uint64 `json:"failures_24_hours"`
}

type CertificateExpiryBucket struct {
	Date  time.Time `json:"date"`
	Count uint64    `json:"count"`
}

type AuthorityHealth struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Count  uint64 `json:"count"`
}

type OrganizationEvent struct {
	OccurredAt time.Time `json:"occurred_at"`
	Component  string    `json:"component"`
	Action     string    `json:"action"`
	Outcome    string    `json:"outcome"`
	Route      string    `json:"route,omitempty"`
	DurationMS float64   `json:"duration_ms,omitempty"`
	TraceID    string    `json:"trace_id,omitempty"`
}

type OrganizationOverview struct {
	SampledAt           time.Time                   `json:"sampled_at"`
	API                 map[string]RequestSummary   `json:"api"`
	UsageTrend          []DailyRequestSummary       `json:"usage_trend"`
	ANUBIS              map[string]OperationSummary `json:"anubis"`
	HORUS               map[string]OperationSummary `json:"horus"`
	Authorities         []AuthorityHealth           `json:"authorities"`
	ExpiredCertificates uint64                      `json:"expired_certificates"`
	ExpiryTimeline      []CertificateExpiryBucket   `json:"expiry_timeline"`
	Events              []OrganizationEvent         `json:"events"`
	Components          []ComponentStatus           `json:"components"`
	Alerts              []string                    `json:"alerts"`
}

type pingDependency interface{ Ping(context.Context) error }

// RunOrganizationRequestRetention removes only the OSIRIS request projection;
// the durable ANUBIS audit chain is never subject to this retention cleanup.
func RunOrganizationRequestRetention(ctx context.Context, database *pgxpool.Pool) error {
	if database == nil {
		return errors.New("PostgreSQL is required for OSIRIS request retention")
	}
	cleanup := func() error {
		batchCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		for {
			var deleted int64
			err := database.QueryRow(batchCtx, `WITH removed AS (
				DELETE FROM osiris_request_events WHERE event_id IN (
					SELECT event_id FROM osiris_request_events
					WHERE occurred_at < now()-interval '90 days' ORDER BY occurred_at LIMIT 5000
				) RETURNING 1
			) SELECT count(*) FROM removed`).Scan(&deleted)
			if err != nil {
				return errors.New("prune expired OSIRIS request events")
			}
			if deleted < 5000 {
				return nil
			}
			if batchCtx.Err() != nil {
				return batchCtx.Err()
			}
		}
	}
	if err := cleanup(); err != nil {
		return err
	}
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := cleanup(); err != nil {
				return err
			}
		}
	}
}

func (t *Telemetry) recordOrganizationRequest(organization, route, traceID string, status int, duration time.Duration) {
	if t.postgresPool == nil || status < 200 || status >= 400 || !strings.HasPrefix(route, "/api/v1/organizations/{organization}/") {
		return
	}
	component := ""
	switch {
	case strings.Contains(route, "/certificate-authorities"), strings.Contains(route, "/certificates"), strings.Contains(route, "/acme/"), strings.Contains(route, "/dns-providers"):
		component = "horus"
	case strings.Contains(route, "/secrets"), strings.Contains(route, "/kms/"), strings.Contains(route, "/key-rotations"), strings.Contains(route, "/dynamic-credential"), strings.Contains(route, "/keys"):
		component = "anubis"
	default:
		return
	}
	statusClass := "2xx"
	if status >= 300 {
		statusClass = "3xx"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = t.postgresPool.Exec(ctx, `INSERT INTO osiris_request_events
		(organization_id,component,route_template,status_class,duration_ms,trace_id)
		VALUES ($1,$2,$3,$4,$5,$6)`, organization, component, route, statusClass, float64(duration)/float64(time.Millisecond), traceID)
}

// ReadOrganizationOverview returns only data selected by an organization
// context created after authorization. Every tenant query includes that ID.
func (t *Telemetry) ReadOrganizationOverview(ctx context.Context, redis pingDependency, workerHealthURL string) (OrganizationOverview, error) {
	organization, _ := ctx.Value(organizationContextKey{}).(string)
	if organization == "" || t.postgresPool == nil {
		return OrganizationOverview{}, errors.New("authorized organization telemetry context is required")
	}
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result := OrganizationOverview{
		SampledAt:  time.Now().UTC(),
		API:        map[string]RequestSummary{},
		UsageTrend: make([]DailyRequestSummary, 0),
		ANUBIS:     map[string]OperationSummary{}, HORUS: map[string]OperationSummary{},
		Authorities: make([]AuthorityHealth, 0), ExpiryTimeline: make([]CertificateExpiryBucket, 0),
		Events: make([]OrganizationEvent, 0), Alerts: make([]string, 0),
	}

	components := []ComponentStatus{{Name: "api", Status: "ready"}}
	if err := t.postgresPool.Ping(queryCtx); err == nil {
		components = append(components, ComponentStatus{Name: "postgres", Status: "ready"})
	} else {
		components = append(components, ComponentStatus{Name: "postgres", Status: "unavailable"})
	}
	if redis != nil {
		components = append(components, checkDependency(queryCtx, "redis", redis))
	} else {
		components = append(components, ComponentStatus{Name: "redis", Status: "not_configured"})
	}
	components = append(components, checkWorker(queryCtx, workerHealthURL))
	result.Components = components

	apiRows, err := t.postgresPool.Query(queryCtx, `SELECT component,count(*),COALESCE(avg(duration_ms),0),
		COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms),0)
		FROM osiris_request_events WHERE organization_id=$1 AND occurred_at>=now()-interval '24 hours'
		GROUP BY component`, organization)
	if err != nil {
		return OrganizationOverview{}, errors.New("read organization API measurements")
	}
	for apiRows.Next() {
		var component string
		var summary RequestSummary
		if err := apiRows.Scan(&component, &summary.Requests24Hours, &summary.AverageMS, &summary.P95MS); err != nil {
			apiRows.Close()
			return OrganizationOverview{}, errors.New("decode organization API measurements")
		}
		result.API[component] = summary
	}
	if err := apiRows.Err(); err != nil {
		apiRows.Close()
		return OrganizationOverview{}, errors.New("read organization API measurements")
	}
	apiRows.Close()
	if err := readUsageTrend(queryCtx, t.postgresPool, organization, &result); err != nil {
		return OrganizationOverview{}, err
	}
	if err := readOperationGroups(queryCtx, t.postgresPool, organization, result.ANUBIS, result.HORUS); err != nil {
		return OrganizationOverview{}, err
	}
	if err := readAuthorityHealth(queryCtx, t.postgresPool, organization, &result); err != nil {
		return OrganizationOverview{}, err
	}
	if err := t.postgresPool.QueryRow(queryCtx, `SELECT count(*) FROM horus_certificates
		WHERE organization_id=$1 AND (status='expired' OR (status='active' AND not_after<now()))`, organization).Scan(&result.ExpiredCertificates); err != nil {
		return OrganizationOverview{}, errors.New("read organization expired certificate count")
	}
	if err := readOrganizationEvents(queryCtx, t.postgresPool, organization, &result); err != nil {
		return OrganizationOverview{}, err
	}

	for _, component := range result.Components {
		if component.Status == "unavailable" {
			result.Alerts = append(result.Alerts, component.Name+" is unavailable")
		}
	}
	if failures := result.ANUBIS["secrets"].Failures24Hours + result.ANUBIS["encryption"].Failures24Hours + result.ANUBIS["dynamic_secrets"].Failures24Hours; failures > 0 {
		result.Alerts = append(result.Alerts, "ANUBIS operations failed in the last 24 hours")
	}
	if failures := result.HORUS["issuance"].Failures24Hours + result.HORUS["renewal"].Failures24Hours +
		result.HORUS["revocation"].Failures24Hours + result.HORUS["acme"].Failures24Hours +
		result.HORUS["dns_provider"].Failures24Hours + result.HORUS["authority"].Failures24Hours; failures > 0 {
		result.Alerts = append(result.Alerts, "HORUS certificate operations failed in the last 24 hours")
	}
	for _, component := range result.Components {
		if component.Name == "worker" && component.Status == "not_configured" {
			result.Alerts = append(result.Alerts, "worker health endpoint is not configured")
		}
	}
	for _, bucket := range result.ExpiryTimeline {
		if bucket.Count > 0 && bucket.Date.Before(time.Now().Add(30*24*time.Hour)) {
			result.Alerts = append(result.Alerts, "HORUS certificates expire within 30 days")
			break
		}
	}
	if result.ExpiredCertificates > 0 {
		result.Alerts = append(result.Alerts, "HORUS has expired certificates")
	}
	for _, authority := range result.Authorities {
		if authority.Status != "active" && authority.Count > 0 {
			result.Alerts = append(result.Alerts, "HORUS has a non-active certificate authority")
			break
		}
	}
	return result, nil
}

func readUsageTrend(ctx context.Context, db tenantQueryer, organization string, result *OrganizationOverview) error {
	rows, err := db.Query(ctx, `SELECT date_trunc('day',occurred_at),component,count(*)
		FROM osiris_request_events WHERE organization_id=$1 AND occurred_at>=now()-interval '30 days'
		GROUP BY 1,2 ORDER BY 1,2`, organization)
	if err != nil {
		return errors.New("read organization usage trend")
	}
	defer rows.Close()
	for rows.Next() {
		var item DailyRequestSummary
		if err := rows.Scan(&item.Date, &item.Component, &item.Requests); err != nil {
			return errors.New("decode organization usage trend")
		}
		result.UsageTrend = append(result.UsageTrend, item)
	}
	return rows.Err()
}

type tenantQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readOperationGroups(ctx context.Context, db tenantQueryer, organization string, anubis, horus map[string]OperationSummary) error {
	rows, err := db.Query(ctx, `SELECT component,kind,count(*) FILTER (WHERE occurred_at>=now()-interval '24 hours'),
		count(*) FILTER (WHERE occurred_at>=now()-interval '24 hours' AND outcome IN ('failure','denied','error'))
		FROM (
			SELECT 'anubis' AS component,
				CASE WHEN action LIKE 'secret.%' THEN 'secrets'
				WHEN action LIKE 'kms.%' OR action LIKE 'key.%' OR action LIKE 'anubis.%' THEN 'encryption'
					WHEN action LIKE 'dynamic.%' THEN 'dynamic_secrets' ELSE 'other' END AS kind,
				outcome,occurred_at FROM audit_events WHERE organization_id=$1 AND
				(action LIKE 'secret.%' OR action LIKE 'kms.%' OR action LIKE 'key.%' OR action LIKE 'dynamic.%' OR action LIKE 'anubis.certificate_key.%' OR action IN ('anubis.certificate.sign','anubis.acme_account.sign'))
			UNION ALL
			SELECT 'horus',CASE WHEN action='horus.certificate.issue' THEN 'issuance'
				WHEN action='horus.certificate.renew' THEN 'renewal'
				WHEN action='horus.certificate.revoke' THEN 'revocation'
				WHEN action LIKE 'horus.ca.%' THEN 'authority'
				WHEN action LIKE 'horus.acme.%' THEN 'acme'
				WHEN action LIKE 'horus.dns_provider.%' THEN 'dns_provider' ELSE 'other' END,
				outcome,occurred_at FROM audit_events WHERE organization_id=$1 AND action LIKE 'horus.%'
		) events GROUP BY component,kind`, organization)
	if err != nil {
		return errors.New("read organization operation history")
	}
	defer rows.Close()
	for rows.Next() {
		var component, kind string
		var summary OperationSummary
		if err := rows.Scan(&component, &kind, &summary.Operations24Hours, &summary.Failures24Hours); err != nil {
			return errors.New("decode organization operation history")
		}
		if component == "horus" {
			horus[kind] = summary
		} else {
			anubis[kind] = summary
		}
	}
	return rows.Err()
}

func readAuthorityHealth(ctx context.Context, db tenantQueryer, organization string, result *OrganizationOverview) error {
	rows, err := db.Query(ctx, `SELECT ca_type,status,count(*) FROM horus_certificate_authorities
		WHERE organization_id=$1 GROUP BY ca_type,status ORDER BY ca_type,status`, organization)
	if err != nil {
		return errors.New("read organization CA health")
	}
	defer rows.Close()
	for rows.Next() {
		var item AuthorityHealth
		if err := rows.Scan(&item.Kind, &item.Status, &item.Count); err != nil {
			return errors.New("decode organization CA health")
		}
		result.Authorities = append(result.Authorities, item)
	}
	if err := rows.Err(); err != nil {
		return errors.New("read organization CA health")
	}
	rows, err = db.Query(ctx, `SELECT date_trunc('day',not_after),count(*) FROM horus_certificates
		WHERE organization_id=$1 AND status='active' AND not_after>=now() AND not_after<now()+interval '90 days'
		GROUP BY 1 ORDER BY 1`, organization)
	if err != nil {
		return errors.New("read organization certificate expiry timeline")
	}
	defer rows.Close()
	for rows.Next() {
		var item CertificateExpiryBucket
		if err := rows.Scan(&item.Date, &item.Count); err != nil {
			return errors.New("decode organization certificate expiry timeline")
		}
		result.ExpiryTimeline = append(result.ExpiryTimeline, item)
	}
	return rows.Err()
}

func readOrganizationEvents(ctx context.Context, db tenantQueryer, organization string, result *OrganizationOverview) error {
	rows, err := db.Query(ctx, `SELECT occurred_at,component,action,outcome,route_template,duration_ms,trace_id
		FROM (
		SELECT occurred_at,CASE WHEN action LIKE 'horus.%' THEN 'horus' ELSE 'anubis' END AS component,
			action,outcome,''::text AS route_template,0::double precision AS duration_ms,''::text AS trace_id
		FROM audit_events WHERE organization_id=$1 AND
		(action LIKE 'secret.%' OR action LIKE 'kms.%' OR action LIKE 'key.%' OR action LIKE 'dynamic.%' OR action LIKE 'anubis.certificate_key.%' OR action IN ('anubis.certificate.sign','anubis.acme_account.sign') OR action LIKE 'horus.%')
		UNION ALL
		SELECT occurred_at,component,route_template,status_class,route_template,duration_ms,trace_id
		FROM osiris_request_events WHERE organization_id=$1
		) events ORDER BY occurred_at DESC LIMIT 50`, organization)
	if err != nil {
		return errors.New("read organization OSIRIS event history")
	}
	defer rows.Close()
	for rows.Next() {
		var item OrganizationEvent
		if err := rows.Scan(&item.OccurredAt, &item.Component, &item.Action, &item.Outcome, &item.Route, &item.DurationMS, &item.TraceID); err != nil {
			return errors.New("decode organization OSIRIS event history")
		}
		result.Events = append(result.Events, item)
	}
	return rows.Err()
}

func (t *Telemetry) OrganizationOverviewHandler(redis pingDependency, workerHealthURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		result, err := t.ReadOrganizationOverview(r.Context(), redis, workerHealthURL)
		if err != nil {
			httpx.WriteError(w, r, http.StatusServiceUnavailable, "osiris_unavailable", "organization telemetry could not be read")
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}
