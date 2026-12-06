package observability

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type rotationQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// readRotationSnapshot reports aggregate state only. No organization, project,
// secret, provider, or lease identifiers leave the database query.
func readRotationSnapshot(ctx context.Context, database any) RotationSnapshot {
	queryer, ok := database.(rotationQueryer)
	if !ok || queryer == nil {
		return RotationSnapshot{}
	}
	var snapshot RotationSnapshot
	err := queryer.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM project_key_rotation_jobs WHERE status='running'),
		(SELECT count(*) FROM key_hierarchy_rotation_jobs WHERE status='running'),
		(SELECT count(*) FROM secret_rotation_requests WHERE status='pending'),
		(SELECT count(*) FROM dynamic_secret_leases WHERE status='revoke_pending'),
		(SELECT count(*) FROM dynamic_secret_leases WHERE status='failed' AND updated_at >= now()-interval '24 hours')`).Scan(
		&snapshot.ActiveProjectKeyJobs, &snapshot.ActiveHierarchyKeyJobs,
		&snapshot.PendingSecretReplacements, &snapshot.PendingLeaseRevocations, &snapshot.FailedLeasesLastDay)
	if err != nil {
		return RotationSnapshot{}
	}
	snapshot.Available = true
	return snapshot
}

func (t *Telemetry) SetRotationSnapshot(snapshot RotationSnapshot) {
	available := 0.0
	if snapshot.Available {
		available = 1
	}
	t.rotationStats.WithLabelValues("status", "available").Set(available)
	values := map[string]int64{
		"project_key_jobs":    snapshot.ActiveProjectKeyJobs,
		"hierarchy_key_jobs":  snapshot.ActiveHierarchyKeyJobs,
		"secret_replacements": snapshot.PendingSecretReplacements,
		"lease_revocations":   snapshot.PendingLeaseRevocations,
		"failed_leases_24h":   snapshot.FailedLeasesLastDay,
	}
	for kind, count := range values {
		t.rotationStats.WithLabelValues(kind, "current").Set(float64(count))
	}
}
