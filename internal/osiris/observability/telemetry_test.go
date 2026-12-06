package observability

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestHTTPMetricsUseRouteTemplatesAndSafeDimensions(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	t.Setenv("OTEL_TRACES_EXPORTER", "")
	t.Setenv("OTEL_METRICS_EXPORTER", "")
	t.Setenv("OTEL_LOGS_EXPORTER", "")
	telemetry, err := New(context.Background(), "rivergate-api", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("create telemetry: %v", err)
	}
	t.Cleanup(func() {
		if err := telemetry.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown telemetry: %v", err)
		}
	})

	router := chi.NewRouter()
	router.Use(telemetry.Middleware)
	router.Get("/api/v1/secrets/{secret}", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/secrets/top-secret-name", nil))
	telemetry.RecordDatabaseOperation(context.Background(), sqlOperation("SELECT private_sql_value FROM secrets WHERE name='never-export-this'"), 15_000_000, errors.New("sensitive database error text"))
	telemetry.RecordRedisOperation(context.Background(), redisCommand("GET"), 2_000_000, nil)
	telemetry.RecordJobPass("project_key_rotation", 4_000_000, true, nil)

	metrics := httptest.NewRecorder()
	telemetry.MetricsHandler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := metrics.Body.String()
	if !strings.Contains(body, `route="/api/v1/secrets/{secret}"`) || !strings.Contains(body, `status_class="5xx"`) {
		t.Fatalf("expected bounded route and status labels in metrics output: %s", body)
	}
	for _, sensitive := range []string{"top-secret-name", "private_sql_value", "never-export-this", "sensitive database error text"} {
		if strings.Contains(body, sensitive) {
			t.Fatalf("metrics output contains sensitive data %q", sensitive)
		}
	}
	snapshot := telemetry.Snapshot()
	if snapshot.RequestsSinceStart != 1 || snapshot.ServerErrorsSinceStart != 1 {
		t.Fatalf("unexpected request snapshot: %#v", snapshot)
	}
}
