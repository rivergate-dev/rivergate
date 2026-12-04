package observability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const (
	defaultRequestTimeout = 3 * time.Second
	maxMethodLabel        = "OTHER"
)

var workerHealthClient = &http.Client{
	Transport: &http.Transport{Proxy: nil},
	Timeout:   defaultRequestTimeout,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// Telemetry contains operational measurements only. Its dimensions are bounded
// route templates, HTTP methods, status classes, dependencies, and worker jobs.
// Secret names, tenant identifiers, request bodies, and credentials are never
// recorded here.
type Telemetry struct {
	service        string
	startedAt      time.Time
	metricsEnabled atomic.Bool
	otlpConfigured bool
	registry       *prometheus.Registry
	requestCount   *prometheus.CounterVec
	requestTime    *prometheus.HistogramVec
	activeRequest  prometheus.Gauge
	dependencyUp   *prometheus.GaugeVec
	jobFailures    *prometheus.CounterVec
	requestTotal   atomic.Uint64
	requestErrors  atomic.Uint64
	durationNanos  atomic.Uint64

	tracer           trace.Tracer
	meter            metric.Meter
	requestCountOTel metric.Int64Counter
	requestTimeOTel  metric.Float64Histogram
	activeOTel       metric.Int64UpDownCounter
	jobFailuresOTel  metric.Int64Counter
	traceProvider    *sdktrace.TracerProvider
	meterProvider    *sdkmetric.MeterProvider
}

type Snapshot struct {
	Service                    string    `json:"service"`
	StartedAt                  time.Time `json:"started_at"`
	UptimeSeconds              float64   `json:"uptime_seconds"`
	RequestsSinceStart         uint64    `json:"requests_since_start"`
	ServerErrorsSinceStart     uint64    `json:"server_errors_since_start"`
	AverageRequestSeconds      float64   `json:"average_request_seconds"`
	OTLPExportConfigured       bool      `json:"otlp_export_configured"`
	PrometheusScrapeConfigured bool      `json:"prometheus_scrape_configured"`
}

type ComponentStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Overview struct {
	SampledAt    time.Time         `json:"sampled_at"`
	API          Snapshot          `json:"api"`
	Components   []ComponentStatus `json:"components"`
	ActiveAlerts []string          `json:"active_alerts"`
}

func New(ctx context.Context, service string, logger *slog.Logger) (*Telemetry, error) {
	if service != "rivergate-api" && service != "rivergate-worker" {
		return nil, errors.New("unsupported telemetry service name")
	}
	if logger == nil {
		logger = slog.Default()
	}
	var err error
	registry := prometheus.NewRegistry()
	if err := registry.Register(collectors.NewGoCollector()); err != nil {
		return nil, fmt.Errorf("register Go runtime metrics: %w", err)
	}
	if err := registry.Register(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{})); err != nil {
		return nil, fmt.Errorf("register process metrics: %w", err)
	}

	t := &Telemetry{
		service:   service,
		startedAt: time.Now().UTC(),
		registry:  registry,
		requestCount: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "http", Name: "requests_total",
			Help: "HTTP requests served by this Rivergate process.",
		}, []string{"method", "route", "status_class"}),
		requestTime: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "rivergate", Subsystem: "http", Name: "request_duration_seconds",
			Help:    "HTTP request duration in seconds.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"method", "route", "status_class"}),
		activeRequest: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "rivergate", Subsystem: "http", Name: "active_requests",
			Help: "HTTP requests currently being served by this Rivergate process.",
		}),
		dependencyUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "rivergate", Name: "dependency_up",
			Help: "Whether a configured dependency was reachable during the latest readiness check.",
		}, []string{"dependency"}),
		jobFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "worker", Name: "job_failures_total",
			Help: "Background job pass failures, by bounded job kind.",
		}, []string{"job_kind"}),
	}
	t.metricsEnabled.Store(true)
	for _, collector := range []prometheus.Collector{t.requestCount, t.requestTime, t.activeRequest, t.dependencyUp, t.jobFailures} {
		if err := registry.Register(collector); err != nil {
			return nil, fmt.Errorf("register Rivergate metrics: %w", err)
		}
	}

	resource := sdkresource.NewSchemaless(attribute.String("service.name", service))
	var metricReaders []sdkmetric.Reader
	if traceOTLPEnabled() || metricOTLPEnabled() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {
			logger.Error("OpenTelemetry exporter reported an error")
		}))
	}
	if metricOTLPEnabled() {
		metricExporter, err := otlpmetrichttp.New(ctx)
		if err != nil {
			logger.Error("OTLP metric exporter configuration failed")
		} else {
			metricReaders = append(metricReaders, sdkmetric.NewPeriodicReader(metricExporter, sdkmetric.WithInterval(30*time.Second)))
			t.otlpConfigured = true
		}
	}
	metricOptions := []sdkmetric.Option{sdkmetric.WithResource(resource)}
	for _, reader := range metricReaders {
		metricOptions = append(metricOptions, sdkmetric.WithReader(reader))
	}
	t.meterProvider = sdkmetric.NewMeterProvider(metricOptions...)
	t.meter = t.meterProvider.Meter("github.com/rivergate-dev/rivergate/internal/platform/observability")
	t.requestCountOTel, err = t.meter.Int64Counter("http.server.request.count", metric.WithDescription("HTTP requests served by this process"))
	if err != nil {
		return nil, fmt.Errorf("create HTTP request counter: %w", err)
	}
	t.requestTimeOTel, err = t.meter.Float64Histogram("http.server.request.duration", metric.WithUnit("s"), metric.WithDescription("HTTP request duration in seconds"))
	if err != nil {
		return nil, fmt.Errorf("create HTTP duration histogram: %w", err)
	}
	t.activeOTel, err = t.meter.Int64UpDownCounter("http.server.active_requests", metric.WithDescription("HTTP requests currently being served"))
	if err != nil {
		return nil, fmt.Errorf("create active HTTP request counter: %w", err)
	}
	t.jobFailuresOTel, err = t.meter.Int64Counter("rivergate.worker.job.failures", metric.WithDescription("Background job pass failures by bounded job kind"))
	if err != nil {
		return nil, fmt.Errorf("create worker failure counter: %w", err)
	}

	var traceOptions []sdktrace.TracerProviderOption
	traceOptions = append(traceOptions, sdktrace.WithResource(resource), sdktrace.WithSampler(sdktrace.TraceIDRatioBased(0.1)))
	if traceOTLPEnabled() {
		traceExporter, err := otlptracehttp.New(ctx)
		if err != nil {
			logger.Error("OTLP trace exporter configuration failed")
		} else {
			traceOptions = append(traceOptions, sdktrace.WithBatcher(traceExporter))
			t.otlpConfigured = true
		}
	}
	t.traceProvider = sdktrace.NewTracerProvider(traceOptions...)
	t.tracer = t.traceProvider.Tracer("github.com/rivergate-dev/rivergate/internal/platform/observability")
	otel.SetMeterProvider(t.meterProvider)
	otel.SetTracerProvider(t.traceProvider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return t, nil
}

func (t *Telemetry) MetricsHandler() http.Handler {
	return promhttp.HandlerFor(t.registry, promhttp.HandlerOpts{EnableOpenMetrics: true})
}

func (t *Telemetry) MetricsServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", t.MetricsHandler())
	mux.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("live\n"))
	})
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
}

func (t *Telemetry) SetMetricsEnabled(enabled bool) {
	t.metricsEnabled.Store(enabled)
}

func (t *Telemetry) OverviewHandler(database, redis interface{ Ping(context.Context) error }, workerHealthURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
		defer cancel()
		components := []ComponentStatus{{Name: "api", Status: "ready"}}
		if database != nil {
			status := checkDependency(ctx, "postgres", database)
			t.SetDependency("postgres", status.Status == "ready")
			components = append(components, status)
		} else {
			t.SetDependency("postgres", false)
			components = append(components, ComponentStatus{Name: "postgres", Status: "unavailable"})
		}
		if redis != nil {
			status := checkDependency(ctx, "redis", redis)
			t.SetDependency("redis", status.Status == "ready")
			components = append(components, status)
		} else {
			t.SetDependency("redis", false)
			components = append(components, ComponentStatus{Name: "redis", Status: "unavailable"})
		}
		components = append(components, checkWorker(ctx, workerHealthURL))
		alerts := make([]string, 0, len(components))
		for _, component := range components {
			if component.Status == "unavailable" {
				alerts = append(alerts, component.Name+" is unavailable")
			}
		}
		if components[len(components)-1].Status == "not_configured" {
			alerts = append(alerts, "worker health endpoint is not configured")
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, Overview{SampledAt: time.Now().UTC(), API: t.Snapshot(), Components: components, ActiveAlerts: alerts})
	}
}

func checkDependency(ctx context.Context, name string, dependency interface{ Ping(context.Context) error }) ComponentStatus {
	if err := dependency.Ping(ctx); err != nil {
		return ComponentStatus{Name: name, Status: "unavailable"}
	}
	return ComponentStatus{Name: name, Status: "ready"}
}

func checkWorker(ctx context.Context, endpoint string) ComponentStatus {
	if strings.TrimSpace(endpoint) == "" {
		return ComponentStatus{Name: "worker", Status: "not_configured"}
	}
	status := ComponentStatus{Name: "worker", Status: "unavailable"}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return status
	}
	response, err := workerHealthClient.Do(request)
	if err != nil {
		return status
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return status
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1024)).Decode(&body); err == nil && body.Status == "ready" {
		status.Status = "ready"
	}
	return status
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (t *Telemetry) Snapshot() Snapshot {
	requests := t.requestTotal.Load()
	var average float64
	if requests > 0 {
		average = float64(t.durationNanos.Load()) / float64(requests) / float64(time.Second)
	}
	return Snapshot{
		Service: t.service, StartedAt: t.startedAt, UptimeSeconds: time.Since(t.startedAt).Seconds(),
		RequestsSinceStart: requests, ServerErrorsSinceStart: t.requestErrors.Load(), AverageRequestSeconds: average,
		OTLPExportConfigured:       t.otlpConfigured,
		PrometheusScrapeConfigured: t.metricsEnabled.Load(),
	}
}

func (t *Telemetry) SetDependency(name string, healthy bool) {
	if name != "postgres" && name != "redis" {
		return
	}
	value := 0.0
	if healthy {
		value = 1
	}
	t.dependencyUp.WithLabelValues(name).Set(value)
}

func (t *Telemetry) RecordJobFailure(jobKind string) {
	if !validJobKind(jobKind) {
		return
	}
	t.jobFailures.WithLabelValues(jobKind).Inc()
	t.jobFailuresOTel.Add(context.Background(), 1, metric.WithAttributes(attribute.String("job.kind", jobKind)))
}

func (t *Telemetry) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := t.tracer.Start(r.Context(), "http.server", trace.WithSpanKind(trace.SpanKindServer))
		started := time.Now()
		t.activeRequest.Inc()
		t.activeOTel.Add(ctx, 1)
		statusWriter := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			duration := time.Since(started)
			t.activeRequest.Dec()
			t.activeOTel.Add(ctx, -1)
			route := "unmatched"
			if routeContext := chi.RouteContext(ctx); routeContext != nil {
				if pattern := routeContext.RoutePattern(); pattern != "" {
					route = pattern
				}
			}
			method := boundedMethod(r.Method)
			class := fmt.Sprintf("%dxx", statusWriter.status/100)
			attrs := []attribute.KeyValue{attribute.String("http.request.method", method), attribute.String("http.route", route), attribute.String("http.response.status_class", class)}
			t.requestCount.WithLabelValues(method, route, class).Inc()
			t.requestTime.WithLabelValues(method, route, class).Observe(duration.Seconds())
			t.requestCountOTel.Add(ctx, 1, metric.WithAttributes(attrs...))
			t.requestTimeOTel.Record(ctx, duration.Seconds(), metric.WithAttributes(attrs...))
			t.requestTotal.Add(1)
			t.durationNanos.Add(uint64(duration))
			if statusWriter.status >= http.StatusInternalServerError {
				t.requestErrors.Add(1)
				span.SetStatus(codes.Error, "server error")
			}
			span.SetName(method + " " + route)
			span.SetAttributes(attrs...)
			span.End()
		}()
		next.ServeHTTP(statusWriter, r.WithContext(ctx))
	})
}

func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	if t.meterProvider != nil {
		if err := t.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if t.traceProvider != nil {
		if err := t.traceProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type statusResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusResponseWriter) WriteHeader(status int) {
	if w.wroteHeader || status < 100 || status > 599 {
		return
	}
	if status < http.StatusOK && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.wroteHeader = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusResponseWriter) Write(payload []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(payload)
}

func boundedMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return method
	default:
		return maxMethodLabel
	}
}

func validJobKind(kind string) bool {
	switch kind {
	case "audit_checkpoint", "project_key_rotation", "key_hierarchy_rotation", "dynamic_credential_expiry", "secret_rotation_schedule":
		return true
	default:
		return false
	}
}

func traceOTLPEnabled() bool {
	selector := strings.TrimSpace(os.Getenv("OTEL_TRACES_EXPORTER"))
	if selector != "" && selector != "otlp" {
		return false
	}
	return selector == "otlp" || os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != ""
}

func metricOTLPEnabled() bool {
	selector := strings.TrimSpace(os.Getenv("OTEL_METRICS_EXPORTER"))
	if selector != "" && selector != "otlp" {
		return false
	}
	return selector == "otlp" || os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != ""
}
