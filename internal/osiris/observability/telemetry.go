package observability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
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
	service          string
	startedAt        time.Time
	metricsEnabled   atomic.Bool
	otlpConfigured   bool
	registry         *prometheus.Registry
	requestCount     *prometheus.CounterVec
	requestTime      *prometheus.HistogramVec
	activeRequest    prometheus.Gauge
	dependencyUp     *prometheus.GaugeVec
	jobFailures      *prometheus.CounterVec
	databaseOps      *prometheus.CounterVec
	databaseTime     *prometheus.HistogramVec
	redisOps         *prometheus.CounterVec
	redisTime        *prometheus.HistogramVec
	jobRuns          *prometheus.CounterVec
	jobDuration      *prometheus.HistogramVec
	jobWork          *prometheus.CounterVec
	poolConnections  *prometheus.GaugeVec
	poolStats        *prometheus.GaugeVec
	rotationStats    *prometheus.GaugeVec
	postgresPool     *pgxpool.Pool
	redisPoolStats   redisPoolStatsSource
	rotationDB       rotationQueryer
	poolStateMu      sync.RWMutex
	poolState        PoolSnapshot
	requestTotal     atomic.Uint64
	requestErrors    atomic.Uint64
	durationNanos    atomic.Uint64
	secretOperations atomic.Uint64
	secretFailures   atomic.Uint64
	keyOperations    atomic.Uint64
	keyFailures      atomic.Uint64
	horusOperations  atomic.Uint64
	horusFailures    atomic.Uint64

	tracer           trace.Tracer
	meter            metric.Meter
	requestCountOTel metric.Int64Counter
	requestTimeOTel  metric.Float64Histogram
	activeOTel       metric.Int64UpDownCounter
	jobFailuresOTel  metric.Int64Counter
	databaseOpsOTel  metric.Int64Counter
	databaseTimeOTel metric.Float64Histogram
	redisOpsOTel     metric.Int64Counter
	redisTimeOTel    metric.Float64Histogram
	jobRunsOTel      metric.Int64Counter
	jobDurationOTel  metric.Float64Histogram
	jobWorkOTel      metric.Int64Counter
	jobStats         map[string]*jobCounters
	traceProvider    *sdktrace.TracerProvider
	meterProvider    *sdkmetric.MeterProvider
	logProvider      *sdklog.LoggerProvider
	otlpMetrics      bool
	otlpTraces       bool
	otlpLogs         bool
}

type Snapshot struct {
	Service                    string    `json:"service"`
	StartedAt                  time.Time `json:"started_at"`
	UptimeSeconds              float64   `json:"uptime_seconds"`
	RequestsSinceStart         uint64    `json:"requests_since_start"`
	ServerErrorsSinceStart     uint64    `json:"server_errors_since_start"`
	AverageRequestSeconds      float64   `json:"average_request_seconds"`
	OTLPExportConfigured       bool      `json:"otlp_export_configured"`
	OTLPLogsConfigured         bool      `json:"otlp_logs_configured"`
	OTLPMetricsConfigured      bool      `json:"otlp_metrics_configured"`
	OTLPTracesConfigured       bool      `json:"otlp_traces_configured"`
	PrometheusScrapeConfigured bool      `json:"prometheus_scrape_configured"`
	SecretOperationsSinceStart uint64    `json:"secret_operations_since_start"`
	SecretFailuresSinceStart   uint64    `json:"secret_failures_since_start"`
	KeyOperationsSinceStart    uint64    `json:"key_operations_since_start"`
	KeyFailuresSinceStart      uint64    `json:"key_failures_since_start"`
	HORUSOperationsSinceStart  uint64    `json:"horus_operations_since_start"`
	HORUSFailuresSinceStart    uint64    `json:"horus_failures_since_start"`
}

type HORUSSnapshot struct {
	Available            bool  `json:"available"`
	ActiveAuthorities    int64 `json:"active_authorities"`
	ActiveCertificates   int64 `json:"active_certificates"`
	ExpiringWithin30Days int64 `json:"expiring_within_30_days"`
	IssuedLast24Hours    int64 `json:"issued_last_24_hours"`
	RenewedLast24Hours   int64 `json:"renewed_last_24_hours"`
	RevokedLast24Hours   int64 `json:"revoked_last_24_hours"`
}

type ComponentStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Overview struct {
	SampledAt                time.Time                `json:"sampled_at"`
	API                      Snapshot                 `json:"api"`
	Components               []ComponentStatus        `json:"components"`
	Pools                    PoolSnapshot             `json:"pools"`
	Rotation                 RotationSnapshot         `json:"rotation"`
	HORUS                    HORUSSnapshot            `json:"horus"`
	WorkerTelemetryAvailable bool                     `json:"worker_telemetry_available"`
	WorkerTelemetry          *WorkerTelemetrySnapshot `json:"worker_telemetry,omitempty"`
	ActiveAlerts             []string                 `json:"active_alerts"`
}

type PoolSnapshot struct {
	Postgres DatabasePoolSnapshot `json:"postgres"`
	Redis    RedisPoolSnapshot    `json:"redis"`
}

type DatabasePoolSnapshot struct {
	Available             bool    `json:"available"`
	Total                 int64   `json:"total"`
	Acquired              int64   `json:"acquired"`
	Idle                  int64   `json:"idle"`
	Max                   int64   `json:"max"`
	AcquireCount          int64   `json:"acquire_count"`
	AcquireWaitSeconds    float64 `json:"acquire_wait_seconds"`
	EmptyAcquireCount     int64   `json:"empty_acquire_count"`
	CancelledAcquireCount int64   `json:"cancelled_acquire_count"`
	NewConnections        int64   `json:"new_connections"`
}

type RedisPoolSnapshot struct {
	Available   bool    `json:"available"`
	Total       uint64  `json:"total"`
	Idle        uint64  `json:"idle"`
	Pending     uint64  `json:"pending"`
	Hits        uint64  `json:"hits"`
	Misses      uint64  `json:"misses"`
	Timeouts    uint64  `json:"timeouts"`
	WaitSeconds float64 `json:"wait_seconds"`
}

type RotationSnapshot struct {
	Available                 bool  `json:"available"`
	ActiveProjectKeyJobs      int64 `json:"active_project_key_jobs"`
	ActiveHierarchyKeyJobs    int64 `json:"active_hierarchy_key_jobs"`
	PendingSecretReplacements int64 `json:"pending_secret_replacements"`
	PendingLeaseRevocations   int64 `json:"pending_lease_revocations"`
	FailedLeasesLastDay       int64 `json:"failed_leases_last_day"`
}

type jobCounters struct {
	runs     atomic.Uint64
	failures atomic.Uint64
	worked   atomic.Uint64
	duration atomic.Uint64
}

type JobSnapshot struct {
	Kind                string  `json:"kind"`
	Runs                uint64  `json:"runs"`
	Failures            uint64  `json:"failures"`
	WorkedBatches       uint64  `json:"worked_batches"`
	AverageDurationSecs float64 `json:"average_duration_seconds"`
}

type WorkerTelemetrySnapshot struct {
	Service       string        `json:"service"`
	UptimeSeconds float64       `json:"uptime_seconds"`
	Jobs          []JobSnapshot `json:"jobs"`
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
		jobStats:  make(map[string]*jobCounters, len(allJobKinds)),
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
		databaseOps: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "postgres", Name: "operations_total",
			Help: "PostgreSQL query operations by bounded operation and result.",
		}, []string{"operation", "result"}),
		databaseTime: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "rivergate", Subsystem: "postgres", Name: "operation_duration_seconds",
			Help:    "PostgreSQL query duration in seconds.",
			Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"operation", "result"}),
		redisOps: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "redis", Name: "commands_total",
			Help: "Redis commands by bounded command and result.",
		}, []string{"command", "result"}),
		redisTime: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "rivergate", Subsystem: "redis", Name: "command_duration_seconds",
			Help:    "Redis command duration in seconds.",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}, []string{"command", "result"}),
		jobRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "worker", Name: "job_runs_total",
			Help: "Background job batch results by bounded kind and outcome.",
		}, []string{"job_kind", "result"}),
		jobDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "rivergate", Subsystem: "worker", Name: "job_duration_seconds",
			Help:    "Background job batch duration in seconds.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
		}, []string{"job_kind"}),
		jobWork: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rivergate", Subsystem: "worker", Name: "job_worked_batches_total",
			Help: "Successful background job batches that processed work.",
		}, []string{"job_kind"}),
		poolConnections: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "rivergate", Name: "pool_connections",
			Help: "Current connection pool state by dependency and bounded state.",
		}, []string{"dependency", "state"}),
		poolStats: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "rivergate", Name: "pool_stat",
			Help: "Cumulative pool counters and wait duration, sampled on metrics scrape.",
		}, []string{"dependency", "stat"}),
		rotationStats: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "rivergate", Subsystem: "rotation", Name: "items",
			Help: "Aggregate rotation and dynamic lease state, sampled from PostgreSQL.",
		}, []string{"kind", "state"}),
	}
	for _, kind := range allJobKinds {
		t.jobStats[kind] = &jobCounters{}
	}
	t.metricsEnabled.Store(true)
	for _, collector := range []prometheus.Collector{t.requestCount, t.requestTime, t.activeRequest, t.dependencyUp,
		t.jobFailures, t.databaseOps, t.databaseTime, t.redisOps, t.redisTime, t.jobRuns, t.jobDuration, t.jobWork,
		t.poolConnections, t.poolStats, t.rotationStats} {
		if err := registry.Register(collector); err != nil {
			return nil, fmt.Errorf("register Rivergate metrics: %w", err)
		}
	}
	t.SetDependency("postgres", false)
	t.SetDependency("redis", false)
	t.SetRotationSnapshot(RotationSnapshot{})

	resource := sdkresource.NewSchemaless(attribute.String("service.name", service))
	var metricReaders []sdkmetric.Reader
	if traceOTLPEnabled() || metricOTLPEnabled() || logOTLPEnabled() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {
			logger.Error("OpenTelemetry exporter reported an error")
		}))
	}
	if logOTLPEnabled() {
		logExporter, err := otlploghttp.New(ctx)
		if err != nil {
			logger.Error("OTLP log exporter configuration failed")
		} else {
			t.logProvider = sdklog.NewLoggerProvider(
				sdklog.WithResource(resource),
				sdklog.WithProcessor(sdklog.NewBatchProcessor(logExporter)),
				sdklog.WithAttributeValueLengthLimit(256),
			)
			otel.SetLoggerProvider(t.logProvider)
			t.otlpLogs = true
		}
	}
	if metricOTLPEnabled() {
		metricExporter, err := otlpmetrichttp.New(ctx)
		if err != nil {
			logger.Error("OTLP metric exporter configuration failed")
		} else {
			metricReaders = append(metricReaders, sdkmetric.NewPeriodicReader(metricExporter, sdkmetric.WithInterval(30*time.Second)))
			t.otlpMetrics = true
		}
	}
	metricOptions := []sdkmetric.Option{sdkmetric.WithResource(resource)}
	for _, reader := range metricReaders {
		metricOptions = append(metricOptions, sdkmetric.WithReader(reader))
	}
	t.meterProvider = sdkmetric.NewMeterProvider(metricOptions...)
	t.meter = t.meterProvider.Meter("github.com/rivergate-dev/rivergate/internal/osiris/observability")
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
	t.databaseOpsOTel, err = t.meter.Int64Counter("db.client.operations", metric.WithDescription("PostgreSQL operations by bounded operation and result"))
	if err != nil {
		return nil, fmt.Errorf("create PostgreSQL operations counter: %w", err)
	}
	t.databaseTimeOTel, err = t.meter.Float64Histogram("db.client.operation.duration", metric.WithUnit("s"), metric.WithDescription("PostgreSQL operation duration in seconds"))
	if err != nil {
		return nil, fmt.Errorf("create PostgreSQL duration histogram: %w", err)
	}
	t.redisOpsOTel, err = t.meter.Int64Counter("redis.client.commands", metric.WithDescription("Redis commands by bounded command and result"))
	if err != nil {
		return nil, fmt.Errorf("create Redis command counter: %w", err)
	}
	t.redisTimeOTel, err = t.meter.Float64Histogram("redis.client.command.duration", metric.WithUnit("s"), metric.WithDescription("Redis command duration in seconds"))
	if err != nil {
		return nil, fmt.Errorf("create Redis duration histogram: %w", err)
	}
	t.jobRunsOTel, err = t.meter.Int64Counter("rivergate.worker.job.runs", metric.WithDescription("Background job batch results"))
	if err != nil {
		return nil, fmt.Errorf("create worker job runs counter: %w", err)
	}
	t.jobDurationOTel, err = t.meter.Float64Histogram("rivergate.worker.job.duration", metric.WithUnit("s"), metric.WithDescription("Background job batch duration in seconds"))
	if err != nil {
		return nil, fmt.Errorf("create worker duration histogram: %w", err)
	}
	t.jobWorkOTel, err = t.meter.Int64Counter("rivergate.worker.job.worked_batches", metric.WithDescription("Successful background job batches that processed work"))
	if err != nil {
		return nil, fmt.Errorf("create worker work counter: %w", err)
	}

	var traceOptions []sdktrace.TracerProviderOption
	traceOptions = append(traceOptions, sdktrace.WithResource(resource), sdktrace.WithSampler(sdktrace.TraceIDRatioBased(0.1)))
	if traceOTLPEnabled() {
		traceExporter, err := otlptracehttp.New(ctx)
		if err != nil {
			logger.Error("OTLP trace exporter configuration failed")
		} else {
			traceOptions = append(traceOptions, sdktrace.WithBatcher(traceExporter))
			t.otlpTraces = true
		}
	}
	t.traceProvider = sdktrace.NewTracerProvider(traceOptions...)
	t.tracer = t.traceProvider.Tracer("github.com/rivergate-dev/rivergate/internal/osiris/observability")
	otel.SetMeterProvider(t.meterProvider)
	otel.SetTracerProvider(t.traceProvider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.otlpConfigured = t.otlpLogs || t.otlpMetrics || t.otlpTraces
	return t, nil
}

func (t *Telemetry) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.refreshPoolMetrics()
		promhttp.HandlerFor(t.registry, promhttp.HandlerOpts{EnableOpenMetrics: true}).ServeHTTP(w, r)
	})
}

type redisPoolStatsSource interface {
	PoolTelemetrySnapshot() (total, idle, pending, hits, misses, timeouts uint64, wait time.Duration)
}

func (t *Telemetry) SetPoolStats(database *pgxpool.Pool, redis redisPoolStatsSource) {
	t.postgresPool = database
	t.redisPoolStats = redis
	t.rotationDB = database
}

func (t *Telemetry) refreshPoolMetrics() {
	poolState := PoolSnapshot{}
	if t.postgresPool != nil {
		stats := t.postgresPool.Stat()
		poolState.Postgres = DatabasePoolSnapshot{Available: true, Total: int64(stats.TotalConns()),
			Acquired: int64(stats.AcquiredConns()), Idle: int64(stats.IdleConns()), Max: int64(stats.MaxConns()),
			AcquireCount: stats.AcquireCount(), AcquireWaitSeconds: stats.AcquireDuration().Seconds(),
			EmptyAcquireCount: stats.EmptyAcquireCount(), CancelledAcquireCount: stats.CanceledAcquireCount(),
			NewConnections: stats.NewConnsCount()}
		for state, value := range map[string]float64{
			"total": float64(stats.TotalConns()), "acquired": float64(stats.AcquiredConns()),
			"idle": float64(stats.IdleConns()), "constructing": float64(stats.ConstructingConns()),
			"max": float64(stats.MaxConns()),
		} {
			t.poolConnections.WithLabelValues("postgres", state).Set(value)
		}
		for stat, value := range map[string]float64{
			"acquire_count": float64(stats.AcquireCount()), "acquire_wait_seconds": stats.AcquireDuration().Seconds(),
			"empty_acquire_count": float64(stats.EmptyAcquireCount()), "cancelled_acquire_count": float64(stats.CanceledAcquireCount()),
			"new_connections": float64(stats.NewConnsCount()),
		} {
			t.poolStats.WithLabelValues("postgres", stat).Set(value)
		}
	}
	if t.redisPoolStats != nil {
		total, idle, pending, hits, misses, timeouts, wait := t.redisPoolStats.PoolTelemetrySnapshot()
		poolState.Redis = RedisPoolSnapshot{Available: true, Total: total, Idle: idle, Pending: pending,
			Hits: hits, Misses: misses, Timeouts: timeouts, WaitSeconds: wait.Seconds()}
		for state, value := range map[string]float64{"total": float64(total), "idle": float64(idle), "pending": float64(pending)} {
			t.poolConnections.WithLabelValues("redis", state).Set(value)
		}
		for stat, value := range map[string]float64{"hits": float64(hits), "misses": float64(misses),
			"timeouts": float64(timeouts), "wait_seconds": wait.Seconds()} {
			t.poolStats.WithLabelValues("redis", stat).Set(value)
		}
	}
	if t.rotationDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		t.SetRotationSnapshot(readRotationSnapshot(ctx, t.rotationDB))
		cancel()
	}
	t.poolStateMu.Lock()
	t.poolState = poolState
	t.poolStateMu.Unlock()
}

func (t *Telemetry) PoolSnapshot() PoolSnapshot {
	t.poolStateMu.RLock()
	defer t.poolStateMu.RUnlock()
	return t.poolState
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
		workerTelemetry, workerTelemetryOK := checkWorkerTelemetry(ctx, workerHealthURL)
		rotation := readRotationSnapshot(ctx, database)
		horus := readHORUSSnapshot(ctx, database)
		t.SetRotationSnapshot(rotation)
		t.refreshPoolMetrics()
		pools := t.PoolSnapshot()
		alerts := make([]string, 0, len(components))
		for _, component := range components {
			if component.Status == "unavailable" {
				alerts = append(alerts, component.Name+" is unavailable")
			}
		}
		if components[len(components)-1].Status == "not_configured" {
			alerts = append(alerts, "worker health endpoint is not configured")
		}
		if strings.TrimSpace(workerHealthURL) != "" && !workerTelemetryOK {
			alerts = append(alerts, "worker job telemetry is unavailable")
		}
		if t.requestErrors.Load() > 0 {
			alerts = append(alerts, "API 5xx responses occurred since API start")
		}
		if pools.Postgres.Available && pools.Postgres.Max > 0 && pools.Postgres.Acquired*10 >= pools.Postgres.Max*9 {
			alerts = append(alerts, "PostgreSQL pool is at or above 90% capacity")
		}
		if pools.Redis.Available && pools.Redis.Timeouts > 0 {
			alerts = append(alerts, "Redis pool wait timeouts occurred since API start")
		}
		if workerTelemetryOK {
			for _, job := range workerTelemetry.Jobs {
				if job.Failures > 0 {
					alerts = append(alerts, job.Kind+" failures since worker start")
				}
			}
		}
		if !rotation.Available {
			alerts = append(alerts, "rotation and lease status is unavailable")
		} else {
			if rotation.PendingLeaseRevocations > 0 {
				alerts = append(alerts, "dynamic credential revocations are pending")
			}
			if rotation.FailedLeasesLastDay > 0 {
				alerts = append(alerts, "dynamic credential lease failures occurred in the last 24 hours")
			}
		}
		if !horus.Available {
			alerts = append(alerts, "HORUS certificate lifecycle status is unavailable")
		} else if horus.ExpiringWithin30Days > 0 {
			alerts = append(alerts, fmt.Sprintf("%d HORUS certificates expire within 30 days", horus.ExpiringWithin30Days))
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, Overview{SampledAt: time.Now().UTC(), API: t.Snapshot(), Components: components,
			Pools: pools, Rotation: rotation, HORUS: horus, WorkerTelemetryAvailable: workerTelemetryOK,
			WorkerTelemetry: workerTelemetry, ActiveAlerts: alerts})
	}
}

func checkWorkerTelemetry(ctx context.Context, endpoint string) (*WorkerTelemetrySnapshot, bool) {
	if strings.TrimSpace(endpoint) == "" {
		return nil, false
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, false
	}
	u.Path = "/health/observability"
	u.RawQuery = ""
	u.Fragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false
	}
	response, err := workerHealthClient.Do(request)
	if err != nil {
		return nil, false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, false
	}
	var snapshot WorkerTelemetrySnapshot
	if err := json.NewDecoder(io.LimitReader(response.Body, 32*1024)).Decode(&snapshot); err != nil || snapshot.Service != "rivergate-worker" {
		return nil, false
	}
	return &snapshot, true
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
		OTLPLogsConfigured:         t.otlpLogs,
		OTLPMetricsConfigured:      t.otlpMetrics,
		OTLPTracesConfigured:       t.otlpTraces,
		PrometheusScrapeConfigured: t.metricsEnabled.Load(),
		SecretOperationsSinceStart: t.secretOperations.Load(), SecretFailuresSinceStart: t.secretFailures.Load(),
		KeyOperationsSinceStart: t.keyOperations.Load(), KeyFailuresSinceStart: t.keyFailures.Load(),
		HORUSOperationsSinceStart: t.horusOperations.Load(), HORUSFailuresSinceStart: t.horusFailures.Load(),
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
	t.jobStats[jobKind].failures.Add(1)
	t.jobFailures.WithLabelValues(jobKind).Inc()
	t.jobFailuresOTel.Add(context.Background(), 1, metric.WithAttributes(attribute.String("job.kind", jobKind)))
}

func (t *Telemetry) RecordDatabaseOperation(ctx context.Context, operation string, duration time.Duration, err error) {
	if !validDatabaseOperation(operation) {
		operation = "other"
	}
	result := "success"
	if err != nil {
		result = "error"
	}
	attrs := []attribute.KeyValue{attribute.String("db.operation.name", operation), attribute.String("rivergate.result", result)}
	t.databaseOps.WithLabelValues(operation, result).Inc()
	t.databaseTime.WithLabelValues(operation, result).Observe(duration.Seconds())
	t.databaseOpsOTel.Add(ctx, 1, metric.WithAttributes(attrs...))
	t.databaseTimeOTel.Record(ctx, duration.Seconds(), metric.WithAttributes(attrs...))
}

func (t *Telemetry) RecordRedisOperation(ctx context.Context, command string, duration time.Duration, err error) {
	if !validRedisCommand(command) {
		command = "OTHER"
	}
	result := "success"
	if err != nil {
		result = "error"
	}
	attrs := []attribute.KeyValue{attribute.String("db.operation.name", command), attribute.String("rivergate.result", result)}
	t.redisOps.WithLabelValues(command, result).Inc()
	t.redisTime.WithLabelValues(command, result).Observe(duration.Seconds())
	t.redisOpsOTel.Add(ctx, 1, metric.WithAttributes(attrs...))
	t.redisTimeOTel.Record(ctx, duration.Seconds(), metric.WithAttributes(attrs...))
}

func (t *Telemetry) RecordJobPass(jobKind string, duration time.Duration, worked bool, err error) {
	if !validJobKind(jobKind) {
		return
	}
	result := "success"
	if err != nil {
		result = "error"
		t.RecordJobFailure(jobKind)
	}
	state := t.jobStats[jobKind]
	state.runs.Add(1)
	state.duration.Add(uint64(duration))
	t.jobRuns.WithLabelValues(jobKind, result).Inc()
	t.jobDuration.WithLabelValues(jobKind).Observe(duration.Seconds())
	attrs := []attribute.KeyValue{attribute.String("job.kind", jobKind), attribute.String("job.result", result)}
	t.jobRunsOTel.Add(context.Background(), 1, metric.WithAttributes(attrs...))
	t.jobDurationOTel.Record(context.Background(), duration.Seconds(), metric.WithAttributes(attrs...))
	if worked && err == nil {
		state.worked.Add(1)
		t.jobWork.WithLabelValues(jobKind).Inc()
		t.jobWorkOTel.Add(context.Background(), 1, metric.WithAttributes(attribute.String("job.kind", jobKind)))
	}
}

func (t *Telemetry) WorkerSnapshot() WorkerTelemetrySnapshot {
	jobs := make([]JobSnapshot, 0, len(allJobKinds))
	for _, kind := range allJobKinds {
		state := t.jobStats[kind]
		runs := state.runs.Load()
		var average float64
		if runs > 0 {
			average = float64(state.duration.Load()) / float64(runs) / float64(time.Second)
		}
		jobs = append(jobs, JobSnapshot{Kind: kind, Runs: runs, Failures: state.failures.Load(),
			WorkedBatches: state.worked.Load(), AverageDurationSecs: average})
	}
	return WorkerTelemetrySnapshot{Service: t.service, UptimeSeconds: time.Since(t.startedAt).Seconds(), Jobs: jobs}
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
			if statusWriter.organization != "" && statusWriter.status >= 200 && statusWriter.status < 400 {
				attrs = append(attrs, attribute.String("organization.id", statusWriter.organization))
			}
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
			if statusWriter.organization != "" && statusWriter.status >= 200 && statusWriter.status < 400 {
				traceID := trace.SpanFromContext(ctx).SpanContext().TraceID().String()
				t.recordOrganizationRequest(statusWriter.organization, route, traceID, statusWriter.status, duration)
			}
			if strings.Contains(route, "/secrets") || strings.Contains(route, "dynamic-credential") {
				t.secretOperations.Add(1)
				if statusWriter.status >= http.StatusBadRequest {
					t.secretFailures.Add(1)
				}
			}
			if strings.Contains(route, "/keys") || strings.Contains(route, "key-rotation") || strings.Contains(route, "/kms") {
				t.keyOperations.Add(1)
				if statusWriter.status >= http.StatusBadRequest {
					t.keyFailures.Add(1)
				}
			}
			if strings.Contains(route, "certificate-authorities") || strings.Contains(route, "/certificates") || strings.Contains(route, "/acme/") {
				t.horusOperations.Add(1)
				if statusWriter.status >= http.StatusBadRequest {
					t.horusFailures.Add(1)
				}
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
	if t.logProvider != nil {
		if err := t.logProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type statusResponseWriter struct {
	http.ResponseWriter
	status       int
	wroteHeader  bool
	organization string
}

func (w *statusResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusResponseWriter) markOrganization(organization string) { w.organization = organization }

// MarkOrganization marks an authenticated organization-scoped request for
// tenant telemetry. The caller must invoke it only after authentication; the
// middleware persists successful operations only.
func MarkOrganization(w http.ResponseWriter, organization string) {
	if marker, ok := w.(interface{ markOrganization(string) }); ok && organization != "" {
		marker.markOrganization(organization)
	}
}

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

var allJobKinds = []string{"audit_checkpoint", "project_key_rotation", "key_hierarchy_rotation", "dynamic_credential_expiry", "secret_rotation_schedule", "platform_recovery"}

func validJobKind(kind string) bool {
	for _, allowed := range allJobKinds {
		if kind == allowed {
			return true
		}
	}
	return false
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

func logOTLPEnabled() bool {
	selector := strings.TrimSpace(os.Getenv("OTEL_LOGS_EXPORTER"))
	if selector != "" && selector != "otlp" {
		return false
	}
	return selector == "otlp" || os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") != ""
}
