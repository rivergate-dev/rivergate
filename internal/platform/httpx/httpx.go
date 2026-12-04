package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/observability"
)

type requestIDKey struct{}

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			WriteError(w, r, http.StatusInternalServerError, "internal_error", "request could not be processed")
			return
		}
		id := hex.EncodeToString(raw[:])
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					// Panic values and stacks can contain request data; log only a safe marker.
					logger.ErrorContext(r.Context(), "request panic recovered", "request_id", RequestIDFromContext(r.Context()))
					WriteError(w, r, http.StatusInternalServerError, "internal_error", "request could not be processed")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

type ErrorResponse struct {
	Error APIError `json:"error"`
}

type APIError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	WriteJSON(w, status, ErrorResponse{Error: APIError{
		Code:      code,
		Message:   message,
		RequestID: RequestIDFromContext(r.Context()),
	}})
}

func WriteJSON(w http.ResponseWriter, status int, body any) {
	payload, err := json.Marshal(body)
	if err != nil {
		status = http.StatusInternalServerError
		payload = []byte(`{"error":{"code":"internal_error","message":"request could not be processed"}}`)
	}
	payload = append(payload, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// A failed write means the peer disconnected or the response stream failed;
	// there is no safe second response to send.
	_, _ = w.Write(payload)
}

type Dependency interface {
	Ping(context.Context) error
}

type HealthHandler struct {
	Database  Dependency
	Redis     Dependency
	Telemetry interface{ SetDependency(string, bool) }
}

func (h HealthHandler) Router(logger *slog.Logger) http.Handler {
	r := chi.NewRouter()
	r.Use(RequestID)
	if middleware, ok := h.Telemetry.(interface {
		Middleware(http.Handler) http.Handler
	}); ok {
		r.Use(middleware.Middleware)
	}
	r.Use(Recoverer(logger))
	if telemetry, ok := h.Telemetry.(interface {
		WorkerSnapshot() observability.WorkerTelemetrySnapshot
	}); ok {
		r.Get("/health/observability", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			WriteJSON(w, http.StatusOK, telemetry.WorkerSnapshot())
		})
	}
	h.Register(r)
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		WriteError(w, req, http.StatusNotFound, "not_found", "route not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		WriteError(w, req, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})
	return r
}

// Register adds health endpoints to an application router that already owns
// request ID, recovery, and not-found middleware.
func (h HealthHandler) Register(r chi.Router) {
	r.Get("/health/live", func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "live"})
	})
	r.Get("/health/ready", h.ready)
}

func (h HealthHandler) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if h.Database == nil || h.Redis == nil {
		if h.Telemetry != nil {
			h.Telemetry.SetDependency("postgres", false)
			h.Telemetry.SetDependency("redis", false)
		}
		WriteError(w, r, http.StatusServiceUnavailable, "not_ready", "required dependencies are unavailable")
		return
	}
	databaseErr := h.Database.Ping(ctx)
	redisErr := h.Redis.Ping(ctx)
	if h.Telemetry != nil {
		h.Telemetry.SetDependency("postgres", databaseErr == nil)
		h.Telemetry.SetDependency("redis", redisErr == nil)
	}
	if databaseErr != nil || redisErr != nil {
		WriteError(w, r, http.StatusServiceUnavailable, "not_ready", "required dependencies are unavailable")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}
