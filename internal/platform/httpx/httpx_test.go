package httpx

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type dependencyFunc func(context.Context) error

func (f dependencyFunc) Ping(ctx context.Context) error { return f(ctx) }

func TestHealthHandlerLiveAndReady(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(httptest.NewRecorder(), nil))
	ok := dependencyFunc(func(context.Context) error { return nil })
	handler := HealthHandler{Database: ok, Redis: ok}.Router(logger)

	for _, path := range []string{"/health/live", "/health/ready"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s returned %d", path, recorder.Code)
		}
	}
}

func TestHealthReadinessHidesDependencyErrorsAndIncludesRequestID(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(httptest.NewRecorder(), nil))
	database := dependencyFunc(func(context.Context) error { return errors.New("password=do-not-return") })
	redis := dependencyFunc(func(context.Context) error { return nil })
	handler := HealthHandler{Database: database, Redis: redis}.Router(logger)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", recorder.Code)
	}
	if recorder.Header().Get("X-Request-ID") == "" {
		t.Fatal("request ID header missing")
	}
	if !strings.Contains(recorder.Body.String(), `"request_id"`) || strings.Contains(recorder.Body.String(), "do-not-return") {
		t.Fatalf("unsafe or incomplete response: %s", recorder.Body.String())
	}
}

func TestHealthUnknownRouteReturnsJSON(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(httptest.NewRecorder(), nil))
	handler := HealthHandler{}.Router(logger)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected unknown route response: %d %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
}
