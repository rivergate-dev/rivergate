package logging

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/trace"
)

func New(level, format string) (*slog.Logger, error) {
	var logLevel slog.Level
	switch strings.ToLower(level) {
	case "debug":
		logLevel = slog.LevelDebug
	case "info":
		logLevel = slog.LevelInfo
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		return nil, errors.New("unsupported log level")
	}
	opts := &slog.HandlerOptions{Level: logLevel}
	var handler slog.Handler
	switch format {
	case "json":
		handler = slog.NewJSONHandler(os.Stdout, opts)
	case "text":
		handler = slog.NewTextHandler(os.Stdout, opts)
	default:
		return nil, errors.New("unsupported log format")
	}
	otelHandler := levelHandler{Handler: safeOTelHandler{Handler: otelslog.NewHandler("rivergate")}, level: logLevel}
	return slog.New(traceContextHandler{Handler: multiHandler{handlers: []slog.Handler{handler, otelHandler}}}), nil
}

// traceContextHandler correlates structured logs with sampled OpenTelemetry
// spans. It adds only trace and span identifiers, never request or baggage data.
type traceContextHandler struct{ slog.Handler }

func (h traceContextHandler) Handle(ctx context.Context, record slog.Record) error {
	spanContext := trace.SpanContextFromContext(ctx)
	if spanContext.IsValid() && spanContext.IsSampled() {
		record.AddAttrs(slog.String("trace_id", spanContext.TraceID().String()), slog.String("span_id", spanContext.SpanID().String()))
	}
	return h.Handler.Handle(ctx, record)
}

func (h traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h traceContextHandler) WithGroup(name string) slog.Handler {
	return traceContextHandler{Handler: h.Handler.WithGroup(name)}
}

// multiHandler writes records to stdout and the configured OTel log provider.
type multiHandler struct{ handlers []slog.Handler }

func (h multiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

type levelHandler struct {
	slog.Handler
	level slog.Level
}

func (h levelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level && h.Handler.Enabled(ctx, level)
}

func (h levelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return levelHandler{Handler: h.Handler.WithAttrs(attrs), level: h.level}
}

func (h levelHandler) WithGroup(name string) slog.Handler {
	return levelHandler{Handler: h.Handler.WithGroup(name), level: h.level}
}

func (h multiHandler) Handle(ctx context.Context, record slog.Record) error {
	var errs []error
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, record.Level) {
			if err := handler.Handle(ctx, record.Clone()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (h multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	handlers := make([]slog.Handler, len(h.handlers))
	for i, handler := range h.handlers {
		handlers[i] = handler.WithAttrs(attrs)
	}
	return multiHandler{handlers: handlers}
}

func (h multiHandler) WithGroup(name string) slog.Handler {
	handlers := make([]slog.Handler, len(h.handlers))
	for i, handler := range h.handlers {
		handlers[i] = handler.WithGroup(name)
	}
	return multiHandler{handlers: handlers}
}

// safeOTelHandler forwards only known operational attributes. In particular,
// error values, arbitrary strings and grouped attributes are excluded from the
// remote log export while the local stdout log remains available to operators.
type safeOTelHandler struct{ slog.Handler }

func (h safeOTelHandler) Handle(ctx context.Context, record slog.Record) error {
	spanContext := trace.SpanContextFromContext(ctx)
	if spanContext.IsValid() && !spanContext.IsSampled() {
		ctx = trace.ContextWithSpanContext(ctx, trace.SpanContext{})
	}
	safe := slog.NewRecord(record.Time, record.Level, safeOTelMessage(record.Message), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		if safeLogAttribute(attr) {
			safe.AddAttrs(attr)
		}
		return true
	})
	return h.Handler.Handle(ctx, safe)
}

func safeOTelMessage(message string) string {
	switch message {
	case "API server starting", "API metrics endpoint stopped", "API metrics endpoint shutdown failed",
		"flush API telemetry before shutdown", "worker process started", "worker metrics endpoint stopped",
		"worker metrics endpoint shutdown failed", "flush worker telemetry before shutdown",
		"background job pass failed", "background job runner stopped", "request panic recovered",
		"close Redis client":
		return message
	default:
		return "rivergate operational event"
	}
}

func (h safeOTelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	filtered := make([]slog.Attr, 0, len(attrs))
	for _, attr := range attrs {
		if safeLogAttribute(attr) {
			filtered = append(filtered, attr)
		}
	}
	return safeOTelHandler{Handler: h.Handler.WithAttrs(filtered)}
}

func (h safeOTelHandler) WithGroup(name string) slog.Handler {
	return safeOTelHandler{Handler: h.Handler.WithGroup(name)}
}

func safeLogAttribute(attr slog.Attr) bool {
	if attr.Value.Kind() == slog.KindGroup || attr.Value.Kind() == slog.KindLogValuer {
		return false
	}
	switch attr.Key {
	case "request_id", "job_kind", "address", "environment", "trace_id", "span_id",
		"project_key_rotation", "key_hierarchy_rotation", "dynamic_credential_expiry",
		"secret_rotation_scheduler", "audit_checkpoints":
		return true
	default:
		return false
	}
}
