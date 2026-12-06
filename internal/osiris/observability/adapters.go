package observability

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

type queryStart struct {
	started   time.Time
	operation string
	span      trace.Span
}

type queryStartKey struct{}

// PGXTracer instruments SQL duration and outcome without retaining SQL text,
// bind values, tenant identifiers, or table names.
func (t *Telemetry) PGXTracer() pgx.QueryTracer { return pgxQueryTracer{telemetry: t} }

type pgxQueryTracer struct{ telemetry *Telemetry }

func (q pgxQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	operation := sqlOperation(data.SQL)
	ctx, span := q.telemetry.tracer.Start(ctx, "postgres."+operation, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", operation)))
	return context.WithValue(ctx, queryStartKey{}, queryStart{started: time.Now(), operation: operation, span: span})
}

func (q pgxQueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	state, ok := ctx.Value(queryStartKey{}).(queryStart)
	if !ok {
		return
	}
	q.telemetry.RecordDatabaseOperation(ctx, state.operation, time.Since(state.started), data.Err)
	if data.Err != nil {
		state.span.SetStatus(codes.Error, "database operation failed")
	}
	state.span.End()
}

type redisHook struct{ telemetry *Telemetry }

func (t *Telemetry) RedisHook() redis.Hook { return redisHook{telemetry: t} }

func (h redisHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h redisHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, command redis.Cmder) error {
		name := redisCommand(command.Name())
		ctx, span := h.telemetry.tracer.Start(ctx, "redis."+strings.ToLower(name), trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(attribute.String("db.system.name", "redis"), attribute.String("db.operation.name", name)))
		started := time.Now()
		err := next(ctx, command)
		recordedErr := err
		if errors.Is(err, redis.Nil) {
			recordedErr = nil
		}
		h.telemetry.RecordRedisOperation(ctx, name, time.Since(started), recordedErr)
		if recordedErr != nil {
			span.SetStatus(codes.Error, "redis command failed")
		}
		span.End()
		return err
	}
}

func (h redisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, commands []redis.Cmder) error {
		name := "PIPELINE"
		ctx, span := h.telemetry.tracer.Start(ctx, "redis.pipeline", trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(attribute.String("db.system.name", "redis"), attribute.String("db.operation.name", name)))
		started := time.Now()
		err := next(ctx, commands)
		h.telemetry.RecordRedisOperation(ctx, name, time.Since(started), err)
		if err != nil {
			span.SetStatus(codes.Error, "redis pipeline failed")
		}
		span.End()
		return err
	}
}

func sqlOperation(sql string) string {
	fields := strings.Fields(strings.TrimSpace(sql))
	if len(fields) == 0 {
		return "other"
	}
	switch strings.ToUpper(strings.Trim(fields[0], ";")) {
	case "SELECT", "WITH":
		if strings.EqualFold(fields[0], "WITH") {
			return "other"
		}
		return "select"
	case "INSERT":
		return "insert"
	case "UPDATE":
		return "update"
	case "DELETE":
		return "delete"
	default:
		return "other"
	}
}

func validDatabaseOperation(operation string) bool {
	switch operation {
	case "select", "insert", "update", "delete", "other":
		return true
	default:
		return false
	}
}

func redisCommand(command string) string {
	switch strings.ToUpper(command) {
	case "PING", "GET", "SET", "SETNX", "GETDEL", "DEL", "EXISTS", "EXPIRE",
		"HGET", "HSET", "HDEL", "INCR", "EVAL", "XADD", "XREAD", "XREADGROUP":
		return strings.ToUpper(command)
	default:
		return "OTHER"
	}
}

func validRedisCommand(command string) bool {
	return command == "PIPELINE" || command == "OTHER" || redisCommand(command) == command
}

var _ pgx.QueryTracer = pgxQueryTracer{}
var _ redis.Hook = redisHook{}
