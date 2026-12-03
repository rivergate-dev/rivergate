// Package audit provides the durable append and secret-read audit gate.
package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrAuditUnavailable = errors.New("durable audit event could not be committed")
	ErrInvalidEvent     = errors.New("invalid audit event")
	ErrInvalidRead      = errors.New("secret read failed")
	identifierPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,254}$`)
)

type Event struct {
	ID           string
	Organization string
	ActorType    string
	ActorID      string
	Action       string
	ResourceType string
	ResourceID   string
	Outcome      string
	RequestID    string
	SourceIP     net.IP
	OccurredAt   time.Time
}

// Store.Append must return nil only after the event and chain head commit together.
type Store interface {
	Append(context.Context, Event) error
}

type Service struct{ store Store }

func NewService(store Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("audit store is required")
	}
	return &Service{store: store}, nil
}

func (s *Service) Record(ctx context.Context, event Event) error {
	if err := s.store.Append(ctx, normalizeEvent(event)); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

// ReadSecret returns an owned secret buffer only after its success event commits.
// On an audit failure, the buffer is cleared best-effort and never returned.
func (s *Service) ReadSecret(ctx context.Context, event Event, read func(context.Context) ([]byte, error)) ([]byte, error) {
	if read == nil || event.Action != "secret.read" {
		return nil, ErrInvalidEvent
	}
	material, err := read(ctx)
	if err != nil {
		clear(material)
		event.Outcome = "failure"
		if auditErr := s.Record(ctx, event); auditErr != nil {
			return nil, auditErr
		}
		return nil, ErrInvalidRead
	}
	event.Outcome = "success"
	if err := s.Record(ctx, event); err != nil {
		clear(material)
		return nil, err
	}
	return material, nil
}

func normalizeEvent(e Event) Event {
	if e.ID == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err == nil {
			e.ID = hex.EncodeToString(id[:])
		}
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
	}
	if e.SourceIP != nil {
		e.SourceIP = e.SourceIP.To16()
	}
	return e
}

func validateEvent(e Event) error {
	for _, value := range []string{e.ID, e.Organization, e.ActorType, e.ActorID, e.Action, e.ResourceType, e.ResourceID, e.Outcome, e.RequestID} {
		if !identifierPattern.MatchString(value) {
			return ErrInvalidEvent
		}
	}
	if len(e.ID) > 64 || len(e.Organization) > 255 || len(e.ActorType) > 64 || len(e.ActorID) > 255 || len(e.Action) > 128 || len(e.ResourceType) > 64 || len(e.ResourceID) > 255 || len(e.Outcome) > 32 || len(e.RequestID) > 255 || e.OccurredAt.IsZero() {
		return ErrInvalidEvent
	}
	if e.SourceIP != nil && e.SourceIP.To16() == nil {
		return ErrInvalidEvent
	}
	return nil
}

// EncodeEvent is a versioned, length-prefixed canonical representation.
func EncodeEvent(e Event, sequence int64, previousHash []byte) ([]byte, error) {
	e = normalizeEvent(e)
	if err := validateEvent(e); err != nil || sequence < 1 || len(previousHash) != sha256.Size {
		return nil, ErrInvalidEvent
	}
	var b bytes.Buffer
	b.WriteString("RIVERGATE-AUDIT-EVENT\x00")
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	_ = binary.Write(&b, binary.BigEndian, sequence)
	_ = binary.Write(&b, binary.BigEndian, e.OccurredAt.Unix())
	_ = binary.Write(&b, binary.BigEndian, uint32(e.OccurredAt.Nanosecond()))
	for _, value := range []string{e.ID, e.Organization, e.ActorType, e.ActorID, e.Action, e.ResourceType, e.ResourceID, e.Outcome, e.RequestID} {
		if err := writeString(&b, value); err != nil {
			return nil, err
		}
	}
	ip := ""
	if e.SourceIP != nil {
		ip = e.SourceIP.String()
	}
	if err := writeString(&b, ip); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeString(b *bytes.Buffer, value string) error {
	if len(value) > 65535 {
		return ErrInvalidEvent
	}
	_ = binary.Write(b, binary.BigEndian, uint16(len(value)))
	b.WriteString(value)
	return nil
}

type PostgresStore struct{ pool *pgxpool.Pool }

func NewPostgresStore(pool *pgxpool.Pool) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("PostgreSQL pool is required")
	}
	return &PostgresStore{pool: pool}, nil
}

func (s *PostgresStore) Append(ctx context.Context, event Event) (resultErr error) {
	event = normalizeEvent(event)
	if err := validateEvent(event); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin audit transaction: %w", err)
	}
	defer func() {
		if resultErr != nil {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resultErr = errors.Join(resultErr, tx.Rollback(rollbackCtx))
		}
	}()
	if err := s.AppendInTransaction(ctx, tx, event); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit event: %w", err)
	}
	return nil
}

// AppendInTransaction writes an audit event using the caller's PostgreSQL
// transaction. The caller must commit that transaction before reporting success.
func (s *PostgresStore) AppendInTransaction(ctx context.Context, tx pgx.Tx, event Event) error {
	event = normalizeEvent(event)
	if err := validateEvent(event); err != nil {
		return err
	}
	// Secret reads require a commit acknowledged after the WAL flush.
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return fmt.Errorf("enable synchronous audit commit: %w", err)
	}
	var fsyncSetting string
	if err := tx.QueryRow(ctx, `SHOW fsync`).Scan(&fsyncSetting); err != nil {
		return fmt.Errorf("check PostgreSQL WAL durability setting: %w", err)
	}
	if fsyncSetting != "on" {
		return errors.New("PostgreSQL fsync must be enabled for durable audit commits")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_heads (organization_id) VALUES ($1) ON CONFLICT DO NOTHING`, event.Organization); err != nil {
		return fmt.Errorf("initialize audit chain: %w", err)
	}
	var sequence int64
	var previousHash []byte
	if err := tx.QueryRow(ctx, `SELECT last_sequence + 1, last_hash FROM audit_heads WHERE organization_id = $1 FOR UPDATE`, event.Organization).Scan(&sequence, &previousHash); err != nil {
		return fmt.Errorf("lock audit chain head: %w", err)
	}
	canonical, err := EncodeEvent(event, sequence, previousHash)
	if err != nil {
		return err
	}
	chainInput := make([]byte, 0, len(previousHash)+len(canonical))
	chainInput = append(chainInput, previousHash...)
	chainInput = append(chainInput, canonical...)
	hash := sha256.Sum256(chainInput)
	var sourceIP any
	if event.SourceIP != nil {
		sourceIP = event.SourceIP.String()
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events (
		event_id, organization_id, sequence, actor_type, actor_id, action,
		resource_type, resource_id, outcome, request_id, source_ip, occurred_at,
		previous_hash, event_hash, canonical_event
	) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::inet,$12,$13,$14,$15)`,
		event.ID, event.Organization, sequence, event.ActorType, event.ActorID,
		event.Action, event.ResourceType, event.ResourceID, event.Outcome,
		event.RequestID, sourceIP, event.OccurredAt, previousHash, hash[:], canonical)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_heads SET last_sequence = $2, last_hash = $3, updated_at = now() WHERE organization_id = $1`, event.Organization, sequence, hash[:]); err != nil {
		return fmt.Errorf("advance audit chain head: %w", err)
	}
	return nil
}

// VerifyOrganization checks event ordering, canonical fields, previous hashes,
// event hashes, and the current head from one repeatable-read snapshot.
func (s *PostgresStore) VerifyOrganization(ctx context.Context, organization string) (resultErr error) {
	if !identifierPattern.MatchString(organization) {
		return ErrInvalidEvent
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("begin audit verification: %w", err)
	}
	defer func() {
		if resultErr != nil {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resultErr = errors.Join(resultErr, tx.Rollback(rollbackCtx))
		}
	}()
	rows, err := tx.Query(ctx, `SELECT event_id, organization_id, sequence, actor_type, actor_id,
		action, resource_type, resource_id, outcome, request_id, host(source_ip),
		occurred_at, previous_hash, event_hash, canonical_event
		FROM audit_events WHERE organization_id = $1 ORDER BY sequence`, organization)
	if err != nil {
		return fmt.Errorf("read audit chain for verification: %w", err)
	}
	expectedPrevious := make([]byte, sha256.Size)
	var expectedSequence int64
	for rows.Next() {
		var event Event
		var sequence int64
		var sourceIP sql.NullString
		var previousHash, eventHash, storedCanonical []byte
		if err := rows.Scan(&event.ID, &event.Organization, &sequence, &event.ActorType,
			&event.ActorID, &event.Action, &event.ResourceType, &event.ResourceID,
			&event.Outcome, &event.RequestID, &sourceIP, &event.OccurredAt,
			&previousHash, &eventHash, &storedCanonical); err != nil {
			rows.Close()
			return fmt.Errorf("scan audit event during verification: %w", err)
		}
		expectedSequence++
		if sequence != expectedSequence || !bytes.Equal(previousHash, expectedPrevious) {
			rows.Close()
			return fmt.Errorf("audit chain sequence or previous hash mismatch at sequence %d", sequence)
		}
		if sourceIP.Valid {
			event.SourceIP = net.ParseIP(sourceIP.String)
			if event.SourceIP == nil {
				rows.Close()
				return fmt.Errorf("invalid source address in audit event %q", event.ID)
			}
		}
		event.OccurredAt = event.OccurredAt.UTC()
		canonical, err := EncodeEvent(event, sequence, previousHash)
		if err != nil || !bytes.Equal(canonical, storedCanonical) {
			rows.Close()
			return fmt.Errorf("audit event canonical data mismatch at sequence %d", sequence)
		}
		chainInput := make([]byte, 0, len(previousHash)+len(canonical))
		chainInput = append(chainInput, previousHash...)
		chainInput = append(chainInput, canonical...)
		hash := sha256.Sum256(chainInput)
		if !bytes.Equal(hash[:], eventHash) {
			rows.Close()
			return fmt.Errorf("audit event hash mismatch at sequence %d", sequence)
		}
		expectedPrevious = append(expectedPrevious[:0], hash[:]...)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return fmt.Errorf("iterate audit events during verification: %w", rowsErr)
	}
	var headSequence int64
	var headHash []byte
	if err := tx.QueryRow(ctx, `SELECT last_sequence, last_hash FROM audit_heads WHERE organization_id = $1`, organization).Scan(&headSequence, &headHash); err != nil {
		return fmt.Errorf("read audit chain head during verification: %w", err)
	}
	if headSequence != expectedSequence || !bytes.Equal(headHash, expectedPrevious) {
		return errors.New("audit chain head does not match verified events")
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("finish audit verification: %w", err)
	}
	return nil
}

func IsAuditUnavailable(err error) bool { return errors.Is(err, ErrAuditUnavailable) }
