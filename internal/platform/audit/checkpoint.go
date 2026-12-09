package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/platform/audit/signing"
)

// VerifyCheckpoint validates both the signed checkpoint bytes and their
// correspondence to the fields stored in PostgreSQL.
func VerifyCheckpoint(public ed25519.PublicKey, organization string, sequence int64, head []byte, keyID string, signedAt time.Time, canonical, signature []byte) error {
	expected, err := encodeCheckpoint(organization, sequence, head, keyID, signedAt)
	if err != nil || !bytes.Equal(expected, canonical) {
		return errors.New("audit checkpoint fields do not match signed content")
	}
	return signing.Verify(public, keyID, canonical, signature)
}

// CheckpointStore signs each organization's latest uncheckpointed audit head.
type CheckpointStore struct{ pool *pgxpool.Pool }

func NewCheckpointStore(pool *pgxpool.Pool) (*CheckpointStore, error) {
	if pool == nil {
		return nil, errors.New("PostgreSQL pool is required")
	}
	return &CheckpointStore{pool: pool}, nil
}

func (s *CheckpointStore) CheckpointPending(ctx context.Context, signer signing.Signer) (int, error) {
	if signer == nil {
		return 0, errors.New("checkpoint signer is required")
	}
	rows, err := s.pool.Query(ctx, `SELECT organization_id FROM audit_heads WHERE checkpointed_sequence < last_sequence ORDER BY organization_id`)
	if err != nil {
		return 0, fmt.Errorf("list pending audit checkpoints: %w", err)
	}
	var organizations []string
	for rows.Next() {
		var org string
		if err := rows.Scan(&org); err != nil {
			rows.Close()
			return 0, fmt.Errorf("read pending audit checkpoint organization: %w", err)
		}
		organizations = append(organizations, org)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return 0, fmt.Errorf("iterate pending audit checkpoints: %w", rowsErr)
	}
	created := 0
	for _, org := range organizations {
		ok, err := s.checkpointOrganization(ctx, org, signer)
		if err != nil {
			return created, err
		}
		if ok {
			created++
		}
	}
	return created, nil
}

func (s *CheckpointStore) checkpointOrganization(ctx context.Context, org string, signer signing.Signer) (result bool, resultErr error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, fmt.Errorf("begin checkpoint transaction: %w", err)
	}
	defer func() {
		if resultErr != nil {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resultErr = errors.Join(resultErr, tx.Rollback(rollbackCtx))
		}
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return false, fmt.Errorf("enable synchronous checkpoint commit: %w", err)
	}
	var sequence, checkpointed int64
	var head []byte
	if err := tx.QueryRow(ctx, `SELECT last_sequence, checkpointed_sequence, last_hash FROM audit_heads WHERE organization_id = $1 FOR UPDATE`, org).Scan(&sequence, &checkpointed, &head); err != nil {
		return false, fmt.Errorf("lock audit head for checkpoint: %w", err)
	}
	if sequence <= checkpointed {
		if err := tx.Commit(ctx); err != nil {
			return false, fmt.Errorf("finish empty checkpoint transaction: %w", err)
		}
		return false, nil
	}
	signedAt := time.Now().UTC()
	canonical, err := encodeCheckpoint(org, sequence, head, signer.KeyID(), signedAt)
	if err != nil {
		return false, err
	}
	signature := signer.Sign(canonical)
	var checkpointID [16]byte
	if _, err := rand.Read(checkpointID[:]); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_checkpoints (
		checkpoint_id, organization_id, sequence, head_hash, format_version,
		hash_algorithm, signature_algorithm, signer_key_id, signed_at, canonical_checkpoint, signature
	) VALUES ($1,$2,$3,$4,1,'SHA-256','Ed25519',$5,$6,$7,$8)`,
		hex.EncodeToString(checkpointID[:]), org, sequence, head, signer.KeyID(), signedAt, canonical, signature)
	if err != nil {
		return false, fmt.Errorf("insert signed audit checkpoint: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_heads SET checkpointed_sequence = $2, updated_at = now() WHERE organization_id = $1`, org, sequence); err != nil {
		return false, fmt.Errorf("advance checkpoint position: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit signed audit checkpoint: %w", err)
	}
	return true, nil
}

func encodeCheckpoint(org string, sequence int64, head []byte, keyID string, signedAt time.Time) ([]byte, error) {
	if org == "" || sequence < 1 || len(head) != sha256.Size || keyID == "" {
		return nil, errors.New("invalid checkpoint fields")
	}
	var b bytes.Buffer
	b.WriteString("RIVERGATE-AUDIT-CHECKPOINT\x00")
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	if err := writeString(&b, org); err != nil {
		return nil, err
	}
	_ = binary.Write(&b, binary.BigEndian, sequence)
	b.Write(head)
	if err := writeString(&b, "SHA-256"); err != nil {
		return nil, err
	}
	if err := writeString(&b, "Ed25519"); err != nil {
		return nil, err
	}
	if err := writeString(&b, keyID); err != nil {
		return nil, err
	}
	signedAt = signedAt.UTC()
	_ = binary.Write(&b, binary.BigEndian, signedAt.Unix())
	_ = binary.Write(&b, binary.BigEndian, uint32(signedAt.Nanosecond()))
	return b.Bytes(), nil
}

// RunCheckpoints performs an immediate pass and then repeats on the configured interval.
func RunCheckpoints(ctx context.Context, store *CheckpointStore, signer signing.Signer, interval time.Duration, onError func(error), onResult ...func(time.Duration, bool, error)) error {
	if interval <= 0 {
		return errors.New("checkpoint interval must be positive")
	}
	for {
		started := time.Now()
		created, err := store.CheckpointPending(ctx, signer)
		if len(onResult) > 0 && onResult[0] != nil {
			onResult[0](time.Since(started), created > 0, err)
		}
		if err != nil && onError != nil {
			onError(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
