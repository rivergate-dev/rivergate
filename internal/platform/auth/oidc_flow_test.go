package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/kms/keyprovider"
)

type memoryFlowCache struct{ values map[string][]byte }

func (m *memoryFlowCache) SetNX(_ context.Context, key string, value []byte, _ time.Duration) (bool, error) {
	if m.values == nil {
		m.values = make(map[string][]byte)
	}
	if _, exists := m.values[key]; exists {
		return false, nil
	}
	m.values[key] = append([]byte(nil), value...)
	return true, nil
}

func (m *memoryFlowCache) GetDel(_ context.Context, key string) ([]byte, error) {
	value, ok := m.values[key]
	if !ok {
		return nil, nil
	}
	delete(m.values, key)
	return value, nil
}

func TestOIDCFlowIsBoundToBrowserAndSingleUse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "root-keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := keyprovider.GenerateRootVersion(dir, 1, true); err != nil {
		t.Fatal(err)
	}
	root, err := keyprovider.LoadLocalKeyring(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cache := &memoryFlowCache{}
	store, err := NewFlowStore(cache, root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	browserBinding, err := randomOpaque(32)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := store.Create(ctx, browserBinding, OIDCFlowTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(ctx, flow.State, "different-browser-binding-value-000000000000"); !errors.Is(err, ErrOIDCFlowUnavailable) {
		t.Fatalf("consume with different browser binding: %v", err)
	}
	if _, err := store.Consume(ctx, flow.State, browserBinding); !errors.Is(err, ErrOIDCFlowUnavailable) {
		t.Fatalf("a flow rejected by browser binding must remain consumed: %v", err)
	}
	flow, err = store.Create(ctx, browserBinding, OIDCFlowTTL)
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := store.Consume(ctx, flow.State, browserBinding)
	if err != nil || consumed.Nonce == "" || consumed.Verifier == "" {
		t.Fatalf("consume valid flow: credentials=%#v err=%v", consumed, err)
	}
	if _, err := store.Consume(ctx, flow.State, browserBinding); !errors.Is(err, ErrOIDCFlowUnavailable) {
		t.Fatalf("replay flow: %v", err)
	}
}
