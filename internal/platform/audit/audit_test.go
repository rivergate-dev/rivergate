package audit

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type storeFunc func(context.Context, Event) error

func (f storeFunc) Append(ctx context.Context, event Event) error { return f(ctx, event) }

func testReadEvent() Event {
	return Event{
		Organization: "org-test",
		ActorType:    "user",
		ActorID:      "user-test",
		Action:       "secret.read",
		ResourceType: "secret-version",
		ResourceID:   "version-test",
		RequestID:    "request-test",
		SourceIP:     net.ParseIP("192.0.2.10"),
		OccurredAt:   time.Date(2026, time.December, 4, 12, 30, 0, 123456789, time.FixedZone("test", 3600)),
	}
}

func TestReadSecretFailsClosedAndClearsBufferWhenAppendFails(t *testing.T) {
	material := []byte("sensitive-value")
	service, err := NewService(storeFunc(func(_ context.Context, event Event) error {
		if event.Outcome != "success" {
			t.Fatalf("audit outcome = %q, want success", event.Outcome)
		}
		return errors.New("database unavailable")
	}))
	if err != nil {
		t.Fatal(err)
	}

	got, err := service.ReadSecret(context.Background(), testReadEvent(), func(context.Context) ([]byte, error) {
		return material, nil
	})
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("ReadSecret error = %v, want ErrAuditUnavailable", err)
	}
	if got != nil {
		t.Fatalf("ReadSecret returned material %q after append failure", got)
	}
	if !bytes.Equal(material, make([]byte, len(material))) {
		t.Fatalf("secret buffer was not cleared: %q", material)
	}
}

func TestReadSecretReturnsMaterialAfterSuccessfulAppend(t *testing.T) {
	committed := false
	service, err := NewService(storeFunc(func(_ context.Context, event Event) error {
		if event.Outcome != "success" {
			t.Fatalf("audit outcome = %q, want success", event.Outcome)
		}
		committed = true
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}

	got, err := service.ReadSecret(context.Background(), testReadEvent(), func(context.Context) ([]byte, error) {
		return []byte("secret"), nil
	})
	if err != nil {
		t.Fatalf("ReadSecret returned error: %v", err)
	}
	if !committed {
		t.Fatal("ReadSecret returned before the audit append succeeded")
	}
	if string(got) != "secret" {
		t.Fatalf("ReadSecret returned %q, want secret", got)
	}
}

func TestReadSecretRecordsRetrievalFailure(t *testing.T) {
	var recorded Event
	service, err := NewService(storeFunc(func(_ context.Context, event Event) error {
		recorded = event
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}

	got, err := service.ReadSecret(context.Background(), testReadEvent(), func(context.Context) ([]byte, error) {
		return nil, errors.New("internal retrieval error")
	})
	if !errors.Is(err, ErrInvalidRead) || got != nil {
		t.Fatalf("ReadSecret = (%q, %v), want (nil, ErrInvalidRead)", got, err)
	}
	if recorded.Outcome != "failure" {
		t.Fatalf("recorded outcome = %q, want failure", recorded.Outcome)
	}
}

func TestReadSecretClearsPartialBufferWhenRetrievalFails(t *testing.T) {
	material := []byte("partial-secret")
	service, err := NewService(storeFunc(func(_ context.Context, event Event) error {
		if event.Outcome != "failure" {
			t.Fatalf("audit outcome = %q, want failure", event.Outcome)
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.ReadSecret(context.Background(), testReadEvent(), func(context.Context) ([]byte, error) {
		return material, errors.New("partial retrieval failure")
	})
	if !errors.Is(err, ErrInvalidRead) || got != nil {
		t.Fatalf("ReadSecret = (%q, %v), want (nil, ErrInvalidRead)", got, err)
	}
	if !bytes.Equal(material, make([]byte, len(material))) {
		t.Fatalf("partial secret buffer was not cleared: %q", material)
	}
}

func TestReadSecretRejectsOtherActionsBeforeReading(t *testing.T) {
	service, err := NewService(storeFunc(func(context.Context, Event) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	called := false
	_, err = service.ReadSecret(context.Background(), Event{Action: "secret.write"}, func(context.Context) ([]byte, error) {
		called = true
		return []byte("secret"), nil
	})
	if !errors.Is(err, ErrInvalidEvent) || called {
		t.Fatalf("ReadSecret error=%v, callback called=%t; want invalid event and no callback", err, called)
	}
}

func TestEncodeEventIsCanonicalAndBindsEventFields(t *testing.T) {
	event := testReadEvent()
	event.ID = "event-test"
	event.Outcome = "success"
	previousHash := make([]byte, 32)
	first, err := EncodeEvent(event, 1, previousHash)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeEvent(event, 1, previousHash)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("same event encoded to different canonical bytes")
	}
	event.ResourceID = "version-changed"
	changed, err := EncodeEvent(event, 1, previousHash)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, changed) {
		t.Fatal("canonical encoding did not bind the resource identifier")
	}
}
