package rivergate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWorkloadExchangeDoesNotFollowRedirects(t *testing.T) {
	redirected := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected <- struct{}{}
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	_, err := ExchangeWorkloadToken(context.Background(), source.URL, "cluster", "projected-jwt", source.Client())
	if err == nil {
		t.Fatal("redirected exchange unexpectedly succeeded")
	}
	select {
	case <-redirected:
		t.Fatal("projected JWT was sent to a redirected origin")
	default:
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, time.December, 4, 0, 0, 0, 0, time.UTC)
	if got := parseRetryAfter("12", now); got != 12*time.Second {
		t.Fatalf("seconds Retry-After = %s", got)
	}
	if got := parseRetryAfter(now.Add(30*time.Second).Format(http.TimeFormat), now); got != 30*time.Second {
		t.Fatalf("date Retry-After = %s", got)
	}
	if got := parseRetryAfter("9999999999999", now); got != 24*time.Hour {
		t.Fatalf("Retry-After was not bounded: %s", got)
	}
}
