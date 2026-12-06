package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

func readJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSecretBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request must contain exactly one JSON document")
	}
	return nil
}

func principal(r *http.Request) string {
	value, _ := r.Context().Value(principalContextKey{}).(string)
	return value
}

func contextWithPrincipal(ctx context.Context, principalID string) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principalID)
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request is invalid")
	case errors.Is(err, ErrForbidden):
		httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "operation is not authorized")
	case errors.Is(err, ErrNotFound):
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, ErrConflict):
		httpx.WriteError(w, r, http.StatusConflict, "conflict", "resource already exists or is unavailable")
	default:
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "service_unavailable", "request could not be completed")
	}
}
