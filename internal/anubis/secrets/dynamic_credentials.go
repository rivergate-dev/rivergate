package secrets

import (
	"context"
	"errors"
	"time"

	"github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
)

func (s *Service) RegisterDynamicCredentialProvider(ctx context.Context, principalID, organizationID, projectID, providerType string, providerConfig []byte) (dynamiccredentials.ProviderMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.ManageKeys, "dynamic.provider.register"); err != nil {
		return dynamiccredentials.ProviderMetadata{}, err
	}
	item, err := s.dynamic.RegisterProvider(ctx, organizationID, projectID, principalID,
		requestIDFromContext(ctx), providerType, providerConfig)
	if err != nil {
		return dynamiccredentials.ProviderMetadata{}, mapDynamicError(err)
	}
	return item, nil
}

func (s *Service) ListDynamicCredentialProviders(ctx context.Context, principalID, organizationID, projectID string) ([]dynamiccredentials.ProviderMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.ReadMetadata, "dynamic.provider.list"); err != nil {
		return nil, err
	}
	items, err := s.dynamic.ListProviders(ctx, organizationID, projectID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := s.record(ctx, organizationID, principalID, "dynamic.provider.list", "dynamic-credential-provider", projectID, "success"); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) IssueDynamicCredential(ctx context.Context, principalID, organizationID, projectID, providerID, idempotencyKey string, duration time.Duration) (dynamiccredentials.IssuedCredential, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.WriteSecret, "dynamic.lease.issue"); err != nil {
		return dynamiccredentials.IssuedCredential{}, err
	}
	item, err := s.dynamic.IssueLease(ctx, organizationID, projectID, providerID, principalID,
		requestIDFromContext(ctx), idempotencyKey, duration)
	if err != nil {
		return dynamiccredentials.IssuedCredential{}, mapDynamicError(err)
	}
	return item, nil
}

func (s *Service) GetDynamicCredentialLease(ctx context.Context, principalID, organizationID, projectID, leaseID string) (dynamiccredentials.LeaseMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.ReadMetadata, "dynamic.lease.read"); err != nil {
		return dynamiccredentials.LeaseMetadata{}, err
	}
	item, err := s.dynamic.GetLease(ctx, organizationID, projectID, leaseID)
	if err != nil {
		return dynamiccredentials.LeaseMetadata{}, mapDynamicError(err)
	}
	if err := s.record(ctx, organizationID, principalID, "dynamic.lease.read", "dynamic-credential-lease", leaseID, "success"); err != nil {
		return dynamiccredentials.LeaseMetadata{}, err
	}
	return item, nil
}

func (s *Service) RenewDynamicCredential(ctx context.Context, principalID, organizationID, projectID, leaseID, idempotencyKey string, duration time.Duration) (dynamiccredentials.IssuedCredential, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.WriteSecret, "dynamic.lease.renew"); err != nil {
		return dynamiccredentials.IssuedCredential{}, err
	}
	item, err := s.dynamic.RenewLease(ctx, organizationID, projectID, leaseID, principalID,
		requestIDFromContext(ctx), idempotencyKey, duration)
	if err != nil {
		return dynamiccredentials.IssuedCredential{}, mapDynamicError(err)
	}
	return item, nil
}

func (s *Service) RevokeDynamicCredential(ctx context.Context, principalID, organizationID, projectID, leaseID, idempotencyKey string) (dynamiccredentials.LeaseMetadata, error) {
	if err := s.authorize(ctx, principalID, organizationID, authorization.Project, projectID,
		authorization.WriteSecret, "dynamic.lease.revoke"); err != nil {
		return dynamiccredentials.LeaseMetadata{}, err
	}
	item, err := s.dynamic.RevokeLease(ctx, organizationID, projectID, leaseID, principalID,
		requestIDFromContext(ctx), idempotencyKey)
	if err != nil {
		return dynamiccredentials.LeaseMetadata{}, mapDynamicError(err)
	}
	return item, nil
}

func mapDynamicError(err error) error {
	switch {
	case errors.Is(err, dynamiccredentials.ErrInvalidLease):
		return ErrInvalid
	case errors.Is(err, dynamiccredentials.ErrLeaseNotFound):
		return ErrNotFound
	case errors.Is(err, dynamiccredentials.ErrLeaseConflict), errors.Is(err, dynamiccredentials.ErrIdempotencyReplay):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}
