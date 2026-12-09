// Package horus owns CA policy, certificate lifecycle and public certificate
// inventory. CA key operations are delegated to ANUBIS signing.
package horus

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/secrets"
	"github.com/rivergate-dev/rivergate/internal/anubis/signing"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	identity "github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"golang.org/x/crypto/ocsp"
)

var (
	ErrForbidden   = errors.New("certificate operation is not authorized")
	ErrNotFound    = errors.New("certificate resource not found")
	ErrConflict    = errors.New("certificate resource is unavailable")
	ErrInvalid     = errors.New("invalid certificate request")
	ErrUnavailable = errors.New("certificate operation is unavailable")
	caIDPattern    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	namePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,127}$`)
)

type Actor struct {
	PrincipalID  string
	IdentityType string
	RequestID    string
}

type Service struct {
	pool          *pgxpool.Pool
	identities    *identity.Store
	signer        *signing.Service
	audit         *audit.PostgresStore
	secretReader  *secrets.Service
	publicBaseURL string
}

func NewService(pool *pgxpool.Pool, identities *identity.Store, signer *signing.Service, auditStore *audit.PostgresStore, secretReader *secrets.Service, publicBaseURL string) (*Service, error) {
	if pool == nil || identities == nil || signer == nil || auditStore == nil || secretReader == nil {
		return nil, errors.New("PostgreSQL, identity, ANUBIS signing and secrets, and audit services are required")
	}
	return &Service{pool: pool, identities: identities, signer: signer, audit: auditStore, secretReader: secretReader, publicBaseURL: strings.TrimRight(publicBaseURL, "/")}, nil
}

type Policy struct {
	MaxValidityDays     int      `json:"max_validity_days"`
	AllowedDNS          []string `json:"allowed_dns"`
	AllowedIPCIDRs      []string `json:"allowed_ip_cidrs,omitempty"`
	AllowedEmailDomains []string `json:"allowed_email_domains,omitempty"`
	AllowedEKU          []string `json:"allowed_eku"`
	RequiredEKU         []string `json:"required_eku,omitempty"`
	AllowIP             bool     `json:"allow_ip,omitempty"`
	AllowEmail          bool     `json:"allow_email,omitempty"`
}

type CA struct {
	ID                  string    `json:"id"`
	OrganizationID      string    `json:"organization_id"`
	ProjectID           string    `json:"project_id"`
	ParentCAID          string    `json:"parent_ca_id,omitempty"`
	Name                string    `json:"name"`
	Type                string    `json:"type"`
	KeyAlgorithm        string    `json:"key_algorithm,omitempty"`
	CertificatePEM      string    `json:"certificate_pem"`
	CertificateChainPEM string    `json:"certificate_chain_pem,omitempty"`
	PathLength          *int      `json:"path_length,omitempty"`
	Policy              Policy    `json:"policy"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
}

type Certificate struct {
	ID                  string          `json:"id"`
	OrganizationID      string          `json:"organization_id"`
	ProjectID           string          `json:"project_id"`
	CAID                string          `json:"ca_id"`
	SerialNumber        string          `json:"serial_number"`
	CertificatePEM      string          `json:"certificate_pem"`
	CertificateChainPEM string          `json:"certificate_chain_pem,omitempty"`
	Subject             json.RawMessage `json:"subject"`
	DNSNames            []string        `json:"dns_names"`
	IPAddresses         []string        `json:"ip_addresses"`
	EmailAddresses      []string        `json:"email_addresses"`
	Purpose             string          `json:"purpose"`
	OwnerPrincipal      string          `json:"owner_principal_id"`
	Status              string          `json:"status"`
	NotBefore           time.Time       `json:"not_before"`
	NotAfter            time.Time       `json:"not_after"`
	RevokedAt           *time.Time      `json:"revoked_at,omitempty"`
	RevocationReason    *int            `json:"revocation_reason,omitempty"`
	SupersedesID        string          `json:"supersedes_certificate_id,omitempty"`
	Provenance          string          `json:"provenance"`
	ACMEAccountID       string          `json:"acme_account_id,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
}

type CAInput struct {
	Name         string `json:"name"`
	CommonName   string `json:"common_name"`
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	ValidityDays int    `json:"validity_days"`
	PathLength   *int   `json:"path_length"`
	Policy       Policy `json:"policy"`
}

type IssueInput struct {
	CSRPEM  string `json:"csr_pem"`
	Purpose string `json:"purpose"`
}

type CAKeyRef struct {
	ID      string
	Version uint32
}

type caRecord struct {
	CA
	keyRef         CAKeyRef
	certificateDER []byte
}

func (s *Service) ListCAs(ctx context.Context, org, project, principal string) ([]CA, error) {
	if allowed, err := s.authorize(ctx, principal, org, project, authorization.ReadCertificates); err != nil {
		return nil, err
	} else if !allowed {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT ca.ca_id,ca.organization_id,ca.project_id,COALESCE(ca.parent_ca_id,''),ca.name,ca.ca_type,
		COALESCE(k.key_algorithm,'external'),ca.certificate_der,ca.path_length,ca.signing_policy,ca.status,ca.created_at
		FROM horus_certificate_authorities ca LEFT JOIN anubis_certificate_signing_keys k
		ON k.key_id=ca.key_id AND k.key_version=ca.key_version AND k.organization_id=ca.organization_id AND k.project_id=ca.project_id
		WHERE ca.organization_id=$1 AND ca.project_id=$2 ORDER BY ca.created_at DESC,ca.ca_id`, org, project)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	type caWithDER struct {
		item CA
		der  []byte
	}
	loaded := make([]caWithDER, 0)
	for rows.Next() {
		var ca CA
		var der, policy []byte
		var pathLen *int
		if err := rows.Scan(&ca.ID, &ca.OrganizationID, &ca.ProjectID, &ca.ParentCAID, &ca.Name, &ca.Type, &ca.KeyAlgorithm, &der, &pathLen, &policy, &ca.Status, &ca.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		ca.CertificatePEM = encodeCertPEM(der)
		ca.PathLength = pathLen
		if err := json.Unmarshal(policy, &ca.Policy); err != nil {
			return nil, ErrUnavailable
		}
		loaded = append(loaded, caWithDER{item: ca, der: der})
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	items := make([]CA, 0, len(loaded))
	for _, entry := range loaded {
		chain, err := s.caCertificateChain(ctx, entry.item.ID, entry.item.OrganizationID, entry.item.ProjectID, entry.der)
		if err != nil {
			return nil, ErrUnavailable
		}
		entry.item.CertificateChainPEM = encodeCertificateChain(chain)
		items = append(items, entry.item)
	}
	return items, nil
}

func (s *Service) CreateRoot(ctx context.Context, org, project string, input CAInput, actor Actor) (CA, error) {
	if err := validateCAInput(input); err != nil {
		return CA{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return CA{}, err
	} else if !allowed {
		return CA{}, ErrForbidden
	}
	keyRef, der, err := s.signer.CreateRoot(ctx, org, project, signing.CAOptions{CommonName: input.CommonName,
		Validity: time.Duration(input.ValidityDays) * 24 * time.Hour, PathLen: pathLength(input.PathLength), PathLenZero: input.PathLength != nil && *input.PathLength == 0,
		KeyAlgorithm: normalizedCAKeyAlgorithm(input.KeyAlgorithm)}, signerActor(actor))
	if err != nil {
		return CA{}, ErrUnavailable
	}
	keyPersisted := false
	defer func() {
		if !keyPersisted {
			_ = s.signer.SetKeyStatus(context.Background(), org, project, keyRef, "destroyed", signerActor(actor))
		}
	}()
	caID, err := randomID()
	if err != nil {
		return CA{}, ErrUnavailable
	}
	var pathLen any
	if input.PathLength != nil {
		pathLen = *input.PathLength
	}
	policyJSON, _ := json.Marshal(input.Policy)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CA{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var created time.Time
	err = tx.QueryRow(ctx, `INSERT INTO horus_certificate_authorities
		(ca_id,organization_id,project_id,name,ca_type,key_id,key_version,certificate_der,signing_policy,path_length,created_by)
		VALUES ($1,$2,$3,$4,'root',$5,$6,$7,$8,$9,$10) RETURNING created_at`, caID, org, project, input.Name, keyRef.ID, keyRef.Version, der, policyJSON, pathLen, actor.PrincipalID).Scan(&created)
	if err != nil {
		return CA{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID,
		Action: "horus.ca.create", ResourceType: "certificate-authority", ResourceID: caID, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return CA{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return CA{}, ErrUnavailable
	}
	keyPersisted = true
	ca := CA{ID: caID, OrganizationID: org, ProjectID: project, Name: input.Name, Type: "root", KeyAlgorithm: normalizedCAKeyAlgorithm(input.KeyAlgorithm), CertificatePEM: encodeCertPEM(der),
		PathLength: input.PathLength, Policy: input.Policy, Status: "active", CreatedAt: created}
	ca.CertificateChainPEM = encodeCertPEM(der)
	return ca, nil
}

func (s *Service) CreateIntermediate(ctx context.Context, org, project, parentID string, input CAInput, actor Actor) (CA, error) {
	if !caIDPattern.MatchString(parentID) || validateCAInput(input) != nil {
		return CA{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return CA{}, err
	} else if !allowed {
		return CA{}, ErrForbidden
	}
	parent, err := s.loadCA(ctx, org, project, parentID)
	if err != nil {
		return CA{}, ErrNotFound
	}
	if parent.Type == "external" {
		return CA{}, ErrConflict
	}
	if err := s.ensureCAHierarchyActive(ctx, parent); err != nil {
		return CA{}, err
	}
	parentCert, err := x509.ParseCertificate(parent.certificateDER)
	if err != nil || !parentCert.IsCA {
		return CA{}, ErrUnavailable
	}
	if parent.PathLength != nil && *parent.PathLength == 0 {
		return CA{}, ErrConflict
	}
	if parent.PathLength != nil {
		if input.PathLength == nil || *input.PathLength >= *parent.PathLength {
			return CA{}, ErrInvalid
		}
	}
	if !policyWithin(input.Policy, parent.Policy) {
		return CA{}, ErrInvalid
	}
	keyRef, der, err := s.signer.CreateIntermediate(ctx, org, project, signing.KeyReference{ID: parent.keyRef.ID, Version: parent.keyRef.Version},
		parent.certificateDER, signing.CAOptions{CommonName: input.CommonName, Validity: time.Duration(input.ValidityDays) * 24 * time.Hour,
			PathLen: pathLength(input.PathLength), PathLenZero: input.PathLength != nil && *input.PathLength == 0,
			KeyAlgorithm: normalizedCAKeyAlgorithm(input.KeyAlgorithm)}, signerActor(actor))
	if err != nil {
		return CA{}, ErrUnavailable
	}
	keyPersisted := false
	defer func() {
		if !keyPersisted {
			_ = s.signer.SetKeyStatus(context.Background(), org, project, keyRef, "destroyed", signerActor(actor))
		}
	}()
	parentChain, chainErr := s.caCertificateChain(ctx, parentID, org, project, parent.certificateDER)
	if chainErr != nil {
		return CA{}, ErrUnavailable
	}
	chain := [][]byte{der}
	chain = append(chain, parentChain...)
	caID, err := randomID()
	if err != nil {
		return CA{}, ErrUnavailable
	}
	var pathLen any
	if input.PathLength != nil {
		pathLen = *input.PathLength
	}
	policyJSON, _ := json.Marshal(input.Policy)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CA{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var created time.Time
	err = tx.QueryRow(ctx, `INSERT INTO horus_certificate_authorities
		(ca_id,organization_id,project_id,parent_ca_id,name,ca_type,key_id,key_version,certificate_der,signing_policy,path_length,created_by)
		VALUES ($1,$2,$3,$4,$5,'intermediate',$6,$7,$8,$9,$10,$11) RETURNING created_at`, caID, org, project, parentID, input.Name, keyRef.ID, keyRef.Version, der, policyJSON, pathLen, actor.PrincipalID).Scan(&created)
	if err != nil {
		return CA{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID,
		Action: "horus.ca.intermediate.create", ResourceType: "certificate-authority", ResourceID: caID, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return CA{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return CA{}, ErrUnavailable
	}
	keyPersisted = true
	return CA{ID: caID, OrganizationID: org, ProjectID: project, ParentCAID: parentID, Name: input.Name, Type: "intermediate", KeyAlgorithm: normalizedCAKeyAlgorithm(input.KeyAlgorithm), CertificatePEM: encodeCertPEM(der), CertificateChainPEM: encodeCertificateChain(chain), PathLength: input.PathLength, Policy: input.Policy, Status: "active", CreatedAt: created}, nil
}

func (s *Service) ImportExternalCA(ctx context.Context, org, project string, input struct {
	Name           string `json:"name"`
	CertificatePEM string `json:"certificate_pem"`
}, actor Actor) (CA, error) {
	if !namePattern.MatchString(input.Name) || len(input.CertificatePEM) > 96*1024 {
		return CA{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return CA{}, err
	} else if !allowed {
		return CA{}, ErrForbidden
	}
	block, _ := pem.Decode([]byte(input.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return CA{}, ErrInvalid
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return CA{}, ErrInvalid
	}
	if !certificate.BasicConstraintsValid || time.Now().After(certificate.NotAfter) {
		return CA{}, ErrInvalid
	}
	caID, err := randomID()
	if err != nil {
		return CA{}, ErrUnavailable
	}
	var created time.Time
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CA{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO horus_certificate_authorities(ca_id,organization_id,project_id,name,ca_type,certificate_der,signing_policy,path_length,created_by)
		VALUES($1,$2,$3,$4,'external',$5,'{}'::jsonb,$6,$7) RETURNING created_at`, caID, org, project, input.Name, block.Bytes, nullablePathLength(certificate), actor.PrincipalID).Scan(&created)
	if err != nil {
		return CA{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.ca.external.import", ResourceType: "certificate-authority", ResourceID: caID, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return CA{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return CA{}, ErrUnavailable
	}
	return CA{ID: caID, OrganizationID: org, ProjectID: project, Name: input.Name, Type: "external", CertificatePEM: encodeCertPEM(block.Bytes), PathLength: nullablePathLength(certificate), Policy: Policy{}, Status: "active", CreatedAt: created}, nil
}

func (s *Service) SetCAStatus(ctx context.Context, org, project, caID, status string, actor Actor) error {
	if !caIDPattern.MatchString(caID) || (status != "active" && status != "disabled") {
		return ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return err
	} else if !allowed {
		return ErrForbidden
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var current, parentID string
	err = tx.QueryRow(ctx, `SELECT status,COALESCE(parent_ca_id,'') FROM horus_certificate_authorities WHERE ca_id=$1 AND organization_id=$2 AND project_id=$3 FOR UPDATE`, caID, org, project).Scan(&current, &parentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if current == "revoked" || current == "destroyed" {
		return ErrConflict
	}
	if status == "active" && parentID != "" {
		var parentStatus string
		if err := tx.QueryRow(ctx, `SELECT status FROM horus_certificate_authorities WHERE ca_id=$1`, parentID).Scan(&parentStatus); err != nil || parentStatus != "active" {
			return ErrConflict
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE horus_certificate_authorities SET status=$1,updated_at=now() WHERE ca_id=$2`, status, caID); err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.ca.status", ResourceType: "certificate-authority", ResourceID: caID, Outcome: status, RequestID: actor.RequestID}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) DestroyCA(ctx context.Context, org, project, caID string, actor Actor) error {
	if !caIDPattern.MatchString(caID) {
		return ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return err
	} else if !allowed {
		return ErrForbidden
	}
	ca, err := s.loadCA(ctx, org, project, caID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if ca.Type == "external" {
		return ErrConflict
	}
	if ca.Status == "destroyed" {
		return s.signer.SetKeyStatus(ctx, org, project, signing.KeyReference{ID: ca.keyRef.ID, Version: ca.keyRef.Version}, "destroyed", signerActor(actor))
	}
	var activeChildren, liveCertificates int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM horus_certificate_authorities WHERE parent_ca_id=$1 AND status<>'destroyed'`, caID).Scan(&activeChildren); err != nil {
		return ErrUnavailable
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM horus_certificates WHERE ca_id=$1 AND not_after>now()`, caID).Scan(&liveCertificates); err != nil {
		return ErrUnavailable
	}
	if activeChildren > 0 || liveCertificates > 0 {
		return ErrConflict
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE horus_certificate_authorities SET status='destroyed',updated_at=now() WHERE ca_id=$1`, caID); err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.ca.destroy", ResourceType: "certificate-authority", ResourceID: caID, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	if err := s.signer.SetKeyStatus(ctx, org, project, signing.KeyReference{ID: ca.keyRef.ID, Version: ca.keyRef.Version}, "destroyed", signerActor(actor)); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) Issue(ctx context.Context, org, project, caID string, input IssueInput, actor Actor, provenance string) (Certificate, error) {
	return s.issue(ctx, org, project, caID, input, actor, provenance, "")
}

func (s *Service) issue(ctx context.Context, org, project, caID string, input IssueInput, actor Actor, provenance, supersedes string) (result Certificate, resultErr error) {
	if !caIDPattern.MatchString(caID) || len(input.CSRPEM) > 96*1024 || input.Purpose == "" || len(input.Purpose) > 128 ||
		(provenance != "internal" && provenance != "kubernetes" && provenance != "acme" && provenance != "external") {
		return Certificate{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.IssueCertificates); err != nil {
		return Certificate{}, err
	} else if !allowed {
		return Certificate{}, ErrForbidden
	}
	action := "horus.certificate.issue"
	if supersedes != "" {
		action = "horus.certificate.renew"
	}
	if provenance == "acme" {
		action = "horus.acme.certificate.issue"
		if supersedes != "" {
			action = "horus.acme.certificate.renew"
		}
	}
	defer func() {
		if resultErr != nil && s.appendFailureEvent(org, actor, action, "certificate") != nil {
			resultErr = ErrUnavailable
		}
	}()
	ca, err := s.loadCA(ctx, org, project, caID)
	if err != nil {
		return Certificate{}, ErrNotFound
	}
	if ca.Type == "external" {
		return Certificate{}, ErrConflict
	}
	if err := s.ensureCAHierarchyActive(ctx, ca); err != nil {
		return Certificate{}, err
	}
	csrDER, err := decodeCSRPEM(input.CSRPEM)
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	policy, err := toSigningPolicy(ca.Policy, input.Purpose)
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	if s.publicBaseURL != "" {
		policy.CRLDistributionPoints = []string{s.publicBaseURL + "/api/v1/public/certificate-authorities/" + ca.ID + "/crl"}
		policy.OCSPServer = []string{s.publicBaseURL + "/api/v1/public/certificate-authorities/" + ca.ID + "/ocsp"}
	}
	der, err := s.signer.SignCertificate(ctx, org, project, signing.KeyReference{ID: ca.keyRef.ID, Version: ca.keyRef.Version}, ca.certificateDER, csrDER, policy, signerActor(actor))
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	chain, err := s.caCertificateChain(ctx, ca.ID, org, project, der)
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	cert, err := s.persistCertificate(ctx, ca, parsed, der, chain, input.Purpose, actor, supersedes, provenance, "", "")
	if err != nil {
		return Certificate{}, err
	}
	return cert, nil
}

func (s *Service) Renew(ctx context.Context, org, project, certificateID string, input IssueInput, actor Actor) (result Certificate, resultErr error) {
	old, err := s.loadCertificate(ctx, org, project, certificateID)
	if err != nil {
		return Certificate{}, ErrNotFound
	}
	if old.Status != "active" || time.Now().After(old.NotAfter) {
		return Certificate{}, ErrConflict
	}
	allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.IssueCertificates)
	if err != nil {
		return Certificate{}, err
	}
	if !allowed {
		return Certificate{}, ErrForbidden
	}
	preflight := true
	defer func() {
		if preflight && resultErr != nil && s.appendFailureEvent(org, actor, "horus.certificate.renew", "certificate") != nil {
			resultErr = ErrUnavailable
		}
	}()
	if actor.PrincipalID != old.OwnerPrincipal {
		manager, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates)
		if err != nil {
			return Certificate{}, err
		}
		if !manager {
			return Certificate{}, ErrForbidden
		}
	}
	input.Purpose = old.Purpose
	preflight = false
	return s.issue(ctx, org, project, old.CAID, input, actor, "internal", old.ID)
}

func (s *Service) Revoke(ctx context.Context, org, project, certificateID string, reason int, actor Actor) (resultErr error) {
	if reason < 0 || reason > 10 || reason == 7 {
		return ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return err
	} else if !allowed {
		return ErrForbidden
	}
	defer func() {
		if resultErr != nil && s.appendFailureEvent(org, actor, "horus.certificate.revoke", "certificate") != nil {
			resultErr = ErrUnavailable
		}
	}()
	var acmeAccountID string
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(acme_account_id,'') FROM horus_certificates WHERE certificate_id=$1 AND organization_id=$2 AND project_id=$3`, certificateID, org, project).Scan(&acmeAccountID); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return ErrUnavailable
	}
	if acmeAccountID != "" {
		return s.RevokeACMECertificate(ctx, org, project, certificateID, reason, actor)
	}
	return s.revokeRecord(ctx, org, project, certificateID, reason, actor)
}

func (s *Service) revokeRecord(ctx context.Context, org, project, certificateID string, reason int, actor Actor) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var caID, serial, status string
	err = tx.QueryRow(ctx, `SELECT ca_id,serial_number,status FROM horus_certificates WHERE certificate_id=$1 AND organization_id=$2 AND project_id=$3 FOR UPDATE`, certificateID, org, project).Scan(&caID, &serial, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if status == "revoked" {
		return ErrConflict
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE horus_certificates SET status='revoked',revoked_at=$1,revocation_reason=$2 WHERE certificate_id=$3`, now, reason, certificateID); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `DELETE FROM horus_crls WHERE ca_id=$1`, caID); err != nil {
		return ErrUnavailable
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.certificate.revoke", ResourceType: "certificate", ResourceID: certificateID, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return ErrUnavailable
	}
	return tx.Commit(ctx)
}

func (s *Service) ListCertificates(ctx context.Context, org, project, principal string) ([]Certificate, error) {
	if allowed, err := s.authorize(ctx, principal, org, project, authorization.ReadCertificates); err != nil {
		return nil, err
	} else if !allowed {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT certificate_id,organization_id,project_id,ca_id,serial_number,certificate_der,certificate_chain_der,
		subject,dns_names,ip_addresses,email_addresses,purpose,owner_principal_id,status,not_before,not_after,
		revoked_at,revocation_reason,COALESCE(supersedes_certificate_id,''),created_at,provenance,COALESCE(acme_account_id,'') FROM horus_certificates
		WHERE organization_id=$1 AND project_id=$2 ORDER BY created_at DESC,certificate_id LIMIT 1000`, org, project)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]Certificate, 0)
	for rows.Next() {
		var c Certificate
		var der, dns, ips, emails []byte
		var chain [][]byte
		var reason *int
		if err := rows.Scan(&c.ID, &c.OrganizationID, &c.ProjectID, &c.CAID, &c.SerialNumber, &der, &chain, &c.Subject, &dns, &ips, &emails, &c.Purpose, &c.OwnerPrincipal, &c.Status, &c.NotBefore, &c.NotAfter, &c.RevokedAt, &reason, &c.SupersedesID, &c.CreatedAt, &c.Provenance, &c.ACMEAccountID); err != nil {
			return nil, ErrUnavailable
		}
		c.CertificatePEM = encodeCertPEM(der)
		c.CertificateChainPEM = encodeCertificateChain(chain)
		c.RevocationReason = reason
		if err := json.Unmarshal(dns, &c.DNSNames); err != nil {
			return nil, ErrUnavailable
		}
		if err := json.Unmarshal(ips, &c.IPAddresses); err != nil {
			return nil, ErrUnavailable
		}
		if err := json.Unmarshal(emails, &c.EmailAddresses); err != nil {
			return nil, ErrUnavailable
		}
		if c.Status == "active" && time.Now().After(c.NotAfter) {
			c.Status = "expired"
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func (s *Service) GetCertificate(ctx context.Context, org, project, certificateID, principal string) (Certificate, error) {
	if allowed, err := s.authorize(ctx, principal, org, project, authorization.ReadCertificates); err != nil {
		return Certificate{}, err
	} else if !allowed {
		return Certificate{}, ErrForbidden
	}
	certificate, err := s.loadCertificate(ctx, org, project, certificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, ErrNotFound
	}
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	return certificate, nil
}

func (s *Service) PublicCACertificate(ctx context.Context, caID string) (string, error) {
	if !caIDPattern.MatchString(caID) {
		return "", ErrNotFound
	}
	var der []byte
	if err := s.pool.QueryRow(ctx, `SELECT certificate_der FROM horus_certificate_authorities WHERE ca_id=$1`, caID).Scan(&der); err != nil {
		return "", ErrNotFound
	}
	return encodeCertPEM(der), nil
}

func (s *Service) publicCAContext(ctx context.Context, caID string) (string, string, error) {
	var org, project string
	if !caIDPattern.MatchString(caID) || s.pool.QueryRow(ctx, `SELECT organization_id,project_id FROM horus_certificate_authorities WHERE ca_id=$1`, caID).Scan(&org, &project) != nil {
		return "", "", ErrNotFound
	}
	return org, project, nil
}

func (s *Service) PublicCRL(ctx context.Context, caID string) ([]byte, error) {
	org, project, err := s.publicCAContext(ctx, caID)
	if err != nil {
		return nil, err
	}
	return s.GetCRL(ctx, org, project, caID)
}

func (s *Service) PublicOCSP(ctx context.Context, caID string, requestDER []byte) ([]byte, error) {
	org, project, err := s.publicCAContext(ctx, caID)
	if err != nil {
		return nil, err
	}
	return s.OCSPResponse(ctx, org, project, caID, requestDER)
}

func (s *Service) GetCRL(ctx context.Context, org, project, caID string) ([]byte, error) {
	ca, err := s.loadCA(ctx, org, project, caID)
	if err != nil {
		return nil, ErrNotFound
	}
	if ca.Status == "revoked" || ca.Status == "destroyed" || ca.Type == "external" {
		return nil, ErrConflict
	}
	var der []byte
	var next time.Time
	err = s.pool.QueryRow(ctx, `SELECT crl_der,next_update FROM horus_crls WHERE ca_id=$1`, caID).Scan(&der, &next)
	if err == nil && time.Now().Add(5*time.Minute).Before(next) {
		return der, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnavailable
	}
	return s.refreshCRL(ctx, ca)
}

func (s *Service) refreshCRL(ctx context.Context, ca caRecord) ([]byte, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var lockedCA string
	if err := tx.QueryRow(ctx, `SELECT ca_id FROM horus_certificate_authorities WHERE ca_id=$1 FOR UPDATE`, ca.ID).Scan(&lockedCA); err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT serial_number,revoked_at,revocation_reason FROM horus_certificates WHERE ca_id=$1 AND status='revoked' ORDER BY serial_number`, ca.ID)
	if err != nil {
		return nil, ErrUnavailable
	}
	revoked := make([]x509.RevocationListEntry, 0)
	for rows.Next() {
		var serial string
		var revokedAt time.Time
		var reason int
		if err := rows.Scan(&serial, &revokedAt, &reason); err != nil {
			rows.Close()
			return nil, ErrUnavailable
		}
		n, ok := new(big.Int).SetString(serial, 16)
		if !ok {
			rows.Close()
			return nil, ErrUnavailable
		}
		revoked = append(revoked, x509.RevocationListEntry{SerialNumber: n, RevocationTime: revokedAt, ReasonCode: reason})
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return nil, ErrUnavailable
	}
	var number int64
	if err := tx.QueryRow(ctx, `UPDATE horus_certificate_authorities SET crl_number=crl_number+1 WHERE ca_id=$1 RETURNING crl_number`, ca.ID).Scan(&number); err != nil {
		return nil, ErrUnavailable
	}
	now := time.Now().UTC()
	der, err := s.signer.CreateCRL(ctx, ca.OrganizationID, ca.ProjectID, signing.KeyReference{ID: ca.keyRef.ID, Version: ca.keyRef.Version}, ca.certificateDER, number, revoked, now, now.Add(24*time.Hour), signing.Actor{Type: "horus-public", ID: "rivergate-horus", RequestID: fmt.Sprintf("crl-%s-%d", ca.ID, number)})
	if err != nil {
		return nil, ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO horus_crls(ca_id,crl_der,this_update,next_update,crl_number) VALUES($1,$2,$3,$4,$5)
		ON CONFLICT(ca_id) DO UPDATE SET crl_der=EXCLUDED.crl_der,this_update=EXCLUDED.this_update,next_update=EXCLUDED.next_update,crl_number=EXCLUDED.crl_number,updated_at=now()`, ca.ID, der, now, now.Add(24*time.Hour), number)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, ErrUnavailable
	}
	return der, nil
}

func (s *Service) OCSPResponse(ctx context.Context, org, project, caID string, requestDER []byte) ([]byte, error) {
	request, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		return nil, ErrInvalid
	}
	ca, err := s.loadCA(ctx, org, project, caID)
	if err != nil {
		return nil, ErrNotFound
	}
	if ca.Type == "external" || ca.Status == "revoked" || ca.Status == "destroyed" {
		return nil, ErrConflict
	}
	var status string
	var notAfter time.Time
	var revokedAt *time.Time
	var reason *int
	err = s.pool.QueryRow(ctx, `SELECT status,not_after,revoked_at,revocation_reason FROM horus_certificates WHERE ca_id=$1 AND serial_number=$2`, caID, strings.ToLower(request.SerialNumber.Text(16))).Scan(&status, &notAfter, &revokedAt, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		status = "unknown"
	} else if err != nil {
		return nil, ErrUnavailable
	}
	ocspStatus := ocsp.Good
	var revTime time.Time
	reasonCode := 0
	if status == "unknown" {
		ocspStatus = ocsp.Unknown
	} else if status == "revoked" {
		ocspStatus = ocsp.Revoked
		if revokedAt != nil {
			revTime = *revokedAt
		}
		if reason != nil {
			reasonCode = *reason
		}
	} else if status == "expired" || time.Now().After(notAfter) {
		ocspStatus = ocsp.Unknown
	}
	return s.signer.CreateOCSPResponse(ctx, org, project, signing.KeyReference{ID: ca.keyRef.ID, Version: ca.keyRef.Version}, ca.certificateDER,
		ocsp.Response{Status: ocspStatus, SerialNumber: request.SerialNumber, ThisUpdate: time.Now().UTC().Add(-time.Minute), NextUpdate: time.Now().UTC().Add(15 * time.Minute), RevokedAt: revTime, RevocationReason: reasonCode, IssuerHash: request.HashAlgorithm},
		signing.Actor{Type: "horus-public", ID: "rivergate-horus", RequestID: "ocsp-" + ca.ID})
}

func (s *Service) loadCA(ctx context.Context, org, project, caID string) (caRecord, error) {
	var ca caRecord
	var der, policy []byte
	var path *int
	err := s.pool.QueryRow(ctx, `SELECT ca.ca_id,ca.organization_id,ca.project_id,COALESCE(ca.parent_ca_id,''),ca.name,ca.ca_type,
		COALESCE(ca.key_id,''),COALESCE(ca.key_version,0),COALESCE(k.key_algorithm,'external'),
		ca.certificate_der,ca.path_length,ca.signing_policy,ca.status,ca.created_at
		FROM horus_certificate_authorities ca LEFT JOIN anubis_certificate_signing_keys k
		ON k.key_id=ca.key_id AND k.key_version=ca.key_version AND k.organization_id=ca.organization_id AND k.project_id=ca.project_id
		WHERE ca.ca_id=$1 AND ca.organization_id=$2 AND ca.project_id=$3`, caID, org, project).Scan(&ca.ID, &ca.OrganizationID, &ca.ProjectID, &ca.ParentCAID, &ca.Name, &ca.Type, &ca.keyRef.ID, &ca.keyRef.Version, &ca.KeyAlgorithm, &der, &path, &policy, &ca.Status, &ca.CreatedAt)
	if err != nil {
		return ca, err
	}
	ca.certificateDER = der
	ca.CertificatePEM = encodeCertPEM(der)
	ca.PathLength = path
	if err := json.Unmarshal(policy, &ca.Policy); err != nil {
		return ca, err
	}
	return ca, nil
}

func (s *Service) ensureCAHierarchyActive(ctx context.Context, ca caRecord) error {
	for depth := 0; depth < 10; depth++ {
		if ca.Status != "active" {
			return ErrConflict
		}
		certificate, err := x509.ParseCertificate(ca.certificateDER)
		if err != nil {
			return ErrUnavailable
		}
		now := time.Now()
		if now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
			return ErrConflict
		}
		if ca.ParentCAID == "" {
			return nil
		}
		ca, err = s.loadCA(ctx, ca.OrganizationID, ca.ProjectID, ca.ParentCAID)
		if err != nil {
			return ErrUnavailable
		}
	}
	return ErrConflict
}

// caCertificateChain returns certificates in leaf-to-root order. firstDER is
// either the CA certificate itself (for CA responses) or a newly signed leaf
// (for certificate responses). Private key material is never loaded here.
func (s *Service) caCertificateChain(ctx context.Context, caID, org, project string, firstDER []byte) ([][]byte, error) {
	current, err := s.loadCA(ctx, org, project, caID)
	if err != nil {
		return nil, err
	}
	chain := make([][]byte, 0, 10)
	if len(firstDER) > 0 && !equalDER(firstDER, current.certificateDER) {
		chain = append(chain, append([]byte(nil), firstDER...))
	}
	seen := make(map[string]struct{}, 10)
	for depth := 0; depth < 10; depth++ {
		if _, exists := seen[current.ID]; exists {
			return nil, errors.New("certificate authority hierarchy contains a cycle")
		}
		seen[current.ID] = struct{}{}
		chain = append(chain, append([]byte(nil), current.certificateDER...))
		if current.ParentCAID == "" {
			return chain, nil
		}
		current, err = s.loadCA(ctx, org, project, current.ParentCAID)
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("certificate authority hierarchy exceeds maximum depth")
}

func equalDER(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (s *Service) loadCertificate(ctx context.Context, org, project, id string) (Certificate, error) {
	var c Certificate
	var der []byte
	var chain [][]byte
	var dns, ips, emails []byte
	err := s.pool.QueryRow(ctx, `SELECT certificate_id,organization_id,project_id,ca_id,serial_number,certificate_der,certificate_chain_der,subject,dns_names,
		ip_addresses,email_addresses,purpose,owner_principal_id,status,not_before,not_after,COALESCE(supersedes_certificate_id,''),created_at,provenance,COALESCE(acme_account_id,'')
		FROM horus_certificates WHERE certificate_id=$1 AND organization_id=$2 AND project_id=$3`, id, org, project).Scan(&c.ID, &c.OrganizationID, &c.ProjectID, &c.CAID, &c.SerialNumber, &der, &chain, &c.Subject, &dns, &ips, &emails, &c.Purpose, &c.OwnerPrincipal, &c.Status, &c.NotBefore, &c.NotAfter, &c.SupersedesID, &c.CreatedAt, &c.Provenance, &c.ACMEAccountID)
	if err != nil {
		return c, err
	}
	c.CertificatePEM = encodeCertPEM(der)
	c.CertificateChainPEM = encodeCertificateChain(chain)
	_ = json.Unmarshal(dns, &c.DNSNames)
	_ = json.Unmarshal(ips, &c.IPAddresses)
	_ = json.Unmarshal(emails, &c.EmailAddresses)
	if c.Status == "active" && time.Now().After(c.NotAfter) {
		c.Status = "expired"
	}
	return c, nil
}

func (s *Service) persistCertificate(ctx context.Context, ca caRecord, cert *x509.Certificate, der []byte, chainDER [][]byte, purpose string, actor Actor, supersedes, provenance, acmeAccountID, acmeCertificateURL string) (Certificate, error) {
	id, err := randomID()
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	subject, _ := json.Marshal(map[string]any{"common_name": cert.Subject.CommonName})
	dns, _ := json.Marshal(cert.DNSNames)
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	ipJSON, _ := json.Marshal(ips)
	emails, _ := json.Marshal(cert.EmailAddresses)
	var created time.Time
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO horus_certificates(certificate_id,organization_id,project_id,ca_id,serial_number,certificate_der,certificate_chain_der,
		subject,dns_names,ip_addresses,email_addresses,purpose,owner_principal_id,not_before,not_after,supersedes_certificate_id,provenance,acme_account_id,acme_certificate_url)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NULLIF($16,''),$17,NULLIF($18,''),NULLIF($19,'')) RETURNING created_at`, id, ca.OrganizationID, ca.ProjectID, ca.ID, hex.EncodeToString(cert.SerialNumber.Bytes()), der, chainDER, subject, dns, ipJSON, emails, purpose, actor.PrincipalID, cert.NotBefore, cert.NotAfter, supersedes, provenance, acmeAccountID, acmeCertificateURL).Scan(&created)
	if err != nil {
		return Certificate{}, ErrConflict
	}
	if supersedes != "" {
		command, err := tx.Exec(ctx, `UPDATE horus_certificates SET status='superseded' WHERE certificate_id=$1 AND status='active'`, supersedes)
		if err != nil || command.RowsAffected() != 1 {
			return Certificate{}, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM horus_crls WHERE ca_id=$1`, ca.ID); err != nil {
			return Certificate{}, ErrUnavailable
		}
	}
	action := "horus.certificate.issue"
	if supersedes != "" {
		action = "horus.certificate.renew"
	}
	if provenance == "acme" {
		action = "horus.acme.certificate.issue"
		if supersedes != "" {
			action = "horus.acme.certificate.renew"
		}
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: ca.OrganizationID, ActorType: actor.IdentityType, ActorID: actor.PrincipalID,
		Action: action, ResourceType: "certificate", ResourceID: id, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return Certificate{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Certificate{}, ErrUnavailable
	}
	return Certificate{ID: id, OrganizationID: ca.OrganizationID, ProjectID: ca.ProjectID, CAID: ca.ID, SerialNumber: hex.EncodeToString(cert.SerialNumber.Bytes()), CertificatePEM: encodeCertPEM(der), CertificateChainPEM: encodeCertificateChain(chainDER), Subject: subject, DNSNames: cert.DNSNames, IPAddresses: ips, EmailAddresses: cert.EmailAddresses, Purpose: purpose, OwnerPrincipal: actor.PrincipalID, Status: "active", NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, SupersedesID: supersedes, Provenance: provenance, ACMEAccountID: acmeAccountID, CreatedAt: created}, nil
}

func (s *Service) authorize(ctx context.Context, principal, org, project string, action authorization.Action) (bool, error) {
	return s.identities.Authorize(ctx, principal, org, authorization.Project, project, action)
}
func (s *Service) auditEvent(ctx context.Context, org string, a Actor, action, resourceType, resourceID string) error {
	return s.audit.Append(ctx, audit.Event{Organization: org, ActorType: a.IdentityType, ActorID: a.PrincipalID, Action: action, ResourceType: resourceType, ResourceID: resourceID, Outcome: "success", RequestID: a.RequestID})
}

func (s *Service) appendFailureEvent(org string, actor Actor, action, resourceType string) error {
	if org == "" || actor.PrincipalID == "" || actor.RequestID == "" {
		return errors.New("failure audit context is incomplete")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.audit.Append(ctx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID,
		Action: action, ResourceType: resourceType, ResourceID: "operation", Outcome: "failure", RequestID: actor.RequestID})
}

func validateCAInput(input CAInput) error {
	if !namePattern.MatchString(input.Name) || strings.TrimSpace(input.CommonName) == "" || len(input.CommonName) > 255 || input.ValidityDays < 1 || input.ValidityDays > 3650 || input.Policy.MaxValidityDays < 1 || input.Policy.MaxValidityDays > 397 || len(input.Policy.AllowedDNS) > 64 || len(input.Policy.AllowedIPCIDRs) > 64 || len(input.Policy.AllowedEmailDomains) > 64 || len(input.Policy.AllowedEKU) == 0 || len(input.Policy.AllowedEKU) > 4 || len(input.Policy.RequiredEKU) > 4 || input.PathLength != nil && (*input.PathLength < 0 || *input.PathLength > 8) {
		return ErrInvalid
	}
	switch normalizedCAKeyAlgorithm(input.KeyAlgorithm) {
	case "ECDSA_P256", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87":
	default:
		return ErrInvalid
	}
	if input.Policy.AllowIP != (len(input.Policy.AllowedIPCIDRs) > 0) || input.Policy.AllowEmail != (len(input.Policy.AllowedEmailDomains) > 0) {
		return ErrInvalid
	}
	for _, suffix := range input.Policy.AllowedDNS {
		if !validDNSSuffix(suffix) {
			return ErrInvalid
		}
	}
	for _, cidr := range input.Policy.AllowedIPCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return ErrInvalid
		}
	}
	for _, domain := range input.Policy.AllowedEmailDomains {
		if !validDNSSuffix(domain) {
			return ErrInvalid
		}
	}
	allowed := map[string]bool{"server_auth": true, "client_auth": true, "code_signing": true, "email_protection": true}
	for _, v := range append(append([]string{}, input.Policy.AllowedEKU...), input.Policy.RequiredEKU...) {
		if !allowed[v] {
			return ErrInvalid
		}
	}
	for _, required := range input.Policy.RequiredEKU {
		found := false
		for _, v := range input.Policy.AllowedEKU {
			if v == required {
				found = true
			}
		}
		if !found {
			return ErrInvalid
		}
	}
	return nil
}

func normalizedCAKeyAlgorithm(value string) string {
	if value == "" {
		return "ECDSA_P256"
	}
	return value
}

func policyWithin(child, parent Policy) bool {
	if child.MaxValidityDays > parent.MaxValidityDays || child.AllowIP && !parent.AllowIP || child.AllowEmail && !parent.AllowEmail {
		return false
	}
	for _, eku := range child.AllowedEKU {
		found := false
		for _, p := range parent.AllowedEKU {
			if eku == p {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	for _, suffix := range child.AllowedDNS {
		found := false
		for _, p := range parent.AllowedDNS {
			if suffix == p || strings.HasSuffix(suffix, "."+p) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	for _, childCIDR := range child.AllowedIPCIDRs {
		_, childNetwork, err := net.ParseCIDR(childCIDR)
		if err != nil {
			return false
		}
		found := false
		for _, parentCIDR := range parent.AllowedIPCIDRs {
			_, parentNetwork, err := net.ParseCIDR(parentCIDR)
			if err != nil {
				continue
			}
			parentBits, parentTotal := parentNetwork.Mask.Size()
			childBits, childTotal := childNetwork.Mask.Size()
			if parentTotal == childTotal && parentBits <= childBits && parentNetwork.Contains(childNetwork.IP) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	for _, childDomain := range child.AllowedEmailDomains {
		found := false
		for _, parentDomain := range parent.AllowedEmailDomains {
			if childDomain == parentDomain || strings.HasSuffix(childDomain, "."+parentDomain) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	for _, parentRequired := range parent.RequiredEKU {
		found := false
		for _, childRequired := range child.RequiredEKU {
			if parentRequired == childRequired {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func toSigningPolicy(p Policy, purpose string) (signing.IssuancePolicy, error) {
	allowed := make([]x509.ExtKeyUsage, 0, len(p.AllowedEKU))
	purposeEKU, purposeAllowed := ekuValue(purpose)
	if !purposeAllowed {
		return signing.IssuancePolicy{}, ErrInvalid
	}
	validPurpose := false
	for _, name := range p.AllowedEKU {
		eku, ok := ekuValue(name)
		if !ok {
			return signing.IssuancePolicy{}, ErrInvalid
		}
		if eku == purposeEKU {
			validPurpose = true
		}
		allowed = append(allowed, eku)
	}
	if !validPurpose {
		return signing.IssuancePolicy{}, ErrInvalid
	}
	required := make([]x509.ExtKeyUsage, 0, len(p.RequiredEKU))
	for _, name := range p.RequiredEKU {
		eku, ok := ekuValue(name)
		if !ok {
			return signing.IssuancePolicy{}, ErrInvalid
		}
		required = append(required, eku)
	}
	if !containsEKUValue(required, purposeEKU) {
		required = append(required, purposeEKU)
	}
	return signing.IssuancePolicy{MaxValidity: time.Duration(p.MaxValidityDays) * 24 * time.Hour, AllowedDNS: p.AllowedDNS,
		AllowedIPCIDRs: p.AllowedIPCIDRs, AllowedEmailDomains: p.AllowedEmailDomains, AllowIP: p.AllowIP, AllowEmail: p.AllowEmail,
		AllowedEKUs: allowed, RequiredEKUs: required, Purpose: purpose}, nil
}

func containsEKUValue(values []x509.ExtKeyUsage, target x509.ExtKeyUsage) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func ekuValue(name string) (x509.ExtKeyUsage, bool) {
	switch name {
	case "server_auth":
		return x509.ExtKeyUsageServerAuth, true
	case "client_auth":
		return x509.ExtKeyUsageClientAuth, true
	case "code_signing":
		return x509.ExtKeyUsageCodeSigning, true
	case "email_protection":
		return x509.ExtKeyUsageEmailProtection, true
	}
	return 0, false
}
func validDNSSuffix(s string) bool {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || strings.ContainsAny(s, "*/:") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' || net.ParseIP(s) != nil {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func pathLength(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func nullablePathLength(certificate *x509.Certificate) *int {
	if certificate.MaxPathLenZero {
		value := 0
		return &value
	}
	if certificate.MaxPathLen > 0 {
		value := certificate.MaxPathLen
		return &value
	}
	return nil
}
func signerActor(a Actor) signing.Actor {
	return signing.Actor{Type: a.IdentityType, ID: a.PrincipalID, RequestID: a.RequestID}
}
func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func encodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func encodeCertificateChain(chain [][]byte) string {
	var result strings.Builder
	for _, der := range chain {
		result.WriteString(encodeCertPEM(der))
	}
	return result.String()
}
func decodeCSRPEM(text string) ([]byte, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return nil, ErrInvalid
	}
	return block.Bytes, nil
}
