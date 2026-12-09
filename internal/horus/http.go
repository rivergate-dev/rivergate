package horus

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/osiris/observability"
	identity "github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

const (
	horusSessionCookie = "rivergate_session"
	horusCSRFCookie    = "rivergate_csrf"
	maxHORUSBody       = 128 * 1024
)

type Handler struct {
	service    *Service
	identities *identity.Store
}

type horusSessionKey struct{}

func NewHandler(service *Service, identities *identity.Store) (*Handler, error) {
	if service == nil || identities == nil {
		return nil, errors.New("HORUS service and identity store are required")
	}
	return &Handler{service: service, identities: identities}, nil
}

func (h *Handler) Register(r chi.Router) {
	r.Route("/api/v1", func(api chi.Router) {
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/certificate-authorities", h.listCAs)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificate-authorities", h.createRoot)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificate-authorities/external", h.importExternalCA)
		api.With(h.authenticate(true)).Put("/organizations/{organization}/projects/{project}/certificate-authorities/{ca}/status", h.setCAStatus)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificate-authorities/{ca}/destroy", h.destroyCA)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificate-authorities/{ca}/intermediates", h.createIntermediate)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/certificates", h.listCertificates)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/certificates/{certificate}", h.getCertificate)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificate-authorities/{ca}/certificates", h.issue)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/acme/accounts", h.listACMEAccounts)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/acme/accounts", h.createACMEAccount)
		api.With(h.authenticate(false)).Get("/organizations/{organization}/projects/{project}/dns-providers", h.listDNSProviders)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/dns-providers/cloudflare", h.createCloudflareDNSProvider)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/acme/accounts/{account}/dns-providers/{provider}/certificates", h.issueACME)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/acme/accounts/{account}/dns-providers/{provider}/certificates/{certificate}/renew", h.renewACME)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificates/{certificate}/renew", h.renew)
		api.With(h.authenticate(true)).Post("/organizations/{organization}/projects/{project}/certificates/{certificate}/revoke", h.revoke)
		api.Get("/public/certificate-authorities/{ca}/certificate", h.publicCA)
		api.Get("/public/certificate-authorities/{ca}/crl", h.publicCRL)
		api.Post("/public/certificate-authorities/{ca}/ocsp", h.publicOCSP)
	})
}

func (h *Handler) authenticate(write bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			var session identity.Session
			var err error
			var sessionCookie string
			bearer := false
			if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
				parts := strings.Fields(authz)
				if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
					httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
					return
				}
				bearer = true
				session, err = h.identities.LookupAPIToken(r.Context(), parts[1])
			} else if cookie, cookieErr := r.Cookie(horusSessionCookie); cookieErr == nil {
				sessionCookie = cookie.Value
				session, err = h.identities.LookupSession(r.Context(), cookie.Value)
			} else {
				err = identity.ErrUnauthenticated
			}
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="rivergate"`)
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "authentication required")
				return
			}
			if session.IdentityType == "machine" && !isMachineCertificateIssue(r) {
				if err := h.identities.RecordWorkloadOperationDenied(r.Context(), session.PrincipalID, httpx.RequestIDFromContext(r.Context())); err != nil {
					httpx.WriteError(w, r, http.StatusServiceUnavailable, "audit_unavailable", "request could not be durably recorded")
					return
				}
				httpx.WriteError(w, r, http.StatusForbidden, "forbidden", "workload credentials may only request authorized certificate issuance")
				return
			}
			ctx := context.WithValue(r.Context(), horusSessionKey{}, session)
			if write && !bearer {
				csrfCookie, cookieErr := r.Cookie(horusCSRFCookie)
				csrfHeader := r.Header.Get("X-CSRF-Token")
				if cookieErr != nil || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrfCookie.Value)) != 1 || h.identities.ValidateCSRF(r.Context(), sessionCookie, csrfCookie.Value) != nil {
					httpx.WriteError(w, r, http.StatusForbidden, "csrf_failed", "request could not be verified")
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			observability.MarkOrganization(w, chi.URLParam(r, "organization"))
		})
	}
}

func isMachineCertificateIssue(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	p := strings.Split(r.URL.Path, "/")
	localIssue := len(p) == 10 && p[1] == "api" && p[2] == "v1" && p[3] == "organizations" && p[5] == "projects" && p[7] == "certificate-authorities" && p[9] == "certificates"
	localRenew := len(p) == 10 && p[1] == "api" && p[2] == "v1" && p[3] == "organizations" && p[5] == "projects" && p[7] == "certificates" && p[9] == "renew"
	acmeIssue := len(p) == 13 && p[1] == "api" && p[2] == "v1" && p[3] == "organizations" && p[5] == "projects" && p[7] == "acme" && p[8] == "accounts" && p[10] == "dns-providers" && p[12] == "certificates"
	acmeRenew := len(p) == 15 && p[1] == "api" && p[2] == "v1" && p[3] == "organizations" && p[5] == "projects" && p[7] == "acme" && p[8] == "accounts" && p[10] == "dns-providers" && p[12] == "certificates" && p[14] == "renew"
	return localIssue || localRenew || acmeIssue || acmeRenew
}

func (h *Handler) listCAs(w http.ResponseWriter, r *http.Request) {
	s := sessionFrom(r)
	items, err := h.service.ListCAs(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), s.PrincipalID)
	writeResult(w, r, items, err, http.StatusOK)
}
func (h *Handler) createRoot(w http.ResponseWriter, r *http.Request) {
	var input CAInput
	if !decodeRequest(w, r, &input) {
		return
	}
	ca, err := h.service.CreateRoot(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), input, actorFrom(r))
	writeResult(w, r, ca, err, http.StatusCreated)
}
func (h *Handler) createIntermediate(w http.ResponseWriter, r *http.Request) {
	var input CAInput
	if !decodeRequest(w, r, &input) {
		return
	}
	ca, err := h.service.CreateIntermediate(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "ca"), input, actorFrom(r))
	writeResult(w, r, ca, err, http.StatusCreated)
}
func (h *Handler) importExternalCA(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name           string `json:"name"`
		CertificatePEM string `json:"certificate_pem"`
	}
	if !decodeRequest(w, r, &input) {
		return
	}
	ca, err := h.service.ImportExternalCA(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), input, actorFrom(r))
	writeResult(w, r, ca, err, http.StatusCreated)
}
func (h *Handler) setCAStatus(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Status string `json:"status"`
	}
	if !decodeRequest(w, r, &input) {
		return
	}
	err := h.service.SetCAStatus(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "ca"), input.Status, actorFrom(r))
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h *Handler) destroyCA(w http.ResponseWriter, r *http.Request) {
	err := h.service.DestroyCA(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "ca"), actorFrom(r))
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h *Handler) listCertificates(w http.ResponseWriter, r *http.Request) {
	s := sessionFrom(r)
	items, err := h.service.ListCertificates(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), s.PrincipalID)
	writeResult(w, r, items, err, http.StatusOK)
}
func (h *Handler) getCertificate(w http.ResponseWriter, r *http.Request) {
	s := sessionFrom(r)
	item, err := h.service.GetCertificate(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "certificate"), s.PrincipalID)
	writeResult(w, r, item, err, http.StatusOK)
}
func (h *Handler) issue(w http.ResponseWriter, r *http.Request) {
	var input IssueInput
	if !decodeRequest(w, r, &input) {
		return
	}
	cert, err := h.service.Issue(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "ca"), input, actorFrom(r), "internal")
	writeResult(w, r, cert, err, http.StatusCreated)
}
func (h *Handler) createACMEAccount(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
	var input ACMEAccountInput
	if !decodeRequest(w, r, &input) {
		return
	}
	item, err := h.service.CreateACMEAccount(ctx, chi.URLParam(r, "organization"), chi.URLParam(r, "project"), input, actorFrom(r))
	writeResult(w, r, item, err, http.StatusCreated)
}
func (h *Handler) listACMEAccounts(w http.ResponseWriter, r *http.Request) {
	s := sessionFrom(r)
	items, err := h.service.ListACMEAccounts(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), s.PrincipalID)
	writeResult(w, r, items, err, http.StatusOK)
}
func (h *Handler) createCloudflareDNSProvider(w http.ResponseWriter, r *http.Request) {
	var input CloudflareProviderInput
	if !decodeRequest(w, r, &input) {
		return
	}
	item, err := h.service.ConfigureCloudflareDNS(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), input, actorFrom(r))
	writeResult(w, r, item, err, http.StatusCreated)
}
func (h *Handler) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	s := sessionFrom(r)
	items, err := h.service.ListDNSProviders(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), s.PrincipalID)
	writeResult(w, r, items, err, http.StatusOK)
}
func (h *Handler) issueACME(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	var input IssueInput
	if !decodeRequest(w, r, &input) {
		return
	}
	cert, err := h.service.IssueACMECertificate(ctx, chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "account"), chi.URLParam(r, "provider"), input, actorFrom(r))
	writeResult(w, r, cert, err, http.StatusCreated)
}
func (h *Handler) renewACME(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	var input IssueInput
	if !decodeRequest(w, r, &input) {
		return
	}
	cert, err := h.service.RenewACMECertificate(ctx, chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "account"), chi.URLParam(r, "provider"), chi.URLParam(r, "certificate"), input, actorFrom(r))
	writeResult(w, r, cert, err, http.StatusCreated)
}
func (h *Handler) renew(w http.ResponseWriter, r *http.Request) {
	var input IssueInput
	if !decodeRequest(w, r, &input) {
		return
	}
	cert, err := h.service.Renew(r.Context(), chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "certificate"), input, actorFrom(r))
	writeResult(w, r, cert, err, http.StatusCreated)
}
func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
	var input struct {
		ReasonCode int `json:"reason_code"`
	}
	if !decodeRequest(w, r, &input) {
		return
	}
	err := h.service.Revoke(ctx, chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "certificate"), input.ReasonCode, actorFrom(r))
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h *Handler) publicCA(w http.ResponseWriter, r *http.Request) {
	pem, err := h.service.PublicCACertificate(r.Context(), chi.URLParam(r, "ca"))
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = io.WriteString(w, pem)
}
func (h *Handler) publicCRL(w http.ResponseWriter, r *http.Request) {
	der, err := h.service.PublicCRL(r.Context(), chi.URLParam(r, "ca"))
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(der)
}
func (h *Handler) publicOCSP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "OCSP request is invalid")
		return
	}
	der, err := h.service.PublicOCSP(r.Context(), chi.URLParam(r, "ca"), body)
	if err != nil {
		writeResult(w, r, nil, err, http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(der)
}

func decodeRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxHORUSBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body must contain one JSON value")
		return false
	}
	return true
}
func writeResult(w http.ResponseWriter, r *http.Request, value any, err error, success int) {
	if err != nil {
		status, code, message := http.StatusServiceUnavailable, "service_unavailable", "certificate operation could not be completed"
		switch {
		case errors.Is(err, ErrForbidden):
			status, code, message = http.StatusForbidden, "forbidden", "operation is not authorized"
		case errors.Is(err, ErrNotFound):
			status, code, message = http.StatusNotFound, "not_found", "certificate resource not found"
		case errors.Is(err, ErrConflict):
			status, code, message = http.StatusConflict, "conflict", "certificate resource is unavailable"
		case errors.Is(err, ErrInvalid):
			status, code, message = http.StatusBadRequest, "invalid_request", "certificate request is invalid"
		}
		httpx.WriteError(w, r, status, code, message)
		return
	}
	if success == http.StatusNoContent {
		w.WriteHeader(success)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(success)
	_ = json.NewEncoder(w).Encode(value)
}
func sessionFrom(r *http.Request) identity.Session {
	s, _ := r.Context().Value(horusSessionKey{}).(identity.Session)
	return s
}
func actorFrom(r *http.Request) Actor {
	s := sessionFrom(r)
	return Actor{PrincipalID: s.PrincipalID, IdentityType: mapIdentityType(s.IdentityType), RequestID: httpx.RequestIDFromContext(r.Context())}
}
func mapIdentityType(value string) string {
	if value == "machine" {
		return "workload"
	}
	return "human"
}
