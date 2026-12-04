// Package rivergate is the supported Go client for the Rivergate REST API.
package rivergate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxResponseBytes = 4 << 20

type Client struct {
	baseURL *url.URL
	token   string
	http    *http.Client
}

type Option func(*Client)

type WorkloadToken struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
	ExpiresIn   int       `json:"expires_in"`
}

// ExchangeWorkloadToken exchanges a projected Kubernetes ServiceAccount JWT
// with an explicitly trusted Rivergate cluster. The returned opaque token is
// valid for five minutes and must be kept in memory only.
func ExchangeWorkloadToken(ctx context.Context, baseURL, clusterID, projectedJWT string, client *http.Client) (WorkloadToken, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") || (parsed.Path != "" && parsed.Path != "/") {
		return WorkloadToken{}, errors.New("Rivergate base URL must be an HTTP(S) origin without credentials or a path")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return WorkloadToken{}, errors.New("workload JWTs may only be sent over HTTPS outside localhost")
	}
	if clusterID == "" || len(clusterID) > 128 || projectedJWT == "" || len(projectedJWT) > 16*1024 {
		return WorkloadToken{}, errors.New("workload token exchange request is invalid")
	}
	body, err := json.Marshal(map[string]string{"cluster_id": clusterID, "service_account_token": projectedJWT})
	if err != nil {
		return WorkloadToken{}, errors.New("encode workload token exchange request")
	}
	defer clear(body)
	target := parsed.ResolveReference(&url.URL{Path: "/auth/workload/token-exchange"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return WorkloadToken{}, errors.New("create workload token exchange request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	clientWithoutRedirects := *client
	clientWithoutRedirects.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	response, err := clientWithoutRedirects.Do(request)
	if err != nil {
		return WorkloadToken{}, errors.New("Rivergate workload token exchange is unavailable")
	}
	defer response.Body.Close()
	responseBytes, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
	if err != nil || len(responseBytes) > 64*1024 {
		clear(responseBytes)
		return WorkloadToken{}, errors.New("Rivergate workload token exchange response is invalid")
	}
	defer clear(responseBytes)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var envelope apiErrorEnvelope
		if json.Unmarshal(responseBytes, &envelope) == nil && envelope.Error.Code != "" {
			envelope.Error.StatusCode = response.StatusCode
			envelope.Error.RetryAfter = parseRetryAfter(response.Header.Get("Retry-After"), time.Now())
			return WorkloadToken{}, &envelope.Error
		}
		return WorkloadToken{}, &APIError{StatusCode: response.StatusCode,
			RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now())}
	}
	var token WorkloadToken
	if json.Unmarshal(responseBytes, &token) != nil || token.AccessToken == "" || token.TokenType != "Bearer" ||
		token.ExpiresIn < 1 || token.ExpiresIn > 300 || token.ExpiresAt.IsZero() {
		return WorkloadToken{}, errors.New("Rivergate workload token exchange response is invalid")
	}
	return token, nil
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && seconds > 0 {
		if seconds > int64((24*time.Hour)/time.Second) {
			return 24 * time.Hour
		}
		return time.Duration(seconds) * time.Second
	}
	if deadline, err := http.ParseTime(value); err == nil && deadline.After(now) {
		delay := deadline.Sub(now)
		if delay > 24*time.Hour {
			return 24 * time.Hour
		}
		return delay
	}
	return 0
}

func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) {
		if client != nil {
			c.http = client
		}
	}
}

// NewClient accepts an API origin such as https://rivergate.example.com and
// an API token. It never persists credentials; credential storage belongs to
// the calling application.
func NewClient(baseURL, token string, options ...Option) (*Client, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") || (parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("Rivergate base URL must be an HTTP(S) origin without credentials or a path")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, errors.New("Rivergate API tokens may only be sent over HTTPS outside localhost")
	}
	if token == "" {
		return nil, errors.New("Rivergate API token is required")
	}
	client := &Client{baseURL: parsed, token: token, http: &http.Client{Timeout: 30 * time.Second}}
	for _, option := range options {
		if option != nil {
			option(client)
		}
	}
	return client, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type APIError struct {
	StatusCode int
	RetryAfter time.Duration `json:"-"`
	Code       string        `json:"code"`
	Message    string        `json:"message"`
	RequestID  string        `json:"request_id"`
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("Rivergate API returned HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("Rivergate API %s (HTTP %d, request %s): %s", e.Code, e.StatusCode, e.RequestID, e.Message)
}

type apiErrorEnvelope struct {
	Error APIError `json:"error"`
}

// Do sends a JSON request to an absolute API path such as
// /api/v1/organizations. Pass nil for bodies and outputs that are absent.
func (c *Client) Do(ctx context.Context, method, path string, body, output any) error {
	if c == nil || c.baseURL == nil || c.http == nil {
		return errors.New("Rivergate client is not configured")
	}
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return errors.New("Rivergate API path must be an absolute path on the configured origin")
	}
	relative, err := url.Parse(path)
	if err != nil || relative.IsAbs() || relative.Host != "" || relative.Fragment != "" {
		return errors.New("Rivergate API path is invalid")
	}
	target := c.baseURL.ResolveReference(relative)
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode Rivergate request: %w", err)
		}
		requestBody = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), requestBody)
	if err != nil {
		return fmt.Errorf("create Rivergate request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("User-Agent", "rivergate-go-sdk/1")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("send Rivergate request: %w", err)
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, maxResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read Rivergate response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return errors.New("Rivergate API response exceeds the 4 MiB SDK limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var envelope apiErrorEnvelope
		if json.Unmarshal(data, &envelope) == nil {
			envelope.Error.StatusCode = response.StatusCode
			envelope.Error.RetryAfter = parseRetryAfter(response.Header.Get("Retry-After"), time.Now())
			return &envelope.Error
		}
		return &APIError{StatusCode: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now())}
	}
	if output == nil || response.StatusCode == http.StatusNoContent || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("decode Rivergate response: %w", err)
	}
	return nil
}

type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type Organization struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
}

type Project struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
}

type Environment struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ProjectID      string    `json:"project_id"`
	Slug           string    `json:"slug"`
	DisplayName    string    `json:"display_name"`
	CreatedAt      time.Time `json:"created_at"`
}

type Secret struct {
	ID             string     `json:"id"`
	OrganizationID string     `json:"organization_id"`
	ProjectID      string     `json:"project_id"`
	EnvironmentID  string     `json:"environment_id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Type           string     `json:"type"`
	Tags           []string   `json:"tags"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Version        int        `json:"version"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type SecretInput struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Type        string     `json:"type"`
	Tags        []string   `json:"tags"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Value       string     `json:"value"`
}

type SecretVersion struct {
	ID        string    `json:"id"`
	Number    int       `json:"number"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

func (c *Client) ListOrganizations(ctx context.Context) ([]Organization, error) {
	var result Page[Organization]
	err := c.Do(ctx, http.MethodGet, "/api/v1/organizations", nil, &result)
	return result.Items, err
}

func (c *Client) ListProjects(ctx context.Context, organization string) ([]Project, error) {
	var result Page[Project]
	err := c.Do(ctx, http.MethodGet, "/api/v1/organizations/"+url.PathEscape(organization)+"/projects", nil, &result)
	return result.Items, err
}

func (c *Client) ListEnvironments(ctx context.Context, organization, project string) ([]Environment, error) {
	path := "/api/v1/organizations/" + url.PathEscape(organization) + "/projects/" + url.PathEscape(project) + "/environments"
	var result Page[Environment]
	err := c.Do(ctx, http.MethodGet, path, nil, &result)
	return result.Items, err
}

func (c *Client) ListSecrets(ctx context.Context, organization, project, environment, cursor string, limit int) (Page[Secret], error) {
	path := "/api/v1/organizations/" + url.PathEscape(organization) + "/projects/" + url.PathEscape(project) +
		"/environments/" + url.PathEscape(environment) + "/secrets"
	query := url.Values{}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	if limit > 0 {
		query.Set("limit", fmt.Sprint(limit))
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var result Page[Secret]
	err := c.Do(ctx, http.MethodGet, path, nil, &result)
	return result, err
}

func (c *Client) GetSecretValue(ctx context.Context, organization, project, environment, secret string, version int) (string, error) {
	path := secretBasePath(organization, project, environment, secret)
	if version > 0 {
		path += "/versions/" + fmt.Sprint(version)
	} else {
		path += "/value"
	}
	var result struct {
		Value string `json:"value"`
	}
	err := c.Do(ctx, http.MethodGet, path, nil, &result)
	return result.Value, err
}

func (c *Client) GetSecret(ctx context.Context, organization, project, environment, secret string) (Secret, error) {
	var result Secret
	err := c.Do(ctx, http.MethodGet, secretBasePath(organization, project, environment, secret), nil, &result)
	return result, err
}

func (c *Client) CreateSecret(ctx context.Context, organization, project, environment string, input SecretInput) (Secret, error) {
	var result Secret
	err := c.Do(ctx, http.MethodPost, "/api/v1/organizations/"+url.PathEscape(organization)+"/projects/"+
		url.PathEscape(project)+"/environments/"+url.PathEscape(environment)+"/secrets", input, &result)
	return result, err
}

func (c *Client) UpdateSecret(ctx context.Context, organization, project, environment, secret string, input SecretInput) (Secret, error) {
	var result Secret
	err := c.Do(ctx, http.MethodPut, secretBasePath(organization, project, environment, secret), input, &result)
	return result, err
}

func (c *Client) RollbackSecret(ctx context.Context, organization, project, environment, secret string, version int) (Secret, error) {
	var result Secret
	err := c.Do(ctx, http.MethodPost, secretBasePath(organization, project, environment, secret)+"/rollback",
		struct {
			Version int `json:"version"`
		}{Version: version}, &result)
	return result, err
}

func (c *Client) ListSecretVersions(ctx context.Context, organization, project, environment, secret string, before, limit int) (Page[SecretVersion], error) {
	query := url.Values{}
	if before > 0 {
		query.Set("before", fmt.Sprint(before))
	}
	if limit > 0 {
		query.Set("limit", fmt.Sprint(limit))
	}
	path := secretBasePath(organization, project, environment, secret) + "/versions"
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var result Page[SecretVersion]
	err := c.Do(ctx, http.MethodGet, path, nil, &result)
	return result, err
}

func secretBasePath(organization, project, environment, secret string) string {
	return "/api/v1/organizations/" + url.PathEscape(organization) + "/projects/" + url.PathEscape(project) +
		"/environments/" + url.PathEscape(environment) + "/secrets/" + url.PathEscape(secret)
}
