// Package api implements the subset of Servers.com Public API v1 used by the client.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	certPath    = "/ssl_certificates/letsencrypt"
	maxResponse = 4 << 20
	maxPages    = 1000
)

var validID = regexp.MustCompile(`^[a-zA-Z0-9]+$`)

type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

func New(token string) *Client {
	return &Client{
		baseURL: "https://api.servers.com/v1",
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: 30 * time.Second,
			// A 307/308 could forward a private key even if Authorization were stripped.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type CreateRequest struct {
	Name        string   `json:"name"`
	DomainID    string   `json:"domain_id"`
	PrivateKey  string   `json:"private_key"`
	DomainNames []string `json:"domain_names,omitempty"`
}

type Certificate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Status      string `json:"status"`
	Certificate string `json:"certificate"`
}

func (c *Client) Create(ctx context.Context, req CreateRequest) (Certificate, error) {
	var cert Certificate
	body, err := json.Marshal(req)
	if err != nil {
		return cert, err
	}
	if _, err := c.request(ctx, http.MethodPost, certPath, nil, bytes.NewReader(body), &cert); err != nil {
		return Certificate{}, err
	}
	if !validID.MatchString(cert.ID) {
		return Certificate{}, errors.New("invalid or missing certificate ID in create response")
	}
	return cert, nil
}

func (c *Client) Get(ctx context.Context, id string) (Certificate, error) {
	var cert Certificate
	if !validID.MatchString(id) {
		return cert, errors.New("invalid certificate ID")
	}
	if _, err := c.request(ctx, http.MethodGet, certPath+"/"+id, nil, nil, &cert); err != nil {
		return Certificate{}, err
	}
	if cert.ID != id {
		return Certificate{}, errors.New("unexpected certificate ID in response")
	}
	return cert, nil
}

// FindDomain resolves an exact, delegated zone. search_pattern can return
// partial matches, so do not simply use the first result.
func (c *Client) FindDomain(ctx context.Context, name string) (string, error) {
	const pageSize = 100
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	query := url.Values{"search_pattern": {name}, "per_page": {strconv.Itoa(pageSize)}}
	fetched := 0
	for n := 1; n <= maxPages; n++ {
		query.Set("page", strconv.Itoa(n))
		var domains []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Delegation string `json:"delegation_status"`
		}
		headers, err := c.request(ctx, http.MethodGet, "/dns/domains", query, nil, &domains)
		if err != nil {
			return "", err
		}
		for _, d := range domains {
			if !strings.EqualFold(name, strings.TrimSuffix(d.Name, ".")) {
				continue
			}
			if d.Delegation != "delegated" {
				return "", fmt.Errorf("DNS domain %s is not delegated to Servers.com", name)
			}
			if !validID.MatchString(d.ID) {
				return "", errors.New("invalid or missing DNS domain ID")
			}
			return d.ID, nil
		}
		fetched += len(domains)
		more := len(domains) == pageSize
		if total, err := strconv.Atoi(headers.Get("X-Total")); err == nil {
			more = fetched < total
		}
		if len(domains) == 0 || !more {
			return "", fmt.Errorf("DNS domain %s not found in Servers.com account", name)
		}
	}
	return "", errors.New("too many DNS domain pages")
}

type Event struct {
	ID            string
	Name          string
	CertificateID string
}

// Events reads the entire inclusive time window. Never return a partial page
// set: the caller must be able to retry the same window on any error.
func (c *Client) Events(ctx context.Context, from, to time.Time) ([]Event, error) {
	query := url.Values{
		"event_name": {"ssl_certificate.*"},
		"from":       {from.UTC().Format(time.RFC3339Nano)},
		"to":         {to.UTC().Format(time.RFC3339Nano)},
		"direction":  {"ASC"},
		"limit":      {"100"},
	}
	seen := make(map[string]bool)
	var events []Event
	for range maxPages {
		var page []struct {
			ID      string `json:"id"`
			Name    string `json:"event_name"`
			Payload struct {
				Cert struct {
					ID string `json:"id"`
				} `json:"ssl_certificate"`
			} `json:"payload"`
		}
		headers, err := c.request(ctx, http.MethodGet, "/events", query, nil, &page)
		if err != nil {
			return nil, err
		}
		for _, item := range page {
			if item.ID == "" || item.Name == "" || item.Payload.Cert.ID == "" {
				return nil, errors.New("incomplete SSL certificate event")
			}
			events = append(events, Event{ID: item.ID, Name: item.Name, CertificateID: item.Payload.Cert.ID})
		}
		cursor := headers.Get("X-Cursor")
		if cursor == "" || len(page) == 0 {
			return events, nil
		}
		if seen[cursor] {
			return nil, errors.New("repeated event cursor")
		}
		seen[cursor] = true
		query.Set("cursor", cursor)
	}
	return nil, errors.New("too many event pages")
}

type statusError int

func (s statusError) Error() string {
	return fmt.Sprintf("HTTP %d %s", int(s), http.StatusText(int(s)))
}

var rejected = errors.New("create request rejected")

// IsRejected reports a definitive rejection. A timeout, server error or
// malformed success response could still mean that the certificate was created.
func IsRejected(err error) bool {
	return errors.Is(err, rejected)
}

func (c *Client) request(ctx context.Context, method, path string, query url.Values, body io.Reader, dst any) (http.Header, error) {
	if c.token == "" {
		return nil, errors.New("missing Servers.com API token")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.URL.RawQuery = query.Encode()
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s %s: %w", method, path, context.DeadlineExceeded)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%s %s: network request failed", method, path)
	}
	defer resp.Body.Close()
	// Avoid printing server-supplied error messages, which can echo request data.
	if code := resp.StatusCode; code < 200 || code >= 300 {
		if method == http.MethodPost {
			switch code {
			case 400, 401, 403, 404, 409, 422, 429:
				return nil, fmt.Errorf("%w: %w", rejected, statusError(code))
			}
		}
		return nil, fmt.Errorf("%s %s: %w", method, path, statusError(code))
	}
	if dst == nil {
		if resp.StatusCode != http.StatusNoContent {
			return nil, fmt.Errorf("%s %s: expected HTTP 204, got %d", method, path, resp.StatusCode)
		}
		return resp.Header, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, fmt.Errorf("%s %s: incomplete or oversized response", method, path)
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) || json.Unmarshal(data, dst) != nil {
		return nil, fmt.Errorf("%s %s: invalid JSON response", method, path)
	}
	return resp.Header, nil
}
