package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Error("missing or incorrect Authorization header")
		}
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	c := New("test-secret")
	c.baseURL = s.URL + "/v1"
	return c
}

func TestCreateAndGet(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/ssl_certificates/letsencrypt":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("expected JSON request")
			}
			var req map[string]any
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			want := map[string]any{"domain_id": "d01", "private_key": "test-key", "name": req["name"]}
			if req["name"] == "wildcard" {
				want["domain_names"] = []any{"*.example.com"}
			}
			if !reflect.DeepEqual(req, want) {
				t.Errorf("unexpected create request: %v", req)
			}
			w.WriteHeader(201)
			io.WriteString(w, `{"id":"a12","type":"letsencrypt","status":"pending_validation","certificate":null}`)
		case "GET /v1/ssl_certificates/letsencrypt/a12":
			io.WriteString(w, `{"id":"a12","type":"letsencrypt","status":"ready","certificate":"PEM\nCHAIN"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
	})
	for _, req := range []CreateRequest{
		{Name: "apex", DomainID: "d01", PrivateKey: "test-key"},
		{Name: "wildcard", DomainID: "d01", PrivateKey: "test-key", DomainNames: []string{"*.example.com"}},
	} {
		cert, err := c.Create(t.Context(), req)
		if err != nil || cert.ID != "a12" || cert.Certificate != "" || cert.Status != "pending_validation" {
			t.Fatalf("create: %+v, %v", cert, err)
		}
	}
	cert, err := c.Get(t.Context(), "a12")
	if err != nil || cert.Type != "letsencrypt" || cert.Status != "ready" || cert.Certificate != "PEM\nCHAIN" {
		t.Errorf("get: %+v, %v", cert, err)
	}
}

func TestFindDomain(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || r.URL.Path != "/v1/dns/domains" || q.Get("search_pattern") != "example.com" || q.Get("per_page") != "100" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		w.Header().Set("X-Total", "2")
		switch q.Get("page") {
		case "1":
			io.WriteString(w, `[{"name":"notexample.com","id":"wrong","delegation_status":"delegated"}]`)
		case "2":
			io.WriteString(w, `[{"name":"Example.COM.","id":"right","delegation_status":"delegated"}]`)
		default:
			t.Errorf("unexpected page: %s", q.Get("page"))
		}
	})
	if id, err := c.FindDomain(t.Context(), "example.com"); err != nil || id != "right" {
		t.Fatalf("domain: %s, %v", id, err)
	}
}

func TestFindDomainRejects(t *testing.T) {
	for _, body := range []string{
		`[{"name":"example.com","id":"abc","delegation_status":"verified"}]`,
		`[{"name":"example.com","id":"abc","delegation_status":"undelegated"}]`,
		`[{"name":"example.net","id":"abc","delegation_status":"delegated"}]`,
		`[{"name":"example.com","delegation_status":"delegated"}]`,
	} {
		c := testClient(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
		if _, err := c.FindDomain(t.Context(), "example.com"); err == nil {
			t.Errorf("accepted response %s", body)
		}
	}
}

func TestEvents(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || r.URL.Path != "/v1/events" || q.Get("event_name") != "ssl_certificate.*" ||
			q.Get("direction") != "ASC" || q.Get("limit") != "100" ||
			q.Get("from") != "2026-03-15T00:00:00Z" || q.Get("to") != "2026-03-15T00:05:00Z" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		switch q.Get("cursor") {
		case "":
			w.Header().Set("X-Cursor", "opaque+/=")
			io.WriteString(w, `[{"id":"e1","event_name":"ssl_certificate.issuing_finished","payload":{"ssl_certificate":{"id":"a01"}}}]`)
		case "opaque+/=":
			io.WriteString(w, `[{"id":"e2","event_name":"ssl_certificate.renewal_finished","payload":{"ssl_certificate":{"id":"a02"}}}]`)
		default:
			t.Errorf("unexpected cursor %q", q.Get("cursor"))
		}
	})
	from := time.Date(2026, 3, 15, 2, 0, 0, 0, time.FixedZone("EET", 7200))
	events, err := c.Events(t.Context(), from, from.Add(5*time.Minute))
	want := []Event{{"e1", "ssl_certificate.issuing_finished", "a01"}, {"e2", "ssl_certificate.renewal_finished", "a02"}}
	if err != nil || !reflect.DeepEqual(events, want) {
		t.Errorf("events: %+v, %v", events, err)
	}
}

func TestNoPartialEvents(t *testing.T) {
	for _, mode := range []string{"cycle", "null", "incomplete", "failed"} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("cursor") {
				switch mode {
				case "null":
					io.WriteString(w, "null")
					return
				case "incomplete":
					io.WriteString(w, `[{"id":"e2","event_name":"ssl_certificate.renewal_finished"}]`)
					return
				case "failed":
					w.WriteHeader(500)
					return
				}
			}
			w.Header().Set("X-Cursor", "same")
			io.WriteString(w, `[{"id":"e1","event_name":"ssl_certificate.renewal_finished","payload":{"ssl_certificate":{"id":"a01"}}}]`)
		})
		if events, err := c.Events(t.Context(), time.Time{}, time.Now()); err == nil || events != nil {
			t.Errorf("%s: %+v, %v", mode, events, err)
		}
	}
}

func TestCreateFailure(t *testing.T) {
	for code, rejected := range map[int]bool{
		400: true, 401: true, 403: true, 404: true, 409: true, 422: true, 429: true,
		201: false, 307: false, 308: false, 500: false, 504: false,
	} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/ssl_certificates/letsencrypt" {
					t.Error("redirect followed")
				}
				w.Header().Set("Location", "/leak")
				w.WriteHeader(code)
				io.WriteString(w, `{"error":"test-secret test-key"}`)
			})
			_, err := c.Create(t.Context(), CreateRequest{PrivateKey: "test-key"})
			if err == nil || strings.Contains(err.Error(), "test-") || IsRejected(fmt.Errorf("wrapped: %w", err)) != rejected {
				t.Errorf("HTTP %d: unexpected error: %v", code, err)
			}
		})
	}
}

func TestInvalidResponsesAndContext(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/ssl_certificates/letsencrypt/abc":
			io.WriteString(w, `{"id":"other"}`)
		case "/v1/ssl_certificates/letsencrypt/big":
			io.WriteString(w, `{"id":"big"}`+strings.Repeat(" ", maxResponse))
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	})
	for _, id := range []string{"", "../events", "id?a=b", "abc", "big"} {
		if _, err := c.Get(t.Context(), id); err == nil {
			t.Errorf("invalid ID or response for %q accepted", id)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Create(ctx, CreateRequest{}); !errors.Is(err, context.Canceled) || IsRejected(err) {
		t.Errorf("cancelled create: %v", err)
	}
}
