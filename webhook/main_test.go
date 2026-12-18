package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"k8s.io/client-go/rest"
)

func challenge() *v1alpha1.ChallengeRequest {
	return &v1alpha1.ChallengeRequest{
		Type: "dns-01", ResourceNamespace: "cert-manager", AllowAmbientCredentials: true,
		DNSName: "*.Example.com", ResolvedZone: "Example.com.",
		ResolvedFQDN: "_acme-challenge.example.com.", Key: strings.Repeat("a", 43),
	}
}

type testDNS struct {
	calls []string
	err   error
}

func (d *testDNS) PresentTXT(ctx context.Context, zone, fqdn, value string) error {
	d.calls = append(d.calls, "present "+zone+" "+fqdn+" "+value)
	return d.err
}

func (d *testDNS) CleanUpTXT(ctx context.Context, zone, fqdn, value string) error {
	d.calls = append(d.calls, "cleanup "+zone+" "+fqdn+" "+value)
	return d.err
}

func TestSolver(t *testing.T) {
	s, err := newSolver("cert-manager", "api-token", "EXAMPLE.com.,other.example")
	if err != nil || s.Name() != "serverscom" {
		t.Fatalf("solver init failed: %v", err)
	}
	var calls atomic.Int32
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/cert-manager/secrets/api-token" {
			t.Errorf("unexpected Kubernetes request %s %s", r.Method, r.URL)
		}
		token := []byte(fmt.Sprintf("test-%d\n", calls.Add(1)))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"kind": "Secret", "apiVersion": "v1", "data": map[string][]byte{"token": token}})
	}))
	defer kube.Close()
	if err := s.Initialize(&rest.Config{Host: kube.URL}, nil); err != nil {
		t.Fatal(err)
	}
	dns := &testDNS{}
	var tokens []string
	s.client = func(token string) dnsClient {
		tokens = append(tokens, token)
		return dns
	}
	ch := challenge()
	if err := s.Present(ch); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(ch); err != nil {
		t.Fatal(err)
	}
	if strings.Join(tokens, " ") != "test-1 test-2" {
		t.Fatal("Secret was not reread or correctly trimmed")
	}
	want := "example.com _acme-challenge.example.com " + ch.Key
	if len(dns.calls) != 2 || dns.calls[0] != "present "+want || dns.calls[1] != "cleanup "+want {
		t.Fatalf("wrong DNS calls: %v", dns.calls)
	}
	dns.err = errors.New("DNS unavailable")
	ch.DNSName, ch.ResolvedFQDN = "www.example.com", "_acme-challenge.www.example.com."
	if err := s.Present(ch); !errors.Is(err, dns.err) {
		t.Fatalf("lost provider error: %v", err)
	}
	if got := dns.calls[2]; got != "present example.com _acme-challenge.www.example.com "+ch.Key {
		t.Fatalf("unexpected subdomain record: %s", got)
	}
}

func TestRejectBeforeSecretLookup(t *testing.T) {
	s, err := newSolver("cert-manager", "api-token", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*v1alpha1.ChallengeRequest){
		"wrong namespace":            func(c *v1alpha1.ChallengeRequest) { c.ResourceNamespace = "tenant" },
		"issuer without credentials": func(c *v1alpha1.ChallengeRequest) { c.AllowAmbientCredentials = false },
		"not DNS":                    func(c *v1alpha1.ChallengeRequest) { c.Type = "http-01" },
		"arbitrary TXT":              func(c *v1alpha1.ChallengeRequest) { c.ResolvedFQDN = "example.com." },
		"unlisted zone":              func(c *v1alpha1.ChallengeRequest) { c.ResolvedZone = "attacker.test." },
		"delegation":                 func(c *v1alpha1.ChallengeRequest) { c.ResolvedFQDN = "_acme-challenge.unrelated.example.com." },
		"suffix collision": func(c *v1alpha1.ChallengeRequest) {
			c.DNSName = "notexample.com"
			c.ResolvedFQDN = "_acme-challenge.notexample.com."
		},
		"bad key": func(c *v1alpha1.ChallengeRequest) { c.Key = "not a challenge" },
		"malformed name": func(c *v1alpha1.ChallengeRequest) {
			c.DNSName = "x..example.com"
			c.ResolvedFQDN = "_acme-challenge.x..example.com."
		},
	} {
		t.Run(name, func(t *testing.T) {
			ch := challenge()
			modify(ch)
			for _, solve := range []func(*v1alpha1.ChallengeRequest) error{s.Present, s.CleanUp} {
				if err := solve(ch); err == nil || strings.Contains(err.Error(), "not initialized") {
					t.Fatalf("unsafe request reached secret lookup: %v", err)
				}
			}
		})
	}
	empty, err := newSolver("cert-manager", "api-token", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.Present(challenge()); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatal("empty list granted access")
	}
	for _, bad := range []string{"*.example.com", ",example.com", "com", "a..com"} {
		if _, err := newSolver("cert-manager", "token", bad); err == nil {
			t.Errorf("accepted zone %q", bad)
		}
	}
}
