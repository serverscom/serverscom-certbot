// The cert-manager DNS-01 webhook is a separate binary from the host client.
// Only DNS validation data crosses the boundary to Servers.com.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"

	"github.com/serverscom/serverscom-certbot/internal/api"
	"github.com/serverscom/serverscom-certbot/webhook/issuer"
)

var _ webhook.Solver = (*solver)(nil)

type dnsClient interface {
	PresentTXT(ctx context.Context, zone, fqdn, value string) error
	CleanUpTXT(ctx context.Context, zone, fqdn, value string) error
}

type solver struct {
	namespace, secretName string
	zones                 map[string]bool
	secrets               core.SecretInterface
	client                func(string) dnsClient
	// Serialize read-before-write operations for repeated challenges. Each
	// caller's context bounds both the wait and its work with the DNS API.
	busy chan struct{}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "issuer" {
		if err := issuer.Run(); err != nil {
			log.Fatal(err)
		}
		return
	}
	s, err := newSolver(os.Getenv("POD_NAMESPACE"), os.Getenv("TOKEN_SECRET_NAME"), os.Getenv("ALLOWED_ZONES"))
	if err != nil {
		log.Fatal(err)
	}
	group := os.Getenv("GROUP_NAME")
	if group != "acme.servers.com" {
		log.Fatal("GROUP_NAME must be acme.servers.com")
	}
	cmd.RunWebhookServer(group, s)
}

func newSolver(namespace, secret, allowed string) (*solver, error) {
	if len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Subdomain(secret)) != 0 {
		return nil, errors.New("set POD_NAMESPACE and TOKEN_SECRET_NAME to valid Kubernetes names")
	}
	s := &solver{
		namespace: namespace, secretName: secret, zones: map[string]bool{},
		busy:   make(chan struct{}, 1),
		client: func(token string) dnsClient { return api.New(token) },
	}
	if allowed == "" {
		return s, nil // Deny all zones until explicitly enabled.
	}
	for _, raw := range strings.Split(allowed, ",") {
		name := normalize(strings.TrimSpace(raw))
		if !validDNSName(name) {
			return nil, fmt.Errorf("invalid zone in ALLOWED_ZONES: %q", raw)
		}
		s.zones[name] = true
	}
	return s, nil
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validDNSName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(validation.IsDNS1123Label(label)) > 0 {
			return false
		}
	}
	return true
}

func (*solver) Name() string { return "serverscom" }

func (s *solver) Initialize(cfg *rest.Config, _ <-chan struct{}) error {
	c, err := core.NewForConfig(cfg)
	if err != nil {
		return err
	}
	s.busy <- struct{}{}
	s.secrets = c.Secrets(s.namespace)
	<-s.busy
	return nil
}

func (s *solver) Present(ch *v1alpha1.ChallengeRequest) error {
	return s.solve(ch, false)
}

func (s *solver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	return s.solve(ch, true)
}

// DNS-01 values are unpadded base64url SHA-256 digests.
var challengeKey = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)

func (s *solver) solve(ch *v1alpha1.ChallengeRequest, cleanup bool) error {
	if ch == nil || ch.Type != "dns-01" || !ch.AllowAmbientCredentials || ch.ResourceNamespace != s.namespace {
		return errors.New("expected a DNS-01 challenge from an authorized ClusterIssuer")
	}
	zone, fqdn := normalize(ch.ResolvedZone), normalize(ch.ResolvedFQDN)
	if !s.zones[zone] {
		return errors.New("DNS zone is not allowed")
	}
	domain := strings.TrimPrefix(normalize(ch.DNSName), "*.")
	if !validDNSName(domain) || (domain != zone && !strings.HasSuffix(domain, "."+zone)) ||
		fqdn != "_acme-challenge."+domain || len(fqdn) > 253 || !challengeKey.MatchString(ch.Key) {
		return errors.New("invalid or delegated DNS-01 challenge")
	}

	ctx, cancel := context.WithTimeout(ch.Context(), 45*time.Second)
	defer cancel()
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.secrets == nil {
		return errors.New("Kubernetes client not initialized")
	}
	// The issuer cannot override the Secret, namespace, API URL or record
	// owner. Read the token afresh so that rotations need no rollout.
	secret, err := s.secrets.Get(ctx, s.secretName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read token Secret %s/%s: %w", s.namespace, s.secretName, err)
	}
	token := strings.TrimSpace(string(secret.Data["token"]))
	if token == "" || strings.ContainsAny(token, " \n\t\r") {
		return errors.New("expected a single API token under the Secret key 'token'")
	}
	dns := s.client(token)
	if cleanup {
		return dns.CleanUpTXT(ctx, zone, fqdn, ch.Key)
	}
	return dns.PresentTXT(ctx, zone, fqdn, ch.Key)
}
