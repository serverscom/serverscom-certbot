package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

type flowAPI struct {
	request     api.CreateRequest
	cert        api.Certificate
	events      []api.Event
	gets, polls int
	eventErr    error
}

func (s *flowAPI) FindDomain(_ context.Context, name string) (string, error) {
	if name != "example.com" {
		return "", fmt.Errorf("unknown zone %q", name)
	}
	return "Zone1", nil
}

func (s *flowAPI) Create(_ context.Context, req api.CreateRequest) (api.Certificate, error) {
	if s.cert.ID != "" {
		return api.Certificate{}, fmt.Errorf("unexpected second issuance")
	}
	s.request = req
	s.cert = api.Certificate{ID: "Cert1", Name: req.Name, Type: "letsencrypt", Status: "pending_validation"}
	return s.cert, nil
}

func (s *flowAPI) Get(_ context.Context, id string) (api.Certificate, error) {
	s.gets++
	if id != s.cert.ID {
		return api.Certificate{}, fmt.Errorf("unknown certificate %q", id)
	}
	return s.cert, nil
}

func (s *flowAPI) Events(context.Context, time.Time, time.Time) ([]api.Event, error) {
	s.polls++
	return s.events, s.eventErr
}

func TestCertificateFlow(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SERVERS_API_TOKEN", "test-token")
	live := filepath.Join(dir, "live", "example.com")
	logFile := filepath.Join(dir, "hook.log")
	hook := `test -z "${SERVERS_API_TOKEN+x}" && printf '%s|%s\n' "$RENEWED_LINEAGE" "$RENEWED_DOMAINS" >> '` +
		strings.ReplaceAll(logFile, "'", `'\''`) + "'"

	// Issue real test certificates for the exact key sent by certonly.
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, intermediateKey := newKey(), newKey()
	root := flowCert(t, 1, &rootKey.PublicKey, nil, rootKey, true)
	intermediate := flowCert(t, 2, &intermediateKey.PublicKey, root, rootKey, true)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	asPEM := func(cert *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	chain := asPEM(intermediate)
	s := &flowAPI{}
	command := func(args ...string) error {
		return run(t.Context(), append(args, "--config-dir", dir), io.Discard, s, roots)
	}
	mustRun := func(args ...string) {
		t.Helper()
		if err := command(args...); err != nil {
			t.Fatalf("%s failed: %v", args[0], err)
		}
	}
	mustRun("certonly", "-d", "example.com", "-d", "*.example.com", "--wait=0", "--deploy-hook", hook)
	if s.gets != 0 || s.request.DomainID != "Zone1" || !slices.Equal(s.request.DomainNames, []string{"*.example.com"}) {
		t.Fatal("expected a single asynchronous request with the wildcard as additional SAN")
	}
	if _, err := os.Stat(filepath.Join(live, "fullchain.pem")); !os.IsNotExist(err) {
		t.Fatal("published certificate before ready")
	}
	block, _ := pem.Decode([]byte(s.request.PrivateKey))
	if block == nil {
		t.Fatal("missing PEM key in request")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(serial int64, k *ecdsa.PrivateKey) string {
		leaf := asPEM(flowCert(t, serial, &k.PublicKey, intermediate, intermediateKey, false))
		s.cert.Status, s.cert.Certificate = "ready", leaf+chain
		return leaf
	}
	check := func(leaf string, deployments int) {
		t.Helper()
		for name, want := range map[string]string{
			"cert.pem": leaf, "chain.pem": chain, "fullchain.pem": leaf + chain, "privkey.pem": s.request.PrivateKey,
		} {
			got, err := os.ReadFile(filepath.Join(live, name))
			if err != nil || string(got) != want {
				t.Fatalf("incorrect %s after deployment %d (read error %v)", name, deployments, err)
			}
		}
		if fi, err := os.Stat(filepath.Join(live, "privkey.pem")); err != nil || fi.Mode().Perm()&0077 != 0 {
			t.Fatal("private key missing or accessible to other users")
		}
		data, err := os.ReadFile(logFile)
		if err != nil || string(data) != strings.Repeat(live+"|example.com *.example.com\n", deployments) {
			t.Fatalf("expected %d successful hooks with the right environment, got %q (%v)", deployments, data, err)
		}
	}

	first := publish(3, key)
	s.events = []api.Event{{ID: "e1", Name: "ssl_certificate.issuing_finished", CertificateID: s.cert.ID}}
	mustRun("sync")
	check(first, 1)
	mustRun("sync") // Replaying the same event must not reload the service.
	check(first, 1)

	second := publish(4, key)
	s.events = []api.Event{{ID: "e2", Name: "ssl_certificate.renewal_finished", CertificateID: s.cert.ID}}
	polls := s.polls
	mustRun("sync")
	if s.polls <= polls {
		t.Fatal("sync did not consult the event feed")
	}
	check(second, 2)

	s.events = nil // Recover a missed renewal without any events.
	third := publish(5, key)
	polls = s.polls
	mustRun("sync", "--full")
	if s.polls != polls {
		t.Fatal("sync --full should bypass the event feed")
	}
	check(third, 3)

	// No event on the retry. A failed hook must roll back, and the next
	// sync must remember the failed deployment even after saving its cursor.
	blocker := filepath.Join(dir, "block")
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	mustRun("certonly", "-d", "example.com", "-d", "*.example.com",
		"--deploy-hook", `test ! -e "${RENEWED_LINEAGE%/live/*}/block" && `+hook)
	check(third, 3)
	fourth := publish(7, key)
	s.events = []api.Event{{ID: "e4", Name: "ssl_certificate.renewal_finished", CertificateID: s.cert.ID}}
	if err := command("sync"); err == nil || !strings.Contains(err.Error(), "deploy hook failed") {
		t.Fatalf("expected a failed hook, got %v", err)
	}
	check(third, 3)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	s.events = nil
	mustRun("sync")
	check(fourth, 4)

	gets := s.gets
	s.events = []api.Event{{ID: "unmanaged", Name: "ssl_certificate.renewal_finished", CertificateID: "other"}}
	mustRun("sync")
	if s.gets != gets {
		t.Fatal("event for an unrelated ID triggered a download")
	}
	fifth := publish(8, key)
	s.eventErr = fmt.Errorf("events offline")
	if err := command("sync"); err == nil || !strings.Contains(err.Error(), "events offline") {
		t.Fatalf("expected an event feed warning, got %v", err)
	}
	check(fifth, 5)
	s.eventErr = nil

	// A second machine can attach via a local key and a read-only token.
	other := t.TempDir()
	importCert := func(keyPath string) error {
		return run(t.Context(), []string{"certonly", "--config-dir", other, "-d", "example.com",
			"-d", "*.example.com", "--certificate-id", s.cert.ID, "--key-path", keyPath}, io.Discard, s, roots)
	}
	if err := importCert(filepath.Join(live, "fullchain.pem")); err == nil {
		t.Fatal("registered a certificate with an invalid key")
	}
	if err := importCert(filepath.Join(live, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	imported, err := os.ReadFile(filepath.Join(other, "live", "example.com", "fullchain.pem"))
	if err != nil || string(imported) != fifth+chain {
		t.Fatalf("invalid imported certificate, read error %v", err)
	}

	publish(6, newKey())
	s.events = []api.Event{{ID: "e3", Name: "ssl_certificate.renewal_finished", CertificateID: s.cert.ID}}
	if err := command("sync"); err == nil {
		t.Fatal("sync accepted a certificate issued for another key")
	}
	check(fifth, 5)
}

func flowCert(t *testing.T, serial int64, pub *ecdsa.PublicKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, ca bool) *x509.Certificate {
	t.Helper()
	start := time.Now().Add(-time.Hour + time.Duration(serial)*time.Minute)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("test-%d", serial)},
		NotBefore:    start, NotAfter: start.Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.DNSNames = []string{"example.com", "*.example.com"}
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
