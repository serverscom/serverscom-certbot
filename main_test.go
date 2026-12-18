package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

func TestOptions(t *testing.T) {
	o := options{domains: []string{"Example.COM.", "*.example.com", "example.com", "www.Example.com", "*.example.com"}}
	if err := o.validate(); err != nil || o.name != "example.com" || !slices.Equal(o.domains, []string{"example.com", "*.example.com", "www.example.com"}) {
		t.Fatalf("domain normalization failed: %+v, %v", o, err)
	}
	for _, in := range [][]string{
		{}, {"*.example.com"}, {"127.0.0.1"}, {"example.com", "otherexample.com"}, {"example.com", "*.*.example.com"},
		{"example.com", "-bad.example.com"}, {"example.com", "../example.com"}, {"example.com", "bad..example.com"},
	} {
		opts := options{domains: in}
		if err := opts.validate(); err == nil {
			t.Errorf("accepted invalid names %v", in)
		}
	}
	for _, flags := range [][]string{
		{"--cert-name", "../other"}, {"--key-type", "dsa"}, {"--wait=-1s"}, {"--key-path", "/tmp/key"},
		{"--certificate-id", "../id"}, {"--certificate-id", "id", "--retry-create"}, {"--unknown"},
	} {
		args := append([]string{"certonly", "-d", "example.com", "--config-dir", t.TempDir()}, flags...)
		if err := run(t.Context(), args, io.Discard, &flowAPI{}, nil); err == nil {
			t.Errorf("accepted flags %v", flags)
		}
	}
}

func TestOfflineCommands(t *testing.T) {
	t.Setenv("SERVERS_API_TOKEN", "")
	dir := t.TempDir()
	var log bytes.Buffer
	s := &flowAPI{}
	command := func(client service, args ...string) error {
		log.Reset()
		return run(t.Context(), append(args, "--config-dir", dir), &log, client, nil)
	}
	if err := command(nil, "certificates"); err != nil || !strings.Contains(log.String(), "No managed") {
		t.Fatalf("empty list: %v, %s", err, &log)
	}
	if err := command(nil, "sync"); err == nil {
		t.Fatal("missing token accepted")
	}
	if err := command(s, "certonly", "-d", "example.com", "--wait=0", "--deploy-hook", "false"); err != nil {
		t.Fatal(err)
	}
	if err := command(nil, "disable", "--cert-name", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := command(nil, "certificates"); err != nil || !strings.Contains(log.String(), "sync disabled") || !strings.Contains(log.String(), "Cert1") {
		t.Fatalf("unexpected list: %v, %s", err, &log)
	}
	if err := command(s, "renew"); err != nil || s.gets != 0 || s.polls != 0 {
		t.Fatalf("disabled certificate triggered API activity: %v", err)
	}
	if err := command(nil, "enable", "--cert-name", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := command(s, "certonly", "-d", "example.com", "--wait=0", "--deploy-hook="); err != nil {
		t.Fatal(err)
	}
	r, err := (manager{root: dir}).load("example.com")
	if err != nil || r.Disabled || r.Hook != "" {
		t.Fatalf("did not enable and clear hook: %+v, %v", r, err)
	}
	if err := command(s, "certonly", "-d", "example.com", "-d", "www.example.com"); err == nil {
		t.Fatal("silently changed an existing order")
	}
	if err := command(s, "sync", "--full"); err != nil || s.gets != 2 || s.polls != 0 {
		t.Fatalf("expected direct GET on enabled certificate: %v", err)
	}
}

func TestStorageProtection(t *testing.T) {
	root := t.TempDir()
	lock, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if second, err := lockStore(root); err == nil {
		second.Close()
		t.Fatal("acquired lock twice")
	}
	path := filepath.Join(root, "token")
	if err := os.WriteFile(path, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivate(path); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("public token was accepted or leaked")
	}
	if err := os.Symlink(root, filepath.Join(root, "managed", "bad")); err != nil {
		t.Fatal(err)
	}
	if _, err := (manager{root: root}).load("bad"); err == nil {
		t.Fatal("accepted a symlink as a managed directory")
	}
}

type windowAPI struct {
	flowAPI
	from, to time.Time
}

func (s *windowAPI) Events(ctx context.Context, from, to time.Time) ([]api.Event, error) {
	s.from, s.to = from, to
	return s.flowAPI.Events(ctx, from, to)
}

func TestSyncWindowsAndExpiry(t *testing.T) {
	root := t.TempDir()
	s := &windowAPI{}
	cmd := func(args ...string) error {
		return run(t.Context(), append(args, "--config-dir", root), io.Discard, s, nil)
	}
	if err := cmd("certonly", "-d", "example.com", "--wait=0"); err != nil {
		t.Fatal(err)
	}
	m := manager{root: root}
	r, err := m.load("example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	r.Deployed, r.Expires = "previous", now.Add(-time.Hour)
	if err := m.save(r); err != nil {
		t.Fatal(err)
	}
	cp := checkpoint{Until: now.Add(-5 * time.Minute), Full: now.Add(-time.Hour)}
	if err := writeJSON(filepath.Join(root, "sync.json"), cp); err != nil {
		t.Fatal(err)
	}
	s.events = []api.Event{{Name: "ssl_certificate.renewal_failed", CertificateID: r.ID}}
	if err := cmd("sync"); err == nil || !strings.Contains(err.Error(), "renewal_failed") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected alerts for failed renewal and expired local certificate, got %v", err)
	}
	if !s.from.Equal(cp.Until.Add(-2*time.Minute)) || s.to.Before(now) {
		t.Fatalf("incorrect window %s to %s", s.from, s.to)
	}
	last := s.to
	s.eventErr = errors.New("offline")
	if err := cmd("sync"); !errors.Is(err, s.eventErr) {
		t.Fatalf("event error lost: %v", err)
	}
	s.eventErr = nil
	if err := cmd("sync"); err == nil || !s.from.Equal(last.Add(-2*time.Minute)) {
		t.Fatal("lost event checkpoint or expired certificate warning")
	}
}
