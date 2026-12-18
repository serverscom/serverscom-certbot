package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInstallerFlags(t *testing.T) {
	names := []string{"example.com", "*.example.com", "www.example.com"}
	for _, bad := range []modeFlags{
		{nginx: true, apache: true}, {standalone: true, nginx: true}, {hosts: []string{"example.com"}},
		{apache: true, hosts: []string{"*.example.com"}}, {nginx: true, hosts: []string{"other.test"}},
		{nginx: true, hosts: []string{"too.deep.example.com"}}, {apache: true, hosts: []string{"--help"}},
	} {
		if _, err := bad.resolve(names); err == nil {
			t.Errorf("accepted invalid flags: %+v", bad)
		}
	}
	plan, err := (modeFlags{nginx: true}).resolve(names)
	if err != nil || !slices.Equal(plan.VHosts, []string{"example.com", "www.example.com"}) {
		t.Fatalf("unexpected default virtual hosts: %v, %v", plan, err)
	}
	s := &flowAPI{}
	t.Setenv("PATH", t.TempDir())
	args := []string{"--apache", "-d", "example.com", "--wait=0", "--config-dir", t.TempDir()}
	if err := run(t.Context(), args, io.Discard, s, nil); err == nil || !strings.Contains(err.Error(), "certbot not found") || s.cert.ID != "" {
		t.Fatalf("expected a missing installer to stop issuance: %v", err)
	}
}

func TestInstallerLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state directory")
	tools := t.TempDir()
	t.Setenv("PATH", tools)
	t.Setenv("SERVERS_API_TOKEN", "do-not-forward")
	log := filepath.Join(tools, "calls")
	for _, name := range []string{"certbot", "systemctl"} {
		script := `#!/bin/sh
set -eu
test -z "${SERVERS_API_TOKEN+x}"
test -f "$RENEWED_LINEAGE/fullchain.pem"
printf '%s\n' "$0" "$@" >> "${0%/*}/calls"
test ! -e "$0.fail"
`
		if err := os.WriteFile(filepath.Join(tools, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}

	s := &flowAPI{}
	roots := x509.NewCertPool()
	command := func(args ...string) error {
		return run(t.Context(), append(args, "--config-dir", root), io.Discard, s, roots)
	}
	if err := command("--nginx", "-d", "example.com", "-d", "*.example.com", "--vhost", "Blog.Example.Com.", "--wait=0"); err != nil {
		t.Fatal(err)
	}
	m := manager{root: root, api: s, roots: roots, out: io.Discard}
	read := func() *record {
		t.Helper()
		r, err := m.load("example.com")
		if err != nil || r == nil {
			t.Fatalf("load order: %v", err)
		}
		return r
	}
	if !read().needsInstall() {
		t.Fatal("installer choice lost before asynchronous issuance")
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := flowCert(t, 1, &caKey.PublicKey, nil, caKey, true)
	roots.AddCert(ca)
	block, _ := pem.Decode([]byte(s.request.PrivateKey))
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64) {
		leaf := flowCert(t, serial, &key.PublicKey, ca, caKey, false)
		s.cert.Status = "ready"
		s.cert.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	}
	issue(2)
	fail := filepath.Join(tools, "certbot.fail")
	if err := os.WriteFile(fail, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := command("sync", "--full"); err == nil || !strings.Contains(err.Error(), "certbot install") {
		t.Fatalf("expected installer failure: %v", err)
	}
	live := m.live("example.com")
	if _, err := os.Lstat(live); !os.IsNotExist(err) || !read().needsInstall() {
		t.Fatal("failed installation committed")
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	if err := command("sync"); err != nil {
		t.Fatal(err)
	}
	if read().needsInstall() {
		t.Fatal("successful installer was not remembered")
	}
	issue(3)
	for range 2 {
		if err := command("sync", "--full"); err != nil {
			t.Fatal(err)
		}
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(tools, "certbot"), "install", "--non-interactive", "--no-redirect", "--installer", "nginx",
		"--cert-path", filepath.Join(live, "cert.pem"), "--chain-path", filepath.Join(live, "chain.pem"),
		"--fullchain-path", filepath.Join(live, "fullchain.pem"), "--key-path", filepath.Join(live, "privkey.pem"), "-d", "blog.example.com"}
	lines := slices.Concat(want, want, []string{filepath.Join(tools, "systemctl"), "reload", "nginx"})
	if string(calls) != strings.Join(lines, "\n")+"\n" {
		t.Fatalf("unexpected installer or reload calls: %s", calls)
	}

	t.Setenv("SERVERS_API_TOKEN", "")
	offline := func(mode string) error {
		return run(t.Context(), []string{"install", "--cert-name", "example.com", mode, "--config-dir", root}, io.Discard, nil, roots)
	}
	if err := offline("--apache"); err != nil || read().Installer != "apache" {
		t.Fatalf("offline Apache install: %v", err)
	}
	if err := offline("--standalone"); err != nil || read().Installer != "" {
		t.Fatalf("standalone switch: %v", err)
	}
	if err := os.WriteFile(filepath.Join(live, "fullchain.pem"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := offline("--nginx"); err == nil || read().Installer != "" {
		t.Fatal("unverified local certificate installed")
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), []string{"--version"}, &out, nil, nil); err != nil || !strings.Contains(out.String(), version) {
		t.Fatalf("version: %v, %s", err, &out)
	}
}
