package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/pki"
)

// Switch a single directory symlink so consumers never see a partially written
// bundle. The key is stable across renewals and has only one copy on disk.
func (m manager) publish(ctx context.Context, r *record, b *pki.Bundle) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	live := m.live(r.Name)
	old, err := os.Readlink(live)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("expected a managed symlink at %s: %w", live, err)
	}
	if old != "" && filepath.Clean(filepath.Join(filepath.Dir(live), filepath.Dir(old))) != m.dir(r.Name) {
		return fmt.Errorf("refusing to overwrite an unrelated link at %s", live)
	}
	if b.Leaf.NotBefore.Before(r.Issued) {
		return errors.New("refusing to replace the certificate with an older one")
	}
	files := bundleFiles(b)
	if r.Deployed == b.Digest && matches(live, files) {
		if r.needsInstall() {
			if err := m.runInstaller(ctx, r); err != nil {
				return err
			}
			return m.save(r)
		}
		fmt.Fprintf(m.out, "%s: up to date\n", r.Name)
		return nil
	}

	version, err := os.MkdirTemp(m.dir(r.Name), "version-*")
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(version)
		}
	}()
	for name, data := range files {
		if err := writeFile(filepath.Join(version, name), data); err != nil {
			return err
		}
	}
	if err := os.Symlink("../privkey.pem", filepath.Join(version, "privkey.pem")); err != nil {
		return err
	}
	if err := syncDir(version); err != nil {
		return err
	}
	if err := syncDir(m.dir(r.Name)); err != nil {
		return err
	}
	// The temporary link and the live directory are on the same filesystem.
	switchTo := func(target string) error {
		if target == "" {
			return os.Remove(live)
		}
		tmp := filepath.Join(version, ".link")
		if err := os.Symlink(target, tmp); err != nil {
			return err
		}
		return os.Rename(tmp, live)
	}
	target, err := filepath.Rel(filepath.Dir(live), version)
	if err != nil {
		return err
	}
	if err := switchTo(target); err != nil {
		return err
	}
	keep = true
	if err := syncDir(filepath.Dir(live)); err != nil {
		return err
	}
	if err := m.activate(ctx, r); err != nil {
		if rollback := switchTo(old); rollback != nil {
			return errors.Join(err, fmt.Errorf("restore previous link: %w", rollback))
		}
		keep = false
		return errors.Join(err, syncDir(filepath.Dir(live)))
	}
	r.Deployed, r.Issued, r.Expires = b.Digest, b.Leaf.NotBefore.UTC(), b.Leaf.NotAfter.UTC()
	if err := m.save(r); err != nil {
		return err
	}
	fmt.Fprintf(m.out, "%s: installed %s (expires %s)\n", r.Name, live, r.Expires.Format(time.RFC3339))
	return nil
}

func bundleFiles(b *pki.Bundle) map[string][]byte {
	return map[string][]byte{"cert.pem": b.Cert, "chain.pem": b.Chain, "fullchain.pem": b.Fullchain}
}

func matches(live string, files map[string][]byte) bool {
	key, err := os.Readlink(filepath.Join(live, "privkey.pem"))
	if err != nil || key != "../privkey.pem" {
		return false
	}
	for name, want := range files {
		data, err := os.ReadFile(filepath.Join(live, name))
		if err != nil || !bytes.Equal(data, want) {
			return false
		}
	}
	return true
}

func (m manager) activate(ctx context.Context, r *record) error {
	if r.needsInstall() {
		return m.runInstaller(ctx, r)
	}
	if r.Hook != "" {
		if err := m.runCommand(ctx, r, "/bin/sh", "-c", r.Hook); err != nil {
			return fmt.Errorf("deploy hook failed: %w", err)
		}
		return nil
	}
	if r.Installer == "" {
		return nil
	}
	unit := "nginx"
	if r.Installer == "apache" {
		unit = "apache2"
	}
	if err := m.runCommand(ctx, r, "systemctl", "reload", unit); err != nil {
		return fmt.Errorf("reload %s (use --deploy-hook for another reload command): %w", unit, err)
	}
	return nil
}

func (m manager) runCommand(ctx context.Context, r *record, program string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"RENEWED_LINEAGE=" + m.live(r.Name),
		"RENEWED_DOMAINS=" + strings.Join(r.Domains, " "),
	}
	cmd.Stdout, cmd.Stderr = m.out, m.out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}
