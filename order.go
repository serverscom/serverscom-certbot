package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/api"
	"github.com/serverscom/serverscom-certbot/internal/pki"
)

func (m manager) certonly(ctx context.Context, o options) error {
	r, err := m.load(o.name)
	if err != nil {
		return err
	}
	if o.retry && (r == nil || !r.Submitting) {
		return errors.New("--retry-create requires an unconfirmed request")
	}
	existing := r != nil
	if existing {
		if !slices.Equal(o.domains, r.Domains) || o.keyType != "" && o.keyType != r.KeyType {
			return errors.New("domains or key type differ from the saved order, use a different --cert-name")
		}
		if o.keyPath != "" || (r.ID != "" && o.id != "" && r.ID != o.id) {
			return errors.New("cannot replace a managed key or certificate ID, use a different --cert-name")
		}
	} else {
		if o.id != "" && o.keyPath == "" {
			return errors.New("provide --key-path to attach an existing certificate")
		}
		r = &record{Name: o.name, Domains: o.domains, KeyType: o.keyType, Hook: o.hook}
		if r.KeyType == "" {
			r.KeyType = "ecdsa"
		}
	}
	if err := o.configure(r); err != nil {
		return err
	}
	if existing && (o.selected() || o.hookSet) {
		if err := m.save(r); err != nil {
			return err
		}
	}
	if r.ID != "" {
		return m.waitFor(ctx, r, o.wait)
	}
	if o.id != "" {
		return m.attach(ctx, r, o)
	}
	if r.Submitting && !o.retry {
		return errors.New("previous create outcome unknown: check the portal, then pass --certificate-id ID to recover or --retry-create if no order exists")
	}

	zone, err := m.api.FindDomain(ctx, r.Domains[0])
	if err != nil {
		return err
	}
	var key []byte
	if existing {
		key, err = readPrivate(filepath.Join(m.dir(r.Name), "privkey.pem"))
	} else {
		key, err = pki.GenerateKey(r.KeyType)
		if err == nil {
			err = m.register(r, key)
		}
	}
	if err != nil {
		return err
	}
	r.Submitting = true
	if err := m.save(r); err != nil {
		return err
	}
	fmt.Fprintf(m.out, "%s: submitting a new key and certificate request to Servers.com\n", r.Name)
	cert, err := m.api.Create(ctx, api.CreateRequest{
		Name: strings.ReplaceAll(r.Name, ".", "_"), DomainID: zone,
		DomainNames: r.Domains[1:], PrivateKey: string(key),
	})
	if err != nil {
		if api.IsRejected(err) {
			r.Submitting = false
			return errors.Join(err, m.save(r))
		}
		return fmt.Errorf("%w (outcome unknown, check the portal before retrying)", err)
	}
	r.ID, r.Submitting = cert.ID, false
	fmt.Fprintf(m.out, "%s: created order %s\n", r.Name, r.ID)
	if err := m.save(r); err != nil {
		return fmt.Errorf("save failed, recover with --certificate-id %s: %w", r.ID, err)
	}
	if pending(cert.Status) && o.wait == 0 {
		fmt.Fprintln(m.out, "Issuance pending. Run sync to install the certificate.")
		return nil
	}
	if cert.Status == "ready" {
		return m.install(ctx, r, cert, key)
	}
	return m.waitFor(ctx, r, o.wait)
}

// An existing certificate can only be attached once the API exposes a chain
// that proves it belongs to this key and covers exactly the requested names.
func (m manager) attach(ctx context.Context, r *record, o options) error {
	path := o.keyPath
	if path == "" {
		path = filepath.Join(m.dir(r.Name), "privkey.pem")
	} else {
		// Certbot's own live/ paths typically point into archive/.
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		path = real
	}
	key, err := readPrivate(path)
	if err != nil {
		return fmt.Errorf("need a local matching key (--key-path for a new import): %w", err)
	}
	cert, err := m.api.Get(ctx, o.id)
	if err != nil {
		return err
	}
	if cert.Status != "ready" || cert.Type != "letsencrypt" {
		return fmt.Errorf("certificate %s must be a ready Let's Encrypt certificate (status %q)", o.id, cert.Status)
	}
	bundle, err := pki.Validate([]byte(cert.Certificate), key, r.Domains, time.Now(), m.roots)
	if err != nil {
		return err
	}
	r.ID, r.Submitting = o.id, false
	if o.keyPath != "" {
		r.KeyType = ""
		if err := m.register(r, key); err != nil {
			return err
		}
	} else if err := m.save(r); err != nil {
		return err
	}
	return m.publish(ctx, r, bundle)
}

func pending(status string) bool { return status == "pending_validation" || status == "issuing" }

func (m manager) waitFor(ctx context.Context, r *record, wait time.Duration) error {
	poll := ctx
	if wait > 0 {
		var cancel context.CancelFunc
		poll, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	for {
		cert, err := m.api.Get(poll, r.ID)
		if err != nil {
			return err
		}
		if !pending(cert.Status) {
			return m.apply(ctx, r, cert)
		}
		if wait == 0 {
			fmt.Fprintf(m.out, "%s: %s, run sync later\n", r.Name, cert.Status)
			return nil
		}
		select {
		case <-poll.Done():
			return fmt.Errorf("waiting for %s: %w, order saved, run sync later", r.ID, poll.Err())
		case <-time.After(5 * time.Second):
		}
	}
}

func (m manager) apply(ctx context.Context, r *record, cert api.Certificate) error {
	if pending(cert.Status) {
		fmt.Fprintf(m.out, "%s: %s\n", r.Name, cert.Status)
		return nil
	}
	key, err := readPrivate(filepath.Join(m.dir(r.Name), "privkey.pem"))
	if err != nil {
		return err
	}
	return m.install(ctx, r, cert, key)
}

func (m manager) install(ctx context.Context, r *record, cert api.Certificate, key []byte) error {
	if cert.Status != "ready" || cert.Type != "letsencrypt" || cert.ID != r.ID {
		return fmt.Errorf("cannot install certificate %s (type %q, status %q)", r.ID, cert.Type, cert.Status)
	}
	bundle, err := pki.Validate([]byte(cert.Certificate), key, r.Domains, time.Now(), m.roots)
	if err != nil {
		return err
	}
	return m.publish(ctx, r, bundle)
}
