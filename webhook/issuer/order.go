package issuer

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/serverscom/serverscom-certbot/internal/api"
	"github.com/serverscom/serverscom-certbot/internal/pki"
)

func field(o *unstructured.Unstructured, section, key string) string {
	s, _, _ := unstructured.NestedString(o.Object, section, key)
	return s
}

func (c *controller) issue(ctx context.Context, r *cm.CertificateRequest) ([]byte, error) {
	issuer, err := c.issuers.Get(ctx, r.Spec.IssuerRef.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	zone := field(issuer, "spec", "zone")
	secretName := field(issuer, "spec", "secretName")
	if issuer.GetDeletionTimestamp() != nil || !c.zones[zone] || !c.allowedSecrets[secretName] {
		return nil, errors.New("issuer, zone or TLS Secret is not authorized")
	}
	cert, err := c.certificates.Get(ctx, field(issuer, "spec", "certificateName"), metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	names, err := validateRequest(r, cert, secretName, zone)
	if err != nil {
		return nil, err
	}
	secret, err := c.secrets.Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if secret.Type != "kubernetes.io/tls" || secret.DeletionTimestamp != nil {
		return nil, errors.New("expected a dedicated TLS Secret")
	}
	key, err := matchingKey(r.Spec.Request, secret.Data["tls.key"], names)
	if err != nil {
		return nil, err
	}

	client, err := c.client()
	if err != nil {
		return nil, err
	}
	id := field(issuer, "status", "certificateID")
	recoveryID := field(issuer, "spec", "certificateID")
	if recoveryID != "" && id != "" && recoveryID != id {
		return nil, errors.New("cannot replace an existing managed certificate ID")
	}
	if id == "" && recoveryID == "" {
		// A persisted key alone is expected for a new order. If a Certificate
		// already exists require explicit attachment, never re-upload its key.
		if len(secret.Data["tls.crt"]) > 0 {
			return nil, errors.New("set spec.certificateID to attach an existing TLS certificate")
		}
		id, err = c.submit(ctx, issuer, client, zone, names, key)
		if err != nil {
			return nil, err
		}
	} else if id == "" {
		id = recoveryID
	}

	remote, err := client.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if remote.ID != id || remote.Type != "letsencrypt" {
		return nil, errors.New("unexpected managed certificate response")
	}
	switch remote.Status {
	case "issuing", "pending_validation":
		return nil, nil
	case "ready":
	default:
		return nil, errors.New("managed order cannot be issued, inspect the Servers.com portal")
	}
	bundle, err := pki.Validate([]byte(remote.Certificate), key, names, time.Now(), c.roots)
	if err != nil {
		return nil, err
	}
	if recoveryID != "" && field(issuer, "status", "certificateID") == "" {
		// A user-supplied recovery ID becomes authoritative only after we have
		// verified the entire chain, names and public key.
		if _, err := c.save(ctx, issuer, id, false); err != nil {
			return nil, err
		}
	}
	// cert-manager and Servers.com may start renewal at different times.
	// Returning the old chain would complete a fresh request with stale data.
	if current, _ := pem.Decode(secret.Data["tls.crt"]); current != nil {
		prev, err := x509.ParseCertificate(current.Bytes)
		if err != nil {
			return nil, errors.New("cannot parse current TLS certificate")
		}
		if !bundle.Leaf.NotAfter.After(prev.NotAfter) {
			return nil, nil
		}
	}
	return bundle.Fullchain, nil
}

func (c *controller) submit(ctx context.Context, issuer *unstructured.Unstructured, client provider, zone string, names []string, key []byte) (string, error) {
	submitting, _, err := unstructured.NestedBool(issuer.Object, "status", "submitting")
	if err != nil || submitting {
		return "", errors.New("unconfirmed submission, check the portal before recovery with spec.certificateID")
	}
	domainID, err := client.FindDomain(ctx, zone)
	if err != nil {
		return "", err
	}
	// Reserve the right to POST with an optimistic resourceVersion check.
	// A lost response must never produce a second order on the next scan.
	reserved, err := c.save(ctx, issuer, "", true)
	if err != nil {
		return "", err
	}
	extra := slices.DeleteFunc(slices.Clone(names), func(s string) bool { return s == zone })
	order, err := client.Create(ctx, api.CreateRequest{
		Name:        "k8s_" + strings.ReplaceAll(string(issuer.GetUID()), "-", ""),
		DomainID:    domainID,
		DomainNames: extra,
		PrivateKey:  string(key),
	})
	if err != nil {
		if api.IsRejected(err) {
			_, saveErr := c.save(ctx, reserved, "", false)
			return "", errors.Join(err, saveErr)
		}
		return "", err
	}
	if _, err := c.save(ctx, reserved, order.ID, false); err != nil {
		return "", fmt.Errorf("could not save order ID %s, recover with spec.certificateID: %w", order.ID, err)
	}
	return order.ID, nil
}

func (c *controller) save(ctx context.Context, issuer *unstructured.Unstructured, id string, submitting bool) (*unstructured.Unstructured, error) {
	obj := issuer.DeepCopy()
	obj.Object["status"] = map[string]any{"certificateID": id, "submitting": submitting}
	return c.issuers.UpdateStatus(ctx, obj, metav1.UpdateOptions{})
}
