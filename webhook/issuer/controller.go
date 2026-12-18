// Package issuer reconciles approved cert-manager requests against managed
// Let's Encrypt orders. Each namespaced ServersComIssuer owns one remote ID.
package issuer

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmclient "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned/typed/certmanager/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

const (
	group = "issuers.servers.com"
	kind  = "ServersComIssuer"
)

var resource = schema.GroupVersionResource{Group: group, Version: "v1alpha1", Resource: "serverscomissuers"}

type provider interface {
	FindDomain(context.Context, string) (string, error)
	Create(context.Context, api.CreateRequest) (api.Certificate, error)
	Get(context.Context, string) (api.Certificate, error)
}

type controller struct {
	username              string
	zones, allowedSecrets map[string]bool
	requests              cmclient.CertificateRequestInterface
	certificates          cmclient.CertificateInterface
	secrets               core.SecretInterface
	issuers               dynamic.ResourceInterface
	client                func() (provider, error)
	roots                 *x509.CertPool
}

func Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ns, user := os.Getenv("POD_NAMESPACE"), os.Getenv("CERT_MANAGER_USERNAME")
	if len(validation.IsDNS1123Label(ns)) != 0 || !strings.HasPrefix(user, "system:serviceaccount:") {
		return errors.New("set POD_NAMESPACE and CERT_MANAGER_USERNAME")
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	cmAPI, err := cmclient.NewForConfig(cfg)
	if err != nil {
		return err
	}
	coreAPI, err := core.NewForConfig(cfg)
	if err != nil {
		return err
	}
	apiExt, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	c := &controller{
		username:       user,
		zones:          allowList(os.Getenv("ALLOWED_ZONES")),
		allowedSecrets: allowList(os.Getenv("TLS_SECRET_NAMES")),
		requests:       cmAPI.CertificateRequests(ns),
		certificates:   cmAPI.Certificates(ns),
		secrets:        coreAPI.Secrets(ns),
		issuers:        apiExt.Resource(resource).Namespace(ns),
		client:         fromToken,
	}
	log.Printf("Watching approved %s requests in namespace %s", kind, ns)
	for ctx.Err() == nil {
		if err := c.scan(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Checking requests: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Second):
		}
	}
	return nil
}

func allowList(s string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Split(s, ",") {
		if name != "" && len(validation.IsDNS1123Subdomain(name)) == 0 {
			out[name] = true
		}
	}
	return out
}

func fromToken() (provider, error) {
	b, err := os.ReadFile("/var/run/serverscom/token")
	token := strings.TrimSpace(string(b))
	if err != nil || token == "" || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("missing or invalid Servers.com token file")
	}
	return api.New(token), nil
}

// Skip standalone CSRs, other controllers, and all unapproved or terminal
// requests. The issuer never changes approval conditions itself.
func (c *controller) eligible(r *cm.CertificateRequest) bool {
	ref := r.Spec.IssuerRef
	if ref.Group != group || ref.Kind != kind || r.Spec.Username != c.username ||
		r.DeletionTimestamp != nil || r.Status.FailureTime != nil || len(r.Status.Certificate) > 0 {
		return false
	}
	approved := false
	for _, cond := range r.Status.Conditions {
		switch cond.Type {
		case cm.CertificateRequestConditionDenied, cm.CertificateRequestConditionInvalidRequest:
			return false
		case cm.CertificateRequestConditionReady:
			if cond.Status == cmmeta.ConditionTrue || cond.Reason == "Failed" {
				return false
			}
		case cm.CertificateRequestConditionApproved:
			approved = cond.Status == cmmeta.ConditionTrue
		}
	}
	return approved
}

// Poll because the remote provider changes independently of Kubernetes.
// Kubernetes resourceVersion protects status updates across restarts or races.
func (c *controller) scan(ctx context.Context) error {
	opts := metav1.ListOptions{Limit: 100}
	for {
		listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		page, err := c.requests.List(listCtx, opts)
		cancel()
		if err != nil {
			return err
		}
		for i := range page.Items {
			r := &page.Items[i]
			if !c.eligible(r) {
				continue
			}
			call, cancel := context.WithTimeout(ctx, 90*time.Second)
			err := c.reconcile(call, r.Name)
			cancel()
			if err != nil {
				log.Printf("CertificateRequest %s: %v", r.Name, err)
			}
		}
		opts.Continue = page.Continue
		if opts.Continue == "" {
			return nil
		}
	}
}

func (c *controller) reconcile(ctx context.Context, name string) error {
	r, err := c.requests.Get(ctx, name, metav1.GetOptions{})
	if err != nil || !c.eligible(r) {
		return err
	}
	chain, err := c.issue(ctx, r)
	cond := cm.CertificateRequestCondition{Type: cm.CertificateRequestConditionReady, Status: cmmeta.ConditionFalse, Reason: "Pending"}
	switch {
	case err != nil:
		cond.Message = err.Error()
	case len(chain) == 0:
		cond.Message = "Waiting for issuance or a newer certificate from Servers.com"
	default:
		cond.Status = cmmeta.ConditionTrue
		cond.Reason = "Issued"
		cond.Message = "Verified the managed certificate from Servers.com"
	}
	for i, old := range r.Status.Conditions {
		if old.Type != cond.Type {
			continue
		}
		if old.Status == cond.Status && old.Message == cond.Message && old.Reason == cond.Reason && bytes.Equal(r.Status.Certificate, chain) {
			return nil
		}
		if old.Status == cond.Status {
			cond.LastTransitionTime = old.LastTransitionTime
		}
		r.Status.Conditions = append(r.Status.Conditions[:i], r.Status.Conditions[i+1:]...)
		break
	}
	if cond.LastTransitionTime == nil {
		now := metav1.Now()
		cond.LastTransitionTime = &now
	}
	r.Status.Conditions = append(r.Status.Conditions, cond)
	r.Status.Certificate = chain
	if _, updateErr := c.requests.UpdateStatus(ctx, r, metav1.UpdateOptions{}); updateErr != nil {
		return fmt.Errorf("save request status: %w", updateErr)
	}
	return err
}
