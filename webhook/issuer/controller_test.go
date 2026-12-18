package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmfake "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned/fake"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

type testOrders struct {
	t             *testing.T
	key           []byte
	creates, gets int
	postError     error
	chain         []byte
}

func (o *testOrders) FindDomain(_ context.Context, zone string) (string, error) {
	if zone != "example.com" {
		o.t.Fatal("wrong zone")
	}
	return "Zone1", nil
}

func (o *testOrders) Create(_ context.Context, r api.CreateRequest) (api.Certificate, error) {
	o.creates++
	if r.DomainID != "Zone1" || !slices.Equal(r.DomainNames, []string{"*.example.com"}) || !bytes.Equal([]byte(r.PrivateKey), o.key) {
		o.t.Fatal("incorrect managed order")
	}
	return api.Certificate{ID: "Cert1"}, o.postError
}

func (o *testOrders) Get(_ context.Context, id string) (api.Certificate, error) {
	o.gets++
	if id != "Cert1" {
		o.t.Fatal("wrong saved certificate ID")
	}
	cert := api.Certificate{ID: id, Type: "letsencrypt", Status: "issuing"}
	if len(o.chain) > 0 {
		cert.Status = "ready"
		cert.Certificate = string(o.chain)
	}
	return cert, nil
}

type fixture struct {
	*controller
	order *testOrders
	leaf  func(int64) []byte
}

func testFixture(t *testing.T) fixture {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	der, err := x509.MarshalECPrivateKey(key)
	check(err)
	order := &testOrders{t: t, key: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})}
	names := []string{"example.com", "*.example.com"}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	check(err)
	ref := cmmeta.IssuerReference{Group: group, Kind: kind, Name: "managed"}
	cert := &cm.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "apps", UID: "certificate"},
		Spec:       cm.CertificateSpec{SecretName: "tls", IssuerRef: ref, DNSNames: names, PrivateKey: &cm.CertificatePrivateKey{Algorithm: cm.ECDSAKeyAlgorithm, Size: 256, RotationPolicy: cm.RotationPolicyNever}},
	}
	r := &cm.CertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "test-1", Namespace: "apps", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cert, cm.SchemeGroupVersion.WithKind("Certificate"))}},
		Spec:       cm.CertificateRequestSpec{IssuerRef: ref, Username: "cm", Request: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})},
		Status:     cm.CertificateRequestStatus{Conditions: []cm.CertificateRequestCondition{{Type: cm.CertificateRequestConditionApproved, Status: cmmeta.ConditionTrue}}},
	}
	secret := &core.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tls", Namespace: "apps"}, Type: core.SecretTypeTLS, Data: map[string][]byte{"tls.key": order.key}}
	issuer := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "issuers.servers.com/v1alpha1", "kind": kind,
		"metadata": map[string]any{"name": "managed", "namespace": "apps", "uid": "abcd"},
		"spec":     map[string]any{"zone": "example.com", "certificateName": "test", "secretName": "tls"},
	}}
	cmc := cmfake.NewSimpleClientset(cert, r).CertmanagerV1()
	c := &controller{
		username: "cm", zones: allowList("example.com"), allowedSecrets: allowList("tls"),
		requests: cmc.CertificateRequests("apps"), certificates: cmc.Certificates("apps"),
		issuers: dynfake.NewSimpleDynamicClient(runtime.NewScheme()).Resource(resource).Namespace("apps"),
		secrets: kubefake.NewSimpleClientset(secret).CoreV1().Secrets("apps"),
		client:  func() (provider, error) { return order, nil }, roots: x509.NewCertPool(),
	}
	_, err = c.issuers.Create(ctx, issuer, metav1.CreateOptions{})
	check(err)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	check(err)
	ca, err = x509.ParseCertificate(caDER)
	check(err)
	c.roots.AddCert(ca)
	return fixture{c, order, func(n int64) []byte {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(n), DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(n) * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
		check(err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}}
}

func TestIssueAndRenewWithoutDuplicateOrder(t *testing.T) {
	f := testFixture(t)
	ctx := t.Context()
	scan := func(name string) *cm.CertificateRequest {
		t.Helper()
		if err := f.scan(ctx); err != nil {
			t.Fatal(err)
		}
		r, err := f.requests.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pending := scan("test-1")
	if pending.Status.Conditions[1].Reason != "Pending" || f.order.creates != 1 {
		t.Fatal("missing pending order")
	}
	f.order.chain = f.leaf(10)
	first := scan("test-1")
	if !bytes.Equal(first.Status.Certificate, f.order.chain) || first.Status.Conditions[1].Reason != "Issued" {
		t.Fatal("missing initial chain")
	}
	secret, err := f.secrets.Get(ctx, "tls", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secret.Data["tls.crt"] = first.Status.Certificate
	if _, err = f.secrets.Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	next := first.DeepCopy()
	next.Name = "test-2"
	next.Status.Certificate = nil
	next.Status.Conditions = first.Status.Conditions[:1]
	if _, err = f.requests.Create(ctx, next, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, chain := range [][]byte{first.Status.Certificate, f.leaf(9), []byte("corrupt")} {
		f.order.chain = chain
		if len(scan("test-2").Status.Certificate) > 0 {
			t.Fatal("replayed or invalid certificate")
		}
	}
	f.order.chain = f.leaf(20)
	if !bytes.Equal(scan("test-2").Status.Certificate, f.order.chain) || f.order.creates != 1 {
		t.Fatal("renewal must use existing order")
	}
}

func TestLostResponseAndRecovery(t *testing.T) {
	f := testFixture(t)
	ctx := t.Context()
	f.order.postError = errors.New("lost response")
	for range 2 {
		if err := f.reconcile(ctx, "test-1"); err == nil {
			t.Fatal("expected blocked order")
		}
	}
	issuer, err := f.issuers.Get(ctx, "managed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = unstructured.SetNestedField(issuer.Object, "Cert1", "spec", "certificateID"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.issuers.Update(ctx, issuer, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	f.order.chain = f.leaf(10)
	if err = f.reconcile(ctx, "test-1"); err != nil {
		t.Fatal(err)
	}
	issuer, err = f.issuers.Get(ctx, "managed", metav1.GetOptions{})
	if err != nil || field(issuer, "status", "certificateID") != "Cert1" || f.order.creates != 1 {
		t.Fatal("did not recover existing ID safely")
	}
}

func TestApprovalAndNamespaceBoundaries(t *testing.T) {
	f := testFixture(t)
	ctx := t.Context()
	r, err := f.requests.Get(ctx, "test-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*cm.CertificateRequest){
		func(r *cm.CertificateRequest) { r.Status.Conditions = nil },
		func(r *cm.CertificateRequest) {
			r.Status.Conditions = append(r.Status.Conditions, cm.CertificateRequestCondition{Type: cm.CertificateRequestConditionDenied, Status: cmmeta.ConditionTrue})
		},
		func(r *cm.CertificateRequest) { r.Status.FailureTime = &metav1.Time{} },
		func(r *cm.CertificateRequest) { r.Spec.Username = "other" },
		func(r *cm.CertificateRequest) { r.Spec.IssuerRef.Group = "other" },
	} {
		blocked := r.DeepCopy()
		mutate(blocked)
		if f.eligible(blocked) {
			t.Error("allowed ineligible request")
		}
	}
	f.zones = allowList("other.example.com")
	if _, err = f.issue(ctx, r); err == nil {
		t.Fatal("zone restriction ignored")
	}
	f.zones = allowList("example.com")
	f.allowedSecrets = allowList("")
	if _, err = f.issue(ctx, r); err == nil {
		t.Fatal("secret restriction ignored")
	}
	if f.order.creates+f.order.gets != 0 {
		t.Fatal("unexpected access to Servers.com")
	}
}
