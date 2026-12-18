package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func validationFixture() (*cm.CertificateRequest, *cm.Certificate) {
	cert := &cm.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps", UID: "original-uid"},
		Spec: cm.CertificateSpec{
			SecretName: "web-tls",
			IssuerRef:  cmmeta.IssuerReference{Name: "managed", Group: "issuers.servers.com", Kind: "ServersComIssuer"},
			DNSNames:   []string{"www.example.com", "example.com", "*.example.com"},
			Usages:     []cm.KeyUsage{cm.UsageDigitalSignature, cm.UsageServerAuth},
			PrivateKey: &cm.CertificatePrivateKey{Algorithm: cm.ECDSAKeyAlgorithm, Size: 256, RotationPolicy: cm.RotationPolicyNever},
		},
	}
	req := &cm.CertificateRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: "web-1", Namespace: cert.Namespace,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cert, cm.SchemeGroupVersion.WithKind("Certificate"))},
		},
		Spec: cm.CertificateRequestSpec{IssuerRef: cert.Spec.IssuerRef, Usages: slices.Clone(cert.Spec.Usages)},
	}
	return req, cert
}

func TestValidateRequestBinding(t *testing.T) {
	for name, change := range map[string]func(*cm.CertificateRequest, *cm.Certificate){
		"no owner":       func(r *cm.CertificateRequest, _ *cm.Certificate) { r.OwnerReferences = nil },
		"not controller": func(r *cm.CertificateRequest, _ *cm.Certificate) { r.OwnerReferences[0].Controller = nil },
		"wrong API":      func(r *cm.CertificateRequest, _ *cm.Certificate) { r.OwnerReferences[0].APIVersion = "other.io/v1" },
		"wrong kind":     func(r *cm.CertificateRequest, _ *cm.Certificate) { r.OwnerReferences[0].Kind = "Issuer" },
		"wrong name":     func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Name = "other" },
		"recreated":      func(_ *cm.CertificateRequest, c *cm.Certificate) { c.UID = "new-uid" },
		"deleting":       func(_ *cm.CertificateRequest, c *cm.Certificate) { now := metav1.Now(); c.DeletionTimestamp = &now },
		"wrong issuer":   func(r *cm.CertificateRequest, _ *cm.Certificate) { r.Spec.IssuerRef.Name = "other" },
		"wrong secret":   func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.SecretName = "other" },
		"no key policy":  func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.PrivateKey = nil },
		"rotation": func(_ *cm.CertificateRequest, c *cm.Certificate) {
			c.Spec.PrivateKey.RotationPolicy = cm.RotationPolicyAlways
		},
		"RSA":            func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.PrivateKey.Algorithm = cm.RSAKeyAlgorithm },
		"P384":           func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.PrivateKey.Size = 384 },
		"CA request":     func(r *cm.CertificateRequest, _ *cm.Certificate) { r.Spec.IsCA = true },
		"CA certificate": func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.IsCA = true },
		"client auth": func(r *cm.CertificateRequest, _ *cm.Certificate) {
			r.Spec.Usages = append(r.Spec.Usages, cm.UsageClientAuth)
		},
		"common name":     func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.CommonName = "example.com" },
		"subject":         func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.Subject = &cm.X509Subject{} },
		"literal subject": func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.LiteralSubject = "CN=example.com" },
		"IP":              func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.IPAddresses = []string{"192.0.2.1"} },
		"URI":             func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.URIs = []string{"https://example.com"} },
		"email": func(_ *cm.CertificateRequest, c *cm.Certificate) {
			c.Spec.EmailAddresses = []string{"mail@example.com"}
		},
		"other name": func(_ *cm.CertificateRequest, c *cm.Certificate) { c.Spec.OtherNames = []cm.OtherName{{OID: "1.2.3"}} },
	} {
		t.Run(name, func(t *testing.T) {
			r, cert := validationFixture()
			change(r, cert)
			if names, err := validateRequest(r, cert, "web-tls", "example.com"); err == nil || names != nil {
				t.Fatal("accepted invalid request")
			}
		})
	}
}

func TestValidateRequestDNSNames(t *testing.T) {
	for _, name := range []string{
		"example.com", "notexample.com", "example.com.attacker.test", "*.other.test",
		"*.a.*.example.com", "*foo.example.com", "foo..example.com", "_dns.example.com",
		"Upper.example.com", "www.example.com.", strings.Repeat("x", 64) + ".example.com",
		strings.Repeat("a.", 122) + "example.com",
	} {
		t.Run(name, func(t *testing.T) {
			r, cert := validationFixture()
			cert.Spec.DNSNames = []string{"example.com", name}
			if _, err := validateRequest(r, cert, "web-tls", "example.com"); err == nil {
				t.Errorf("accepted invalid or duplicate SAN %q", name)
			}
		})
	}
	r, cert := validationFixture()
	cert.Spec.DNSNames = []string{"*.example.com"}
	if _, err := validateRequest(r, cert, "web-tls", "example.com"); err == nil {
		t.Error("wildcard alone cannot authorize an apex order")
	}
	cert.Spec.DNSNames = []string{"com"}
	if _, err := validateRequest(r, cert, "web-tls", "com"); err == nil {
		t.Error("accepted a single-label zone")
	}
}

func validationKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func validationCSR(t *testing.T, key *ecdsa.PrivateKey, template x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestMatchingKeyCertManager(t *testing.T) {
	r, cert := validationFixture()
	key, sec1 := validationKey(t, elliptic.P256())
	original := slices.Clone(cert.Spec.DNSNames)
	// cert-manager can include the digital signature and server auth usage
	// extensions in a CSR with an empty subject and unsorted DNS SANs.
	digitalSignature, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	if err != nil {
		t.Fatal(err)
	}
	serverAuth, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
	if err != nil {
		t.Fatal(err)
	}
	r.Spec.Request = validationCSR(t, key, x509.CertificateRequest{
		DNSNames: cert.Spec.DNSNames,
		ExtraExtensions: []pkix.Extension{
			{Id: []int{2, 5, 29, 15}, Critical: true, Value: digitalSignature},
			{Id: []int{2, 5, 29, 37}, Value: serverAuth},
		},
	})
	names, err := validateRequest(r, cert, "web-tls", "example.com")
	if err != nil || !slices.Equal(names, []string{"*.example.com", "example.com", "www.example.com"}) {
		t.Fatalf("unexpected SANs %q, err %v", names, err)
	}
	if !slices.Equal(cert.Spec.DNSNames, original) {
		t.Fatal("mutated Certificate SAN ordering")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der, Headers: map[string]string{"Comment": "do not forward"}})
	for name, input := range map[string][]byte{"SEC1": sec1, "PKCS8": pkcs8} {
		t.Run(name, func(t *testing.T) {
			got, err := matchingKey(r.Spec.Request, input, names)
			if err != nil || !bytes.Equal(got, sec1) {
				t.Fatalf("expected the original key in clean SEC1 format, err %v", err)
			}
		})
	}
}

func TestMatchingKeyRejectsInvalidInput(t *testing.T) {
	key, sec1 := validationKey(t, elliptic.P256())
	_, other := validationKey(t, elliptic.P256())
	bigKey, p384 := validationKey(t, elliptic.P384())
	names := []string{"example.com"}
	template := x509.CertificateRequest{DNSNames: names}
	csr := validationCSR(t, key, template)
	badSignature, _ := pem.Decode(csr)
	badSignature.Bytes[len(badSignature.Bytes)-1] ^= 1
	for _, tc := range []struct {
		name         string
		request, key []byte
	}{
		{"missing CSR", nil, sec1},
		{"wrong CSR type", sec1, sec1},
		{"invalid DER", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1}}), sec1},
		{"bad signature", pem.EncodeToMemory(badSignature), sec1},
		{"multiple CSRs", bytes.Join([][]byte{csr, csr}, nil), sec1},
		{"missing key", csr, nil},
		{"wrong key type", csr, csr},
		{"malformed PKCS8", csr, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})},
		{"different key", csr, other},
		{"multiple keys", csr, bytes.Join([][]byte{sec1, other}, nil)},
		{"trailing data", csr, bytes.Join([][]byte{sec1, []byte("secret")}, nil)},
		{"matching P384", validationCSR(t, bigKey, template), p384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := matchingKey(tc.request, tc.key, names); err == nil || got != nil {
				t.Fatal("returned a private key or no error")
			}
		})
	}
	for name, invalid := range map[string]x509.CertificateRequest{
		"no SAN":         {},
		"mismatched SAN": {DNSNames: []string{"attacker.test"}},
		"extra SAN":      {DNSNames: []string{"example.com", "*.example.com"}},
		"duplicate SAN":  {DNSNames: []string{"example.com", "example.com"}},
		"subject":        {DNSNames: names, Subject: pkix.Name{Organization: []string{"Example"}}},
		"IP":             {DNSNames: names, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
		"email":          {DNSNames: names, EmailAddresses: []string{"mail@example.com"}},
		"URI":            {DNSNames: names, URIs: []*url.URL{{Scheme: "https", Host: "example.com"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := matchingKey(validationCSR(t, key, invalid), sec1, names); err == nil || got != nil {
				t.Fatal("accepted an unauthorized signed CSR")
			}
		})
	}
}
