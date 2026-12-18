package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func TestGenerateKey(t *testing.T) {
	for _, kind := range []string{"ecdsa", "rsa"} {
		t.Run(kind, func(t *testing.T) {
			data, err := GenerateKey(kind)
			if err != nil {
				t.Fatal(err)
			}
			block, rest := pem.Decode(data)
			if block == nil || len(block.Headers) != 0 || len(rest) != 0 {
				t.Fatal("expected a single unencrypted PEM block")
			}
			switch kind {
			case "ecdsa":
				k, err := x509.ParseECPrivateKey(block.Bytes)
				if err != nil || block.Type != "EC PRIVATE KEY" || k.Curve != elliptic.P256() {
					t.Fatal("expected a P-256 SEC1 key")
				}
			case "rsa":
				k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
				if err != nil || block.Type != "RSA PRIVATE KEY" || k.N.BitLen() != 3072 {
					t.Fatal("expected a 3072-bit PKCS#1 key")
				}
			}
		})
	}
	if _, err := GenerateKey("unsupported"); err == nil {
		t.Fatal("accepted unsupported key type")
	}
}

func TestValidate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newKey := func() (*ecdsa.PrivateKey, []byte) {
		t.Helper()
		data, err := GenerateKey("ecdsa")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(data)
		key, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return key, data
	}
	issue := func(template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	ca := x509.Certificate{
		Subject: pkix.Name{CommonName: "Root"}, SerialNumber: big.NewInt(1),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	rootKey, _ := newKey()
	root := issue(&ca, &ca, rootKey, rootKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issuerKey, wrongKey := newKey()
	ca.Subject.CommonName, ca.SerialNumber = "Issuer", big.NewInt(2)
	issuer := issue(&ca, root, issuerKey, rootKey)
	leafKey, key := newKey()
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(3), DNSNames: []string{"*.example.org", "EXAMPLE.ORG"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
	}
	issueLeaf := func() []byte { return certPEM(issue(&leaf, issuer, leafKey, issuerKey)) }
	domains := []string{"example.org", "*.example.org"}
	cert, chain := issueLeaf(), certPEM(issuer)
	full := slices.Concat(cert, chain)
	input := slices.Concat(chain, certPEM(root), cert)
	got, err := Validate(input, key, domains, now, roots)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Cert, cert) || !bytes.Equal(got.Chain, chain) || !bytes.Equal(got.Fullchain, full) ||
		got.Digest != fmt.Sprintf("%x", sha256.Sum256(full)) || !got.Leaf.NotAfter.Equal(leaf.NotAfter) {
		t.Fatal("expected leaf followed by verified intermediate and a digest over both")
	}

	leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	ip := issueLeaf()
	leaf.IPAddresses = nil
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	client := issueLeaf()
	for _, tc := range []struct {
		name       string
		input, key []byte
		domains    []string
		when       time.Time
		roots      *x509.CertPool
	}{
		{"wrong key", full, wrongKey, domains, now, roots},
		{"multiple keys", full, slices.Concat(key, key), domains, now, roots},
		{"wrong SAN", full, key, []string{"example.org", "www.example.org"}, now, roots},
		{"extra SAN", full, key, domains[:1], now, roots},
		{"IP SAN", slices.Concat(ip, chain), key, domains, now, roots},
		{"client only", slices.Concat(client, chain), key, domains, now, roots},
		{"not valid yet", full, key, domains, now.Add(-2 * time.Minute), roots},
		{"expired", full, key, domains, now.Add(2 * time.Minute), roots},
		{"untrusted", input, key, domains, now, x509.NewCertPool()},
		{"missing issuer", cert, key, domains, now, roots},
		{"missing leaf", chain, key, domains, now, roots},
		{"multiple leaves", slices.Concat(full, cert), key, domains, now, roots},
		{"non-certificate", slices.Concat(full, key), key, domains, now, roots},
		{"trailing data", slices.Concat(full, []byte("garbage")), key, domains, now, roots},
		{"malformed block", slices.Concat([]byte("-----BEGIN CERTIFICATE-----\n"), full), key, domains, now, roots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Validate(tc.input, tc.key, tc.domains, tc.when, tc.roots); err == nil {
				t.Fatal("unexpected success")
			}
		})
	}
}
