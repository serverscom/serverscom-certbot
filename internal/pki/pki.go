// Package pki creates local TLS keys and validates certificate downloads.
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// GenerateKey returns an unencrypted PEM key suitable for the Servers.com API.
func GenerateKey(keyType string) ([]byte, error) {
	var block pem.Block
	switch keyType {
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		block.Type = "EC PRIVATE KEY"
		block.Bytes, err = x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, err
		}
		block.Type = "RSA PRIVATE KEY"
		block.Bytes = x509.MarshalPKCS1PrivateKey(key)
	default:
		return nil, errors.New("key type must be ecdsa or rsa")
	}
	return pem.EncodeToMemory(&block), nil
}

// Bundle contains the PEM files ready to deploy and a SHA-256 digest of Fullchain.
type Bundle struct {
	Cert, Chain, Fullchain []byte
	Leaf                   *x509.Certificate
	Digest                 string
}

// Validate checks a certificate against the local key, requested SANs and trust
// anchors. Passing nil for roots selects the system trust store.
func Validate(chainPEM, keyPEM []byte, domains []string, now time.Time, roots *x509.CertPool) (*Bundle, error) {
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for data := bytes.TrimSpace(chainPEM); len(data) != 0; {
		block, rest := nextPEM(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid certificate chain PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid X.509 certificate")
		}
		if cert.IsCA {
			intermediates.AddCert(cert)
		} else if leaf != nil {
			return nil, errors.New("multiple leaf certificates")
		} else {
			leaf = cert
		}
		data = rest
	}
	if leaf == nil {
		return nil, errors.New("missing leaf certificate")
	}
	if len(domains) == 0 || !slices.Equal(dnsSet(leaf.DNSNames), dnsSet(domains)) ||
		len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		return nil, errors.New("certificate SANs do not match requested domains")
	}
	bundle := &Bundle{Leaf: leaf, Cert: certPEM(leaf)}
	if key, rest := nextPEM(bytes.TrimSpace(keyPEM)); key == nil || len(rest) != 0 {
		return nil, errors.New("invalid private key PEM")
	}
	if _, err := tls.X509KeyPair(bundle.Cert, keyPEM); err != nil {
		return nil, errors.New("invalid or mismatched private key")
	}

	paths, err := leaf.Verify(x509.VerifyOptions{
		CurrentTime:   now,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("verify server certificate: %w", err)
	}
	// Use only verified intermediates in TLS order, omitting the trust anchor.
	path := paths[0]
	for i := 1; i < len(path)-1; i++ {
		bundle.Chain = append(bundle.Chain, certPEM(path[i])...)
	}
	bundle.Fullchain = slices.Concat(bundle.Cert, bundle.Chain)
	bundle.Digest = fmt.Sprintf("%x", sha256.Sum256(bundle.Fullchain))
	return bundle, nil
}

// pem.Decode silently skips malformed blocks and arbitrary leading text.
func nextPEM(data []byte) (*pem.Block, []byte) {
	block, rest := pem.Decode(data)
	start := []byte("-----BEGIN ")
	if block == nil || len(block.Headers) > 0 || !bytes.HasPrefix(data, start) ||
		bytes.Count(data[:len(data)-len(rest)], start) != 1 {
		return nil, nil
	}
	return block, bytes.TrimSpace(rest)
}

func certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func dnsSet(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = strings.ToLower(name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
