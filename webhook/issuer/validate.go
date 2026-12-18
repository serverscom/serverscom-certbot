package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// A managed order takes a private key, not a CSR. Bind the approved CSR to
// its exact Certificate and the explicitly provisioned key before uploading.
func validateRequest(r *cm.CertificateRequest, cert *cm.Certificate, secret, zone string) ([]string, error) {
	owner := metav1.GetControllerOf(r)
	if owner == nil || owner.APIVersion != "cert-manager.io/v1" || owner.Kind != "Certificate" ||
		owner.Name != cert.Name || owner.UID != cert.UID || cert.DeletionTimestamp != nil ||
		cert.Spec.IssuerRef != r.Spec.IssuerRef || cert.Spec.SecretName != secret {
		return nil, errors.New("request must belong to the configured Certificate and TLS Secret")
	}
	k := cert.Spec.PrivateKey
	if k == nil || k.RotationPolicy != cm.RotationPolicyNever || k.Algorithm != cm.ECDSAKeyAlgorithm || k.Size != 256 {
		return nil, errors.New("managed orders require ECDSA P-256 with rotationPolicy Never")
	}
	if cert.Spec.IsCA || r.Spec.IsCA || cert.Spec.CommonName != "" || cert.Spec.Subject != nil || cert.Spec.LiteralSubject != "" ||
		len(cert.Spec.IPAddresses)+len(cert.Spec.URIs)+len(cert.Spec.EmailAddresses)+len(cert.Spec.OtherNames) != 0 {
		return nil, errors.New("only DNS SANs are supported")
	}
	for _, usage := range r.Spec.Usages {
		switch usage {
		case cm.UsageDigitalSignature, cm.UsageKeyEncipherment, cm.UsageServerAuth:
		default:
			return nil, errors.New("unsupported TLS key usage")
		}
	}
	names := slices.Clone(cert.Spec.DNSNames)
	slices.Sort(names)
	if !slices.Contains(names, zone) || !strings.Contains(zone, ".") || len(slices.Compact(names)) != len(names) {
		return nil, errors.New("dnsNames must include the zone apex and contain no duplicates")
	}
	for _, name := range names {
		host := strings.TrimPrefix(name, "*.")
		if len(name) > 253 || (host != zone && !strings.HasSuffix(host, "."+zone)) {
			return nil, errors.New("DNS name outside issuer zone")
		}
		for _, label := range strings.Split(host, ".") {
			if len(validation.IsDNS1123Label(label)) != 0 {
				return nil, errors.New("invalid DNS name")
			}
		}
	}
	return names, nil
}

func matchingKey(csrPEM, keyPEM []byte, names []string) ([]byte, error) {
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected a single PEM CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid signed CSR")
	}
	slices.Sort(csr.DNSNames)
	if !slices.Equal(names, csr.DNSNames) || len(csr.Subject.Names)+len(csr.EmailAddresses)+len(csr.IPAddresses)+len(csr.URIs) != 0 {
		return nil, errors.New("CSR does not match the requested DNS names")
	}
	keyBlock, rest := pem.Decode(keyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("provision the TLS Secret with one PEM private key")
	}
	var key *ecdsa.PrivateKey
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		key, _ = x509.ParseECPrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		k, _ := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		key, _ = k.(*ecdsa.PrivateKey)
	}
	if key == nil || key.Curve != elliptic.P256() || !key.PublicKey.Equal(csr.PublicKey) {
		return nil, errors.New("the approved CSR does not match the configured ECDSA P-256 key")
	}
	// Re-encode to SEC1. Never forward additional Secret data, PEM headers,
	// or trailing input to the provider.
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, errors.New("cannot encode TLS key")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}
