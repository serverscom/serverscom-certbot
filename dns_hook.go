package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type dnsProvider interface {
	PresentTXT(ctx context.Context, zone, fqdn, value string) error
	CleanUpTXT(ctx context.Context, zone, fqdn, value string) error
}

var dnsValidation = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)

// In hook mode Certbot owns the ACME account, keys, certificate and renewal.
// Restrict each invocation to the configured zone and the DNS-01 owner name.
func certbotDNS(ctx context.Context, dns dnsProvider, zone string, cleanup bool, delay time.Duration) error {
	if zone == "" || delay < 0 {
		return errors.New("supply --zone and a non-negative propagation delay")
	}
	host := os.Getenv("CERTBOT_IDENTIFIER")
	if host == "" {
		host = os.Getenv("CERTBOT_DOMAIN")
	}
	value := os.Getenv("CERTBOT_VALIDATION")
	if host == "" || !dnsValidation.MatchString(value) || os.Getenv("CERTBOT_TOKEN") != "" {
		return errors.New("expected Certbot DNS-01 identifier and validation environment")
	}
	// Validate the original strings before removing a wildcard or trailing
	// dot. Normalizing twice would admit "*.*.example.com" or "example.com..".
	names := options{domains: []string{zone, host}}
	if err := names.validate(); err != nil {
		return fmt.Errorf("invalid Certbot DNS challenge: %w", err)
	}
	// An apex identifier is folded into the zone by options.validate.
	zone = names.domains[0]
	fqdn := "_acme-challenge." + strings.TrimPrefix(names.domains[len(names.domains)-1], "*.")
	if len(fqdn) > 253 {
		return errors.New("DNS-01 record name is too long")
	}
	if cleanup {
		return dns.CleanUpTXT(ctx, zone, fqdn, value)
	}
	if err := dns.PresentTXT(ctx, zone, fqdn, value); err != nil {
		return err
	}
	// Certbot invokes the auth hook for each identifier before it submits
	// challenges. Waiting once covers concurrent apex and wildcard records.
	remaining, err := strconv.Atoi(os.Getenv("CERTBOT_REMAINING_CHALLENGES"))
	if delay == 0 || err == nil && remaining > 0 {
		return nil
	}
	select {
	case <-time.After(delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
