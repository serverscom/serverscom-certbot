package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

const hookValue = "aBcd0123-4_F567890123456789012345678901234A"

type dnsCall struct {
	action, zone, fqdn, value string
}

type hookClient struct {
	service   // A DNS hook must never call the certificate management API.
	calls     []dnsCall
	onPresent func()
	err       error
}

func (c *hookClient) PresentTXT(_ context.Context, zone, fqdn, value string) error {
	c.calls = append(c.calls, dnsCall{"auth", zone, fqdn, value})
	if c.onPresent != nil {
		c.onPresent()
	}
	return c.err
}

func (c *hookClient) CleanUpTXT(_ context.Context, zone, fqdn, value string) error {
	c.calls = append(c.calls, dnsCall{"cleanup", zone, fqdn, value})
	return c.err
}

func hookEnv(t *testing.T, identifier string) {
	t.Helper()
	t.Setenv("CERTBOT_IDENTIFIER", identifier)
	t.Setenv("CERTBOT_DOMAIN", "")
	t.Setenv("CERTBOT_TOKEN", "")
	t.Setenv("CERTBOT_VALIDATION", hookValue)
	t.Setenv("CERTBOT_REMAINING_CHALLENGES", "0")
}

func TestDNSHooks(t *testing.T) {
	for _, tc := range []struct{ identifier, legacy, want string }{
		{"*.ExAmple.com.", "ignored.invalid", "_acme-challenge.example.com"},
		{"example.com", "", "_acme-challenge.example.com"},
		{"*.WWW.example.com", "", "_acme-challenge.www.example.com"},
		{"", "Blog.EXAMPLE.COM.", "_acme-challenge.blog.example.com"},
	} {
		hookEnv(t, tc.identifier)
		t.Setenv("CERTBOT_DOMAIN", tc.legacy)
		c := new(hookClient)
		for _, action := range []string{"auth", "cleanup"} {
			args := []string{"dns-" + action, "--zone", "Example.COM."}
			if action == "auth" {
				args = append(args, "--propagation-delay", "0")
			}
			if err := run(t.Context(), args, io.Discard, c, nil); err != nil {
				t.Fatal(err)
			}
			want := dnsCall{action, "example.com", tc.want, hookValue}
			if len(c.calls) != 1 || c.calls[0] != want {
				t.Fatalf("got %+v, want %+v", c.calls, want)
			}
			c.calls = nil
		}
	}
}

func TestDNSHookWait(t *testing.T) {
	for _, tc := range []struct {
		remaining, delay string
		want             error
	}{
		{"0", "1h", context.Canceled}, {"", "1h", context.Canceled}, {"invalid", "1h", context.Canceled},
		{"2", "1h", nil}, {"0", "0", nil},
	} {
		hookEnv(t, "example.com")
		t.Setenv("CERTBOT_REMAINING_CHALLENGES", tc.remaining)
		// Interrupt immediately after the record is published. Only the
		// propagation wait should observe this cancellation.
		ctx, cancel := context.WithCancel(t.Context())
		c := &hookClient{onPresent: cancel}
		err := run(ctx, []string{"dns-auth", "--zone", "example.com", "--propagation-delay", tc.delay}, io.Discard, c, nil)
		cancel()
		if !errors.Is(err, tc.want) || len(c.calls) != 1 {
			t.Errorf("remaining=%q delay=%s: got %v, want %v", tc.remaining, tc.delay, err, tc.want)
		}
	}
}

func TestDNSHookRejectsInvalidInput(t *testing.T) {
	longHost := strings.Repeat(strings.Repeat("a", 57)+".", 4) + "example.com"
	for _, tc := range []struct{ zone, identifier, validation, token string }{
		{"", "example.com", hookValue, ""},
		{"*.example.com", "www.example.com", hookValue, ""},
		{"example.com..", "example.com", hookValue, ""},
		{"example.com", "", hookValue, ""},
		{"example.com", "badexample.com", hookValue, ""},
		{"example.com", "example.com.other", hookValue, ""},
		{"example.com", "*.*.example.com", hookValue, ""},
		{"example.com", "foo.*.example.com", hookValue, ""},
		{"example.com", "*.example.com..", hookValue, ""},
		{"example.com", "foo..example.com", hookValue, ""},
		{"example.com", longHost, hookValue, ""},
		{"example.com", "example.com", "short", ""},
		{"example.com", "example.com", hookValue[:42] + "=", ""},
		{"example.com", "example.com", hookValue, "http-01"},
	} {
		hookEnv(t, tc.identifier)
		t.Setenv("CERTBOT_VALIDATION", tc.validation)
		t.Setenv("CERTBOT_TOKEN", tc.token)
		c := new(hookClient)
		for _, cmd := range []string{"dns-auth", "dns-cleanup"} {
			args := []string{cmd, "--zone", tc.zone}
			if cmd == "dns-auth" {
				args = append(args, "--propagation-delay=0")
			}
			err := run(t.Context(), args, io.Discard, c, nil)
			if err == nil || len(c.calls) != 0 || strings.Contains(err.Error(), tc.validation) {
				t.Errorf("%s accepted invalid input or leaked validation data for %q in %q", cmd, tc.identifier, tc.zone)
			}
		}
	}
}

func TestDNSHookPropagatesProviderErrors(t *testing.T) {
	hookEnv(t, "example.com")
	c := &hookClient{err: errors.New("provider failed")}
	for _, cmd := range []string{"dns-auth", "dns-cleanup"} {
		if err := run(t.Context(), []string{cmd, "--zone", "example.com"}, io.Discard, c, nil); !errors.Is(err, c.err) {
			t.Errorf("%s: got %v, want provider error", cmd, err)
		}
	}
}
