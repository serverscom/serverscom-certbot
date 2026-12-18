package main

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

type interruptedAPI struct {
	flowAPI
	creates int
}

func (s *interruptedAPI) Create(ctx context.Context, req api.CreateRequest) (api.Certificate, error) {
	s.creates++
	if s.creates == 1 {
		s.request = req
		return api.Certificate{}, io.ErrUnexpectedEOF
	}
	return s.flowAPI.Create(ctx, req)
}

func TestInterruptedOrder(t *testing.T) {
	s := &interruptedAPI{}
	dir := filepath.Join(t.TempDir(), "config")
	request := func(flags ...string) error {
		args := []string{"certonly", "-d", "example.com", "--config-dir", dir, "--wait=0"}
		return run(t.Context(), append(args, flags...), io.Discard, s, nil)
	}
	if err := request(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected uncertain submission, got %v", err)
	}
	key := s.request.PrivateKey
	if key == "" {
		t.Fatal("first request had no key")
	}
	if err := request(); err == nil || !strings.Contains(err.Error(), "--retry-create") || s.creates != 1 {
		t.Fatalf("expected a refusal to resubmit, got %v after %d POSTs", err, s.creates)
	}
	if err := request("--retry-create"); err != nil {
		t.Fatal(err)
	}
	if s.creates != 2 || s.request.PrivateKey != key {
		t.Fatal("explicit retry must submit exactly once with the original key")
	}
	if err := request(); err != nil || s.gets != 1 || s.creates != 2 {
		t.Fatalf("expected to resume with one GET, got %v (%d GETs, %d POSTs)", err, s.gets, s.creates)
	}
}

func TestPollingStopsAndKeepsOrder(t *testing.T) {
	s := &flowAPI{}
	args := []string{"certonly", "-d", "example.com", "--config-dir", filepath.Join(t.TempDir(), "config")}
	if err := run(t.Context(), append(args, "--wait=1ms"), io.Discard, s, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pending order should time out, got %v", err)
	}
	for _, status := range []string{"validation_timeout", "failed", "expired"} {
		s.cert.Status = status
		gets := s.gets
		err := run(t.Context(), append(args, "--wait=0"), io.Discard, s, nil)
		if err == nil || !strings.Contains(err.Error(), status) || s.gets != gets+1 {
			t.Fatalf("expected one GET and a terminal %q error, got %v", status, err)
		}
	}
}
