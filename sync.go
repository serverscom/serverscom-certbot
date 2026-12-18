package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type checkpoint struct {
	Until time.Time `json:"events_until"`
	Full  time.Time `json:"last_full_sync"`
	Retry []string  `json:"retry,omitempty"`
}

// Events are hints. Always fetch the current version by the saved local ID,
// never use event payloads as filenames, commands or certificate contents.
func (m manager) sync(ctx context.Context, direct bool) error {
	records, loadErr := m.records()
	records = slices.DeleteFunc(records, func(r *record) bool { return r.Disabled })
	if len(records) == 0 {
		return loadErr
	}
	var cp checkpoint
	state := filepath.Join(m.root, "sync.json")
	data, err := readPrivate(state)
	if err == nil {
		if err := json.Unmarshal(data, &cp); err != nil {
			fmt.Fprintln(m.out, "Invalid sync checkpoint, checking all certificates")
			cp = checkpoint{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	now := time.Now().UTC().Truncate(time.Second)
	full := direct || cp.Full.After(now) || now.Sub(cp.Full) >= 24*time.Hour
	check := make(map[string]bool)
	for _, id := range cp.Retry {
		check[id] = true
	}
	cp.Retry = nil
	alerts := make(map[string]string)
	var errs []error
	if !direct {
		// Freeze the upper bound during pagination. A small overlap tolerates
		// delayed events, and comparing the installed bundle makes replay safe.
		from := cp.Until.Add(-2 * time.Minute)
		if from.After(now) || now.Sub(from) > 24*time.Hour {
			from = now.Add(-24 * time.Hour)
			full = true
		}
		events, err := m.api.Events(ctx, from, now)
		if err != nil {
			full = true
			errs = append(errs, fmt.Errorf("events unavailable, checking all certificates: %w", err))
		} else {
			cp.Until = now
			for _, e := range events {
				id := e.CertificateID
				if id == "" {
					full = true
					continue
				}
				switch e.Name {
				case "ssl_certificate.issuing_finished", "ssl_certificate.renewal_finished":
					delete(alerts, id)
					check[id] = true
				case "ssl_certificate.renewal_failed", "ssl_certificate.issuing_failed",
					"ssl_certificate.expired", "ssl_certificate.removed":
					alerts[id] = e.Name
					check[id] = true
				case "ssl_certificate.expires_soon", "ssl_certificate.changed":
					check[id] = true
				}
			}
		}
	}

	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.ID == "" {
			errs = append(errs, fmt.Errorf("%s: order has no ID, resume with certonly", r.Name))
			continue
		}
		if alert := alerts[r.ID]; alert != "" {
			errs = append(errs, fmt.Errorf("%s: %s", r.Name, alert))
		}
		_, statErr := os.Stat(filepath.Join(m.live(r.Name), "fullchain.pem"))
		if full || check[r.ID] || r.needsInstall() || r.Deployed == "" || statErr != nil || r.Expires.Sub(now) <= 24*time.Hour {
			cert, err := m.api.Get(ctx, r.ID)
			if err == nil {
				err = m.apply(ctx, r, cert)
			}
			if err != nil || pending(cert.Status) {
				cp.Retry = append(cp.Retry, r.ID)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", r.Name, err))
			}
		}
		if r.Deployed != "" && !r.Expires.After(now) {
			errs = append(errs, fmt.Errorf("%s: local certificate expired %s", r.Name, r.Expires.Format(time.RFC3339)))
		} else if r.Deployed != "" && r.Expires.Sub(now) <= 7*24*time.Hour {
			fmt.Fprintf(m.out, "WARNING: %s expires %s\n", r.Name, r.Expires.Format(time.RFC3339))
		}
	}
	// Commit window and retry list together so an individual failed GET or
	// reload cannot lose an event or block other managed names.
	if full {
		cp.Full = now
	}
	if loadErr == nil {
		errs = append(errs, writeJSON(state, cp))
	}
	return errors.Join(append(errs, loadErr)...)
}
