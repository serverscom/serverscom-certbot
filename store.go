package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The private key and order record are saved together before submitting the
// order. Only the local administrator can set the command run on deployment.
type record struct {
	installPlan
	Configured bool      `json:"configured,omitempty"`
	Name       string    `json:"-"`
	ID         string    `json:"certificate_id,omitempty"`
	Domains    []string  `json:"domains"`
	Hook       string    `json:"deploy_hook,omitempty"`
	KeyType    string    `json:"key_type,omitempty"`
	Submitting bool      `json:"submitting,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	Deployed   string    `json:"deployed_sha256,omitempty"`
	Issued     time.Time `json:"issued,omitzero"`
	Expires    time.Time `json:"expires,omitzero"`
}

func (m manager) dir(name string) string  { return filepath.Join(m.root, "managed", name) }
func (m manager) live(name string) string { return filepath.Join(m.root, "live", name) }

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s must be a real directory owned by the current user without group or other write access", path)
	}
	return nil
}

// Lock the config directory itself. A crash or signal releases the lock.
func lockStore(root string) (*os.File, error) {
	if err := privateDir(root); err != nil {
		return nil, err
	}
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, fmt.Errorf("cannot lock %s (another instance running?): %w", root, err)
	}
	for _, sub := range []string{"managed", "live"} {
		if err := privateDir(filepath.Join(root, sub)); err != nil {
			dir.Close()
			return nil, err
		}
	}
	return dir, nil
}

func readPrivate(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("%s must be a private regular file owned by the current user (mode 0600 or 0400)", path)
	}
	return os.ReadFile(path)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func writeFile(path string, data []byte) error {
	parent := filepath.Dir(path)
	f, err := os.CreateTemp(parent, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(parent)
}

func writeJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

func (m manager) save(r *record) error {
	return writeJSON(filepath.Join(m.dir(r.Name), "order.json"), r)
}

func (m manager) register(r *record, key []byte) error {
	parent := filepath.Dir(m.dir(r.Name))
	temp, err := os.MkdirTemp(parent, ".order-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	if err := writeFile(filepath.Join(temp, "privkey.pem"), key); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(temp, "order.json"), r); err != nil {
		return err
	}
	if err := os.Rename(temp, m.dir(r.Name)); err != nil {
		return err
	}
	return syncDir(parent)
}

func (m manager) load(name string) (*record, error) {
	if !localName.MatchString(name) {
		return nil, fmt.Errorf("invalid local certificate name %q", name)
	}
	if _, err := os.Lstat(m.dir(name)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := privateDir(m.dir(name)); err != nil {
		return nil, err
	}
	b, err := readPrivate(filepath.Join(m.dir(name), "order.json"))
	if err != nil {
		return nil, err
	}
	r := &record{Name: name}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("%s: invalid order.json: %w", name, err)
	}
	o := options{domains: r.Domains, name: name, id: r.ID}
	if err := o.validate(); err != nil {
		return nil, fmt.Errorf("%s: invalid order.json: %w", name, err)
	}
	r.Domains = o.domains
	flags := modeFlags{nginx: r.Installer == "nginx", apache: r.Installer == "apache", hosts: r.VHosts}
	plan, planErr := flags.resolve(r.Domains)
	if planErr != nil || plan.Installer != r.Installer {
		return nil, fmt.Errorf("%s: invalid installer configuration in order.json", name)
	}
	r.installPlan = plan
	if (r.Submitting && r.ID != "") || (r.Deployed != "" && r.ID == "") {
		return nil, fmt.Errorf("%s: inconsistent certificate ID in order.json", name)
	}
	return r, nil
}

func (m manager) records() ([]*record, error) {
	entries, err := os.ReadDir(filepath.Join(m.root, "managed"))
	if err != nil {
		return nil, err
	}
	var records []*record
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name()[0] == '.' {
			continue
		}
		r, err := m.load(entry.Name())
		if err != nil {
			errs = append(errs, err)
		} else if r != nil {
			records = append(records, r)
		}
	}
	return records, errors.Join(errs...)
}

func (m manager) list() error {
	records, err := m.records()
	for _, r := range records {
		status := "awaiting issuance"
		switch {
		case r.Submitting:
			status = "unconfirmed create request"
		case r.ID == "":
			status = "not submitted"
		case r.Deployed != "":
			status = "expires " + r.Expires.UTC().Format(time.RFC3339)
		}
		if r.Disabled {
			status += " (sync disabled)"
		}
		fmt.Fprintf(m.out, "%s  id=%s  %s  %s  %s\n", r.Name, r.ID, r.mode(), status, m.live(r.Name))
	}
	if len(records) == 0 && err == nil {
		fmt.Fprintln(m.out, "No managed certificates.")
	}
	return err
}
