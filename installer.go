package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/pki"
)

// The zero value also represents certificates created before installer support.
type installPlan struct {
	Installer string   `json:"installer,omitempty"`
	VHosts    []string `json:"vhosts,omitempty"`
}

type modeFlags struct {
	standalone, nginx, apache bool
	hosts                     []string
}

func (f *modeFlags) bind(fs *flag.FlagSet) {
	fs.BoolVar(&f.standalone, "standalone", false, "manage PEM files without Certbot (default for new certificates)")
	fs.BoolVar(&f.nginx, "nginx", false, "configure Nginx with the Certbot installer")
	fs.BoolVar(&f.apache, "apache", false, "configure Apache with the Certbot installer")
	fs.Func("vhost", "concrete server name to configure (repeatable, defaults to non-wildcard names)", func(host string) error {
		f.hosts = append(f.hosts, host)
		return nil
	})
}

func (f modeFlags) selected() bool {
	return f.standalone || f.nginx || f.apache
}

func (f modeFlags) resolve(domains []string) (installPlan, error) {
	var plan installPlan
	if f.nginx && f.apache || f.standalone && (f.nginx || f.apache) {
		return plan, errors.New("choose only one of --standalone, --nginx and --apache")
	}
	switch {
	case f.nginx:
		plan.Installer = "nginx"
	case f.apache:
		plan.Installer = "apache"
	case len(f.hosts) > 0:
		return plan, errors.New("--vhost requires --nginx or --apache")
	default:
		return plan, nil
	}

	// Select existing, concrete virtual hosts. Passing a literal wildcard to
	// an installer may require an interactive choice among unrelated sites.
	if len(f.hosts) == 0 {
		for _, d := range domains {
			if !strings.HasPrefix(d, "*.") {
				f.hosts = append(f.hosts, d)
			}
		}
	}
	names := x509.Certificate{DNSNames: domains}
	for _, raw := range f.hosts {
		host := strings.ToLower(strings.TrimSuffix(raw, "."))
		for _, label := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(label) {
				return plan, fmt.Errorf("invalid --vhost %q, use a concrete hostname", raw)
			}
		}
		if len(host) > 253 || names.VerifyHostname(host) != nil {
			return plan, fmt.Errorf("--vhost %q is not covered by the requested certificate", raw)
		}
		plan.VHosts = append(plan.VHosts, host)
	}
	slices.Sort(plan.VHosts)
	plan.VHosts = slices.Compact(plan.VHosts)
	return plan, nil
}

func (o options) configure(r *record) error {
	if o.hookSet {
		r.Hook = o.hook
	}
	if o.selected() {
		plan, err := o.modeFlags.resolve(r.Domains)
		if err != nil {
			return err
		}
		if plan.Installer != r.Installer || !slices.Equal(plan.VHosts, r.VHosts) {
			r.installPlan = plan
			r.Configured = false
		}
	}
	if r.needsInstall() {
		_, err := certbotPath()
		return err
	}
	return nil
}

func (r *record) needsInstall() bool {
	return r.Installer != "" && !r.Configured
}

func certbotPath() (string, error) {
	path, err := exec.LookPath("certbot")
	if err != nil {
		return "", errors.New("certbot not found in PATH, install Certbot and the web server plugin or choose --standalone")
	}
	return path, nil
}

// installLocal can switch an existing standalone deployment to an installer
// with no API token. Only a verified, complete live version is eligible.
func (m manager) installLocal(ctx context.Context, o options) error {
	r, err := m.load(o.name)
	if err != nil {
		return err
	}
	if r == nil || r.Deployed == "" {
		return fmt.Errorf("%s has no installed certificate, run certonly or sync first", o.name)
	}
	if err := o.configure(r); err != nil {
		return err
	}
	if r.Installer != "" {
		live := m.live(r.Name)
		chain, err := os.ReadFile(filepath.Join(live, "fullchain.pem"))
		if err != nil {
			return err
		}
		key, err := readPrivate(filepath.Join(m.dir(r.Name), "privkey.pem"))
		if err != nil {
			return err
		}
		b, err := pki.Validate(chain, key, r.Domains, time.Now(), m.roots)
		if err != nil {
			return err
		}
		if b.Digest != r.Deployed || !matches(live, bundleFiles(b)) {
			return errors.New("live files do not match the saved version, run sync --full first")
		}
		if err := m.runInstaller(ctx, r); err != nil {
			return err
		}
	}
	if err := m.save(r); err != nil {
		return err
	}
	fmt.Fprintf(m.out, "%s: using %s mode\n", r.Name, r.mode())
	return nil
}

func (r *record) mode() string {
	if r.Installer == "" {
		return "standalone"
	}
	return "certbot/" + r.Installer
}

func (m manager) runInstaller(ctx context.Context, r *record) error {
	path, err := certbotPath()
	if err != nil {
		return err
	}
	live := m.live(r.Name)
	args := []string{"install", "--non-interactive", "--no-redirect", "--installer", r.Installer,
		"--cert-path", filepath.Join(live, "cert.pem"),
		"--chain-path", filepath.Join(live, "chain.pem"),
		"--fullchain-path", filepath.Join(live, "fullchain.pem"),
		"--key-path", filepath.Join(live, "privkey.pem")}
	for _, host := range r.VHosts {
		args = append(args, "-d", host)
	}
	fmt.Fprintf(m.out, "%s: configuring %s via certbot install\n", r.Name, r.Installer)
	if err := m.runCommand(ctx, r, path, args...); err != nil {
		return fmt.Errorf("certbot install (%s): %w", r.Installer, err)
	}
	r.Configured = true
	return nil
}
