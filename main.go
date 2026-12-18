// serverscom-certbot installs certificates issued and renewed by Servers.com.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/serverscom/serverscom-certbot/internal/api"
)

var version = "dev"

const usage = `Usage: serverscom-certbot COMMAND [options]
       serverscom-certbot [--standalone | --nginx | --apache] -d DOMAIN ...

  certonly       Request a managed Let's Encrypt certificate or resume an order
  install        Configure Certbot or standalone mode for a local certificate
  dns-auth       Present a DNS-01 challenge for a Certbot-managed order
  dns-cleanup    Remove the matching DNS-01 challenge after validation
  sync           Install issued and renewed certificates (alias: renew)
  certificates   List locally managed certificates without contacting the API
  disable        Skip a local certificate during sync, keeping all files
  enable         Resume synchronization for a disabled local certificate

Example:
  serverscom-certbot certonly -d example.com -d '*.example.com' --deploy-hook 'systemctl reload nginx'
  serverscom-certbot --nginx -d example.com
  serverscom-certbot install --cert-name example.com --apache
  serverscom-certbot sync

Standalone mode manages PEM files only. The nginx and apache modes call
Certbot to configure the server once. Servers.com renews these certificates.
For orders renewed by Certbot itself, use dns-auth and dns-cleanup as hooks.

The first domain must be a DNS zone delegated to Servers.com. New orders
send the generated private key to Servers.com. Use SERVERS_API_TOKEN or
--token-file. Sync only needs read access. See COMMAND --help for options.
`

type service interface {
	FindDomain(context.Context, string) (string, error)
	Create(context.Context, api.CreateRequest) (api.Certificate, error)
	Get(context.Context, string) (api.Certificate, error)
	Events(context.Context, time.Time, time.Time) ([]api.Event, error)
}

type manager struct {
	root  string
	api   service
	roots *x509.CertPool
	out   io.Writer
}

type options struct {
	modeFlags
	domains             []string
	name, keyType, hook string
	id, keyPath         string
	retry, hookSet      bool
	wait                time.Duration
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, nil, nil); err != nil {
		fmt.Fprintln(os.Stderr, "serverscom-certbot:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer, client service, roots *x509.CertPool) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(out, usage)
		return nil
	}
	if args[0] == "--version" || args[0] == "version" {
		fmt.Fprintln(out, "serverscom-certbot", version)
		return nil
	}
	cmd, flags := args[0], args[1:]
	if strings.HasPrefix(cmd, "-") {
		cmd, flags = "certonly", args
	}
	fs := flag.NewFlagSet("serverscom-certbot "+cmd, flag.ContinueOnError)
	fs.SetOutput(out)
	dnsHook := cmd == "dns-auth" || cmd == "dns-cleanup"
	var dir, zone string
	var delay time.Duration
	if !dnsHook {
		fs.StringVar(&dir, "config-dir", "/etc/serverscom-certbot", "private directory for state, keys and certificates")
	}
	var opts options
	var tokenFile string
	var full bool
	remote := cmd == "sync" || cmd == "renew" || cmd == "certonly" || dnsHook
	if remote {
		fs.StringVar(&tokenFile, "token-file", "", "private file containing the API token (overrides SERVERS_API_TOKEN)")
	}
	if cmd == "certonly" || cmd == "install" {
		opts.modeFlags.bind(fs)
		fs.StringVar(&opts.name, "cert-name", "", "local certificate name (default: first domain)")
		fs.Func("deploy-hook", "shell command on changes (after initial setup in Certbot mode)", func(hook string) error {
			opts.hook, opts.hookSet = hook, true
			return nil
		})
	}
	switch cmd {
	case "certonly":
		fs.Func("d", "DNS zone first, then repeat for each additional name or wildcard", func(d string) error {
			opts.domains = append(opts.domains, d)
			return nil
		})
		fs.StringVar(&opts.keyType, "key-type", "", "new key type: ecdsa (default) or rsa")
		fs.DurationVar(&opts.wait, "wait", 5*time.Minute, "time to wait for issuance (0 returns after submission)")
		fs.StringVar(&opts.id, "certificate-id", "", "attach an existing certificate or recover an interrupted request")
		fs.StringVar(&opts.keyPath, "key-path", "", "private key for an existing --certificate-id (never uploaded)")
		fs.BoolVar(&opts.retry, "retry-create", false, "resubmit only after confirming an interrupted order was not created")
	case "sync", "renew":
		fs.BoolVar(&full, "full", false, "fetch every managed certificate directly, bypassing events")
	case "dns-auth", "dns-cleanup":
		fs.StringVar(&zone, "zone", "", "delegated Servers.com DNS zone (required)")
		if cmd == "dns-auth" {
			fs.DurationVar(&delay, "propagation-delay", 60*time.Second, "wait after the final TXT record is added")
		}
	case "certificates", "install":
	case "disable", "enable":
		fs.StringVar(&opts.name, "cert-name", "", "local certificate name (required)")
	default:
		return fmt.Errorf("unknown command %q (see --help)", cmd)
	}
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (!dnsHook && dir == "") {
		return errors.New("unexpected positional arguments or empty --config-dir")
	}
	if cmd == "certonly" {
		if err := opts.validate(); err != nil {
			return err
		}
	}
	if cmd == "install" && (!localName.MatchString(opts.name) || !opts.selected()) {
		return errors.New("install requires --cert-name and one of --standalone, --nginx or --apache")
	}
	if client == nil && remote {
		token := os.Getenv("SERVERS_API_TOKEN")
		if tokenFile != "" {
			b, err := readPrivate(tokenFile)
			if err != nil {
				return err
			}
			token = string(b)
		}
		token = strings.TrimSpace(token)
		if token == "" || strings.ContainsAny(token, " \t\r\n") {
			return errors.New("provide a single API token via SERVERS_API_TOKEN or --token-file")
		}
		client = api.New(token)
	}

	if dnsHook {
		dns, ok := client.(dnsProvider)
		if !ok {
			return errors.New("DNS API unavailable")
		}
		return certbotDNS(ctx, dns, zone, cmd == "dns-cleanup", delay)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	lock, err := lockStore(root)
	if err != nil {
		return err
	}
	defer lock.Close()
	m := manager{root: root, api: client, roots: roots, out: out}
	switch cmd {
	case "certonly":
		return m.certonly(ctx, opts)
	case "install":
		return m.installLocal(ctx, opts)
	case "certificates":
		return m.list()
	case "disable", "enable":
		r, err := m.load(opts.name)
		if err != nil {
			return err
		}
		if r == nil {
			return fmt.Errorf("unknown certificate %q", opts.name)
		}
		r.Disabled = cmd == "disable"
		if err := m.save(r); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: local sync %sd\n", r.Name, cmd)
		return nil
	default:
		return m.sync(ctx, full)
	}
}

var (
	localName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}$`)
	dnsLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	resourceID = regexp.MustCompile(`^[A-Za-z0-9]+$`)
)

func (o *options) validate() error {
	if len(o.domains) == 0 {
		return errors.New("specify the DNS zone with -d, then optional subdomains with -d")
	}
	var domains []string
	for i, raw := range o.domains {
		d := strings.ToLower(strings.TrimSuffix(raw, "."))
		base := strings.TrimPrefix(d, "*.")
		if len(d) > 253 || !strings.Contains(base, ".") || net.ParseIP(base) != nil || (i == 0 && base != d) {
			return fmt.Errorf("invalid domain %q (first -d must be the zone apex)", raw)
		}
		for _, label := range strings.Split(base, ".") {
			if !dnsLabel.MatchString(label) {
				return fmt.Errorf("invalid DNS label in %q, use ASCII or Punycode", raw)
			}
		}
		if i > 0 {
			if d == domains[0] {
				continue
			}
			if !strings.HasSuffix(d, "."+domains[0]) {
				return fmt.Errorf("%q is outside zone %q", raw, domains[0])
			}
		}
		domains = append(domains, d)
	}
	slices.Sort(domains[1:])
	o.domains = slices.Compact(domains)
	if o.name == "" {
		o.name = o.domains[0]
	}
	if !localName.MatchString(o.name) || o.wait < 0 {
		return errors.New("invalid --cert-name or negative --wait")
	}
	if o.keyType != "" && o.keyType != "ecdsa" && o.keyType != "rsa" {
		return errors.New("--key-type must be ecdsa or rsa")
	}
	if o.id != "" && (!resourceID.MatchString(o.id) || o.retry || o.keyType != "") {
		return errors.New("invalid --certificate-id or incompatible --retry-create/--key-type")
	}
	if o.id == "" && o.keyPath != "" {
		return errors.New("--key-path requires --certificate-id")
	}
	_, err := o.modeFlags.resolve(o.domains)
	return err
}
