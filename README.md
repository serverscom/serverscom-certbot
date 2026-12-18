# serverscom-certbot

Issue and renew Let's Encrypt certificates using Servers.com. Choose who manages the order and where the private key lives.

| Issuance method | On a host | In Kubernetes | Private key |
| --- | --- | --- | --- |
| DNS-01 via the Servers.com DNS API | [Certbot hooks](deploy/certbot/README.md) with `certbot renew` | [ACME DNS-01 webhook](deploy/chart/README.md) | Stays on the host or in the cluster |
| Managed Let's Encrypt via the Servers.com certificate API | [Standalone](#standalone-mode) or [Certbot installer](#certbot-installer-mode) with `serverscom-certbot sync` | [External issuer](deploy/issuer/README.md) | Also sent to Servers.com on creation |

## Managed certificates on a host

Servers.com handles validation and automatic renewal. This Go client validates the downloaded chain, checks the private key and requested domain names, and updates the files your service reads.

| Mode | First installation | After a renewal |
| --- | --- | --- |
| Standalone (default) | Write PEM files and run an optional deploy hook | Update the files and run the saved hook |
| Certbot installer | Run `certbot install` to configure Nginx or Apache and reload it | Update the files and run the saved hook, or reload the service with `systemctl` |

**[Schedule `serverscom-certbot sync`](#schedule-synchronization) in both modes.** Certbot uses the supplied file paths without registering a renewal configuration. These orders appear in `serverscom-certbot certificates` and stay outside `certbot certificates` and `certbot renew`.

## Kubernetes with cert-manager

Both integrations deliver a Kubernetes TLS Secret through a cert-manager `Certificate`. Each has its own Helm chart and examples. They share a container image and run independently of the host CLI.

- Use the [DNS-01 webhook](deploy/chart/README.md) with an ACME `ClusterIssuer`. cert-manager handles issuance and renewal. The webhook creates and removes only challenge TXT records.
- Use the [ServersComIssuer controller](deploy/issuer/README.md) for a managed order. Provision a dedicated ECDSA P-256 key and use `rotationPolicy: Never`. The controller checks the approved CSR against that key before sending it to the Servers.com certificate API. For renewal it fetches the new chain by the saved ID.

## Install the CLI

Download the binary for Linux or macOS (amd64 or arm64) and `SHA256SUMS` from [GitHub Releases](https://github.com/serverscom/serverscom-certbot/releases). On Linux amd64, run the following in a directory containing those two files.

```sh
sha256sum --check --ignore-missing SHA256SUMS &&
  sudo install -m 0755 serverscom-certbot-linux-amd64 /usr/local/bin/serverscom-certbot
serverscom-certbot --version
sudo install -d -m 0700 /etc/serverscom-certbot
```

The client uses the system CA store. For installer mode, also install Certbot and the matching web server plugin on the host. Check the available installers with `sudo certbot plugins`.

## Before requesting a certificate

1. Delegate the [DNS zone](https://developers.servers.com/api-documentation/v1/#tag/DNS-Domain/operation/ListDnsDomains) to Servers.com. The first `-d` must be the zone apex. Add subdomains or quoted wildcards with more `-d` flags. Use Punycode for internationalized names.
2. Store a **Read & write** API token in `/run/serverscom-certbot-issue.token` for the initial order. Put a separate **Read only** token in `/etc/serverscom-certbot/sync.token` for ongoing sync and imports. Each file should contain only the token, without the `Bearer` prefix. Use mode `0600` and the account that runs the client (root in these examples). `--token-file` takes precedence over `SERVERS_API_TOKEN`.
3. Plan a secure backup of `/etc/serverscom-certbot`. **New orders send the locally generated private key to Servers.com over HTTPS.** The [issuance API](https://developers.servers.com/api-documentation/v1/#tag/SSL-Certificate/operation/CreateALetsencryptSslCertificate) stores the key and never returns it. The default is ECDSA P-256. Use `--key-type rsa` for RSA 3072.

## Standalone mode

```sh
sudo serverscom-certbot certonly --standalone \
  --token-file /run/serverscom-certbot-issue.token \
  -d example.com -d '*.example.com'
sudo serverscom-certbot certificates
```

Running `certonly` without a mode flag defaults to standalone for a new order. The client writes `cert.pem`, `chain.pem`, `fullchain.pem` and `privkey.pem` under `/etc/serverscom-certbot/live/example.com/`. Point your TLS service at the stable paths. For example, an Nginx server block can use these directives.

```nginx
ssl_certificate     /etc/serverscom-certbot/live/example.com/fullchain.pem;
ssl_certificate_key /etc/serverscom-certbot/live/example.com/privkey.pem;
```

After editing the configuration, check it and reload Nginx. Use the local `install` command to save a hook for future updates.

```sh
sudo nginx -t && sudo systemctl reload nginx
sudo serverscom-certbot install --cert-name example.com --standalone \
  --deploy-hook 'nginx -t && systemctl reload nginx'
```

## Certbot installer mode

Choose one installer on a host with an existing virtual host for the domain. Certbot can edit the web server configuration and reload the service.

```sh
sudo serverscom-certbot --nginx \
  --token-file /run/serverscom-certbot-issue.token \
  -d example.com -d '*.example.com' \
  --vhost example.com --vhost www.example.com
```

For Apache, replace `--nginx` with `--apache`. These flags also work after `certonly`. By default, the installer targets the non-wildcard names in the order. Repeat `--vhost` to select specific hostnames covered by the certificate. The example uses a wildcard to cover `www.example.com` and configures only the two named hosts.

On the first deployment, Certbot handles the reload. Later updates use `systemctl reload nginx` or `systemctl reload apache2` by default. A saved `--deploy-hook` replaces that command, for example on a host where the Apache service is named `httpd`.

Use `install` to change how an existing local certificate is deployed without contacting Servers.com.

```sh
sudo serverscom-certbot install --cert-name example.com --nginx --vhost example.com
```

To return to file-only deployment, run `serverscom-certbot install --cert-name example.com --standalone --deploy-hook=''`. This leaves existing virtual host settings in place.

## Attach an existing certificate

Use a [ready Servers.com certificate](https://developers.servers.com/api-documentation/v1/#tag/SSL-Certificate/operation/GetALetsEncryptSslCertificate), its complete set of DNS names and the original unencrypted PEM key. Keep the key file private (`0600`). This operation uses only GET requests and copies the matching key into local storage.

```sh
sudo serverscom-certbot certonly \
  --token-file /etc/serverscom-certbot/sync.token \
  --certificate-id xkazOrbJ --key-path /secure/example.com.key \
  -d example.com -d '*.example.com'
```

## Schedule synchronization

Run a manual check, then install the [service](deploy/serverscom-certbot.service) and [timer](deploy/serverscom-certbot.timer) from a checkout of this repository.

```sh
sudo serverscom-certbot sync --token-file /etc/serverscom-certbot/sync.token
sudo install -m 0644 deploy/serverscom-certbot.service deploy/serverscom-certbot.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now serverscom-certbot.timer
sudo journalctl -u serverscom-certbot.service -n 50
```

The timer runs every five minutes with up to 30 seconds of jitter. You can also schedule the same `sync` command with cron. `serverscom-certbot renew` is an alias for `sync`.

The client reads [certificate events](https://developers.servers.com/api-documentation/v1/#tag/Event/operation/ListEvents) and fetches the latest chain by the saved certificate ID. It checks pending orders and retries failed deployments even without a new event. Unchanged files skip the reload. The client also checks all enabled orders daily and whenever the event feed fails. A feed error preserves the previous event checkpoint and returns a nonzero exit status even if direct downloads succeed.

## Docker

The GHCR image supports standalone mode on Linux amd64 and arm64. It contains a CA bundle and `/bin/sh`. Use the host binary for Certbot integration and service reloads. If the package is private, [authenticate to GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry) with an account that can read it.

Mount the **entire state directory** because `live/` contains relative links into `managed/`. The following example keeps container state separate from the host installation and mounts each token read-only.

```sh
image=ghcr.io/serverscom/serverscom-certbot:latest
sudo install -d -m 0700 /var/lib/serverscom-certbot

docker run --rm \
  --mount type=bind,src=/var/lib/serverscom-certbot,dst=/etc/serverscom-certbot \
  --mount type=bind,src=/run/serverscom-certbot-issue.token,dst=/run/api.token,readonly \
  "$image" certonly --token-file /run/api.token -d example.com

docker run --rm \
  --mount type=bind,src=/var/lib/serverscom-certbot,dst=/etc/serverscom-certbot \
  --mount type=bind,src=/etc/serverscom-certbot/sync.token,dst=/run/api.token,readonly \
  "$image" sync --token-file /run/api.token
```

Schedule the second command on the host. Both commands exit when finished. The image runs as root by default. With `--user`, the selected UID must own the state directory and token files.

## Storage and hooks

Use a separate `--config-dir` per account. The default is `/etc/serverscom-certbot`. Only one process can modify a directory at a time. `managed/<name>/` contains the key, order settings and certificate versions. The local name defaults to the first domain. Repeating `certonly` with the same name and domains reuses the saved ID and retains the installer unless you select another mode. Choose a new `--cert-name` for a different key or set of names.

Before switching the `live/<name>` link atomically, the client checks the chain of trust, validity period, exact DNS names and key match. Hooks run as the client user through `/bin/sh -c` with `PATH`, `RENEWED_LINEAGE` (the live directory) and `RENEWED_DOMAINS` (space-separated names). Use a trusted, repeatable command. A failed hook restores the previous link, though its external side effects may remain. Clear the saved hook with `--deploy-hook=''`.

## Recovery

| Situation | What to do |
| --- | --- |
| The order is pending | The client waits up to five minutes by default. Use `--wait=0` to return after submission. If polling times out, the saved ID lets `sync` finish the installation. |
| The create response was lost | Check the portal first. If the certificate exists, wait until it is ready, then repeat the command with `--certificate-id ID` and omit `--key-path` and `--key-type` to reuse the saved key. Only use `--retry-create` after confirming the order was never created. |
| A local order needs to be paused | Run `serverscom-certbot disable --cert-name example.com` to skip local sync while keeping files and remote renewals intact. Restore it with `serverscom-certbot enable --cert-name example.com`. |
| A renewal event was missed | Run `serverscom-certbot sync --full --token-file /etc/serverscom-certbot/sync.token` to check every enabled certificate immediately. |

## Development and releases

Build the CLI with Go 1.24 or newer. It uses only the standard library. The [Kubernetes integrations](webhook/) use a separate Go module requiring Go 1.27.4 or newer. The integration suite uses Docker to test standalone deployment, both Certbot installers and the DNS hooks against a local HTTPS API. No Servers.com credentials are required.

```sh
go build -trimpath -o bin/serverscom-certbot .
go vet ./...
go test -race ./...
sh tests/integration.sh
```

Run the Kubernetes tests separately with Go 1.27.4+ and check both charts with Helm.

```sh
(cd webhook && go test ./...)
helm lint deploy/chart
helm lint deploy/issuer
helm template serverscom-webhook deploy/chart --namespace cert-manager --set-string 'allowedZones[0]=example.com'
helm template serverscom-issuer deploy/issuer --set-string 'allowedZones[0]=example.com' --set-string 'tlsSecretNames[0]=example-com-tls'
```

To build all four binaries and `SHA256SUMS` locally, run `sh scripts/build-release.sh v1.2.3` with the desired version. The script writes to `bin/release/`.

Pushing a stable `vX.Y.Z` tag triggers the [release workflow](.github/workflows/ci.yml). After the checks pass, it publishes the CLI binaries and checksums to GitHub Releases. Both Linux images use the release tag and `latest` on GHCR.

- `ghcr.io/serverscom/serverscom-certbot`
- `ghcr.io/serverscom/serverscom-certbot-webhook`
