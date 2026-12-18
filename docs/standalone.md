# Standalone CLI

[All modes](../README.md) · [Run in Docker](docker.md) · [Use Certbot](certbot.md)

Run the standalone CLI as a [host binary](#install-the-cli) or [in Docker](docker.md). Both use the same commands and support the same issuance method. Servers.com issues and renews the certificate. The CLI keeps your local PEM files up to date.

| Capability | Support |
| --- | --- |
| Issuance | Managed Let's Encrypt API. For direct ACME DNS-01 use the [Certbot hooks](certbot.md#dns-01-hooks). |
| Names | One delegated zone per order, including the apex. Add subdomains and wildcards as needed. |
| Keys | ECDSA P-256 or RSA 3072. New orders send the key to Servers.com. Imports keep the original key on the host. |
| Deployment | Linux and macOS binaries for amd64 and arm64. PEM files, optional shell hook and automatic rollback on hook failure. |
| Renewal | Schedule `serverscom-certbot sync`. The client checks events and downloads new chains. |

The examples below use Linux, root privileges and systemd. On macOS, schedule the same sync command with your preferred scheduler and set a reload hook for your application.

## Install the CLI

Download the binary for Linux or macOS (amd64 or arm64) and `SHA256SUMS` from [GitHub Releases](https://github.com/serverscom/serverscom-certbot/releases). On Linux amd64, run the following in a directory containing those two files.

```sh
sha256sum --check --ignore-missing SHA256SUMS &&
  sudo install -m 0755 serverscom-certbot-linux-amd64 /usr/local/bin/serverscom-certbot
serverscom-certbot --version
sudo install -d -m 0700 /etc/serverscom-certbot
```

On macOS, use the matching `darwin` binary. Check its digest with `shasum -a 256` against the matching line in `SHA256SUMS`. Before the first release, you can also [build from source](development.md#build-and-test) and install `bin/serverscom-certbot`.

The client uses the system CA store. Standalone mode works without Certbot. For web server installation, see the [Certbot guide](certbot.md).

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

For new orders, `certonly` defaults to standalone. After issuance, the client writes `cert.pem`, `chain.pem`, `fullchain.pem` and `privkey.pem` under `/etc/serverscom-certbot/live/example.com/`. Point your TLS service at the stable paths. For example, an Nginx server block can use these directives.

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

## Attach an existing certificate

Use a [ready Servers.com certificate](https://developers.servers.com/api-documentation/v1/#tag/SSL-Certificate/operation/GetALetsEncryptSslCertificate), its complete set of DNS names and the original unencrypted PEM key. Keep the key file private (`0600`). This operation uses only GET requests and copies the matching key into local storage.

```sh
sudo serverscom-certbot certonly \
  --token-file /etc/serverscom-certbot/sync.token \
  --certificate-id xkazOrbJ --key-path /secure/example.com.key \
  -d example.com -d '*.example.com'
```

## Schedule synchronization

The sync command needs only read access. Run a manual check, then install the [service](../deploy/serverscom-certbot.service) and [timer](../deploy/serverscom-certbot.timer) from a checkout of this repository.

```sh
sudo serverscom-certbot sync --token-file /etc/serverscom-certbot/sync.token
sudo install -m 0644 deploy/serverscom-certbot.service deploy/serverscom-certbot.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now serverscom-certbot.timer
sudo journalctl -u serverscom-certbot.service -n 50
```

The timer runs every five minutes with up to 30 seconds of jitter. You can also schedule the same `sync` command with cron. `serverscom-certbot renew` is an alias for `sync`.

The client reads [certificate events](https://developers.servers.com/api-documentation/v1/#tag/Event/operation/ListEvents) and fetches the latest chain by the saved certificate ID. It checks pending orders and retries failed deployments even without a new event. Unchanged files skip the reload. The client also checks all enabled orders daily and whenever the event feed fails. A feed error preserves the previous event checkpoint and returns a nonzero exit status even if direct downloads succeed.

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
