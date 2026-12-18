# Certbot DNS-01 hooks for Servers.com

Use this mode when Certbot should manage the ACME account, private key, certificate files and renewals. The hooks create and remove DNS TXT records through the Servers.com API. The certificate key stays on the Certbot host.

In [Servers.com managed mode](../../README.md#certbot-installer-mode), Servers.com issues and renews the certificate and the Go client can call `certbot install` once to configure a web server. Choose one renewal workflow per certificate.

## Setup

1. Install Certbot and the [serverscom-certbot CLI](../../README.md#install-the-cli) on the same host. The example uses `/usr/local/bin/serverscom-certbot`.
2. Delegate the DNS zone to Servers.com. Use a single zone per order. All requested names must belong to that zone. Use ASCII or Punycode.
3. Save a Servers.com **Read & write** API token in `/etc/serverscom-certbot/dns.token`. Store only the token, without a `Bearer` prefix. Use a regular file owned by the account running Certbot (root here) with mode `0600`. Keep it available for future renewals. Certbot saves hook commands, so pass the path and keep the token itself out of command arguments.

## Issue a certificate

Replace `example.com` in the zone and domain arguments. Repeat `-d` for additional names. Quote wildcards to prevent shell expansion.

```sh
sudo certbot certonly --manual --preferred-challenges dns \
  --cert-name example.com \
  --manual-auth-hook '/usr/local/bin/serverscom-certbot dns-auth --zone example.com --token-file /etc/serverscom-certbot/dns.token --propagation-delay 60s' \
  --manual-cleanup-hook '/usr/local/bin/serverscom-certbot dns-cleanup --zone example.com --token-file /etc/serverscom-certbot/dns.token' \
  -d example.com -d '*.example.com'
```

Certbot supplies the identifier and validation value to each [manual hook](https://eff-certbot.readthedocs.io/en/stable/using.html#pre-and-post-validation-hooks). The auth hook waits after the final challenge for DNS propagation. Increase the default 60 seconds if necessary. Cleanup removes only the matching value and preserves concurrent challenges at the same name.

## Renew

```sh
sudo certbot certificates
sudo certbot renew --cert-name example.com --dry-run
sudo certbot renew --cert-name example.com
```

The dry run uses the staging CA with Certbot's default server settings and still creates and deletes real DNS records. Keep Certbot's normal renewal timer enabled. Use its deploy hooks to reload the service after renewal. This workflow needs no `serverscom-certbot sync` timer. With Certbot's default paths, the key and chain are under `/etc/letsencrypt/live/example.com/`.
