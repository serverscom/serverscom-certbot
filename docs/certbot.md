# Certbot on a host

[All modes](../README.md) · [Standalone CLI](standalone.md)

Choose one workflow per certificate.

| Workflow | Who issues and renews? | Where is the private key? | What runs on a schedule? |
| --- | --- | --- | --- |
| [DNS-01 hooks](#dns-01-hooks) | Certbot requests certificates from Let's Encrypt | On the host | `certbot renew` |
| [Managed certificate installer](#managed-certificate-installer) | Servers.com manages the Let's Encrypt order | On the host and at Servers.com | `serverscom-certbot sync` |

## Install on the host

1. [Install the CLI](standalone.md#install-the-cli) on the same host as Certbot. The examples use `/usr/local/bin/serverscom-certbot`.
2. Install Certbot. On Debian, run the following commands.

   ```sh
   sudo apt-get update
   sudo apt-get install certbot
   sudo certbot --version
   ```

3. Delegate the DNS zone to Servers.com. Replace `example.com` with your zone throughout the examples. Use ASCII or Punycode and quote wildcard names.
4. Create the token directory with `sudo install -d -m 0700 /etc/serverscom-certbot`. Use root-owned files with permissions `0600` for the tokens described below. Put only the token in each file, without the `Bearer` prefix.

## DNS-01 hooks

Certbot manages the ACME account, key and certificate files. The Go CLI adds and removes DNS TXT records through the Servers.com API. This works for individual hosts and wildcards in one zone. You can request a subdomain alone. The hooks need no web server plugin.

### Issue a certificate

Save a **Read & write** API token in `/etc/serverscom-certbot/dns.token`. Keep it available for renewals. Certbot saves the hook commands, so pass the path and keep the token out of command arguments.

```sh
sudo certbot certonly --manual --preferred-challenges dns \
  --cert-name example.com \
  --manual-auth-hook '/usr/local/bin/serverscom-certbot dns-auth --zone example.com --token-file /etc/serverscom-certbot/dns.token --propagation-delay 60s' \
  --manual-cleanup-hook '/usr/local/bin/serverscom-certbot dns-cleanup --zone example.com --token-file /etc/serverscom-certbot/dns.token' \
  -d example.com -d '*.example.com'
sudo certbot certificates
```

Certbot supplies the identifier and validation value to each [manual hook](https://eff-certbot.readthedocs.io/en/stable/using.html#pre-and-post-validation-hooks). The auth hook waits after the final challenge. Increase the default 60 seconds if DNS changes take longer to appear. Cleanup removes only the matching value, preserving other challenges at the same name.

Configure your service to read `fullchain.pem` and `privkey.pem` from `/etc/letsencrypt/live/example.com/`. Use a Certbot deploy hook to reload the service after renewal.

### Test and schedule renewal

```sh
sudo certbot renew --cert-name example.com --dry-run
sudo systemctl enable --now certbot.timer
```

With Certbot's default server settings, the dry run uses Let's Encrypt staging and still creates and deletes real TXT records. The Debian timer runs `certbot renew` using the saved hooks. To check for renewal manually, run `sudo certbot renew --cert-name example.com`.

## Managed certificate installer

Servers.com validates the names, issues the certificate and renews it automatically. The CLI downloads and verifies the certificate. It calls `certbot install` once to configure existing Nginx or Apache virtual hosts and reload the service. These certificates stay outside `certbot certificates` and `certbot renew`.

### Install the web server plugin

Choose the plugin for your running web server. For Nginx on Debian, run the following commands.

```sh
sudo apt-get install python3-certbot-nginx
sudo certbot plugins
```

For Apache, install `python3-certbot-apache` instead. Confirm that your plugin appears in the list. Check the existing virtual hosts before continuing. Certbot can edit their configuration.

### Request and install a managed certificate

1. Save a **Read & write** token in `/run/serverscom-certbot-issue.token` for the initial order. Save a separate **Read only** token in `/etc/serverscom-certbot/sync.token` for synchronization.
2. Arrange a secure backup of `/etc/serverscom-certbot`. **New orders send the locally generated private key to Servers.com.** The API never returns it. If you already have a managed certificate and its original key, [attach the existing certificate](standalone.md#attach-an-existing-certificate) and use the local `install` command below.
3. For a new order, put the zone itself first. Add subdomains or wildcards with more `-d` flags. Use `--nginx` or `--apache`.

```sh
sudo serverscom-certbot certonly --nginx \
  --token-file /run/serverscom-certbot-issue.token \
  -d example.com -d '*.example.com' \
  --vhost example.com --vhost www.example.com
sudo serverscom-certbot certificates
```

By default, the installer selects the non-wildcard names in the order. Repeat `--vhost` to choose specific hostnames covered by the certificate. Here the wildcard covers `www.example.com`, and Certbot configures only the two named hosts.

### Keep the installed certificate current

[Schedule synchronization](standalone.md#schedule-synchronization) with the read-only token. The timer runs `serverscom-certbot sync` to check for renewals and update `/etc/serverscom-certbot/live/example.com/`. On later deployments, the CLI runs `systemctl reload nginx` or `systemctl reload apache2`. A saved `--deploy-hook` replaces that command, for example on systems that use `httpd`.

### Change the installer or recover an order

Use `install` to configure a locally stored managed certificate without contacting Servers.com.

```sh
sudo serverscom-certbot install --cert-name example.com --nginx --vhost example.com
```

To switch back to file-only deployment and clear the reload hook, run the command below. It leaves the existing virtual host configuration in place. Keep the sync timer enabled.

```sh
sudo serverscom-certbot install --cert-name example.com --standalone --deploy-hook=''
```

See [Recovery](standalone.md#recovery) for pending orders, lost API responses and missed renewal events.
