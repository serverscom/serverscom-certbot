# serverscom-certbot

Issue and renew Let's Encrypt certificates for DNS zones hosted by Servers.com.

| Mode | Servers.com Let's Encrypt API | ACME DNS-01 via Servers.com DNS |
| --- | --- | --- |
| **Standalone** ([binary](docs/standalone.md) or [Docker](docs/docker.md)) | ✓ `certonly` and `sync` | **Not supported** |
| [Certbot](docs/certbot.md) | ✓ [Nginx or Apache installer](docs/certbot.md#managed-certificate-installer) | ✓ [DNS hooks](docs/certbot.md#dns-01-hooks) |
| [cert-manager on Kubernetes](docs/kubernetes.md) | ✓ [`ServersComIssuer`](docs/kubernetes-api.md) | ✓ [DNS-01 webhook](docs/kubernetes-dns.md) |

**Private keys** are sent to Servers.com when creating a managed API order. With DNS-01, they stay on the host or in the cluster.

[Downloads](https://github.com/serverscom/serverscom-certbot/releases) · [Helm repository](https://serverscom.github.io/serverscom-certbot/) · [Development and releases](docs/development.md)
