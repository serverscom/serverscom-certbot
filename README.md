# serverscom-certbot

Issue and renew Let's Encrypt certificates for DNS zones hosted by Servers.com. Choose a mode for installation instructions and examples.

| Mode | Let's Encrypt via the Servers.com certificate API | ACME DNS-01 challenge via the Servers.com DNS API |
| --- | --- | --- |
| [Standalone CLI](docs/standalone.md) | `certonly` writes PEM files. Schedule `sync` for renewals. | Requires an ACME client. Use the [Certbot hooks](docs/certbot.md#dns-01-hooks). |
| [Docker](docs/docker.md) | Run the CLI in a container with a persistent volume. | The CLI image does not include an ACME client. |
| [Certbot](docs/certbot.md) | [Nginx or Apache installer](docs/certbot.md#managed-certificate-installer) with `serverscom-certbot sync` | [DNS hooks](docs/certbot.md#dns-01-hooks) with `certbot renew` |
| [Kubernetes with cert-manager](docs/kubernetes.md) | [ServersComIssuer](docs/kubernetes-api.md) retrieves renewals by order ID. | [DNS-01 webhook](docs/kubernetes-dns.md) with an ACME `ClusterIssuer` |
| **Private key** | A new order sends the key to Servers.com. Keep a local copy. | The key stays on the host or in the cluster. |

[Downloads](https://github.com/serverscom/serverscom-certbot/releases) · [Development and releases](docs/development.md)
