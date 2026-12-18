# Kubernetes with cert-manager

[All modes](../README.md) · [Managed certificate API](kubernetes-api.md) · [DNS-01 webhook](kubernetes-dns.md)

Both integrations give your workload a Kubernetes TLS Secret. Pick one method for each cert-manager `Certificate`. Neither requires Certbot, the host CLI or a sync job.

| What to choose | [Managed certificate API](kubernetes-api.md) | [DNS-01 webhook](kubernetes-dns.md) |
| --- | --- | --- |
| Who issues and renews? | Servers.com manages a Let's Encrypt order. The controller checks that order when cert-manager requests a certificate. | cert-manager talks to the ACME server. The webhook adds and removes challenge TXT records through Servers.com. |
| Where does the private key go? | You supply a dedicated ECDSA P-256 key. The controller sends it to Servers.com for the first order and reuses it for renewal. | cert-manager manages the key in Kubernetes. Servers.com receives only DNS challenge data. |
| Which names work? | Include the zone itself, such as `example.com`. You can add subdomains and wildcards. | You can request the zone itself, a subdomain or a wildcard independently. |
| What do I install? | One controller per trusted workload namespace. Bind one `ServersComIssuer` to each Certificate and approve each request. | One webhook per cluster. Configure an ACME `ClusterIssuer` for the allowed zones. |
| Where do I start? | [Install the external issuer](kubernetes-api.md#1-install-the-controller) | [Install the DNS-01 webhook](kubernetes-dns.md#1-install-the-webhook) |

## Before you start

1. Install [cert-manager with its CRDs](https://cert-manager.io/docs/installation/helm/) and [verify it is ready](https://cert-manager.io/docs/installation/verify/). Install Helm and configure `kubectl` for the target cluster.
2. Delegate your public DNS zone to Servers.com. Prepare a **Read & write** API token in a protected file. Each guide creates a Kubernetes Secret from that file.
3. If your registry requires authentication, configure `imagePullSecrets` in the release namespace.

## Find the Helm charts

Both charts include example manifests. You can install either chart and download its examples without cloning the project.

```sh
helm repo add serverscom-certbot https://serverscom.github.io/serverscom-certbot/
helm repo update serverscom-certbot
helm search repo serverscom-certbot/ --versions
```

Choose one chart and follow its guide.

- [Managed API](kubernetes-api.md#1-install-the-controller) uses `serverscom-certbot/serverscom-certbot-issuer`.
- [DNS-01](kubernetes-dns.md#1-install-the-webhook) uses `serverscom-certbot/serverscom-certbot-webhook`.

Each GitHub Release includes both charts. Pass the version **without the leading `v`** to Helm. For example, `--version 0.1.0` selects release `v0.1.0` and uses `ghcr.io/serverscom/serverscom-certbot-webhook:v0.1.0`. Set `image.repository` or `image.tag` to override it. Use the same chart version for installation and for downloading examples.

## Use the certificate

Wait for the Certificate to become ready. Point your Ingress or workload at the Secret named by `spec.secretName` in the same namespace. The examples use `example-com-tls`. Its `tls.crt` contains the certificate chain and `tls.key` contains the private key.

cert-manager updates this Secret after renewal. Check that the workload reloads the updated certificate. Applications that read the files only at startup need a restart.
