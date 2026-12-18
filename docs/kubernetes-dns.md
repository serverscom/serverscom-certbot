# Kubernetes with the Servers.com DNS-01 webhook

[All modes](../README.md) · [Kubernetes overview](kubernetes.md) · [Managed certificate API](kubernetes-api.md)

Use this method to **keep the private key in Kubernetes**. cert-manager issues and renews certificates through ACME. The webhook creates and removes DNS-01 challenge TXT records in Servers.com. You can request a domain, a single subdomain or a wildcard. The example uses Let's Encrypt staging.

## Requirements

- Complete the [Kubernetes prerequisites](kubernetes.md#before-you-start). Enable the cert-manager [CA injector](https://cert-manager.io/docs/concepts/ca-injector/) and Kubernetes [API aggregation](https://kubernetes.io/docs/tasks/extend-kubernetes/configure-aggregation-layer/).
- The API server must reach the webhook Service on port 443 (pod port 8443). The webhook needs access to the Kubernetes API and HTTPS access to `api.servers.com`.
- Install **one release per cluster** in the cert-manager [cluster resource namespace](https://cert-manager.io/docs/configuration/#cluster-resource-namespace), normally `cert-manager`. The chart creates an APIService, cluster RBAC and a RoleBinding in `kube-system`.

## 1. Install the webhook

Add the Helm repository and check which versions are available. These commands work from any directory.

```sh
helm repo add serverscom-certbot https://serverscom.github.io/serverscom-certbot/
helm repo update serverscom-certbot
helm search repo serverscom-certbot/serverscom-certbot-webhook --versions
```

Replace `example.com` with your zone and `/secure/serverscom-dns.token` with your token file. The file should contain only the raw **Read & write** API token. Keep it out of Helm values and release history.

```sh
kubectl -n cert-manager create secret generic serverscom-api-token \
  --from-file=token=/secure/serverscom-dns.token

helm upgrade --install serverscom-webhook serverscom-certbot/serverscom-certbot-webhook \
  --version 0.1.0 \
  --namespace cert-manager \
  --set-string 'allowedZones[0]=example.com' \
  --wait --timeout 5m

kubectl wait --for=condition=Available --timeout=2m apiservice/v1alpha1.acme.servers.com
```

The chart creates a private CA and a serving certificate for the webhook Service. The CA injector sets the APIService trust bundle. If the wait times out, check both resources.

```sh
kubectl describe apiservice v1alpha1.acme.servers.com
kubectl -n cert-manager describe certificate serverscom-certbot-webhook-tls
```

## 2. Configure a staging issuer

Download the examples from the same chart version you installed. Keep this shell open for the remaining commands.

```sh
chartdir=$(mktemp -d) &&
helm pull serverscom-certbot/serverscom-certbot-webhook \
  --version 0.1.0 --untar --destination "$chartdir"
examples="$chartdir/serverscom-certbot-webhook/examples"
printf '%s\n' "$examples"
```

Edit `clusterissuer.yaml` in the printed directory. Set an ACME contact email you control. Replace `example.com` in `selector.dnsZones` with the zone you allowed in Helm. Keep the webhook group `acme.servers.com` and solver `serverscom`. Leave `webhook.config` unset.

```sh
kubectl apply -f "$examples/clusterissuer.yaml"
kubectl wait --for=condition=Ready --timeout=2m clusterissuer/serverscom-staging
```

A `ClusterIssuer` can serve many namespaces. Use Kubernetes RBAC and a [cert-manager approval policy](https://cert-manager.io/docs/policy/) to control who can request certificates for those names. The zone list limits the webhook's DNS writes.

## 3. Request a certificate

Edit `certificate.yaml` in `$examples`. Replace both entries in `spec.dnsNames` with the names you need. Use your workload's namespace in place of `default`.

```sh
ns=default
kubectl -n "$ns" apply -f "$examples/certificate.yaml"
kubectl -n "$ns" wait --for=condition=Ready --timeout=10m certificate/example-com
kubectl -n "$ns" get secret example-com-tls
```

**Browsers do not trust staging certificates.** For production, create a separate ClusterIssuer with a new name, a distinct ACME account Secret and `https://acme-v02.api.letsencrypt.org/directory` as its server. Apply it, update `spec.issuerRef.name` on the Certificate and apply the Certificate again. Once ready, [use the TLS Secret](kubernetes.md#use-the-certificate) in your workload.

## Renewal and limits

cert-manager starts a new ACME order when renewal is due. Keep the webhook and its **Read & write** token available for every challenge. If issuance stalls, check the ACME resources and webhook logs.

```sh
kubectl -n "$ns" get orders,challenges
kubectl -n cert-manager logs deployment/serverscom-certbot-webhook
```

- Each resolved DNS zone must match an entry in `allowedZones` exactly. Add delegated child zones separately. The solver requires the direct challenge name, such as `_acme-challenge.example.com` for `*.example.com`. It rejects CNAME aliases.
- The solver requires `AllowAmbientCredentials=true` (the ClusterIssuer default) and a challenge `ResourceNamespace` equal to the webhook pod's namespace. The chart fixes the token Secret at installation.
- The chart lets the cert-manager service account create solver requests for `serverscom` in API group `acme.servers.com`. It gives the webhook the standard authentication reader and delegation bindings. Secret access is limited to `get` on the token Secret.

## Chart settings

Inspect the published chart's values before changing the defaults.

```sh
helm show values serverscom-certbot/serverscom-certbot-webhook --version 0.1.0
```

| Value | Purpose |
| --- | --- |
| `allowedZones` | Lowercase zones without wildcards or trailing dots. The default empty list authorizes none. |
| `tokenSecretName` | Existing Secret in the release namespace. Defaults to `serverscom-api-token` with key `token`. |
| `certManager.namespace`, `certManager.serviceAccountName` | Namespace and service account of the cert-manager controller. Both default to `cert-manager`. |
| `image.repository`, `image.tag`, `image.pullPolicy` | Chart `0.1.0` pins `ghcr.io/serverscom/serverscom-certbot-webhook:v0.1.0` with pull policy `Always`. Override the repository or tag as needed. |
| `imagePullSecrets` | Registry Secret references, e.g. `[{name: ghcr}]` for a private image. |
| `replicaCount`, `resources` | Deployment size and per-pod CPU and memory settings. |
