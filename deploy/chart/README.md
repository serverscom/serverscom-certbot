# Servers.com DNS-01 webhook for cert-manager

Use this Helm chart when **cert-manager manages issuance and renewal**. The webhook adds and removes ACME challenge TXT records through the Servers.com DNS API. cert-manager keeps the workload's private key and certificate in a Kubernetes TLS Secret. This flow runs independently of the [managed certificate CLI](../../README.md), so it needs neither Certbot nor a sync timer.

## Prerequisites

- Install cert-manager with its CRDs, controller and [CA injector](https://cert-manager.io/docs/concepts/ca-injector/). Kubernetes must support [API aggregation](https://kubernetes.io/docs/tasks/extend-kubernetes/configure-aggregation-layer/). The API server must be able to reach the webhook Service on port 443 (pod port 8443).
- Choose a public DNS zone delegated to Servers.com. The webhook needs a **Read & write** API token to update DNS records during every issuance and renewal. The webhook also needs access to the Kubernetes API and HTTPS access to `api.servers.com`.
- Install one release per cluster. The chart registers `v1alpha1.acme.servers.com` and creates cluster RBAC and a RoleBinding in `kube-system`. Use the cert-manager [cluster resource namespace](https://cert-manager.io/docs/configuration/#cluster-resource-namespace) for the Helm release and token Secret. It defaults to `cert-manager`.

## Install

Run these commands from the repository root. Replace the token file path, example zone and example version with your own values. The token file must contain only the raw API token. Keeping it in a separate Secret avoids putting credentials in Helm values and release history.

```sh
kubectl -n cert-manager create secret generic serverscom-api-token \
  --from-file=token=/secure/serverscom-dns.token

helm upgrade --install serverscom-webhook ./deploy/chart \
  --namespace cert-manager \
  --set-string 'allowedZones[0]=example.com' \
  --set-string image.tag=v1.2.3 \
  --wait --timeout 5m

kubectl wait --for=condition=Available --timeout=2m apiservice/v1alpha1.acme.servers.com
```

The chart creates a private CA and a serving certificate for the webhook Service. The CA injector populates the APIService trust bundle. If the APIService stays unavailable, inspect `kubectl describe apiservice v1alpha1.acme.servers.com` and the serving certificate with `kubectl -n cert-manager describe certificate serverscom-certbot-webhook-tls`.

## Request a staging certificate

Edit [clusterissuer.yaml](examples/clusterissuer.yaml) and [certificate.yaml](examples/certificate.yaml). Set an ACME contact email you control and replace `example.com` in the solver selector and both certificate names. Keep the selector's `dnsZones` aligned with `allowedZones`. The examples use Let's Encrypt staging, whose certificates browsers do not trust.

```sh
kubectl apply -f deploy/chart/examples/clusterissuer.yaml
kubectl wait --for=condition=Ready --timeout=2m clusterissuer/serverscom-staging
kubectl -n default apply -f deploy/chart/examples/certificate.yaml
kubectl -n default wait --for=condition=Ready --timeout=10m certificate/example-com
kubectl -n default get secret example-com-tls
```

Use the application's namespace in place of `default`. The resulting Secret belongs to that namespace. If issuance stalls, inspect `kubectl -n default get orders,challenges` and `kubectl -n cert-manager logs deployment/serverscom-certbot-webhook`.

For production, create a separate ClusterIssuer with a new name, a distinct ACME account Secret and `https://acme-v02.api.letsencrypt.org/directory` as its server. Update `spec.issuerRef.name` on the Certificate.

## Access and boundaries

The chart gives the cert-manager controller service account permission to create solver requests for `serverscom` in API group `acme.servers.com`. It grants the webhook the standard authentication reader and delegation bindings. Its namespaced Secret permission is limited to `get` on the configured token Secret.

- The solver requires `AllowAmbientCredentials=true` (the ClusterIssuer default) and a challenge `ResourceNamespace` equal to the webhook pod's namespace. The token Secret is fixed at installation. Leave `webhook.config` unset.
- Each resolved DNS zone must match an entry in `allowedZones` exactly. Include delegated child zones separately. A wildcard certificate for `*.example.com` uses `_acme-challenge.example.com`. The solver requires this direct challenge name and rejects CNAME aliases.
- **A ClusterIssuer can serve workloads across namespaces.** The zone list limits DNS writes by the solver. Use Kubernetes RBAC and a [cert-manager approval policy](https://cert-manager.io/docs/policy/) to restrict who can obtain certificates for those names. Protect the release namespace and token Secret accordingly.

## Chart settings

See [values.yaml](values.yaml) for all defaults.

| Value | Purpose |
| --- | --- |
| `allowedZones` | Array of lowercase zone names without wildcards or trailing dots. Configure at least one zone. The default empty list authorizes none. |
| `tokenSecretName` | Existing Secret in the release namespace. Defaults to `serverscom-api-token` with key `token`. |
| `certManager.namespace`, `certManager.serviceAccountName` | Namespace and service account of the cert-manager controller. Both default to `cert-manager`. |
| `image.repository`, `image.tag`, `image.pullPolicy` | Defaults to `ghcr.io/serverscom/serverscom-certbot-webhook:latest` with pull policy `Always`. Pin a published release tag in production. |
| `imagePullSecrets` | List of registry Secret references, e.g. `[{name: ghcr}]` for a private image. |
| `replicaCount`, `resources` | Deployment size and per-pod CPU and memory settings. |
