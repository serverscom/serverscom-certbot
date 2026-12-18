# Kubernetes with the Servers.com certificate API

[All modes](../README.md) · [Kubernetes overview](kubernetes.md) · [DNS-01 webhook](kubernetes-dns.md)

Use this method when **Servers.com manages Let's Encrypt issuance and renewal**. Each `ServersComIssuer` links one cert-manager `Certificate` and one dedicated TLS Secret to one managed order. The controller checks the certificate chain and returns it to cert-manager, which updates the Secret.

**A new order sends your private key to Servers.com over HTTPS.** The [managed certificate API](https://developers.servers.com/api-documentation/v1/#tag/SSL-Certificate/operation/CreateALetsencryptSslCertificate) requires the key and never returns it. Keep a secure backup. To keep the key within Kubernetes, use the [DNS-01 webhook](kubernetes-dns.md).

## Requirements

- Complete the [Kubernetes prerequisites](kubernetes.md#before-you-start). Enable the cert-manager admission webhook and Kubernetes [CRD validation rules](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/#validation-rules). The controller needs access to the Kubernetes API and HTTPS access to `api.servers.com`.
- Use OpenSSL to prepare the key. For manual approval, install [cmctl](https://cert-manager.io/docs/reference/cmctl/) and use an account authorized to approve requests.
- Install **one release per trusted workload namespace**. The controller can read each allowed TLS Secret and update CertificateRequest statuses in that namespace. Restrict who can create workloads, change Secrets, edit issuers and approve requests. Anyone who can mount the API token in a pod can use its Servers.com permissions directly.

## 1. Install the controller

Add the Helm repository and check which versions are available. These commands work from any directory.

```sh
helm repo add serverscom-certbot https://serverscom.github.io/serverscom-certbot/
helm repo update serverscom-certbot
helm search repo serverscom-certbot/serverscom-certbot-issuer --versions
```

Replace `workload` with an existing namespace, `example.com` with your zone and `/secure/serverscom.token` with your token file. The file should contain only the raw **Read & write** API token. Keep it out of Helm values and release history.

```sh
ns=workload
kubectl -n "$ns" create secret generic serverscom-api-token \
  --from-file=token=/secure/serverscom.token

helm upgrade --install serverscom-issuer serverscom-certbot/serverscom-certbot-issuer \
  --version 0.1.0 \
  --namespace "$ns" \
  --set-string 'allowedZones[0]=example.com' \
  --set-string 'tlsSecretNames[0]=example-com-tls' \
  --wait --timeout 5m
```

The first installation creates the cluster-wide [issuer CRD](../deploy/issuer/crds/serverscomissuers.yaml). Subsequent namespaces share that definition. If an administrator manages the CRD separately, add `--skip-crds` to the install command. [Helm leaves existing CRDs in place](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/) during upgrades and uninstall. Review CRD changes separately before upgrading the controller.

## 2. Prepare a dedicated TLS Secret

Create the Secret **before** applying the Certificate. Generate a fresh ECDSA P-256 key for this order in a protected directory outside the repository. If you already have a managed order, [restore its existing key and ID](#troubleshooting-and-recovery).

```sh
umask 077
keydir=$(mktemp -d) &&
openssl ecparam -name prime256v1 -genkey -noout -out "$keydir/tls.key" &&
kubectl -n "$ns" create secret generic example-com-tls \
  --type=kubernetes.io/tls \
  --from-file=tls.key="$keydir/tls.key" \
  --from-literal=tls.crt=''
```

Back up `$keydir/tls.key` securely, then remove the temporary copy. The TLS Secret needs both `tls.key` and `tls.crt`. Its initial `tls.crt` is empty, so Kubernetes may warn that it found no certificate PEM data. Check that the Secret was created. Wait for the Certificate to become ready before using it in a workload.

## 3. Request a certificate

The controller accepts only approved requests created by the configured cert-manager service account and owned by the bound Certificate. This chart grants no approval permissions. Check the cluster's [approval configuration](https://cert-manager.io/docs/usage/certificaterequest/#approval) before applying the examples. **An approved request can create a real order.**

Download the examples from the same chart version you installed. Keep this shell open for the remaining commands.

```sh
chartdir=$(mktemp -d) &&
helm pull serverscom-certbot/serverscom-certbot-issuer \
  --version 0.1.0 --untar --destination "$chartdir"
examples="$chartdir/serverscom-certbot-issuer/examples"
printf '%s\n' "$examples"
```

Edit `issuer.yaml` and `certificate.yaml` in the printed directory. Replace `example.com` in the issuer zone and both DNS names. Use the same namespace and Secret as above.

- `ServersComIssuer.spec.zone`, `certificateName` and `secretName` are immutable. Bind the issuer to a single Certificate by name. Its `issuerRef` must specify group `issuers.servers.com`, kind `ServersComIssuer` and the issuer's name.
- Include the zone apex in `dnsNames`. Additional names may be subdomains or wildcards in that zone. Only DNS names are supported. Omit the subject and common name.
- Keep `privateKey.algorithm: ECDSA`, `size: 256` and [`rotationPolicy: Never`](https://cert-manager.io/docs/usage/certificate/). cert-manager must reuse the prepared key for every request.

```sh
kubectl -n "$ns" apply -f "$examples/issuer.yaml"
kubectl -n "$ns" apply -f "$examples/certificate.yaml"
kubectl -n "$ns" get certificaterequests
```

## 4. Review and approve the request

For manual approval, replace the example request name with the one from the preceding command. Inspect its owner, issuer reference, names and public key.

```sh
request=example-com-1
kubectl -n "$ns" describe certificaterequest "$request"
kubectl -n "$ns" get certificaterequest "$request" -o jsonpath='{.spec.request}' \
  | openssl base64 -d -A | openssl req -noout -text
```

If the request matches your Certificate and key, approve it and wait for issuance.

```sh
cmctl approve -n "$ns" "$request"
kubectl -n "$ns" get serverscomissuers
kubectl -n "$ns" wait --for=condition=Ready --timeout=15m certificate/example-com
kubectl -n "$ns" get secret example-com-tls
```

[Use the TLS Secret](kubernetes.md#use-the-certificate) in your workload when the Certificate is ready.

## Renewal and limits

For unattended renewals, configure an approver such as [approver-policy](https://cert-manager.io/docs/policy/approval/approver-policy/) to restrict the issuer, namespace, requester and DNS names. The example's namespaced signer is `serverscomissuers.issuers.servers.com/workload.example-com`.

The controller records the managed order ID in `status.certificateID`. When cert-manager requests renewal, the new CertificateRequest also needs approval. The controller periodically fetches the existing order by ID and waits for a verified certificate with a later expiration. It reuses the same key and order. The current TLS Secret remains in use while the request is pending. A different key or set of names requires a new order with a separate issuer, Certificate and Secret.

## Troubleshooting and recovery

Check the request, issuer status and controller logs if issuance stalls.

```sh
kubectl -n "$ns" describe certificaterequest "$request"
kubectl -n "$ns" get serverscomissuer example-com -o yaml
kubectl -n "$ns" logs deployment/serverscom-certbot-issuer
```

To restore an existing order, recover the original key, names and TLS Secret. Set `spec.certificateID` on the issuer before applying the Certificate. The controller will verify the downloaded chain, names and public key before recording the ID. It refuses to overwrite an existing ID or submit a new order from a Secret that already contains a certificate.

If `status.submitting` stays true without a recorded ID after an interrupted submission, check the Servers.com portal before retrying. Look for an order named `k8s_` followed by the issuer's `metadata.uid` without hyphens. The API may have accepted the order even if its response was lost.

- **An order exists.** Confirm the order matches the intended names and key. Set `spec.certificateID` to its real ID, replacing the example below. Preserve this field in your manifests when restoring an issuer.

  ```sh
  kubectl -n "$ns" patch serverscomissuer example-com --type=merge \
    -p '{"spec":{"certificateID":"REPLACEWITHID"}}'
  ```

- **No order exists.** Only after confirming the submission failed and no request is still in flight, clear the submission flag. This allows another create attempt.

  ```sh
  kubectl -n "$ns" patch serverscomissuer example-com --subresource=status --type=merge \
    -p '{"status":{"submitting":false}}'
  ```

If the outcome is uncertain, leave the flag set to prevent duplicate orders. Deleting Kubernetes resources or uninstalling the chart does not delete or revoke the remote certificate.

## Chart settings

Inspect the published chart's values before changing the defaults.

```sh
helm show values serverscom-certbot/serverscom-certbot-issuer --version 0.1.0
```

| Value | Purpose |
| --- | --- |
| `allowedZones` | Exact zone names in lowercase without trailing dots. An empty list permits no zones. |
| `tlsSecretNames` | Names of dedicated TLS Secrets. The Role grants `get` only for these names. An empty list grants no Secret access. |
| `tokenSecretName` | Separate API token Secret, default `serverscom-api-token`. The pod mounts its `token` key read-only at `/var/run/serverscom/token`. |
| `certManager.namespace`, `certManager.serviceAccountName` | Identify the expected controller. Both default to `cert-manager`. |
| `image.repository`, `image.tag`, `image.pullPolicy` | Chart `0.1.0` pins `ghcr.io/serverscom/serverscom-certbot-webhook:v0.1.0` with pull policy `Always`. The chart runs the image's `issuer` command. Override the repository or tag as needed. |
| `imagePullSecrets`, `resources` | Registry Secret references and container resource requests and limits. |
