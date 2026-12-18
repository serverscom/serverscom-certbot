# Run the standalone CLI in Docker

[All modes](../README.md) · [Standalone CLI](standalone.md) · [Kubernetes](kubernetes.md)

The image runs the same standalone CLI as the host binary. Mount its state directory so each new container can reuse the saved key and order ID.

| Capability | Support |
| --- | --- |
| Issuance | Managed Let's Encrypt API on Linux amd64 and arm64. |
| Files | PEM files in a persistent bind mount. The generated key is also sent to Servers.com. |
| Renewal | Run a short-lived sync container on a schedule. |
| Service integration | Hooks run inside the container. Use the [host CLI](certbot.md) for Certbot plugins or host service reloads. |

## Install

Install [Docker Engine](https://docs.docker.com/engine/install/) and choose a published tag from [GitHub Releases](https://github.com/serverscom/serverscom-certbot/releases). Replace the example version with that tag. If the package is private, [authenticate to GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry) first.

```sh
image=ghcr.io/serverscom/serverscom-certbot:v1.2.3
docker pull "$image"
docker run --rm "$image" --version
sudo install -d -m 0700 /var/lib/serverscom-certbot
```

## Issue and renew

[Delegate the zone and prepare two tokens](standalone.md#before-requesting-a-certificate). Use a read-write token for creation and a read-only token for sync. Replace `example.com` with the zone apex. Back up the state directory, including its private key.

Mount the **entire state directory** because `live/` contains relative links into `managed/`. The following example mounts each token read-only.

```sh
docker run --rm \
  --mount type=bind,src=/var/lib/serverscom-certbot,dst=/etc/serverscom-certbot \
  --mount type=bind,src=/run/serverscom-certbot-issue.token,dst=/run/api.token,readonly \
  "$image" certonly --token-file /run/api.token -d example.com

docker run --rm \
  --mount type=bind,src=/var/lib/serverscom-certbot,dst=/etc/serverscom-certbot \
  --mount type=bind,src=/etc/serverscom-certbot/sync.token,dst=/run/api.token,readonly \
  "$image" sync --token-file /run/api.token
```

Schedule the second command every five minutes on the host, using the full image name in place of `"$image"`. Both commands exit when finished. The image runs as root by default. With `--user`, the selected UID must own the state directory and token files.

## Verify the files

```sh
sudo openssl x509 -in /var/lib/serverscom-certbot/live/example.com/fullchain.pem -noout -subject -dates
```

Configure the service to read `fullchain.pem` and `privkey.pem` from that directory. Reload it when the files change. See [storage and hooks](standalone.md#storage-and-hooks) and [recovery](standalone.md#recovery) for operational details.
