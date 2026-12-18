# Development and releases

[All modes](../README.md)

## Build and test

Run commands from the repository root. The CLI uses Go 1.24 or newer and the standard library. The [cert-manager integrations](../webhook/) use a separate module with Go 1.27.4 or newer. The module shares the Servers.com client and certificate checks with the CLI.

```sh
go build -trimpath -o bin/serverscom-certbot .
go vet ./...
go test -race -cover ./...
(cd webhook && go vet ./... && go test -race -cover ./...)
helm lint deploy/chart
helm lint deploy/issuer
bash tests/helm-pages.sh
sh tests/integration.sh
```

The integration suite downloads build dependencies and starts isolated Docker containers. It exercises standalone deployment, Nginx, Apache, and a real Certbot install and renewal against [Pebble](https://github.com/letsencrypt/pebble). A local HTTPS server implements the Servers.com endpoints. DNS-01 tests use a local DNS server and check that other TXT records survive cleanup. No external API tokens are needed.

For local builds directly from source, use these Dockerfiles.

```sh
docker build -t serverscom-certbot:local .
docker build -f webhook/Dockerfile -t serverscom-certbot-webhook:local .
```

## Verify a release locally

Use Go 1.27.4 or newer, [GoReleaser](https://goreleaser.com/install/) v2.20.6, Docker with Buildx and `jq`. A snapshot builds all targets and loads the images into the local Docker daemon. It never publishes artifacts. The `--clean` flag replaces the generated `dist/` directory.

```sh
goreleaser check
goreleaser release --snapshot --clean
sh tests/snapshot.sh
```

[GoReleaser](../.goreleaser.yaml) uses the binaries it just built for both [release Dockerfiles](../packaging/). The snapshot test checks all four CLI checksums, both image architectures, the native CLI version, the CA bundle and webhook startup.

## Publish a release

Push a stable tag in the form `vX.Y.Z` on a tested commit. For example, after choosing an unused version, a maintainer can run the following commands.

```sh
git tag -a v1.2.3 -m "Release v1.2.3"
git push origin v1.2.3
```

The [GitHub Actions workflow](../.github/workflows/ci.yml) runs tests and a snapshot build on pull requests, pushes to `main` and version tags. Only a stable version tag starts publication. After the checks pass, GoReleaser pushes the images and creates a draft GitHub Release with the CLI binaries and checksums. The `chart-release` job attaches both Helm charts and publishes the draft. After that workflow succeeds, a separate workflow refreshes GitHub Pages from `main` using the published release assets.

| Destination | Contents |
| --- | --- |
| [GitHub Releases](https://github.com/serverscom/serverscom-certbot/releases) | Four CLI binaries for Linux and macOS on amd64 and arm64, their `SHA256SUMS` and two Helm chart archives |
| [Helm repository on GitHub Pages](https://serverscom.github.io/serverscom-certbot/) | Both charts and [index.yaml](https://serverscom.github.io/serverscom-certbot/index.yaml) for all stable releases |
| `ghcr.io/serverscom/serverscom-certbot` | Standalone CLI for Linux amd64 and arm64 |
| `ghcr.io/serverscom/serverscom-certbot-webhook` | DNS-01 webhook and managed external issuer for Linux amd64 and arm64 |

Each image receives the Git tag and `latest`. Pin an explicit version for deployments. Check the visibility of both GHCR packages after the first publish if users need anonymous pulls.

## Publish Helm charts

The Git tag is the single source of version information for both charts. Leave the placeholders in the source `Chart.yaml` files unchanged. The [packaging script](../scripts/package-charts.sh) reads both chart directories from the tagged commit and passes the release versions to Helm.

| Git tag | Helm chart version | `appVersion` | Default image tag |
| --- | --- | --- | --- |
| `v1.2.3` | `1.2.3` | `v1.2.3` | `v1.2.3` |

When testing a chart directly from a checkout, set `image.tag` to an available image. The source placeholder `v0.0.0` is for packaging only.

Set the Pages source to **GitHub Actions**. The [Pages workflow](../.github/workflows/helm-pages.yml) downloads the original archives from all published stable releases and serves them alongside `index.yaml`. It has read-only access to release assets. If an archive or the new release is missing, the current site stays in place. Retry a failed release job from its tag run. To rebuild the index from existing releases, run **Refresh Helm repository** on `main` from the Actions tab.

Follow the [Helm repository instructions](kubernetes.md) to check available versions.
