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

The [GitHub Actions workflow](../.github/workflows/ci.yml) runs tests and a snapshot build on pull requests, pushes to `main` and version tags. Only a version tag can start the publishing job. That job uses the repository's `GITHUB_TOKEN` with write access to contents and packages. It runs `goreleaser release --clean` after the checks pass.

| Destination | Contents |
| --- | --- |
| [GitHub Releases](https://github.com/serverscom/serverscom-certbot/releases) | Four CLI binaries for Linux and macOS on amd64 and arm64, plus `SHA256SUMS` |
| `ghcr.io/serverscom/serverscom-certbot` | Standalone CLI for Linux amd64 and arm64 |
| `ghcr.io/serverscom/serverscom-certbot-webhook` | DNS-01 webhook and managed external issuer for Linux amd64 and arm64 |

Each image receives the Git tag and `latest`. Pin an explicit version for deployments. Check the visibility of both GHCR packages after the first publish if users need anonymous pulls.
