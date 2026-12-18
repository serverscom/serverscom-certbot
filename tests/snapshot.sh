#!/bin/sh
# Check the files and tags GoReleaser will use, without pushing anything.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# GoReleaser assigns the GitHub asset names only when uploading raw binaries.
for os in linux darwin; do
    for arch in amd64 arm64; do
        name="serverscom-certbot-$os-$arch"
        path=$(jq -er --arg name "$name" '.[] | select(.name == $name) | .path' dist/artifacts.json)
        cp "$path" "$tmp/$name"
    done
done
cp dist/SHA256SUMS "$tmp/"
(
    cd "$tmp"
    test "$(wc -l < SHA256SUMS | tr -d ' ')" = 4
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c SHA256SUMS
    else
        shasum -a 256 -c SHA256SUMS
    fi
)
"$tmp/serverscom-certbot-$(go env GOHOSTOS)-$(go env GOHOSTARCH)" --version | grep -Fx 'serverscom-certbot snapshot'

image=ghcr.io/serverscom/serverscom-certbot
for arch in amd64 arm64; do
    for repo in "$image" "$image-webhook"; do
        test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$repo:snapshot-$arch")" = "linux/$arch"
    done
done
native=$(go env GOHOSTARCH)
docker run --rm --network none "$image:snapshot-$native" --version | grep -Fx 'serverscom-certbot snapshot'
docker run --rm --network none --entrypoint /bin/sh "$image:snapshot-$native" -c 'test -s /etc/ssl/certs/ca-certificates.crt'
docker run --rm --network none -e POD_NAMESPACE=cert-manager -e TOKEN_SECRET_NAME=token \
    -e GROUP_NAME=acme.servers.com "$image-webhook:snapshot-$native" --help > /dev/null
