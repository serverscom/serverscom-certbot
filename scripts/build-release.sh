#!/bin/sh
# Build the same four standalone executables locally and in GitHub Actions.
set -eu

version=${1:-}
out=${2:-bin/release}
if [ "$#" -gt 2 ] || [ "${version##*[!v0-9.]*}" != "$version" ] ||
    ! printf '%s\n' "$version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH [output-directory]" >&2
    exit 2
fi

mkdir -p "$out"
set --
for os in linux darwin; do
    for arch in amd64 arm64; do
        file=serverscom-certbot-$os-$arch
        CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
            -ldflags "-s -w -X main.version=$version" -o "$out/$file" .
        set -- "$@" "$file"
    done
done

# Use portable file names in the manifest, excluding any stale output files.
cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@" > SHA256SUMS
else
    shasum -a 256 "$@" > SHA256SUMS
fi
