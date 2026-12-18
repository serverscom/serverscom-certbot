#!/bin/sh
# Build the production CLI, then exercise it in isolated Linux containers.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "$PWD/tests/.run-XXXXXX")
image="serverscom-certbot-test:${tmp##*-}"
cleanup() {
    rm -rf "$tmp"
    docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

export CGO_ENABLED=0 GOOS=linux
go build -trimpath -o "$tmp/serverscom-certbot" .
# Use Pebble's own pinned dependency graph without adding test tools to the CLI.
pebble=github.com/letsencrypt/pebble/v2@v2.10.0
echo 'module integration.test' > "$tmp/go.mod"
go mod download -C "$tmp" "$pebble"
go build -C "$(go env GOMODCACHE)/$pebble" -mod=readonly -trimpath -o "$tmp/" \
    ./cmd/pebble ./cmd/pebble-challtestsrv
docker build -q -t "$image" - < tests/Dockerfile
for mode in standalone nginx apache certbot; do
    echo "Testing $mode"
    docker run --rm --network none \
        -v "$tmp:/usr/local/bin:ro" \
        -v "$PWD/tests/smoke.py:/test/smoke.py:ro" \
        "$image" python3 smoke.py "$mode"
done
