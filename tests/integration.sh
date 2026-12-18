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

CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/serverscom-certbot" .
docker build -q -t "$image" - < tests/Dockerfile
for mode in standalone nginx apache; do
    echo "Testing $mode"
    docker run --rm --network none \
        -v "$tmp/serverscom-certbot:/usr/local/bin/serverscom-certbot:ro" \
        -v "$PWD/tests/smoke.py:/test/smoke.py:ro" \
        "$image" python3 smoke.py "$mode"
done
