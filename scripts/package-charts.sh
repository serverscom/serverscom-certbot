#!/usr/bin/env bash
# Package exactly one tagged release. The working tree may be on another ref.
set -euo pipefail

tag=${1:?Usage: package-charts.sh vX.Y.Z OUTPUT_DIRECTORY}
out=${2:?Missing output directory}
if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "Expected a stable tag in the form vX.Y.Z" >&2
    exit 1
fi

version=${tag#v}
mkdir -p "$out"
if [[ -n $(ls -A "$out") ]]; then
    echo "Expected an empty output directory" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive "refs/tags/$tag" deploy/chart deploy/issuer | tar -xf - -C "$work"

for dir in chart issuer; do
    chart="$work/deploy/$dir"
    helm lint "$chart" --strict
    helm package "$chart" --version "$version" --app-version "$tag" --destination "$out"
done

for name in serverscom-certbot-webhook serverscom-certbot-issuer; do
    helm template smoke "$out/$name-$version.tgz" > "$work/rendered.yaml"
    grep -Fq "image: \"ghcr.io/serverscom/serverscom-certbot-webhook:$tag\"" "$work/rendered.yaml"
done
