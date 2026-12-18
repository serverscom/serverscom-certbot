#!/usr/bin/env bash
# Pages mirrors the exact files from public GitHub releases. Never repackage
# a chart here, since that would change the checksum users have already seen.
set -euo pipefail

out=${1:?Usage: helm-pages.sh OUTPUT_DIRECTORY [REQUIRED_TAG]}
required=${2:-}
mkdir -p "$out"
if [[ -n $(ls -A "$out") ]]; then
    echo "Expected an empty output directory" >&2
    exit 1
fi

releases=$(mktemp)
trap 'rm -f "$releases"' EXIT
gh api --paginate 'repos/{owner}/{repo}/releases?per_page=100' --jq '
    .[] | select(.draft == false and .prerelease == false)
    | [.tag_name, ([.assets[].name] | join(" "))] | @tsv
' > "$releases"

while IFS=$'\t' read -r tag assets; do
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    for name in serverscom-certbot-webhook serverscom-certbot-issuer; do
        archive="$name-${tag#v}.tgz"
        if [[ " $assets " != *" $archive "* ]]; then
            echo "Missing $archive in release $tag" >&2
            exit 1
        fi
        gh release download "$tag" --pattern "$archive" --dir "$out"
    done
    if [[ $required == "$tag" ]]; then required=""; fi
done < "$releases"

# A just-published release may take a moment to appear in the GitHub API.
# Never deploy an empty or stale repository in its place.
if [[ -n $required ]]; then
    echo "Release $required is not yet visible" >&2
    exit 1
fi
compgen -G "$out/*.tgz" >/dev/null || { echo "No released charts found" >&2; exit 1; }
helm repo index "$out"
cp packaging/helm/index.html "$out/index.html"
