#!/usr/bin/env bash
# Build the Pages repository from published releases, including past versions.
set -euo pipefail

out=${1:?Usage: helm-pages.sh OUTPUT_DIRECTORY}
mkdir -p "$out"
if [[ -n $(ls -A "$out") ]]; then
    echo "Expected an empty output directory" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Download existing archives verbatim. Repacking the same version would change
# its checksum because Helm includes timestamps in the archive.
gh api --paginate 'repos/{owner}/{repo}/releases?per_page=100' --jq '
    .[] | select(.draft == false and .prerelease == false)
    | [.tag_name, ([.assets[].name] | join(" "))] | @tsv
' > "$work/releases"

while IFS=$'\t' read -r tag assets; do
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    version=${tag#v}
    src="$work/$tag"
    for dir in chart issuer; do
        component=$dir
        if [[ $dir == chart ]]; then component=webhook; fi
        name="serverscom-certbot-$component"
        archive="$name-$version.tgz"
        if [[ " $assets " == *" $archive "* ]]; then
            gh release download "$tag" --pattern "$archive" --dir "$out"
            continue
        fi

        # Use the exact source shipped with this release, never the main branch.
        mkdir -p "$src"
        git archive "refs/tags/$tag" "deploy/$dir" | tar -xf - -C "$src"
        chart="$src/deploy/$dir"
        sed "/^image:/,/^[^ ]/s/^  tag:.*/  tag: $tag/" "$chart/values.yaml" > "$work/values.yaml"
        mv "$work/values.yaml" "$chart/values.yaml"
        helm lint "$chart" --strict
        helm package "$chart" --version "$version" --app-version "$tag" --destination "$out"
        helm template smoke "$out/$archive" > "$work/rendered.yaml"
        grep -Fq "image: \"ghcr.io/serverscom/serverscom-certbot-webhook:$tag\"" "$work/rendered.yaml"
        gh release upload "$tag" "$out/$archive"
    done
done < "$work/releases"

# Refuse to replace a working repository with an empty one.
compgen -G "$out/*.tgz" >/dev/null || { echo "No released charts found" >&2; exit 1; }
helm repo index "$out"
cp packaging/helm/index.html "$out/index.html"
