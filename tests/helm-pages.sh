#!/usr/bin/env bash
# Exercise the Pages publisher using local Git tags and a fake release store.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp" KUBECONFIG="$tmp/kubeconfig" HELM_CONFIG_HOME="$tmp/config"
export HELM_CACHE_HOME="$tmp/cache" HELM_DATA_HOME="$tmp/data"
export PATH="$tmp:$PATH" RELEASES="$tmp/releases" GITHUB_REPOSITORY=serverscom/serverscom-certbot

cat > "$tmp/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "$1 ${2:-}" in
    "api "*)
        shopt -s nullglob
        for tag in v0.2.0 v0.1.0; do
            assets=$(cd "$RELEASES/$tag" && printf '%s ' *.tgz)
            printf '%s\t%s\n' "$tag" "${assets% }"
        done ;;
    "release upload")
        [[ $# == 4 && ! -e "$RELEASES/$3/${4##*/}" ]] || { echo "Invalid upload: $*" >&2; exit 1; }
        cp "$4" "$RELEASES/$3/" ;;
    "release download")
        [[ $# == 7 && $4 == --pattern && $6 == --dir ]]
        cp "$RELEASES/$3/$5" "$7/" ;;
    *) echo "Unexpected gh command: $*" >&2; exit 1 ;;
esac
MOCK
chmod +x "$tmp/gh"

git init -q "$tmp/repo"
cp -R deploy scripts packaging "$tmp/repo/"
cd "$tmp/repo"
for tag in v0.1.0 v0.2.0; do
    mkdir -p "$RELEASES/$tag"
    # Distinguish files from the original tag from files in the latest checkout.
    for chart in deploy/chart deploy/issuer; do
        echo "$tag" > "$chart/source-tag.txt"
    done
    git add deploy
    git -c user.name=Test -c user.email=test@example.com commit -qm "$tag"
    git tag "$tag"
done

# Publish from scratch, recover a partial release, then reuse all four assets.
bash scripts/helm-pages.sh "$tmp/initial"
rm "$RELEASES/v0.2.0/serverscom-certbot-issuer-0.2.0.tgz"
bash scripts/helm-pages.sh "$tmp/partial"
out="$tmp/rebuilt"
bash scripts/helm-pages.sh "$out"
cmp packaging/helm/index.html "$out/index.html"
image=ghcr.io/serverscom/serverscom-certbot-webhook
for version in 0.1.0 0.2.0; do
    for name in serverscom-certbot-webhook serverscom-certbot-issuer; do
        archive="$name-$version.tgz"
        file="$out/$archive"
        cmp "$file" "$RELEASES/v$version/$archive"
        cmp "$file" "$tmp/partial/$archive"
        grep -F -- "- $archive" "$out/index.yaml" >/dev/null
        tar -xOf "$file" "$name/source-tag.txt" | grep -Fx "v$version" >/dev/null
        metadata=$(helm show chart "$file")
        grep -Fx "version: $version" <<< "$metadata" >/dev/null
        grep -Fx "appVersion: v$version" <<< "$metadata" >/dev/null
        helm template smoke "$file" | grep -F "image: \"$image:v$version\"" >/dev/null
        helm template smoke "$file" --set-string image.tag=custom | grep -F "image: \"$image:custom\"" >/dev/null
        echo "Verified $archive"
    done
done
