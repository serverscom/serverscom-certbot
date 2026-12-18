#!/usr/bin/env bash
# Package tagged charts offline, then build Pages from a read-only release store.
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
touch "$HOME/gh-called"
case "$1 ${2:-}" in
    "api "*)
        printf 'v0.3.0-rc.1\t\n'
        shopt -s nullglob
        for tag in v0.2.0 v0.1.0; do
            assets=$(cd "$RELEASES/$tag" && printf '%s ' *.tgz)
            printf '%s\t%s\n' "$tag" "${assets% }"
        done ;;
    "release download")
        [[ $# == 7 && $4 == --pattern && $6 == --dir ]]
        cp "$RELEASES/$3/$5" "$7/" ;;
    *) touch "$HOME/unexpected-gh"; echo "Unexpected gh command: $*" >&2; exit 1 ;;
esac
MOCK
chmod +x "$tmp/gh"

expect_failure() {
    if bash "$@" >/dev/null 2>&1; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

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
git tag v0.3.0  # Local tag without a corresponding release.
git tag v0.3.0-rc.1

expect_failure scripts/package-charts.sh v0.3.0-rc.1 "$tmp/invalid"
expect_failure scripts/package-charts.sh v01.2.3 "$tmp/invalid"
for tag in v0.1.0 v0.2.0; do
    bash scripts/package-charts.sh "$tag" "$RELEASES/$tag"
    archives=("$RELEASES/$tag"/*.tgz)
    [[ ${#archives[@]} == 2 ]]
done
expect_failure scripts/package-charts.sh v0.1.0 "$RELEASES/v0.1.0"
[[ ! -e "$tmp/gh-called" ]]
git diff --exit-code -- deploy

bash scripts/helm-pages.sh "$tmp/initial" v0.2.0
out="$tmp/rebuilt"
bash scripts/helm-pages.sh "$out"
cmp packaging/helm/index.html "$out/index.html"
archives=("$out"/*.tgz)
[[ ${#archives[@]} == 4 ]]
image=ghcr.io/serverscom/serverscom-certbot-webhook
for version in 0.1.0 0.2.0; do
    for name in serverscom-certbot-webhook serverscom-certbot-issuer; do
        archive="$name-$version.tgz"
        file="$out/$archive"
        cmp "$file" "$RELEASES/v$version/$archive"
        cmp "$file" "$tmp/initial/$archive"
        grep -F -- "- $archive" "$out/index.yaml" >/dev/null
        tar -xOf "$file" "$name/source-tag.txt" | grep -Fx "v$version" >/dev/null
        metadata=$(helm show chart "$file")
        grep -Fx "version: $version" <<< "$metadata" >/dev/null
        grep -Fx "appVersion: v$version" <<< "$metadata" >/dev/null
        helm template smoke "$file" | grep -F "image: \"$image:v$version\"" >/dev/null
        helm template smoke "$file" --set-string image.repository=example.invalid/chart,image.tag=custom |
            grep -F 'image: "example.invalid/chart:custom"' >/dev/null
        echo "Verified $archive"
    done
done

expect_failure scripts/helm-pages.sh "$tmp/missing-release" v0.3.0
rm "$RELEASES/v0.2.0/serverscom-certbot-issuer-0.2.0.tgz"
expect_failure scripts/helm-pages.sh "$tmp/missing-asset"
[[ ! -e "$tmp/unexpected-gh" ]]
