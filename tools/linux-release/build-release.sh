#!/usr/bin/env bash
# Build both reviewed Linux 0.3.0 Debian packages and a source-commit-bound release manifest.
set -euo pipefail
umask 077
export LC_ALL=C
export GOTOOLCHAIN=local

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$HERE/../.." && pwd -P)"
SOURCE_COMMIT="${1:-}"
VERSION="${2:-}"
OUT="${3:-}"
[[ -n "$SOURCE_COMMIT" && -n "$VERSION" && -n "$OUT" ]] || {
  echo 'usage: build-release.sh <source-commit> <package-version> <new-output-dir>' >&2
  exit 2
}
[[ "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo 'linux-release: invalid source commit' >&2; exit 1; }
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+~-][A-Za-z0-9.]+)?$ ]] \
  || { echo 'linux-release: invalid Debian package version' >&2; exit 1; }
[[ "$VERSION" == '0.3.0-1' ]] \
  || { echo 'linux-release: this reviewed agent source must be packaged as 0.3.0-1' >&2; exit 1; }
[[ ! -e "$OUT" && ! -L "$OUT" ]] || { echo 'linux-release: output path must not already exist' >&2; exit 1; }

cd "$ROOT"
[[ "$(git rev-parse HEAD)" == "$SOURCE_COMMIT" ]] \
  || { echo 'linux-release: checkout HEAD is not the reviewed combined release commit' >&2; exit 1; }
[[ -z "$(git status --porcelain=v1 --untracked-files=all -- \
  agent-linux tools/linux-release tools/native-release portal/lib/native_update.php)" ]] \
  || { echo 'linux-release: Linux agent or release-authority inputs have tracked or untracked changes' >&2; exit 1; }
git cat-file -e "${SOURCE_COMMIT}:agent-linux/go.mod" 2>/dev/null \
  || { echo 'linux-release: source commit does not contain the Linux agent' >&2; exit 1; }
[[ "$(go env GOVERSION)" == go1.26.10 ]] \
  || { echo 'linux-release: Go 1.26.10 is required for the native security rebuild' >&2; exit 1; }

mkdir -m 0700 -- "$OUT"
"$ROOT/agent-linux/scripts/build.sh" all
"$ROOT/agent-linux/scripts/package-deb.sh" amd64 "$VERSION"
"$ROOT/agent-linux/scripts/package-deb.sh" arm64 "$VERSION"

for arch in amd64 arm64; do
  source_package="$ROOT/agent-linux/dist/milepost-agent_${VERSION}_${arch}.deb"
  [[ -f "$source_package" && ! -L "$source_package" ]] \
    || { echo "linux-release: package build did not produce $arch" >&2; exit 1; }
  install -m 0644 -- "$source_package" "$OUT/milepost-agent-$arch.deb"
done

sha_amd64="$(sha256sum "$OUT/milepost-agent-amd64.deb" | awk '{print tolower($1)}')"
sha_arm64="$(sha256sum "$OUT/milepost-agent-arm64.deb" | awk '{print tolower($1)}')"
bytes_amd64="$(stat -c '%s' -- "$OUT/milepost-agent-amd64.deb")"
bytes_arm64="$(stat -c '%s' -- "$OUT/milepost-agent-arm64.deb")"
cat > "$OUT/linux-agent-release.json" <<JSON
{
  "kind": "milepost-linux-agent-release",
  "schemaVersion": "1.0.0",
  "sourceCommit": "$SOURCE_COMMIT",
  "agentVersion": "0.3.0",
  "packageVersion": "$VERSION",
  "artifacts": [
    {"architecture":"amd64","file":"milepost-agent-amd64.deb","package":"milepost-agent","version":"$VERSION","sha256":"$sha_amd64","bytes":$bytes_amd64},
    {"architecture":"arm64","file":"milepost-agent-arm64.deb","package":"milepost-agent","version":"$VERSION","sha256":"$sha_arm64","bytes":$bytes_arm64}
  ]
}
JSON
chmod 0644 "$OUT/linux-agent-release.json"
"$HERE/validate-bundle.sh" "$OUT" "$SOURCE_COMMIT"
echo "linux-release: built reviewed amd64+arm64 bundle at $OUT"
