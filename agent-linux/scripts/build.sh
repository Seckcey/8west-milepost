#!/bin/sh
set -eu
umask 077

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)
DIST_DIR="$ROOT_DIR/dist"
TARGET=${1:-all}
BUILD_TMP_FILE=
HELPER_TMP_FILE=

cleanup() {
  [ -z "$BUILD_TMP_FILE" ] || rm -f -- "$BUILD_TMP_FILE"
  [ -z "$HELPER_TMP_FILE" ] || rm -f -- "$HELPER_TMP_FILE"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

case "$TARGET" in
  all) ARCHES="amd64 arm64" ;;
  amd64|arm64) ARCHES="$TARGET" ;;
  *) echo "usage: $0 [all|amd64|arm64]" >&2; exit 2 ;;
esac

command -v go >/dev/null 2>&1 || { echo "Go toolchain is required" >&2; exit 1; }
# Pin the release compiler without raising the module's supported language version.
export GOTOOLCHAIN=local
[ "$(go env GOVERSION)" = go1.26.10 ] || { echo "Go 1.26.10 is required for the native security rebuild" >&2; exit 1; }
mkdir -p -- "$DIST_DIR"
chmod 0700 "$DIST_DIR"

cd "$ROOT_DIR"
go test -timeout 2m ./...
go vet ./...

check_build_tags() {
  METADATA=$(go version -m "$1")
  if printf '%s\n' "$METADATA" | grep -Eq '^[[:space:]]*build[[:space:]]+-tags(=|[[:space:]]|$)'; then
    echo "release binaries must not use build tags" >&2
    exit 1
  fi
}

for ARCH in $ARCHES; do
  FINAL="$DIST_DIR/milepost-agent-linux-$ARCH"
  BUILD_TMP_FILE=$(mktemp "$DIST_DIR/.milepost-agent-$ARCH.XXXXXX")
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$BUILD_TMP_FILE" .
  [ "$(go version -m "$BUILD_TMP_FILE" | awk 'NR == 1 {print $NF}')" = go1.26.10 ] \
    || { echo "agent binary does not embed Go 1.26.10" >&2; exit 1; }
  check_build_tags "$BUILD_TMP_FILE"
  chmod 0755 "$BUILD_TMP_FILE"
  mv -f -- "$BUILD_TMP_FILE" "$FINAL"
  BUILD_TMP_FILE=
  HELPER_FINAL="$DIST_DIR/milepost-helper-linux-$ARCH"
  HELPER_TMP_FILE=$(mktemp "$DIST_DIR/.milepost-helper-$ARCH.XXXXXX")
  CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$HELPER_TMP_FILE" ./cmd/milepost-helper
  [ "$(go version -m "$HELPER_TMP_FILE" | awk 'NR == 1 {print $NF}')" = go1.26.10 ] \
    || { echo "helper binary does not embed Go 1.26.10" >&2; exit 1; }
  check_build_tags "$HELPER_TMP_FILE"
  chmod 0755 "$HELPER_TMP_FILE"
  mv -f -- "$HELPER_TMP_FILE" "$HELPER_FINAL"
  HELPER_TMP_FILE=
  echo "built $FINAL"
  echo "built $HELPER_FINAL"
done
