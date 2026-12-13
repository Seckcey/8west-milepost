#!/bin/sh
set -eu
umask 077
export LC_ALL=C

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
ROOT_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)
ARCH=${1:-}
VERSION=${2:-0.3.0-1}

case "$ARCH" in amd64|arm64) ;; *) echo "usage: $0 amd64|arm64 [version]" >&2; exit 2 ;; esac
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([+~-][A-Za-z0-9.]+)?$' \
  || { echo "invalid Debian version" >&2; exit 2; }
[ "$VERSION" = 0.3.0-1 ] \
  || { echo "this reviewed agent source must be packaged as 0.3.0-1" >&2; exit 2; }
for REQUIRED_COMMAND in ar awk cat chmod dirname dpkg-deb grep install mkdir mktemp rm stat tar; do
  command -v "$REQUIRED_COMMAND" >/dev/null 2>&1 || { echo "$REQUIRED_COMMAND is required" >&2; exit 1; }
done

BINARY="$ROOT_DIR/dist/milepost-agent-linux-$ARCH"
[ -f "$BINARY" ] && [ -x "$BINARY" ] || { echo "build $ARCH first with scripts/build.sh" >&2; exit 1; }
HELPER_BINARY="$ROOT_DIR/dist/milepost-helper-linux-$ARCH"
[ -f "$HELPER_BINARY" ] && [ -x "$HELPER_BINARY" ] || { echo "build helper $ARCH first with scripts/build.sh" >&2; exit 1; }

PACKAGE_TMP_DIR=$(mktemp -d)
case "$PACKAGE_TMP_DIR" in /tmp/*|/var/tmp/*) ;; *) echo "unexpected temporary directory" >&2; exit 1 ;; esac
cleanup() { rm -rf -- "$PACKAGE_TMP_DIR"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

PKG="$PACKAGE_TMP_DIR/pkg"
install -d -m 0755 \
  "$PKG" "$PKG/DEBIAN" \
  "$PKG/usr" "$PKG/usr/lib" "$PKG/usr/lib/milepost-agent" \
  "$PKG/lib" "$PKG/lib/systemd" "$PKG/lib/systemd/system" \
  "$PKG/etc" "$PKG/etc/milepost-agent"
mkdir -p "$ROOT_DIR/dist"
install -m 0755 "$BINARY" "$PKG/usr/lib/milepost-agent/milepost-agent"
install -m 0755 "$HELPER_BINARY" "$PKG/usr/lib/milepost-agent/milepost-helper"
install -m 0644 "$ROOT_DIR/systemd/milepost-agent.service" "$PKG/lib/systemd/system/milepost-agent.service"
install -m 0644 "$ROOT_DIR/systemd/milepost-agent-helper.service" "$PKG/lib/systemd/system/milepost-agent-helper.service"
install -m 0644 "$ROOT_DIR/systemd/milepost-agent-terminal@.service" "$PKG/lib/systemd/system/milepost-agent-terminal@.service"
install -m 0644 "$ROOT_DIR/systemd/milepost-agent-update-supervisor.service" "$PKG/lib/systemd/system/milepost-agent-update-supervisor.service"
install -m 0600 "$ROOT_DIR/packaging/helper-policy.json" "$PKG/etc/milepost-agent/helper-policy.json"
for SCRIPT in preinst postinst prerm postrm; do
  install -m 0755 "$ROOT_DIR/packaging/$SCRIPT" "$PKG/DEBIAN/$SCRIPT"
done
cat > "$PKG/DEBIAN/control" <<EOF
Package: milepost-agent
Version: $VERSION
Section: admin
Priority: optional
Architecture: $ARCH
Depends: ca-certificates, systemd, passwd, dpkg, apt
Maintainer: 8 West Ventures, LLC
Description: Milepost Linux native endpoint agent
 Outbound HTTPS telemetry and durable policy-gated endpoint operations.
EOF
printf '%s\n' /etc/milepost-agent/helper-policy.json > "$PKG/DEBIAN/conffiles"
chmod 0644 "$PKG/DEBIAN/control"
chmod 0644 "$PKG/DEBIAN/conffiles"

require_mode() {
  EXPECTED_MODE=$1
  ENTRY=$2
  ACTUAL_MODE=$(stat -c '%a' -- "$ENTRY")
  [ "$ACTUAL_MODE" = "$EXPECTED_MODE" ] \
    || { echo "package staging mode mismatch for $ENTRY: $ACTUAL_MODE" >&2; exit 1; }
}
for ARCHIVE_DIR in \
  "$PKG" "$PKG/DEBIAN" \
  "$PKG/usr" "$PKG/usr/lib" "$PKG/usr/lib/milepost-agent" \
  "$PKG/lib" "$PKG/lib/systemd" "$PKG/lib/systemd/system" \
  "$PKG/etc" "$PKG/etc/milepost-agent"; do
  require_mode 755 "$ARCHIVE_DIR"
done
require_mode 644 "$PKG/DEBIAN/control"
require_mode 644 "$PKG/DEBIAN/conffiles"
require_mode 755 "$PKG/usr/lib/milepost-agent/milepost-agent"
require_mode 755 "$PKG/usr/lib/milepost-agent/milepost-helper"
require_mode 644 "$PKG/lib/systemd/system/milepost-agent.service"
require_mode 644 "$PKG/lib/systemd/system/milepost-agent-helper.service"
require_mode 644 "$PKG/lib/systemd/system/milepost-agent-terminal@.service"
require_mode 644 "$PKG/lib/systemd/system/milepost-agent-update-supervisor.service"
require_mode 600 "$PKG/etc/milepost-agent/helper-policy.json"
for SCRIPT in preinst postinst prerm postrm; do
  require_mode 755 "$PKG/DEBIAN/$SCRIPT"
done

OUTPUT="$ROOT_DIR/dist/milepost-agent_${VERSION}_${ARCH}.deb"
# Debian 11 cannot unpack the zstd default on newer build hosts.
dpkg-deb --build --root-owner-group -Zxz "$PKG" "$OUTPUT"
MEMBERS=$(ar t "$OUTPUT")
[ "$MEMBERS" = 'debian-binary
control.tar.xz
data.tar.xz' ] || { echo "unexpected Debian archive members" >&2; exit 1; }

# Verify the built archive, not only the staging tree. These checks are intentionally suitable for
# the same unprivileged Debian/Ubuntu CI job that creates the artifact.
DATA_ARCHIVE_LIST=$(dpkg-deb --contents "$OUTPUT")
CONTROL_ARCHIVE_LIST=$(dpkg-deb --ctrl-tarfile "$OUTPUT" | tar -tvf -)
require_archive_entry() {
  ARCHIVE_LIST=$1
  EXPECTED_METADATA=$2
  EXPECTED_PATH=$3
  ACTUAL_METADATA=$(printf '%s\n' "$ARCHIVE_LIST" | awk -v expected="$EXPECTED_PATH" '
    $6 == expected { count++; metadata=$1 " " $2 }
    END { if (count == 1) print metadata; else print "entry-count=" count + 0 }
  ')
  [ "$ACTUAL_METADATA" = "$EXPECTED_METADATA" ] \
    || { echo "package archive metadata mismatch for $EXPECTED_PATH: $ACTUAL_METADATA" >&2; exit 1; }
}
for ARCHIVE_DIR in ./ ./usr/ ./usr/lib/ ./usr/lib/milepost-agent/ ./lib/ ./lib/systemd/ ./lib/systemd/system/ ./etc/ ./etc/milepost-agent/; do
  require_archive_entry "$DATA_ARCHIVE_LIST" "drwxr-xr-x root/root" "$ARCHIVE_DIR"
done
require_archive_entry "$DATA_ARCHIVE_LIST" "-rwxr-xr-x root/root" ./usr/lib/milepost-agent/milepost-agent
require_archive_entry "$DATA_ARCHIVE_LIST" "-rwxr-xr-x root/root" ./usr/lib/milepost-agent/milepost-helper
require_archive_entry "$DATA_ARCHIVE_LIST" "-rw-r--r-- root/root" ./lib/systemd/system/milepost-agent.service
require_archive_entry "$DATA_ARCHIVE_LIST" "-rw-r--r-- root/root" ./lib/systemd/system/milepost-agent-helper.service
require_archive_entry "$DATA_ARCHIVE_LIST" "-rw-r--r-- root/root" ./lib/systemd/system/milepost-agent-terminal@.service
if printf '%s\n' "$DATA_ARCHIVE_LIST" | grep -Fq './etc/milepost-agent/terminal-policy.json'; then
  echo "package must not own the local terminal switch" >&2
  exit 1
fi
require_archive_entry "$DATA_ARCHIVE_LIST" "-rw-r--r-- root/root" ./lib/systemd/system/milepost-agent-update-supervisor.service
require_archive_entry "$DATA_ARCHIVE_LIST" "-rw------- root/root" ./etc/milepost-agent/helper-policy.json
require_archive_entry "$CONTROL_ARCHIVE_LIST" "drwxr-xr-x root/root" ./
require_archive_entry "$CONTROL_ARCHIVE_LIST" "-rw-r--r-- root/root" ./control
require_archive_entry "$CONTROL_ARCHIVE_LIST" "-rw-r--r-- root/root" ./conffiles
for SCRIPT in preinst postinst prerm postrm; do
  require_archive_entry "$CONTROL_ARCHIVE_LIST" "-rwxr-xr-x root/root" "./$SCRIPT"
done
[ "$(dpkg-deb --field "$OUTPUT" Package)" = milepost-agent ] \
  && [ "$(dpkg-deb --field "$OUTPUT" Version)" = "$VERSION" ] \
  && [ "$(dpkg-deb --field "$OUTPUT" Architecture)" = "$ARCH" ] \
  || { echo "package archive control metadata mismatch" >&2; exit 1; }
echo "built $OUTPUT"
