#!/usr/bin/env bash
# Validate both Linux L1 packages and their source-bound manifest without extracting or executing payloads.
set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BUNDLE="${1:-}"
EXPECTED_COMMIT="${2:-}"
[[ -n "$BUNDLE" && -n "$EXPECTED_COMMIT" ]] || {
  echo "usage: validate-bundle.sh <bundle-dir> <expected-source-commit>" >&2
  exit 2
}
for command in ar php dpkg-deb sha256sum stat tar; do
  command -v "$command" >/dev/null 2>&1 || { echo "linux-release: $command is required" >&2; exit 1; }
done
[[ "$EXPECTED_COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo 'linux-release: invalid source commit' >&2; exit 1; }
[[ -d "$BUNDLE" && ! -L "$BUNDLE" ]] || { echo 'linux-release: bundle directory is missing or unsafe' >&2; exit 1; }

manifest="$BUNDLE/linux-agent-release.json"
[[ -f "$manifest" && ! -L "$manifest" ]] || { echo 'linux-release: release manifest is missing or unsafe' >&2; exit 1; }
mapfile -t records < <(php "$HERE/release.php" inspect-manifest "$BUNDLE" "$EXPECTED_COMMIT")
(( ${#records[@]} == 4 )) || { echo 'linux-release: manifest inspection was incomplete' >&2; exit 1; }

declare -A seen=()
for record in "${records[@]}"; do
  IFS=$'\t' read -r kind arch file expected_sha expected_bytes package version extra <<<"$record"
  [[ "$kind" == artifact ]] || continue
  [[ -z "${extra:-}" && ( "$arch" == amd64 || "$arch" == arm64 ) ]] \
    || { echo 'linux-release: invalid artifact record' >&2; exit 1; }
  [[ -z "${seen[$arch]:-}" ]] || { echo "linux-release: duplicate $arch artifact" >&2; exit 1; }
  seen[$arch]=1
  package_path="$BUNDLE/$file"
  [[ -f "$package_path" && ! -L "$package_path" ]] \
    || { echo "linux-release: package is missing or unsafe: $file" >&2; exit 1; }
  actual_bytes="$(stat -c '%s' -- "$package_path")"
  actual_sha="$(sha256sum "$package_path" | awk '{print tolower($1)}')"
  [[ "$actual_bytes" == "$expected_bytes" ]] \
    || { echo "linux-release: package size mismatch: $file" >&2; exit 1; }
  [[ "$actual_sha" == "$expected_sha" ]] \
    || { echo "linux-release: package SHA-256 mismatch: $file" >&2; exit 1; }
  members=$(ar t "$package_path")
  [[ "$members" == $'debian-binary\ncontrol.tar.xz\ndata.tar.xz' ]] \
    || { echo "linux-release: unexpected Debian archive members: $file" >&2; exit 1; }
  [[ "$(dpkg-deb --field "$package_path" Package)" == "$package" \
      && "$(dpkg-deb --field "$package_path" Version)" == "$version" \
      && "$(dpkg-deb --field "$package_path" Architecture)" == "$arch" ]] \
    || { echo "linux-release: Debian metadata mismatch: $file" >&2; exit 1; }

  contents="$(dpkg-deb --contents "$package_path")" \
    || { echo "linux-release: unreadable Debian data archive: $file" >&2; exit 1; }
  grep -Eq ' \./usr/lib/milepost-agent/milepost-agent$' <<<"$contents" \
    || { echo "linux-release: package binary is missing: $file" >&2; exit 1; }
  grep -Eq ' \./usr/lib/milepost-agent/milepost-helper$' <<<"$contents" \
    || { echo "linux-release: helper binary is missing: $file" >&2; exit 1; }
  grep -Eq ' \./lib/systemd/system/milepost-agent.service$' <<<"$contents" \
    || { echo "linux-release: package unit is missing: $file" >&2; exit 1; }
  grep -Eq ' \./lib/systemd/system/milepost-agent-helper.service$' <<<"$contents" \
    || { echo "linux-release: helper unit is missing: $file" >&2; exit 1; }
  grep -Eq ' \./lib/systemd/system/milepost-agent-update-supervisor.service$' <<<"$contents" \
    || { echo "linux-release: update supervisor unit is missing: $file" >&2; exit 1; }
  grep -Eq '^-rw-r--r-- root/root .* \./lib/systemd/system/milepost-agent-terminal@\.service$' <<<"$contents" \
    || { echo "linux-release: terminal template is missing or unsafe: $file" >&2; exit 1; }
  ! grep -Fq './etc/milepost-agent/terminal-policy.json' <<<"$contents" \
    || { echo "linux-release: package must not own the terminal switch: $file" >&2; exit 1; }
  grep -Eq ' \./etc/milepost-agent/helper-policy.json$' <<<"$contents" \
    || { echo "linux-release: helper policy is missing: $file" >&2; exit 1; }
  ! grep -Eq ' \./etc/milepost-agent/config\.json$' <<<"$contents" \
    || { echo "linux-release: package must not own endpoint configuration: $file" >&2; exit 1; }
  controls="$(dpkg-deb --ctrl-tarfile "$package_path" | tar -tf -)" \
    || { echo "linux-release: unreadable Debian control archive: $file" >&2; exit 1; }
  for required in ./control ./conffiles ./preinst ./postinst ./prerm ./postrm; do
    grep -Fqx "$required" <<<"$controls" \
      || { echo "linux-release: package control member missing ($required): $file" >&2; exit 1; }
  done
  [[ "$(dpkg-deb --ctrl-tarfile "$package_path" | tar -xOf - ./conffiles)" == /etc/milepost-agent/helper-policy.json ]] \
    || { echo "linux-release: helper policy must be the only preserved conffile: $file" >&2; exit 1; }
done
[[ "${seen[amd64]:-}" == 1 && "${seen[arm64]:-}" == 1 ]] \
  || { echo 'linux-release: both amd64 and arm64 packages are required' >&2; exit 1; }

mapfile -t unexpected < <(find "$BUNDLE" -mindepth 1 -maxdepth 1 \
  ! -name linux-agent-release.json ! -name milepost-agent-amd64.deb ! -name milepost-agent-arm64.deb -print)
(( ${#unexpected[@]} == 0 )) || { echo 'linux-release: bundle contains unexpected top-level entries' >&2; exit 1; }
echo "linux-release: bundle valid for $EXPECTED_COMMIT"
