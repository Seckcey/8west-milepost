#!/usr/bin/env bash
# Disposable systemd runner only. No endpoint credentials or network enrollment.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ $(cat /proc/1/comm) == systemd && $(dpkg --print-architecture) == amd64 ]]
[[ $# == 1 ]]
package=$1
[[ $(dpkg-deb -f "$package" Package) == milepost-agent ]]
version=$(dpkg-deb -f "$package" Version)
etc=/etc/milepost-agent
state=/var/lib/milepost-agent-updater
policy=$etc/terminal-policy.json
marker=$state/terminal-policy-init.json
helper=milepost-agent-helper.service
template=milepost-agent-terminal@
failed=${template}1111111111111111.service
orphan=${template}2222222222222222.service
drop=/run/systemd/system
if dpkg-query -W milepost-agent >/dev/null 2>&1 || id milepost-agent >/dev/null 2>&1 || id milepost-jobs >/dev/null 2>&1 \
    || getent group milepost-agent >/dev/null || getent group milepost-jobs >/dev/null; then
  echo "terminal CI needs a clean runner" >&2
  exit 1
fi
for path in "$etc" "$state" /var/lib/milepost-agent /var/lib/milepost-jobs /usr/lib/milepost-agent \
  "$drop/${template}.service.d" "$drop/$failed.d" "$drop/$orphan.d"; do
  sudo test ! -e "$path" && sudo test ! -L "$path" || exit 1
done

work=$(mktemp -d /tmp/milepost-terminal.XXXXXXXX)
child=${work##*/}.service
clock_stepped_sec=0
ntp_was_active=0
restore_clock() {
  if ((clock_stepped_sec > 0)); then
    sudo date -s "@$(( $(date +%s) + clock_stepped_sec ))" >/dev/null 2>&1 || true
    clock_stepped_sec=0
  fi
  if ((ntp_was_active)); then
    sudo timedatectl set-ntp true >/dev/null 2>&1 || true
    ntp_was_active=0
  fi
}
step_clock_back() {
  local secs=$1
  if ((ntp_was_active == 0)) && command -v timedatectl >/dev/null 2>&1 && [[ $(timedatectl show -p NTP --value 2>/dev/null || true) == yes ]]; then
    ntp_was_active=1
    sudo timedatectl set-ntp false >/dev/null 2>&1 || true
  fi
  sudo date -s "@$(( $(date +%s) - secs ))" >/dev/null
  clock_stepped_sec=$((clock_stepped_sec + secs))
}
cleanup() {
  set +e
  restore_clock
  sudo systemctl stop "$child" "$failed" "$orphan" 'milepost-agent-terminal@*.service' >/dev/null 2>&1
  for unit in "${template}.service" "$failed" "$orphan"; do
    sudo rm -f -- "$drop/$unit.d/ci.conf"
    sudo rmdir "$drop/$unit.d" 2>/dev/null
  done
  sudo systemctl daemon-reload
  sudo rm -f -- "$etc/ci-switch" "$etc/.terminal-policy.link"
  sudo dpkg --purge milepost-agent >/dev/null
  for account in milepost-agent milepost-jobs; do
    sudo userdel "$account" 2>/dev/null
    sudo groupdel "$account" 2>/dev/null
  done
  sudo rmdir /var/lib/milepost-jobs 2>/dev/null
  rm -f -- "$work/test" "$work/sleep" "$work/target"
  rmdir "$work"
}
trap cleanup EXIT

go test -c -tags integration -o "$work/test" .
ln -s /bin/sleep "$work/sleep"
chmod 755 "$work" "$work/test"

assert_policy() {
  for path in "$policy" "$marker"; do
    [[ $(sudo stat -c '%u:%g:%a:%h' "$path") == 0:0:600:1 ]]
  done
  sudo grep -q '"allow_terminal":true' "$policy"
  sudo grep -Eq '"wrote":[[:space:]]*"on"' "$marker"
}
sudo dpkg -i "$package"
assert_policy
[[ $(/usr/lib/milepost-agent/milepost-agent --version) == "milepost-agent (linux) ${version%-*}" ]]
sudo rm -- "$policy"
sudo dpkg-reconfigure -fnoninteractive milepost-agent
sudo test ! -e "$policy"
sudo systemctl start "$helper"
sudo -u milepost-agent "$work/test" -test.run '^TestInstalledMissingPolicy$'
sudo setpriv --reuid=milepost-jobs --regid=milepost-agent --clear-groups "$work/test" -test.run '^TestInstalledWrongUID$'
sudo apt-get -y remove milepost-agent
sudo dpkg -i "$package"
sudo test ! -e "$policy"
sudo test -f "$marker"
for path in "$state/.update-ci" "$etc/.terminal-policy.ci" "$state/terminal-bind-pending.json" "$state/terminal-clock.json"; do
  sudo install -m 0600 /dev/null "$path"
done
sudo install -m 0700 /dev/null "$state/.update-executable"
sudo install -m 0600 /dev/null "$policy"
sudo ln "$policy" "$etc/.terminal-policy.interrupted"
sudo install -m 0600 /dev/null "$work/target"
sudo ln -s "$work/target" "$etc/.terminal-policy.link"
sudo dpkg --purge milepost-agent
sudo test -L "$etc/.terminal-policy.link"
sudo test -f "$work/target"
sudo rm -- "$etc/.terminal-policy.link"
for path in "$state/.update-ci" "$state/.update-executable" "$policy" "$etc/.terminal-policy.ci" "$etc/.terminal-policy.interrupted" "$state/terminal-bind-pending.json" "$state/terminal-clock.json" "$marker"; do
  sudo test ! -e "$path"
done
# Simulate files left by the previous release's purge.
sudo install -d -m 0700 "$state"
for name in terminal-binding.json terminal-bind-pending.json; do
  sudo install -m 0600 /dev/null "$state/$name"
done
sudo dpkg -i "$package"
sudo test ! -e "$state/terminal-binding.json"
sudo test ! -e "$state/terminal-bind-pending.json"
assert_policy

drop_in() {
  sudo install -d -m 0755 "$drop/$1.d"
  printf '%s\n' "${@:2}" | sudo tee "$drop/$1.d/ci.conf" >/dev/null
  sudo systemctl daemon-reload
}
wait_state() {
  for ((i=0;i<100;i++)); do
    [[ $(systemctl show -p ActiveState --value "$1") == "$2" ]] && return 0
    sleep .1
  done
  echo "unit did not reach $2" >&2
  return 1
}

# Only the controller can install a public key at the fixed production path.
coproc PEER { sudo -u milepost-agent "$work/test" -test.timeout 8m -test.run '^TestInstalledTerminal$'; }
client_pid=$PEER_PID
exec 3<&"${PEER[0]}" 4>&"${PEER[1]}"
IFS= read -r -t 15 public <&3
[[ $public =~ ^[A-Za-z0-9+/]{43}=$ ]]
sudo install -m 0600 /dev/null "$etc/update-public-key"
printf '%s\n' "$public" | sudo tee "$etc/update-public-key" >/dev/null
unset public
sudo install -m 0600 /dev/null "$state/terminal-binding.json"
printf '%s\n' '{"agent_uid":"12345678-1234-4321-8123-123456789abc","agent_id":17}' |
  sudo tee "$state/terminal-binding.json" >/dev/null
sudo systemctl start "$helper"
sudo test -f "$state/terminal-sessions.jsonl"
sudo test -f "$state/terminal-clock.json"
advance() {
  local timeout=${2:-90}
  printf 'continue\n' >&4
  IFS= read -r -t "$timeout" phase <&3 && [[ $phase == "$1" ]] || { echo "failed before $1" >&2; exit 1; }
}

advance arm-recheck
# Change policy strictly between ledger admission and the runner connecting.
drop_in "${template}.service" '[Service]' "ExecStartPre=/usr/bin/mv $policy $etc/ci-switch"
advance restore
sudo test -f "$etc/ci-switch"
sudo rm -- "$drop/${template}.service.d/ci.conf"
sudo systemctl daemon-reload
sudo mv "$etc/ci-switch" "$policy"
advance children
unit=$(systemctl list-units --state=running --plain --no-legend --full 'milepost-agent-terminal@*.service' | awk '{print $1}')
[[ $unit =~ ^milepost-agent-terminal@[0-9a-f]{16}\.service$ ]]
[[ $(systemctl show "$unit" -p RuntimeMaxUSec --value) == '2h 1min' ]]
deadline=$((SECONDS + 5))
until sudo pgrep -f "^$work/sleep 120$" >/dev/null; do
  ((SECONDS < deadline)) || exit 1
  sleep .1
done
systemctl is-active --quiet "$child"
advance closed
wait_state "$unit" inactive
if sudo pgrep -f "^$work/sleep 120$" >/dev/null; then exit 1; fi
systemctl is-active --quiet "$child"
sudo systemctl stop "$child"
advance off
printf '%s\n' '{"schema":"milepost.linux_terminal_policy.v1","allow_terminal":false}' | sudo tee "$policy" >/dev/null
advance on
printf '%s\n' '{"schema":"milepost.linux_terminal_policy.v1","allow_terminal":true}' | sudo tee "$policy" >/dev/null
advance clock-back-20 140
step_clock_back 20
advance clock-back
step_clock_back 48
advance clock-restore
restore_clock
advance kill
sudo systemctl kill --kill-who=main --signal=KILL "$helper"
deadline=$((SECONDS + 15))
while true; do
  units=$(systemctl list-units --all --plain --no-legend 'milepost-agent-terminal@*.service')
  [[ -n $units ]] || break
  ((SECONDS < deadline)) || exit 1
  sleep .1
done
sudo systemctl stop "$helper"
# Leave one failed runner and one active unit for the real startup sweep.
drop_in "$failed" '[Unit]' 'CollectMode=inactive'
sudo systemctl start "$failed" || true
wait_state "$failed" failed
sudo systemctl reset-failed "$failed"
wait_state "$failed" inactive
sudo systemctl start "$failed" || true
wait_state "$failed" failed
drop_in "$orphan" '[Service]' 'ExecStart=' 'ExecStart=/bin/sleep 90'
sudo systemctl start "$orphan"
systemctl is-active --quiet "$orphan"
sudo systemctl start "$helper"
wait_state "$failed" inactive
wait_state "$orphan" inactive
advance complete
printf 'continue\n' >&4
wait "$client_pid"
sudo dpkg --purge milepost-agent
for path in "$policy" "$marker" "$state/terminal-binding.json" "$state/terminal-sessions.jsonl" "$state/terminal-clock.json" "$etc/update-public-key"; do
  sudo test ! -e "$path"
done
