<?php
declare(strict_types=1);
/**
 * PHASE 6 R3 CAPABILITY VISIBILITY — hermetic pure suite (DB-free).
 * Covers: the registry shape, the receipt sanitizer, the stored-cell decoder, the platform
 * classifier, and the NOC coverage fold — including the kickoff honesty acceptances (zero-support
 * row displayed, unknown versions never counted below, not-reported counted separately).
 */
require_once __DIR__ . '/../lib/capabilities.php';

$pass = 0; $fail = 0;
function check(bool $cond, string $name): void {
    global $pass, $fail;
    if ($cond) { $pass++; echo "ok   - $name\n"; }
    else { $fail++; echo "FAIL - $name\n"; }
}

/* ── A. registry shape ─────────────────────────────────────────────────────────────── */
$reg = mp_capabilities_registry();
check(is_array($reg) && count($reg) >= 10, 'A1 registry has the v1 capability set');
<<<<<<< HEAD
check(count($reg) === 55, 'the registry including computer_rename has exactly 55 capabilities');
check($reg['frontera_support_v1']['platforms'] === ['windows']
    && $reg['frontera_support_v1']['min_version'] === '1.33.4', 'Windows support approval requires a capable build');
<<<<<<< HEAD
=======
check(count($reg) === 54, 'the merged registry has exactly 54 capabilities');
check($reg['frontera_support_v1']['platforms'] === ['windows']
    && $reg['frontera_support_v1']['min_version'] === '1.33.4', 'Windows support approval requires a capable build');
>>>>>>> claude/frontera-140s-agent-78442df3
$payload = 'frontera_console_v2';
$retired = 'frontera_console_v1';
$consoleRow = ['os_name' => 'Windows 11 Pro', 'agent_version' => '1.33.10', 'capabilities_json' => json_encode([$payload])];
check(MP_FRONTERA_CONSOLE_PAYLOADS === [$payload] && $reg[$payload]['platforms'] === ['windows']
    && mp_agent_supports_capability($consoleRow, $payload) && !isset($reg[$retired])
    && !mp_agent_supports_capability(['capabilities_json' => json_encode([$retired])] + $consoleRow, $retired),
    'Only FC02 qualifies for the Windows sign-in and lock screen');
<<<<<<< HEAD
=======
$full = array_slice(array_values(array_diff(array_keys($reg), MP_FRONTERA_CONSOLE_PAYLOADS)), 0, 32);
foreach ([[...MP_FRONTERA_CONSOLE_PAYLOADS, ...$full], [...$full, ...MP_FRONTERA_CONSOLE_PAYLOADS]] as $inventory) {
    check(mp_capabilities_from_stored(json_encode($inventory)) === [...$full, ...MP_FRONTERA_CONSOLE_PAYLOADS],
        'Both console payloads leave all 32 ordinary capability slots intact in either order');
}
$consoleRow = ['os_name' => 'Windows 11 Pro', 'agent_version' => '1.33.8', 'capabilities_json' => '["frontera_console_v1"]'];
check($reg['frontera_console_v1']['platforms'] === ['windows'] && mp_agent_supports_capability($consoleRow, 'frontera_console_v1'),
    'Frontera on the Windows sign-in and lock screen is for Windows only');
foreach ([['agent_version' => '1.33.7'], ['agent_version' => ''], ['agent_version' => '1.33.8-rc1'], ['os_name' => 'Ubuntu 24.04'], ['capabilities_json' => '[]']] as $without) {
    check(!mp_agent_supports_capability($without + $consoleRow, 'frontera_console_v1'), 'and needs a stable supported build that says so: ' . json_encode($without));
}
$secondRow = ['agent_version' => '1.33.10', 'capabilities_json' => '["frontera_console_v2"]'] + $consoleRow;
check(MP_FRONTERA_CONSOLE_PAYLOADS === ['frontera_console_v1', 'frontera_console_v2'] && $reg['frontera_console_v2']['platforms'] === ['windows']
    && mp_agent_supports_capability($secondRow, 'frontera_console_v2') && !mp_agent_supports_capability($secondRow, 'frontera_console_v1')
    && !mp_agent_supports_capability(['agent_version' => '1.33.10'] + $consoleRow, 'frontera_console_v2'), 'its second payload is a capability of its own, and neither stands for the other');
>>>>>>> claude/frontera-fleet-portal-78442df3
=======
>>>>>>> claude/frontera-140s-agent-78442df3
foreach ([['agent_version' => '1.33.9'], ['agent_version' => ''], ['agent_version' => '1.33.10-rc1'], ['os_name' => 'Ubuntu 24.04'], ['capabilities_json' => '[]']] as $without) {
    check(!mp_agent_supports_capability($without + $consoleRow, $payload), 'and needs a stable supported build that says so: ' . json_encode($without));
}
$parts = str_repeat('ab', 32);
$receipt = MP_FRONTERA_CANDIDATE_RECEIPT . $parts;
check(mp_frontera_candidate_add(['inventory', $payload], $parts) === ['inventory', $payload, $receipt]
    && mp_frontera_candidate_stored(json_encode(mp_frontera_candidate_add([$payload], $parts))) === $parts
    && mp_frontera_console_withdraw(json_encode(['inventory', $retired, $payload, $receipt, MP_FRONTERA_CONSOLE_REJECTED])) === '["inventory"]',
    'Withdrawal clears current and retired claims, rejection and parts');
check(mp_capabilities_sanitize([$receipt, MP_FRONTERA_CONSOLE_REJECTED]) === [], 'Only the server can write the markers');
foreach ([[$retired], [$retired, $payload], [$payload, ' FRONTERA_CONSOLE_V1 '], [$payload, ...array_keys($reg), $retired]] as $claims) {
    check(mp_frontera_console_retired($claims) && !in_array($payload, mp_capabilities_sanitize($claims), true)
        && !mp_agent_supports_capability(['capabilities_json' => json_encode($claims)] + $consoleRow, $payload)
        && mp_frontera_candidate_add($claims, $parts) === $claims, 'Retired and mixed claims cannot qualify even beyond the entry limit');
}
check(($reg['file_transfer'] ?? null) === ['label'=>'Administrator file transfer','platforms'=>['windows'],'min_version'=>'1.32.0'],
      'Windows file transfer has a 1.32.0 minimum');
check(isset($reg['sensor_script_signals']), 'A2 the planned 6.1 sensor row exists (zero-support honesty)');
check(isset($reg['snmp_collector']) && $reg['snmp_collector']['min_version'] === '1.17.0'
      && $reg['snmp_collector']['platforms'] === ['windows'],
      'A2b the shipped SNMP collector row records its exact 1.17.0 Windows minimum');
check(isset($reg['snmp_interface_polling']) && $reg['snmp_interface_polling']['min_version'] === '1.19.0'
      && $reg['snmp_interface_polling']['platforms'] === ['windows'],
      'A2c the interface snapshot capability records its exact 1.19.0 Windows minimum');
check(isset($reg['snmp_lldp_topology']) && $reg['snmp_lldp_topology']['min_version'] === '1.20.0'
      && $reg['snmp_lldp_topology']['platforms'] === ['windows'],
      'A2d the LLDP topology capability records its exact 1.20.0 Windows minimum');
check($reg['rustdesk_remote_in']['min_version'] === '1.6.0', 'A3 rustdesk min matches rustdesk_agent_min_version()');
check(($reg['macos_rustdesk_remote_in']['min_version'] ?? null) === '0.3.0'
      && ($reg['macos_rustdesk_remote_in']['platforms'] ?? null) === ['macos'],
      'A3b Mac remote-in has its independent 0.3.0 capability contract');
check($reg['lan_scan']['min_version'] === '1.7.0', 'A4 lan_scan min matches the heartbeat 1.7.0+ comment');
$mins = array_filter(array_column($reg, 'min_version'));
<<<<<<< HEAD
check(count($mins) === 43, 'A5 the 43 recorded minimums include computer_rename and the two Frontera capabilities');
=======
check(count($mins) === 42, 'A5 the 42 recorded minimums include Frontera approval and FC02');
>>>>>>> claude/frontera-140s-agent-78442df3
foreach (['linux_realtime_ws', 'linux_terminal', 'linux_terminal_key', 'linux_terminal_off', 'linux_terminal_blocked'] as $cap) {
    check($reg[$cap]['platforms'] === ['linux'] && $reg[$cap]['min_version'] === '0.3.0', "$cap has its own Linux version line");
    $row = ['os_name'=>'Linux', 'agent_version'=>'0.3.0', 'capabilities_json'=>json_encode([$cap])];
    check(mp_agent_supports_capability($row, $cap), "$cap works on its first stable Linux build");
    foreach (['0.2.9', '0.3.0-beta', ''] as $version) {
        check(!mp_agent_supports_capability(['agent_version'=>$version] + $row, $cap), "$cap refuses an unsupported version");
    }
    check(!mp_agent_supports_capability(['os_name'=>'Windows'] + $row, $cap), "$cap stays off Windows");
}
require_once __DIR__ . '/../lib/rt_hello.php';
require_once __DIR__ . '/../lib/terminal_grant.php';
function cfg(string $key, mixed $default = null): mixed { return $default; }

check(!array_key_exists('key_changed', $reg) && mp_capabilities_sanitize(['key_changed', ' KEY_CHANGED ']) === [],
    'a device cannot advertise a key change');
$held = mp_key_changed_add(mp_enroll_capabilities_json('1.27.0', 'windows'));
check($held === '["token_rotated_v2","key_changed"]' && mp_key_changed_add($held) === $held
    && mp_key_changed_add(null) === '["key_changed"]', 'reattachment adds exactly one server hold');
check(mp_key_changed_has($held) && mp_key_changed_has(mp_capabilities_revoked($held))
    && mp_capabilities_from_stored($held) === [], 'raw hello revocation preserves the hold, which grants no capability');
foreach ([null, '', 'bad', '{}', '{"0":"key_changed"}', '"key_changed"', '[true,1,["key_changed"]]',
          '["KEY_CHANGED","key_changed_extra","token_rotated_v2"]', '[]'] as $cell) {
    check(!mp_key_changed_has($cell), 'hold requires an exact string in a JSON list: '.var_export($cell, true));
}
check(mp_key_changed_remove($held) === '["token_rotated_v2"]'
    && mp_key_changed_remove('["key_changed"]') === null && mp_key_changed_remove('[]') === '[]'
    && mp_key_changed_remove('["powershell_jobs","key_changed","terminal"]') === '["powershell_jobs","terminal"]',
    'only removing the last entry restores NULL, preserving explicit empty reports');
// Simulate the old heartbeat writer: a reported list replaces storage without a separate release step.
$reported = mp_heartbeat_keep_rotation(mp_capabilities_sanitize(['powershell_jobs','key_changed']), true);
check(mp_heartbeat_caps_under_lock(json_encode($reported), $held, '1.27.0', 'windows') === '["powershell_jobs","token_rotated_v2"]',
    'even the previous heartbeat list write drops the hold');

$linux = static fn(array $caps, string $version = '0.3.0'): array =>
    ['os_name' => 'Linux', 'agent_version' => $version, 'capabilities_json' => json_encode($caps)];
$ready = $linux(['linux_terminal', 'linux_realtime_ws', 'token_rotated_v2', 'linux_terminal_off']);
$off = $linux(['linux_terminal_off']);
$blocked = $linux(['linux_terminal_blocked']);
$refusal = ['reason' => 'expired_key'];
check(mp_term_linux_ready($ready), 'a conflicting status cannot override real terminal readiness');
check(!mp_term_linux_ready($linux(['linux_terminal_off', 'linux_terminal_blocked'])), 'status alone cannot open a terminal');
check(!mp_term_linux_ready($linux(['linux_realtime_ws', 'token_rotated_v2', 'linux_terminal_blocked'])), 'a status cannot replace the terminal advertisement');
foreach ([
    ['ready', $ready, true, true, true, null, false, ''],
    ['portal_off', $ready, true, false, true, null, false,
        "Terminal: switched off for Linux computers in this portal's settings."],
    ['portal_off', $linux([], '0.2.4'), false, false, false, null, false,
        "Terminal: switched off for Linux computers in this portal's settings."],
    ['old_version', $linux([], ''), false, true, true, null, false,
        'Terminal: needs Milepost agent 0.3.0 or later. This computer has not reported its version. Update the agent, then check again after its next check-in.'],
    ['old_version', $linux(['linux_terminal_off'], '0.2.4'), false, true, true, null, false,
        'Terminal: needs Milepost agent 0.3.0 or later. This computer has 0.2.4. Update the agent, then check again after its next check-in.'],
    ['offline', $off, false, true, true, null, false,
        'Terminal: this computer is offline. The terminal is available when it checks in again.'],
    ['turned_off', $off, true, true, true, $refusal, false,
        'Terminal: turned off on this computer. The computer\'s owner controls this. To turn it on, someone with root access on the computer sets "allow_terminal": true in /etc/milepost-agent/terminal-policy.json. The terminal is offered here a few minutes later.'],
    ['reinstall', $blocked, true, true, true, $refusal, true,
        'Terminal: this computer needs to be reinstalled. The enrollment key it was installed with has expired. Everything else keeps working. To use the terminal, reinstall Milepost on it with a current enrollment key for this client.'],
    ['updating', $blocked, true, true, true, null, true,
        'Terminal: the agent is updating. Check again in a few minutes.'],
    ['cannot_start', $blocked, true, true, false, null, false,
        'Terminal: it can\'t start on this computer. On the computer, check that the Milepost helper service is running and that the system is Debian 11, Ubuntu 20.04 or later. The agent guide lists the checks under "Terminal not available".'],
    ['live_service', $linux([]), true, true, false, null, false,
        "Terminal: the portal's live connection service is not set up."],
    ['not_ready_yet', $linux(['unregistered']), true, true, true, null, false,
        'Terminal: not ready yet. It usually becomes available within a few minutes of an install, update or restart. If this message is still here after 15 minutes, restart the Milepost services on the computer.'],
] as [$state, $computer, $online, $enabled, $live, $last, $active, $text]) {
    check(mp_term_linux_status($computer, $online, $enabled, $live, $last, $active) === compact('state', 'text'), "Linux terminal: $state");
}
check(mp_term_linux_status($linux([], '0.3.0-beta'), true, true, true, null, false)['state'] === 'old_version', 'unstable versions need an update');
check(mp_term_linux_status($ready, false, true, true, null, false)['state'] === 'offline', 'offline computers cannot offer a terminal');
check(!str_contains(mp_term_linux_status($blocked, true, true, true, ['reason' => 'untrusted'], false)['text'], 'untrusted'), 'only known refusal text is shown');
function rt_enabled(): bool { return false; }
function tenant_require(): int { return 1; }
function db(): PDO { throw new RuntimeException('Unavailable display data'); }
check(mp_term_linux_status_text($blocked, true) === mp_term_linux_status($blocked, true, true, false, null, false)['text'],
    'a display read failure preserves the first explanation');

check(($reg['rustdesk_inbound_watch_v1']['platforms'] ?? null) === ['windows']
      && $reg['rustdesk_inbound_watch_v1']['min_version'] === MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION,
      'the inbound watch uses the Windows release floor');
check(($reg['modules_v1']['platforms'] ?? null) === ['windows'] && ($reg['modules_v1']['min_version'] ?? null) === '1.28.0',
      'A5j Westy tools downloads are recorded for Windows 1.28.0 and later');
check(($reg['macos_rustdesk_managed_credential']['min_version'] ?? null) === '0.6.0'
      && ($reg['macos_rustdesk_attended']['min_version'] ?? null) === '0.6.0'
      && ($reg['macos_westy_companion']['min_version'] ?? null) === '0.6.0'
      && ($reg['macos_westy_companion']['platforms'] ?? null) === ['macos'],
      'A5g Mac 0.6.0 remote and companion capabilities are Mac-only with their exact floor');
check(isset($reg['terminal']) && $reg['terminal']['min_version'] === '1.24.0'
      && $reg['terminal']['platforms'] === ['windows'],
      'A5f the Phase 6.4 terminal row records its 1.24.0 minimum, Windows-only');
check(isset($reg['terminal_v2']) && $reg['terminal_v2']['min_version'] === '1.27.0'
      && $reg['terminal_v2']['platforms'] === ['windows'],
      'A5h signed terminal open (grant v2) records its 1.27.0 minimum, Windows-only');
check(isset($reg['terminal_v2_capable']) && $reg['terminal_v2_capable']['min_version'] === '1.27.0'
      && $reg['terminal_v2_capable']['platforms'] === ['windows'],
      'A5i "can hold a terminal key" records its 1.27.0 minimum, Windows-only');
check(($reg['linux_host_health']['min_version'] ?? null) === '0.1.0'
      && ($reg['linux_host_health']['platforms'] ?? null) === ['linux'],
      'A5a Linux host health is an explicit Linux-only 0.1.0 capability');
check(($reg['action_patch_install']['min_version'] ?? null) === '1.16.0',
      'A5c truthful Windows patch installation requires agent 1.16.0');
check(($reg['action_winget_install']['min_version'] ?? null) === '1.16.0',
      'A5d truthful winget installation requires agent 1.16.0');
check(($reg['action_patch_reboot']['min_version'] ?? null) === '1.16.0',
      'A5e controlled post-patch restart requires agent 1.16.0');
check(isset($reg['sensor_rw_canary']) && $reg['sensor_rw_canary']['min_version'] === '1.12.0'
      && $reg['sensor_rw_canary']['platforms'] === ['windows'],
      'A5b the shipped 6.1b sensor row records its 1.12.0 minimum, Windows-only');
check(isset($reg['sensor_av_posture']) && $reg['sensor_av_posture']['min_version'] === '1.10.0'
      && $reg['sensor_av_posture']['platforms'] === ['windows'],
      'A8 the shipped 6.1a sensor row records its 1.10.0 minimum, Windows-only');
check(isset($reg['action_host_isolate']) && $reg['action_host_isolate']['min_version'] === '1.11.0'
      && $reg['action_host_isolate']['platforms'] === ['windows'],
      'A9 the shipped 6.1c i2 isolation row records its 1.11.0 minimum, Windows-only');
check(isset($reg['sensor_usb_storage']) && $reg['sensor_usb_storage']['min_version'] === '1.15.0'
      && $reg['sensor_usb_storage']['platforms'] === ['windows'],
      'A10 the shipped 6.2b usb-storage sensor row records its 1.15.0 minimum, Windows-only');
foreach ($reg as $k => $m) {
    $okp = $m['platforms'] !== [] && count(array_diff($m['platforms'], ['windows', 'macos', 'linux'])) === 0;
    if (!$okp) { check(false, "A6 platforms valid for $k"); break; }
}
check(true, 'A6 every registry row scopes to known platforms');
check(in_array('macos', $reg['inventory']['platforms'], true)
      && in_array('linux', $reg['inventory']['platforms'], true)
      && !in_array('macos', $reg['powershell_jobs']['platforms'], true)
      && !in_array('linux', $reg['powershell_jobs']['platforms'], true)
      && $reg['rustdesk_remote_in']['platforms'] === ['windows']
      && $reg['macos_rustdesk_remote_in']['platforms'] === ['macos'],
      'A7 macOS remote visibility is separate and never broadens Windows execution');

/* ── B. sanitizer ──────────────────────────────────────────────────────────────────── */
check(mp_capabilities_sanitize(null) === [], 'B1 non-array input sanitizes to empty');
check(mp_capabilities_sanitize('lan_scan') === [], 'B2 scalar input sanitizes to empty');
check(mp_capabilities_sanitize(['lan_scan', 'bogus_key', 'LAN_SCAN', 42, ['x'], 'lan_scan']) === ['lan_scan'],
      'B3 unknown keys, non-strings, and dupes dropped; case-insensitive canonical');
check(mp_capabilities_sanitize(['Inventory']) === ['inventory'], 'B4 casing canonicalizes to the registry key');
$big = array_fill(0, 40, 'lan_scan');
foreach (array_keys($reg) as $k) $big[] = $k;
check(count(mp_capabilities_sanitize($big)) <= 32, 'B5 the 32-entry cap holds');
$others = array_values(array_diff(array_keys($reg), MP_FRONTERA_CONSOLE_PAYLOADS));
check(mp_capabilities_sanitize_without([...MP_FRONTERA_CONSOLE_PAYLOADS, ...$others], MP_FRONTERA_CONSOLE_PAYLOADS) === array_slice($others, 0, 32)
    && mp_capabilities_sanitize_without([' FRONTERA_console_v1 ', 'Frontera_Console_V2'], MP_FRONTERA_CONSOLE_PAYLOADS) === [], 'B6 a key that does not count takes no place in a full list');

/* ── C. stored-cell decoder ────────────────────────────────────────────────────────── */
check(mp_capabilities_from_stored(null) === [], 'C1 NULL cell decodes empty (never reported)');
check(mp_capabilities_from_stored('') === [], 'C2 empty cell decodes empty');
check(mp_capabilities_from_stored('not json') === [], 'C3 invalid JSON decodes empty, never throws');
check(mp_capabilities_from_stored('{"a":1}') === [], 'C4 object JSON (not a list) decodes empty');
check(mp_capabilities_from_stored('["lan_scan","bogus"]') === ['lan_scan'], 'C5 stored sets re-sanitize on read');
check(!mp_capabilities_stored_reported(null) && !mp_capabilities_stored_reported('')
      && !mp_capabilities_stored_reported('not json') && !mp_capabilities_stored_reported('{"a":1}')
      && mp_capabilities_stored_reported('[]') && mp_capabilities_stored_reported('["bogus"]'),
      'C5b explicit JSON lists are reported even when the sanitized capability set is empty');
check(mp_agent_has_capability(['capabilities_json' => '["action_patch_install"]'], 'action_patch_install'),
      'C6 known advertised action capability is accepted');
check(!mp_agent_has_capability(['capabilities_json' => '["action_patch_install"]'], 'invented_action'),
      'C7 unknown action capability is always refused');

/* ── D. platform classifier ────────────────────────────────────────────────────────── */
check(mp_platform_values() === ['windows', 'macos', 'linux', 'android', 'unknown'],
      'D1 closed platform vocabulary includes an explicit unknown quarantine state');
check(mp_agent_platform(['os_name' => 'macOS']) === 'macos'
      && mp_agent_platform(['os_name' => 'Mac OS X 14.6']) === 'macos'
      && mp_agent_platform(['os_name' => 'Darwin Kernel Version 24']) === 'macos',
      'D2 Apple labels normalize to macos');
check(mp_agent_platform(['os_name' => 'Microsoft Windows 11 Pro']) === 'windows',
      'D3 Windows classifies windows');
check(mp_agent_platform(['os_name' => 'Linux']) === 'linux'
      && mp_agent_platform(['os_name' => 'Linux 6.8.0']) === 'linux'
      && mp_agent_platform(['os_name' => 'Ubuntu 24.04 LTS']) === 'linux'
      && mp_agent_platform(['os_name' => 'Debian GNU/Linux 12']) === 'linux',
      'D4 common Linux labels normalize to linux');
check(mp_agent_platform(['os_name' => '']) === 'unknown'
      && mp_agent_platform(['os_name' => 'FreeBSD 14']) === 'unknown',
      'D5 blank and unsupported labels quarantine as unknown');
check(mp_agent_platform(['os_name' => 'Windows Subsystem for Linux']) === 'unknown',
      'D6 mixed-family labels quarantine as unknown');
check(mp_agent_platform(['platform' => 'windows', 'os_name' => 'macOS']) === 'unknown'
      && mp_agent_platform(['platform' => 'unknown', 'os_name' => 'Microsoft Windows 11']) === 'unknown',
      'D7 a future persisted platform cannot override a conflict or unknown state');

/* ── E. snapshot fold ──────────────────────────────────────────────────────────────── */
$fleet = [
    // windows 1.9.0 with the full advertised set
    ['capabilities_json' => '["heartbeat_presence","inventory","powershell_jobs","metrics_stream","rustdesk_remote_in","service_monitoring","patch_scan","winget_scan","lan_scan","self_update_signed","realtime_ws"]',
     'agent_version' => '1.9.0', 'os_name' => 'Microsoft Windows 11 Pro'],
    // windows 1.5.0 reporting a partial set (below rustdesk/lan minimums, which it lacks)
    ['capabilities_json' => '["heartbeat_presence","inventory","powershell_jobs"]',
     'agent_version' => '1.5.0', 'os_name' => 'Microsoft Windows 10 Pro'],
    // mac reporting presence+inventory
    ['capabilities_json' => '["heartbeat_presence","inventory"]',
     'agent_version' => '0.2.6', 'os_name' => 'macOS'],
    // old agent — never reported (NULL), unknown version
    ['capabilities_json' => null, 'agent_version' => '', 'os_name' => 'Microsoft Windows 11 Pro'],
];
$snap = noc_capability_snapshot($fleet);
$r = $snap['rows'];
check($snap['agents_total'] === 4 && $snap['agents_reporting'] === 3, 'E1 fleet totals: 4 devices, 3 reporting');
check($r['lan_scan']['advertised'] === 1, 'E2 lan_scan advertised by exactly the 1.9.0 device');
check($r['lan_scan']['not_reported'] === 1, 'E3 lan_scan not_reported counts the NULL-set windows device');
check($r['lan_scan']['below_min'] === 1, 'E4 the 1.5.0 device is below lan_scan\'s 1.7.0 minimum');
check($r['snmp_collector']['advertised'] === 0 && $r['snmp_collector']['below_min'] === 2,
      'E4b both reporting Windows fixtures are honestly below the SNMP 1.17.0 minimum');
check($r['snmp_interface_polling']['advertised'] === 0 && $r['snmp_interface_polling']['below_min'] === 2,
      'E4c both reporting Windows fixtures are honestly below the interface-polling 1.19.0 minimum');
check($r['rustdesk_remote_in']['below_min'] === 1, 'E5 the 1.5.0 device is below rustdesk\'s 1.6.0 minimum');
check($r['macos_rustdesk_remote_in']['advertised'] === 0
      && $r['macos_rustdesk_remote_in']['below_min'] === 1
      && $r['macos_rustdesk_remote_in']['not_reported'] === 0,
      'E5b the pre-0.3.0 Mac is honestly below the separate Mac remote minimum');
check($r['sensor_script_signals']['advertised'] === 0 && $r['sensor_script_signals']['not_reported'] === 1
      && $r['sensor_script_signals']['below_min'] === 0,
      'E6 zero-support capability displays honestly (0 advertised; only the never-reporting device counts as not-reported; row is never hidden)');
check($r['powershell_jobs']['not_reported'] === 1 && $r['powershell_jobs']['advertised'] === 2,
      'E7 windows-only capability scopes out the Mac entirely');
check($r['heartbeat_presence']['advertised'] === 3 && $r['heartbeat_presence']['below_min'] === 0,
      'E8 base capability on every reporting device, no minimum recorded');
// unknown-version device is never "below": give it a reporting set missing lan_scan and watch below_min stay put
$fleet2 = $fleet;
$fleet2[3]['capabilities_json'] = '["heartbeat_presence"]';
$snap2 = noc_capability_snapshot($fleet2);
check($snap2['rows']['lan_scan']['below_min'] === 1, 'E9 unknown version is never counted below a minimum');
check($snap2['rows']['lan_scan']['not_reported'] === 0, 'E10 the now-reporting device leaves not_reported');
$fleet3 = $fleet;
$fleet3[3]['capabilities_json'] = '[]';
$snap3 = noc_capability_snapshot($fleet3);
check($snap3['agents_reporting'] === 4 && $snap3['rows']['lan_scan']['not_reported'] === 0,
      'E10b an explicit empty capability list is reported, not legacy absence');
check(noc_capability_snapshot([])['agents_total'] === 0, 'E11 empty fleet folds cleanly (cannot tell "healthy" from "none")');
check($r['sensor_av_posture']['advertised'] === 0 && $r['sensor_av_posture']['below_min'] === 2
      && $r['sensor_av_posture']['not_reported'] === 1,
      'E12 the 6.1a sensor row folds honestly (0 advertised; both reporting Windows devices sit below its 1.10.0 minimum; the NULL-set device counts not-reported)');

/* ── result ────────────────────────────────────────────────────────────────────────── */
/* F. platform + capability job contract */
$requirements = mp_job_requirements();
$expectedJobs = [
    'powershell', 'cmd', 'restart', 'message', 'rustdesk_refresh', 'patch_scan',
    'patch_install', 'patch_rollback', 'winget_scan', 'winget_install', 'rustdesk_update',
    'lan_scan', 'wol_send', 'lan_deploy', 'host_isolate', 'host_isolate_lift',
    'bitdefender_install',
];
check(array_keys($requirements) === array_merge($expectedJobs, ['linux_operation', 'macos_operation', 'lan_install', 'file_push', 'file_pull', 'computer_rename']), 'F1 every current jobs enum type is covered exactly once');
check(($reg['computer_rename'] ?? null) === ['label'=>'Rename this PC', 'platforms'=>['windows'], 'min_version'=>'1.36.0'],
      'computer_rename is registered for Windows 1.36.0');
check(($requirements['computer_rename'] ?? null) === ['platforms'=>['windows'], 'capability'=>'computer_rename', 'min_agent_version'=>'1.36.0'],
      'computer_rename requires its own advertisement and version floor');
$contractShapeOk = true;
foreach ($requirements as $type => $requirement) {
    $contractShapeOk = $contractShapeOk
        && $requirement['platforms'] === (in_array($type, ['linux_operation','macos_operation'], true) ? [str_replace('_operation','',$type)] : ['windows'])
        && isset($reg[$requirement['capability']]);
}
check($contractShapeOk, 'F2 every job has an explicit platform and registered capability');
check(($requirements['rustdesk_refresh']['min_agent_version'] ?? null) === '1.21.3',
      'F2b verified RustDesk repair carries its 1.21.3 floor in the shared job contract');

$allJobCaps = array_values(array_unique(array_column($requirements, 'capability')));
$windowsAll = [
    'os_name' => 'Microsoft Windows 11 Pro',
    // Must satisfy the highest job floor in the contract, otherwise this
    // "has everything" fixture silently stops covering the newest job type.
    'agent_version' => '1.36.0',
    'capabilities_json' => json_encode($allJobCaps),
];
$allAllowed = true;
foreach ([...$expectedJobs, 'lan_install', 'file_push', 'file_pull', 'computer_rename'] as $jobType) {
    $allAllowed = $allAllowed && mp_agent_job_decision($windowsAll, $jobType)['ok'];
}
check($allAllowed, 'F3 Windows with every required advertised capability may receive every current job type');
$renameAgent = ['capabilities_json'=>'["computer_rename"]'] + $windowsAll;
check(mp_agent_allowed_job_types($renameAgent) === ['computer_rename'], 'Windows 1.36.0 can claim a rename');
foreach ([['agent_version'=>'1.35.9'], ['capabilities_json'=>'[]'], ['os_name'=>'macOS'], ['os_name'=>'Linux']] as $without) {
    check(!mp_agent_job_decision($without + $renameAgent, 'computer_rename')['ok'],
          'refuse unsupported computer_rename: ' . json_encode($without));
}
foreach (['file_push', 'file_pull'] as $type) {
    check(!mp_agent_job_decision(['agent_version'=>'1.31.0'] + $windowsAll, $type)['ok']
          && !mp_agent_job_decision(['capabilities_json'=>'[]'] + $windowsAll, $type)['ok'],
          "$type requires Windows 1.32.0 and the file transfer advertisement");
}

$windowsShellOnly = [
    'os_name' => 'Microsoft Windows 11 Pro',
    'capabilities_json' => '["powershell_jobs"]',
];
check(mp_agent_allowed_job_types($windowsShellOnly) === ['powershell', 'cmd', 'restart', 'message'],
      'F4 allowed-job projection grants only the types backed by the exact advertised set');
check(mp_agent_job_decision(['os_name' => 'Microsoft Windows 11 Pro', 'capabilities_json' => '[]'], 'powershell')['reason'] === 'capability_missing',
      'F5 Windows without the required advertisement is denied');
check(mp_agent_job_decision(['os_name' => 'macOS', 'capabilities_json' => '["powershell_jobs"]'], 'powershell')['reason'] === 'platform_not_allowed'
      && mp_agent_job_decision(['os_name' => 'Ubuntu 24.04', 'capabilities_json' => '["powershell_jobs"]'], 'powershell')['reason'] === 'platform_not_allowed',
      'F6 forged Windows capability names cannot grant macOS or Linux execution');
check(mp_agent_job_decision(['os_name' => '', 'capabilities_json' => '["powershell_jobs"]'], 'powershell')['reason'] === 'unknown_platform',
      'F7 unknown platform is denied even with a forged capability');
check(mp_agent_job_decision($windowsAll, 'future_job')['reason'] === 'unknown_job_type',
      'F8 an unregistered future job type is denied');
check(mp_agent_supports_capability(['os_name' => 'Ubuntu 24.04', 'capabilities_json' => '["inventory"]'], 'inventory')
      && !mp_agent_supports_capability(['os_name' => 'Ubuntu 24.04', 'capabilities_json' => '["powershell_jobs"]'], 'powershell_jobs'),
      'F9 registry platform scope is enforced in addition to advertisement');
check(mp_agent_supports_capability(
          ['os_name' => 'Ubuntu 24.04', 'agent_version' => '0.1.0', 'capabilities_json' => '["linux_host_health"]'],
          'linux_host_health'
      ) && !mp_agent_supports_capability(
          ['os_name' => 'Microsoft Windows 11', 'agent_version' => '0.1.0', 'capabilities_json' => '["linux_host_health"]'],
          'linux_host_health'
      ),
      'F10 Linux health advertisement cannot grant the surface to Windows');
check(mp_agent_supports_capability(['os_name' => 'macOS', 'capabilities_json' => '["macos_rustdesk_remote_in"]'], 'macos_rustdesk_remote_in')
      && mp_agent_allowed_job_types(['os_name' => 'macOS', 'capabilities_json' => '["macos_rustdesk_remote_in"]']) === [],
      'F11 Mac remote readiness grants no existing job type');
check(mp_agent_job_decision([
          'os_name' => 'Microsoft Windows 11 Pro',
          'agent_version' => '1.21.2',
          'capabilities_json' => '["rustdesk_remote_in"]',
      ], 'rustdesk_refresh')['reason'] === 'agent_version_unsupported',
      'F12 RustDesk repair refuses a capable agent below the shared 1.21.3 floor');
check(mp_agent_job_decision([
          'os_name' => 'Microsoft Windows 11 Pro',
          'agent_version' => '1.21.3',
          'capabilities_json' => '[]',
      ], 'rustdesk_refresh')['reason'] === 'capability_missing',
      'F13 agent 1.21.3 without the current remote-access advertisement is still refused');
$oldRemoteAgent = [
    'os_name' => 'Microsoft Windows 11 Pro',
    'agent_version' => '1.21.2',
    'capabilities_json' => '["rustdesk_remote_in"]',
];
check(!in_array('rustdesk_refresh', mp_agent_allowed_job_types($oldRemoteAgent), true)
      && in_array('rustdesk_update', mp_agent_allowed_job_types($oldRemoteAgent), true),
      'F14 the repair floor does not weaken or remove the separate legacy RustDesk update contract');

/* G. Phase 2D Bitdefender deployment contract */
check(isset($reg['bitdefender_install'])
      && $reg['bitdefender_install']['min_version'] === '1.25.0'
      && $reg['bitdefender_install']['platforms'] === ['windows'],
      'G1 the Bitdefender install capability is Windows-only with its exact 1.25.0 minimum');
check(($requirements['bitdefender_install']['capability'] ?? null) === 'bitdefender_install'
      && ($requirements['bitdefender_install']['min_agent_version'] ?? null) === '1.25.0',
      'G2 the job type names its own dedicated capability and carries the same 1.25.0 floor');
$genericCaps = ['powershell_jobs', 'winget_scan', 'action_winget_install', 'lan_scan'];
check(!in_array($requirements['bitdefender_install']['capability'] ?? '', $genericCaps, true),
      'G3 the install job never rides a generic execution capability');
$bdCapable = [
    'os_name' => 'Microsoft Windows 11 Pro',
    'agent_version' => '1.25.0',
    'capabilities_json' => '["bitdefender_install"]',
];
check(mp_agent_job_decision($bdCapable, 'bitdefender_install')['ok'] === true,
      'G4 a 1.25.0 Windows agent advertising the capability may receive the job');
check(mp_agent_allowed_job_types($bdCapable) === ['bitdefender_install'],
      'G5 the install capability grants that job and nothing else');
check(mp_agent_job_decision([
          'os_name' => 'Microsoft Windows 11 Pro',
          'agent_version' => '1.24.0',
          'capabilities_json' => '["bitdefender_install"]',
      ], 'bitdefender_install')['reason'] === 'agent_version_unsupported',
      'G6 an agent below 1.25.0 is refused even if it claims the capability');
check(mp_agent_job_decision([
          'os_name' => 'Microsoft Windows 11 Pro',
          'agent_version' => '1.25.0',
          'capabilities_json' => '["powershell_jobs","action_winget_install","lan_scan"]',
      ], 'bitdefender_install')['reason'] === 'capability_missing',
      'G7 a fully capable legacy agent without the dedicated advertisement is refused');
check(mp_agent_job_decision([
          'os_name' => 'Microsoft Windows 11 Pro',
          'agent_version' => '1.25.0',
          'capabilities_json' => '[]',
      ], 'bitdefender_install')['reason'] === 'capability_missing',
      'G8 an agent that reports no capabilities at all is refused');
foreach (['macOS Sonoma', 'Ubuntu 24.04', ''] as $foreignOs) {
    check(mp_agent_job_decision([
              'os_name' => $foreignOs,
              'agent_version' => '1.25.0',
              'capabilities_json' => '["bitdefender_install"]',
          ], 'bitdefender_install')['ok'] === false,
          'G9 the install job is refused on a non-Windows or unknown platform (' . ($foreignOs === '' ? 'blank' : $foreignOs) . ')');
}

check(mp_agent_platform(['os_name' => 'Android 16']) === 'android',
      'H1 Android has its own platform classification');
foreach (['Android Linux', 'Windows Android', 'Android macOS'] as $mixedOs) {
    check(mp_agent_platform(['os_name' => $mixedOs]) === 'unknown',
          'H2 conflicting Android platform claims remain quarantined: ' . $mixedOs);
}
$androidAll = ['os_name' => 'Android 16', 'agent_version' => '99.0.0',
    'capabilities_json' => json_encode(array_keys(mp_capabilities_registry()))];
check(mp_agent_allowed_job_types($androidAll) === [],
      'H3 Android cannot claim any desktop job even with every forged capability');
check(!mp_agent_supports_capability($androidAll, 'linux_host_health')
      && !mp_agent_supports_capability($androidAll, 'macos_host_health'),
      'H4 Android cannot persist desktop health reports');
check(mp_agent_supports_capability(['os_name' => 'macOS', 'agent_version' => '0.4.0',
          'capabilities_json' => '["macos_host_health"]'], 'macos_host_health')
      && !mp_agent_supports_capability(['os_name' => 'Ubuntu',
          'capabilities_json' => '["macos_host_health"]'], 'macos_host_health'),
      'H5 Mac health requires both the Mac platform and its capability');
foreach (['', '0.3.0', '0.4.0-beta', 'invalid'] as $oldVersion) {
    check(!mp_agent_supports_capability(['os_name' => 'macOS', 'agent_version' => $oldVersion,
        'capabilities_json' => '["macos_host_health"]'], 'macos_host_health'),
        'H6 unsupported agent versions cannot claim Mac health: ' . $oldVersion);
}

echo "\n" . ($fail === 0 ? 'PHASE 6 R3 CAPABILITY TESTS PASSED' : 'PHASE 6 R3 CAPABILITY TESTS FAILED') . " ($pass pass, $fail fail)\n";
exit($fail === 0 ? 0 : 1);
