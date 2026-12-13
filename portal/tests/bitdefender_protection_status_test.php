<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_protection_status.php';

$now = strtotime('2026-12-13T14:25:00Z');
$base = ['platform' => 'windows', 'agent_last_seen_at' => '2026-12-13 14:24:00',
    'report' => ['state' => 'ok', 'checked_at' => gmdate('c', $now)]];
$managed = ['software' => [['name' => 'Bitdefender Endpoint Security Tools']], 'software_at' => '2026-12-11 03:00:00'];
$disconnected = ['report' => ['state' => 'not_connected']];
$current = ['detail_state' => 'complete', 'protection_state' => 'agent_current', 'observed_at' => gmdate('c', $now)];
$signatures = ['security_agent' => ['signatures_outdated' => 'yes', 'last_update_at' => '2026-12-09T11:00:00Z']] + $current;
$missing = "This client's Bitdefender report (checked 14:25 UTC) does not list this computer.";
$check = static function (array $e, string $label, string $why, array $notes = [], bool $install = false) use ($base, $now): array {
    $s = mp_bd_protection_status($e + $base, $now);
    if ($s['label'] !== $label || $s['why'] !== $why || $s['notes'] !== $notes || $s['may_install'] !== $install
        || MP_BD_COMPUTER_STATES[$s['key']] !== $label
        || ($s['key'] === 'unprotected' && str_contains(json_encode($s), 'Protected'))) {
        throw new RuntimeException("Expected $label: $why, got " . json_encode($s));
    }
    return $s;
};
$check(['report' => ['state' => 'mock'], 'endpoint' => $current], 'Cannot tell', 'This connection returns test data, not a real report.');
$check(['report' => ['state' => 'no_client']], 'Cannot tell', 'This computer is not assigned to a client, so no Bitdefender report covers it.');
$check(['report' => ['state' => 'unavailable'], 'account_endpoint' => $current] + $managed, 'Cannot tell',
    "Milepost could not read this client's Bitdefender report just now (14:25 UTC). Try again.",
    ['Its software list (Dec 11) shows Bitdefender Endpoint Security Tools installed.']);
$check(['endpoint' => ['malware' => ['infected' => 'yes'], 'detail_state' => 'stale'] + $signatures],
    'Needs a look', 'Bitdefender reports an infection on this computer.');
foreach (['stale', 'unavailable', 'partial', ''] as $detail) {
    $check(['endpoint' => ['detail_state' => $detail] + $current], 'Needs a look',
        'Bitdefender has this computer, but its details could not be read (Dec 13).');
}
$check(['endpoint' => $signatures, 'agent_last_seen_at' => '2026-12-11 22:01:00'], 'Needs a look',
    'Bitdefender is installed. This computer has been offline since Dec 11, so its virus definitions are from Dec 9. It should update when it is back online.');
$check(['endpoint' => $signatures], 'Needs a look',
    'Bitdefender is installed but its virus definitions are out of date (last update Dec 9) although the computer is online.');
$check(['endpoint' => ['product_outdated' => true] + $current], 'Needs a look', 'Bitdefender is installed but the program itself is out of date.');
foreach (['expired' => 'expired', 'pending_authentication' => 'waiting for activation'] as $code => $word) {
    $check(['endpoint' => ['license_state' => $code] + $current], 'Needs a look', "Bitdefender is installed but its licence is $word.");
}
foreach (['attention_required', 'not_enrolled', 'stale', 'something_new'] as $state) {
    $check(['endpoint' => ['protection_state' => $state] + $current], 'Needs a look',
        'Bitdefender is installed and reports a problem. Open the report.');
}
$check(['endpoint' => ['protection_state' => 'unknown'] + $current], 'Needs a look',
    'Bitdefender is installed, but it has not confirmed that every protection check is passing. Open the report.');
$healthy = 'Bitdefender reports this computer is protected and up to date (checked 14:25 UTC).';
$check(['endpoint' => $current], 'Protected', $healthy);
$check(['possible_match' => true] + $managed, 'Needs a look',
    "Not linked: a computer in this client's Bitdefender has this name. Check before installing.");
$check($managed, 'Needs a look',
    "The software list (Dec 11) shows Bitdefender Endpoint Security Tools, but this client's Bitdefender report does not list this computer.");
$account = ['last_seen_at' => gmdate('c', $now - 30 * 86400), 'protection_state' => 'agent_current'];
$check($disconnected + $managed + ['account_endpoint' => $account], 'Needs a look',
    'Bitdefender Endpoint Security Tools is installed (Dec 11), but this client is not connected to Bitdefender, so Milepost cannot confirm it is working.');
$check($disconnected + ['account_endpoint' => $account], 'Protected', $healthy,
    ['From the 8 West account report; this client is not connected.']);
$none = 'No managed Bitdefender';
$check(['account_endpoint' => $account], $none, $missing, ['No software list from this computer yet.'], true);
$check($disconnected + ['software_at' => gmdate('c', $now - 14 * 86400)], $none,
    "No Bitdefender from 8 West in this computer's software list (Nov 29). This client is not connected to Bitdefender.",
    ['No other antivirus seen in its software list (Nov 29).']);
$check($disconnected + ['software_at' => gmdate('c', $now - 14 * 86400 - 1)], 'Cannot tell',
    'This client is not connected to Bitdefender, and this computer last sent a software list on Nov 29.');
$check($disconnected + ['account_endpoint' => ['last_seen_at' => gmdate('c', $now - 30 * 86400 - 1)] + $account],
    'Cannot tell', 'This client is not connected to Bitdefender, and this computer has never sent one.');
foreach (['macos', 'linux'] as $platform) {
    $check(['platform' => $platform], $none, "Not in this client's Bitdefender report. Milepost installs Bitdefender on Windows only.",
        ['No software list from this computer yet.']);
    $check(['platform' => $platform, 'endpoint' => $current], 'Protected', $healthy);
}
$list = ['software_at' => '2026-12-12 04:00:00'];
$home = [['name' => 'Bitdefender Total Security'], ['name' => 'Sentinel Runtime']];
if (mp_bd_protection_software($home) !== ['managed' => null, 'consumer' => 'Bitdefender Total Security', 'other' => []]
    || mp_bd_protection_software([['name' => 'Sentinel Agent'], ['name' => 'Sentinel Agent Helper']])['other'] !== ['Sentinel Agent']) {
    throw new RuntimeException('Only exact product names count');
}
$check($list + ['software' => $home], $none, $missing,
    ['Other antivirus seen: Bitdefender Total Security, a home product 8 West does not manage (software list, Dec 12).'], true);
$check($list + ['software' => [['name' => 'Sophos Endpoint Agent']]], $none, $missing,
    ['Other antivirus seen: Sophos Endpoint Agent (software list, Dec 12).'], true);
$check(['defender' => ['rtp' => 1, 'sampled_at' => gmdate('c', $now - 86400)], 'stale_link_seen_at' => '2026-10-01 10:00:00'],
    $none, $missing, ['Microsoft Defender real-time protection is on (reported Dec 12).',
        'An earlier Bitdefender record for this computer (last seen Oct 1) is no longer current.'], true);
foreach ([[0, 10], [1, 86401], [1, -60]] as [$rtp, $age]) {
    $s = $check($list + ['defender' => ['rtp' => $rtp, 'sampled_at' => gmdate('c', $now - $age)]], $none, $missing,
        ['No other antivirus seen in its software list (Dec 12).'], true);
    if ($s['other_av'] !== [] || $s['av_status'] !== 'none_seen') throw new RuntimeException('Defender must be on and recent');
}
foreach ([
    [[], 'unknown'],
    [['software_at' => gmdate('c', $now - 14 * 86400 - 1)], 'unknown'],
    [['software_at' => gmdate('c', $now - 14 * 86400)], 'none_seen'],
    [$list + ['software' => ['Sentinel Runtime']], 'none_seen'],
    [$list + ['software' => $home], 'seen'],
    [$list + ['software' => ['Sophos Endpoint Agent']], 'seen'],
    [['defender' => ['rtp' => 1, 'sampled_at' => gmdate('c', $now)]], 'seen'],
    [['endpoint' => $current] + $list, null],
] as [$evidence, $expected]) {
    $s = mp_bd_protection_status($evidence + $base, $now);
    if ($s['av_status'] !== $expected
        || ($expected === 'unknown' && str_contains(implode(' ', $s['notes']), 'No other antivirus seen'))) {
        throw new RuntimeException('Only a current list without antivirus is a negative finding');
    }
}
echo "BITDEFENDER PROTECTION STATUS TESTS PASSED\n";
