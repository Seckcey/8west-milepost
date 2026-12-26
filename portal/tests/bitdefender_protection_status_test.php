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
$check(['report' => ['state' => 'mock'], 'endpoint' => $current], "Can't tell", 'This connection returns test data, not a real report.');
$check(['report' => ['state' => 'no_client']], "Can't tell", 'This computer is not assigned to a client, so no Bitdefender report covers it.');
$check(['report' => ['state' => 'unavailable'], 'account_endpoint' => $current] + $managed, "Can't tell",
    "Milepost could not read this client's Bitdefender report just now (14:25 UTC). Try again.",
    ['Its software list (Dec 11) shows Bitdefender Endpoint Security Tools installed.']);
$check(['endpoint' => ['malware' => ['infected' => 'yes'], 'detail_state' => 'stale'] + $signatures],
    'Needs attention', 'Bitdefender reports an infection on this computer.');
foreach (['stale', 'unavailable', 'partial', ''] as $detail) {
    $check(['endpoint' => ['detail_state' => $detail] + $current], 'Needs attention',
        'Bitdefender has this computer, but its details could not be read (Dec 13).');
}
$check(['endpoint' => $signatures, 'agent_last_seen_at' => '2026-12-11 22:01:00'], 'Needs attention',
    'Bitdefender is installed. This computer has been offline since Dec 11, so its virus definitions are from Dec 9. It should update when it is back online.');
$check(['endpoint' => $signatures], 'Needs attention',
    'Bitdefender is installed but its virus definitions are out of date (last update Dec 9) although the computer is online.');
$check(['endpoint' => ['product_outdated' => true] + $current], 'Needs attention', 'Bitdefender is installed but the program itself is out of date.');
foreach (['expired' => 'expired', 'pending_authentication' => 'waiting for activation'] as $code => $word) {
    $check(['endpoint' => ['license_state' => $code] + $current], 'Needs attention', "Bitdefender is installed but its license is $word.");
}
foreach (['attention_required', 'not_enrolled', 'stale', 'something_new'] as $state) {
    $check(['endpoint' => ['protection_state' => $state] + $current], 'Needs attention',
        'Bitdefender is installed and reports a problem. Open the report.');
}
$check(['endpoint' => ['protection_state' => 'unknown'] + $current], 'Needs attention',
    'Bitdefender is installed, but it has not confirmed that every protection check is passing. Open the report.');
$healthy = 'Bitdefender reports this computer is protected and up to date (checked 14:25 UTC).';
$check(['endpoint' => $current], 'Protected', $healthy);
// A saved answer can be hours old. From 12 hours on a clock time alone could be taken for today's.
foreach (['2026-12-13T02:26:00Z' => '02:26', '2026-12-13T02:25:00Z' => 'Dec 13, 02:25', '2026-12-12T20:00:00Z' => 'Dec 12, 20:00'] as $at => $said) {
    $old = ['report' => ['state' => 'ok', 'checked_at' => $at]];
    $check($old + ['endpoint' => $current], 'Protected', "Bitdefender reports this computer is protected and up to date (checked $said UTC).");
    $check($old + ['software' => [], 'software_at' => '2026-12-11 03:00:00', 'has_software' => true], 'No 8 West Bitdefender',
        "This client's Bitdefender report (checked $said UTC) does not list this computer.", ['No other antivirus seen in its software list (Dec 11).'], true);
}
$check(['possible_match' => true] + $managed, 'Needs attention',
    "Not linked: a computer in this client's Bitdefender has this name. Check before installing.");
$check($managed, 'Needs attention',
    "The software list (Dec 11) shows Bitdefender Endpoint Security Tools, but this client's Bitdefender report does not list this computer.");
$account = ['last_seen_at' => gmdate('c', $now - 30 * 86400), 'protection_state' => 'agent_current'];
$check($disconnected + $managed + ['account_endpoint' => $account], 'Needs attention',
    'Bitdefender Endpoint Security Tools is installed (Dec 11), but this client is not connected to Bitdefender, so Milepost cannot confirm it is working.');
$check($disconnected + ['account_endpoint' => $account], 'Protected', $healthy,
    ['From the 8 West account report; this client is not connected.']);
$none = 'No 8 West Bitdefender';
$check(['account_endpoint' => $account], $none, $missing, ['No software list from this computer yet.'], true);
$check($disconnected + ['software' => ['Sample editor'], 'software_at' => gmdate('c', $now - 14 * 86400)], $none,
    "No Bitdefender from 8 West in this computer's software list (Nov 29). This client is not connected to Bitdefender.",
    ['No other antivirus seen in its software list (Nov 29).']);
$check($disconnected + ['software_at' => gmdate('c', $now - 14 * 86400 - 1)], "Can't tell",
    'This client is not connected to Bitdefender, and this computer last sent a software list on Nov 29.');
$check($disconnected + ['account_endpoint' => ['last_seen_at' => gmdate('c', $now - 30 * 86400 - 1)] + $account],
    "Can't tell", 'This client is not connected to Bitdefender, and this computer has never sent a software list.');
foreach (['macos', 'linux'] as $platform) {
    $check(['platform' => $platform], $none, "Not in this client's Bitdefender report. Milepost installs Bitdefender on Windows only.",
        ['No software list from this computer yet.']);
    $check(['platform' => $platform, 'endpoint' => $current], 'Protected', $healthy);
}
$list = ['software_at' => '2026-12-12 04:00:00'];
foreach ([
    ['Norton 360 Deluxe 24.3', 'Norton Secure VPN'],
    ['Norton 360', 'Norton 360 Browser Extension'],
    ['Norton Security Ultra', 'Norton Security Ultra Helper'],
    ['Kaspersky', 'Kaspersky VPN'],
    ['McAfee', 'McAfee Security Scan Plus'],
    ['ESET Smart Security Premium', 'ESET Smart Security Premium Removal Tool'],
    ['Avast One', 'Avast One Browser'],
    ['Cylance PROTECT', 'Cylance PROTECT Uninstaller'],
    ['Carbon Black Cloud Sensor 64-bit', 'Carbon Black Cloud Sensor 64-bit Helper'],
    ['Carbon Black Cloud Sensor 32-bit', 'Carbon Black Cloud Sensor 32-bit Removal Tool'],
    ['VMware Carbon Black Cloud Sensor 64-bit', 'VMware Carbon Black Cloud Sensor 64-bit Helper'],
    ['VMware Carbon Black Cloud Sensor 32-bit', 'VMware Carbon Black Cloud Sensor 32-bit Uninstaller'],
    ['Sophos Anti-Virus', 'Sophos Anti-Virus Removal Tool'],
    ['Sophos Endpoint', 'Sophos Endpoint Helper'],
    ['Kaspersky Endpoint Security 12.5 for Windows', 'Kaspersky Password Manager'],
    ['McAfee Endpoint Security Threat Prevention 10.7', 'McAfee WebAdvisor'],
    ['ESET Endpoint Antivirus 11.0', 'ESET Endpoint Antivirus Removal Tool'],
    ['CrowdStrike Windows Sensor 7.2', 'CrowdStrike Windows Sensor Helper'],
    ['CrowdStrike Falcon Sensor', 'Falcon Sensor Uninstaller'],
    ['Trend Micro Apex One Security Agent', 'Trend Micro Password Manager'],
    ['Webroot SecureAnywhere', 'Webroot SecureAnywhere Browser Extension'],
    ['Kaspersky Endpoint Security for Windows 12.5', 'Kaspersky VPN Secure Connection'],
    ['Avast Free Antivirus', 'Avast Secure Browser'],
    ['AVG AntiVirus FREE', 'AVG Secure Browser'],
    ['Avira Security', 'Avira Security Helper'],
    ['Malwarebytes version 5.1.4', 'Malwarebytes Browser Guard'],
    ['CylancePROTECT', 'CylancePROTECT Removal Tool'],
    ['VMware Carbon Black Cloud Sensor 3.9', 'Carbon Black Cloud Sensor Helper'],
    ['Cortex XDR Agent 8.3', 'Cortex XDR Agent Uninstaller'],
    ['Sentinel Agent 23.2', 'Sentinel Runtime'],
    ['Sophos Endpoint Agent 2026.1', 'Sophos Endpoint Agent Helper'],
] as [$product, $helper]) {
    foreach ([$product => 'seen', $helper => 'none_seen', "Remove $product" => 'none_seen'] as $name => $expected) {
        $s = mp_bd_protection_status($list + ['software' => [['name' => $name]]] + $base, $now);
        if ($s['av_status'] !== $expected || (bool)$s['other_av'] !== ($expected === 'seen')) {
            throw new RuntimeException("Unexpected antivirus evidence for $name");
        }
    }
}
foreach (['Bitdefender Antivirus Plus', 'Bitdefender Internet Security', 'Bitdefender Antivirus Free'] as $name) {
    $check($list + ['software' => [$name]], $none, $missing,
        ["Other antivirus seen: $name, a home product 8 West does not manage (software list, Dec 12)."], true);
    if (mp_bd_protection_software([$name]) !== ['managed' => null, 'consumer' => $name, 'other' => []]
        || mp_bd_protection_software(["$name Uninstaller", 'Bitdefender Agent', 'Bitdefender VPN']) !== ['managed' => null, 'consumer' => null, 'other' => []]) {
        throw new RuntimeException("Unexpected home product classification for $name");
    }
}
foreach (['macos', 'linux'] as $platform) {
    $check($list + ['platform' => $platform, 'software' => ['Sophos Endpoint']], $none,
        "Not in this client's Bitdefender report. Milepost installs Bitdefender on Windows only.",
        ['Other antivirus seen: Sophos Endpoint (software list, Dec 12).']);
}
foreach (['macos', 'linux', 'windows'] as $platform) {
    $s = mp_bd_protection_status($list + ['software' => $platform === 'windows' ? [] : ['Sample editor'], 'platform' => $platform] + $base, $now);
    if ($s['av_status'] !== 'unknown' || !str_contains(implode(' ', $s['notes']), 'not known')) {
        throw new RuntimeException('A partial inventory cannot prove antivirus is absent');
    }
}
$home = [['name' => 'Bitdefender Total Security'], ['name' => 'Sentinel Runtime']];
if (mp_bd_protection_software($home) !== ['managed' => null, 'consumer' => 'Bitdefender Total Security', 'other' => []]
    || mp_bd_protection_software([['name' => 'Sentinel Agent'], ['name' => 'Sentinel Agent Helper']])['other'] !== ['Sentinel Agent']) {
    throw new RuntimeException('Only exact product names count');
}
$check($list + ['software' => $home], $none, $missing,
    ['Other antivirus seen: Bitdefender Total Security, a home product 8 West does not manage (software list, Dec 12).'], true);
$check($list + ['software' => [['name' => 'Sophos Endpoint Agent']]], $none, $missing,
    ['Other antivirus seen: Sophos Endpoint Agent (software list, Dec 12).'], true);
$check(['defender' => ['rtp' => 1, 'sampled_at' => gmdate('c', $now - 86400)], 'stale_link' => true],
    $none, $missing, ['Microsoft Defender seen, with real-time scanning on (reported Dec 12).',
        'An earlier Bitdefender record for this computer is no longer current.'], true);
foreach ([[0, 10], [1, 86401], [1, -60]] as [$rtp, $age]) {
    $s = $check($list + ['software' => ['Sample editor'], 'defender' => ['rtp' => $rtp, 'sampled_at' => gmdate('c', $now - $age)]], $none, $missing,
        ['No other antivirus seen in its software list (Dec 12).'], true);
    if ($s['other_av'] !== [] || $s['av_status'] !== 'none_seen') throw new RuntimeException('Defender must be on and recent');
}
foreach ([
    [[], 'unknown'],
    [['software_at' => gmdate('c', $now - 14 * 86400 - 1)], 'unknown'],
    [['software' => ['Sample editor'], 'software_at' => gmdate('c', $now - 14 * 86400)], 'none_seen'],
    [$list + ['software' => []], 'unknown'],
    [$list + ['platform' => 'macos', 'software' => ['Sample editor']], 'unknown'],
    [$list + ['platform' => 'linux', 'software' => ['Sample editor']], 'unknown'],
    [$list + ['software' => ['Huntress Agent']], 'none_seen'],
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

// The plain policy of Bitdefender: told only when it is known for certain, and it changes no verdict.
$plain = ['policy' => ['state' => 'applied', 'name' => 'Default policy'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no']] + $current;
if (!mp_bd_plain_policy($plain)) throw new RuntimeException('An installed Bitdefender with the plain policy applied is told');
foreach ([
    'no record' => null,
    'no policy reported' => $current,
    'a name not known' => ['policy' => ['state' => 'applied', 'name' => null]] + $plain,
    'an empty name' => ['policy' => ['state' => 'applied', 'name' => '']] + $plain,
    'our policy' => ['policy' => ['state' => 'applied', 'name' => 'Example - MDR recommended (workstation)']] + $plain,
    'a policy named after it' => ['policy' => ['state' => 'applied', 'name' => 'Default policy (copy)']] + $plain,
    'not applied yet' => ['policy' => ['state' => 'not_applied', 'name' => 'Default policy']] + $plain,
    'not known whether applied' => ['policy' => ['state' => 'unknown', 'name' => 'Default policy']] + $plain,
    'not installed' => ['security_agent' => ['product_version' => null, 'signatures_outdated' => 'unknown']] + $plain,
    'details not read' => ['detail_state' => 'stale'] + $plain,
] as $what => $endpoint) if (mp_bd_plain_policy($endpoint)) throw new RuntimeException("No warning about the policy: $what");
$check(['endpoint' => $plain], 'Protected', $healthy);
echo "BITDEFENDER PROTECTION STATUS TESTS PASSED\n";
