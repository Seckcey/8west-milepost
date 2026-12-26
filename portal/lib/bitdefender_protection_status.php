<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';

const MP_BD_STATE_TAGS = [
    'protected' => 'tag-st-resolved', 'look' => 'tag-st-acked', 'installing' => 'tag-running', 'unprotected' => '', 'unknown' => '',
];
const MP_BD_NO_AV = 'No antivirus seen';

/** What GravityZone gives a computer that no assignment rule matches. Our own policies have a client's name in theirs. */
const MP_BD_PLAIN_POLICY = 'Default policy';
const MP_BD_PLAIN_POLICY_LABEL = 'Wrong policy';
const MP_BD_PLAIN_POLICY_TEXT = "This computer is on Bitdefender's Default policy, not this client's policy. Assign the client's policy to it in GravityZone.";

/** Whether an installed Bitdefender reports the plain policy as applied. Anything not known for certain is no. */
function mp_bd_plain_policy(?array $endpoint): bool
{
    return ($endpoint['detail_state'] ?? '') === 'complete' && ($endpoint['security_agent']['product_version'] ?? '') !== ''
        && ($endpoint['policy']['state'] ?? '') === 'applied' && ($endpoint['policy']['name'] ?? null) === MP_BD_PLAIN_POLICY;
}

function mp_bd_protection_unavailable(string $clock): string
{
    return "Milepost could not read this client's Bitdefender report just now ($clock UTC). Try again.";
}

/** Strip only known edition/version suffixes. Helpers, browsers and removal tools retain their full names. */
function mp_bd_protection_software(array $software): array
{
    static $pattern = null;
    $pattern ??= '~^(' . implode('|', [
        'bitdefender endpoint security tools', 'bitdefender total security',
        'bitdefender antivirus plus', 'bitdefender internet security', 'bitdefender antivirus free',
        'sophos endpoint agent', 'sophos endpoint', 'sophos anti-virus', 'sentinel agent',
        'norton 360', 'norton security ultra', 'norton security', 'norton antivirus',
        'mcafee', 'mcafee livesafe', 'mcafee total protection', 'mcafee antivirus', 'mcafee virusscan enterprise',
        'mcafee endpoint security', 'mcafee endpoint security threat prevention',
        'eset endpoint antivirus', 'eset endpoint security', 'eset nod32 antivirus', 'eset internet security', 'eset security',
        'eset smart security premium', 'crowdstrike windows sensor', 'crowdstrike falcon sensor', 'falcon sensor',
        'trend micro apex one security agent', 'trend micro security agent', 'trend micro officescan agent',
        'trend micro worry-free business security agent', 'trend micro maximum security', 'trend micro internet security',
        'webroot secureanywhere', 'webroot secureanywhere antivirus', 'webroot secureanywhere endpoint protection',
        'kaspersky endpoint security', 'kaspersky anti-virus', 'kaspersky internet security', 'kaspersky total security',
        'kaspersky standard', 'kaspersky plus', 'kaspersky premium', 'kaspersky',
        'avast one', 'avast free antivirus', 'avast antivirus',
        'avast premium security', 'avast business antivirus', 'avast business security', 'avg antivirus', 'avg internet security',
        'avira security', 'avira free antivirus', 'avira antivirus', 'malwarebytes', 'malwarebytes anti-malware',
        'malwarebytes endpoint protection', 'cylanceprotect', 'cylance protect', 'blackberry cylanceprotect',
        'carbon black cloud', 'carbon black cloud sensor', 'vmware carbon black cloud', 'vmware carbon black cloud sensor',
        'cortex xdr', 'cortex xdr agent', 'palo alto networks cortex xdr agent',
    ]) . ')(?:[ -]+(?:for windows|free|premium|deluxe|plus|standard|pro|(?:32|64)-bit|(?:version |v)?[0-9]+(?:[.-][0-9]+)*+|\((?:32-bit|64-bit|x86|x64)\)))*$~D';
    $managed = $consumer = null;
    $other = [];
    foreach ($software as $entry) {
        $name = is_array($entry) ? ($entry['name'] ?? null) : $entry;
        if (!is_string($name)) continue;
        $name = strtolower(trim(str_replace(['®', '™'], '', $name)));
        if (!preg_match($pattern, $name, $match)) continue;
        $name = $match[1];
        switch ($name) {
            case 'bitdefender endpoint security tools': $managed = ucwords($name); break;
            case 'bitdefender antivirus plus':
            case 'bitdefender internet security':
            case 'bitdefender antivirus free':
            case 'bitdefender total security': $consumer = ucwords($name); break;
            default:
                $other[$name] = strtr(ucwords($name), [
                    'Eset' => 'ESET', 'Nod32' => 'NOD32', 'Mcafee' => 'McAfee', 'Livesafe' => 'LiveSafe',
                    'Crowdstrike' => 'CrowdStrike', 'Officescan' => 'OfficeScan', 'Secureanywhere' => 'SecureAnywhere',
                    'Avg' => 'AVG', 'Cylanceprotect' => 'CylancePROTECT', 'Blackberry' => 'BlackBerry',
                    'Cylance Protect' => 'Cylance PROTECT', 'Sophos Anti-virus' => 'Sophos Anti-Virus',
                    'Vmware' => 'VMware', 'Xdr' => 'XDR',
                ]);
        }
    }
    return ['managed' => $managed, 'consumer' => $consumer, 'other' => array_values($other)];
}

/** Gateway timestamps have a zone. Milepost DATETIME values are UTC. */
function mp_bd_protection_time(?string $value): ?int
{
    if ($value === null || $value === '') return null;
    $time = strtotime(strlen($value) === 19 ? $value . ' UTC' : $value);
    return $time === false ? null : $time;
}

function mp_bd_protection_date(?string $value): ?string
{
    $time = mp_bd_protection_time($value);
    return $time === null ? null : gmdate('M j', $time);
}

function mp_bd_protection_account_current(?array $row, int $now): bool
{
    $seen = mp_bd_protection_time($row['last_seen_at'] ?? null);
    return $seen !== null && $seen <= $now && $now - $seen <= 30 * 86400;
}

/** Local facts are useful before the report arrives. None is a positive managed protection verdict. */
function mp_bd_protection_facts(array $evidence, int $now): array
{
    $products = mp_bd_protection_software($evidence['software'] ?? []);
    $sent = mp_bd_protection_time($evidence['software_at'] ?? null);
    $date = $sent === null ? null : gmdate('M j', $sent);
    $fresh = $sent !== null && $sent <= $now && $now - $sent <= 14 * 86400
        && ($evidence['has_software'] ?? !empty($evidence['software']));
    $other = $notes = [];
    if ($products['consumer'] !== null) {
        $other[] = $products['consumer'];
        $notes[] = "Other antivirus seen: {$products['consumer']}, a home product 8 West does not manage (software list, $date).";
    }
    foreach ($products['other'] as $name) {
        $other[] = $name;
        $notes[] = "Other antivirus seen: $name (software list, $date).";
    }
    $sample = $evidence['defender'] ?? [];
    $at = mp_bd_protection_time($sample['sampled_at'] ?? null);
    $defender = (float)($sample['rtp'] ?? 0) === 1.0 && $at !== null && $at <= $now && $now - $at <= 86400;
    if ($defender) {
        $other[] = 'Microsoft Defender';
        $notes[] = 'Microsoft Defender seen, with real-time scanning on (reported ' . gmdate('M j', $at) . ').';
    }
    $windows = ($evidence['platform'] ?? '') === 'windows';
    $av = match (true) {
        !$windows => 'unknown',
        $defender, $fresh && ($other || $products['managed']) => 'seen',
        $fresh => 'none_seen',
        default => 'unknown',
    };
    if ($av === 'none_seen') {
        $notes[] = "No other antivirus seen in its software list ($date).";
    } elseif ($av === 'unknown' && !$products['managed'] && ($windows || !$other)) {
        $notes[] = $date === null ? 'No software list from this computer yet.' : "Current antivirus not known. The last software list was sent on $date.";
    }
    return ['managed' => $products['managed'], 'date' => $date, 'fresh' => $fresh,
        'av_status' => $av, 'other_av' => $other, 'notes' => $notes];
}

/** @return array{key:string,label:string,why:string,since:?string,notes:list<string>,other_av:list<string>,av_status:?string,may_install:bool,report_unavailable?:true,name_only?:true,record?:array} */
function mp_bd_protection_status(array $evidence, ?int $now = null): array
{
    $now ??= time();
    $report = $evidence['report'] ?? [];
    $state = $report['state'] ?? 'unavailable';
    $checked = mp_bd_protection_time($report['checked_at'] ?? null) ?? $now;
    // A saved report can be hours old. From 12 hours on its clock time alone could be taken for today's.
    $clock = gmdate($now - $checked >= 12 * 3600 ? 'M j, H:i' : 'H:i', $checked);
    $facts = mp_bd_protection_facts($evidence, $now);
    $date = $facts['date'];
    $managed = $facts['managed'];
    $platform = $evidence['platform'] ?? 'unknown';
    $stale = !empty($evidence['stale_link']);
    $verdict = static function (string $key, string $why, ?string $since = null, array $notes = [])
        use ($facts, $state, $platform, $stale): array {
        if ($key === 'unprotected') $notes = $facts['notes'];
        if ($stale) $notes[] = 'An earlier Bitdefender record for this computer is no longer current.';
        return ['key' => $key, 'label' => MP_BD_COMPUTER_STATES[$key], 'why' => $why, 'since' => $since,
            'notes' => $notes, 'other_av' => $facts['other_av'],
            'av_status' => $key === 'unprotected' ? $facts['av_status'] : null,
            'may_install' => $key === 'unprotected' && $state === 'ok' && $platform === 'windows'];
    };
    if ($state === 'mock') return $verdict('unknown', 'This connection returns test data, not a real report.');
    if ($state === 'no_client') return $verdict('unknown', 'This computer is not assigned to a client, so no Bitdefender report covers it.');
    if (!in_array($state, ['ok', 'not_connected'], true)) {
        return $verdict('unknown', mp_bd_protection_unavailable($clock),
            "$clock UTC", $managed ? ["Its software list ($date) shows $managed installed."] : []) + ['report_unavailable' => true];
    }

    $endpoint = $state === 'ok' ? ($evidence['endpoint'] ?? null) : null;
    $notes = [];
    if ($state === 'not_connected') {
        if ($managed) {
            return $verdict('look', "$managed is installed ($date), but this client is not connected to Bitdefender, so Milepost cannot confirm it is working.", $date);
        }
        $account = $evidence['account_endpoint'] ?? null;
        if (mp_bd_protection_account_current($account, $now)) {
            // Account summaries have no detail_state. Only a fresh, live account read can supply one here.
            $endpoint = $account + ['detail_state' => 'complete'];
            $notes[] = 'From the 8 West account report; this client is not connected.';
        }
    }
    if ($endpoint !== null) {
        $observed = mp_bd_protection_date($endpoint['observed_at'] ?? $endpoint['last_seen_at'] ?? null);
        $about = static fn(string $key, string $why): array => $verdict($key, $why, $observed, $notes) + ['record' => $endpoint];
        $look = static fn(string $why): array => $about('look', $why);
        if (($endpoint['malware']['infected'] ?? '') === 'yes') return $look('Bitdefender reports an infection on this computer.');
        if (($endpoint['detail_state'] ?? 'unavailable') !== 'complete') {
            return $look('Bitdefender has this computer, but its details could not be read (' . ($observed ?? 'date not reported') . ').');
        }
        if (($endpoint['security_agent']['signatures_outdated'] ?? '') === 'yes') {
            $last = mp_bd_protection_time($evidence['agent_last_seen_at'] ?? null);
            $updated = mp_bd_protection_date($endpoint['security_agent']['last_update_at'] ?? null);
            // Match agent_is_online's heartbeat window, even when the provider's online state is unknown.
            $heartbeat = max(30, (int)($evidence['heartbeat_secs'] ?? 0) ?: 60);
            if ($last === null || $updated === null) return $look('Bitdefender is installed but its virus definitions are out of date.');
            if ($now - $last > 2.5 * $heartbeat) {
                return $look('Bitdefender is installed. This computer has been offline since ' . gmdate('M j', $last)
                    . ", so its virus definitions are from $updated. It should update when it is back online.");
            }
            return $look("Bitdefender is installed but its virus definitions are out of date (last update $updated) although the computer is online.");
        }
        if (!empty($endpoint['product_outdated'])) return $look('Bitdefender is installed but the program itself is out of date.');
        $licence = $endpoint['license_state'] ?? '';
        if ($licence === 'expired') return $look('Bitdefender is installed but its license is expired.');
        if ($licence === 'pending_authentication') return $look('Bitdefender is installed but its license is waiting for activation.');
        return match ($endpoint['protection_state'] ?? 'unknown') {
            'unknown' => $look('Bitdefender is installed, but it has not confirmed that every protection check is passing. Open the report.'),
            'agent_current' => $about('protected', "Bitdefender reports this computer is protected and up to date (checked $clock UTC)."),
            default => $look('Bitdefender is installed and reports a problem. Open the report.'),
        };
    }
    if (!empty($evidence['possible_match'])) {
        return $verdict('look', "Not linked: a computer in this client's Bitdefender has this name. Check before installing.") + ['name_only' => true];
    }
    if ($state === 'not_connected') {
        if (!$facts['fresh']) {
            return $verdict('unknown', 'This client is not connected to Bitdefender, and this computer '
                . ($date === null ? 'has never sent a software list.' : "last sent a software list on $date."), $date);
        }
        return $verdict('unprotected', "No Bitdefender from 8 West in this computer's software list ($date). This client is not connected to Bitdefender.", $date);
    }
    if ($managed) {
        return $verdict('look', "The software list ($date) shows $managed, but this client's Bitdefender report does not list this computer.", $date);
    }
    if (in_array($platform, ['linux', 'macos'], true)) {
        return $verdict('unprotected', "Not in this client's Bitdefender report. Milepost installs Bitdefender on Windows only.", "$clock UTC");
    }
    return $verdict('unprotected', "This client's Bitdefender report (checked $clock UTC) does not list this computer.", "$clock UTC");
}
