<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace.php';

const MP_BD_STATE_TAGS = [
    'protected' => 'tag-st-resolved', 'look' => 'tag-st-acked', 'unprotected' => '', 'unknown' => '',
];
const MP_BD_NO_AV = 'No antivirus seen';

function mp_bd_protection_unavailable(string $clock): string
{
    return "Milepost could not read this client's Bitdefender report just now ($clock UTC). Try again.";
}

/** Only known product names leave the inventory boundary. A driver such as Sentinel Runtime is not AV. */
function mp_bd_protection_software(array $software): array
{
    $managed = $consumer = null;
    $other = [];
    foreach ($software as $entry) {
        $name = is_array($entry) ? ($entry['name'] ?? null) : $entry;
        if (!is_string($name)) continue;
        $name = strtolower(trim($name));
        switch ($name) {
            case 'bitdefender endpoint security tools': $managed = ucwords($name); break;
            case 'bitdefender total security': $consumer = ucwords($name); break;
            case 'sophos endpoint agent':
            case 'sentinel agent': $other[$name] = ucwords($name); break;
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
    $fresh = $sent !== null && $sent <= $now && $now - $sent <= 14 * 86400;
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
        $notes[] = 'Microsoft Defender real-time protection is on (reported ' . gmdate('M j', $at) . ').';
    }
    $av = $defender || ($fresh && ($other || $products['managed'])) ? 'seen' : ($fresh ? 'none_seen' : 'unknown');
    if ($av === 'none_seen') {
        $notes[] = "No other antivirus seen in its software list ($date).";
    } elseif ($av === 'unknown' && !$products['managed']) {
        $notes[] = $date === null ? 'No software list from this computer yet.' : "Current antivirus not known. The last software list was sent on $date.";
    }
    return ['managed' => $products['managed'], 'date' => $date, 'fresh' => $fresh,
        'av_status' => $av, 'other_av' => $other, 'notes' => $notes];
}

/** @return array{key:string,label:string,why:string,since:?string,notes:list<string>,other_av:list<string>,av_status:?string,may_install:bool} */
function mp_bd_protection_status(array $evidence, ?int $now = null): array
{
    $now ??= time();
    $report = $evidence['report'] ?? [];
    $state = $report['state'] ?? 'unavailable';
    $clock = gmdate('H:i', mp_bd_protection_time($report['checked_at'] ?? null) ?? $now);
    $facts = mp_bd_protection_facts($evidence, $now);
    $date = $facts['date'];
    $managed = $facts['managed'];
    $platform = $evidence['platform'] ?? 'unknown';
    $stale = mp_bd_protection_date($evidence['stale_link_seen_at'] ?? null);
    $verdict = static function (string $key, string $why, ?string $since = null, array $notes = [])
        use ($facts, $state, $platform, $stale): array {
        if ($key === 'unprotected') $notes = $facts['notes'];
        if ($stale !== null) $notes[] = "An earlier Bitdefender record for this computer (last seen $stale) is no longer current.";
        return ['key' => $key, 'label' => MP_BD_COMPUTER_STATES[$key], 'why' => $why, 'since' => $since,
            'notes' => $notes, 'other_av' => $facts['other_av'],
            'av_status' => $key === 'unprotected' ? $facts['av_status'] : null,
            'may_install' => $key === 'unprotected' && $state === 'ok' && $platform === 'windows'];
    };
    if ($state === 'mock') return $verdict('unknown', 'This connection returns test data, not a real report.');
    if ($state === 'no_client') return $verdict('unknown', 'This computer is not assigned to a client, so no Bitdefender report covers it.');
    if (!in_array($state, ['ok', 'not_connected'], true)) {
        return $verdict('unknown', mp_bd_protection_unavailable($clock),
            "$clock UTC", $managed ? ["Its software list ($date) shows $managed installed."] : []);
    }

    $endpoint = $state === 'ok' ? ($evidence['endpoint'] ?? null) : null;
    $notes = [];
    if ($state === 'not_connected') {
        if ($managed) {
            return $verdict('look', "$managed is installed ($date), but this client is not connected to Bitdefender, so Milepost cannot confirm it is working.", $date);
        }
        $account = $evidence['account_endpoint'] ?? null;
        if (mp_bd_protection_account_current($account, $now)) {
            $endpoint = $account;
            $notes[] = 'From the 8 West account report; this client is not connected.';
        }
    }
    if ($endpoint !== null) {
        $observed = mp_bd_protection_date($endpoint['observed_at'] ?? $endpoint['last_seen_at'] ?? null);
        $look = static fn(string $why): array => $verdict('look', $why, $observed, $notes);
        if (($endpoint['malware']['infected'] ?? '') === 'yes') return $look('Bitdefender reports an infection on this computer.');
        // Account summaries have no detail_state. Only a fresh, live account read can supply one here.
        if (($endpoint['detail_state'] ?? ($state === 'not_connected' ? 'complete' : 'unavailable')) !== 'complete') {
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
        if ($licence === 'expired') return $look('Bitdefender is installed but its licence is expired.');
        if ($licence === 'pending_authentication') return $look('Bitdefender is installed but its licence is waiting for activation.');
        return match ($endpoint['protection_state'] ?? 'unknown') {
            'unknown' => $look('Bitdefender is installed, but it has not confirmed that every protection check is passing. Open the report.'),
            'agent_current' => $verdict('protected', "Bitdefender reports this computer is protected and up to date (checked $clock UTC).", $observed, $notes),
            default => $look('Bitdefender is installed and reports a problem. Open the report.'),
        };
    }
    if (!empty($evidence['possible_match'])) {
        return $verdict('look', "Not linked: a computer in this client's Bitdefender has this name. Check before installing.");
    }
    if ($state === 'not_connected') {
        if (!$facts['fresh']) {
            return $verdict('unknown', 'This client is not connected to Bitdefender, and this computer '
                . ($date === null ? 'has never sent one.' : "last sent a software list on $date."), $date);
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
