<?php
/**
 * Milepost — Phase 8.2 slice: per-client executive report (READ-ONLY, PURE).
 *
 * One pure fold from rows the page already read (the client, its non-archived agents with the
 * page-computed `_online`, the period's alerts, the patch-status map, and per-device hourly
 * telemetry-coverage counts) into the executive-report struct: fleet summary, alert statistics
 * (including mean-time-to-resolve and top rules), patch compliance, and telemetry coverage.
 * PURE on purpose — no db(), no cfg(), no bootstrap — so the hermetic suite proves every number.
 *
 * FAIL-CLOSED CROSS-CLIENT ISOLATION: every keyed input row (alert, patch, coverage) whose
 * agent_id is not in $agents is DROPPED — a caller passing an over-broad row set cannot leak
 * another client's numbers into this client's report.
 *
 * HONESTY:
 *   - an average over nothing is null, never 0 — "no data" must never read as "0% / healthy";
 *   - "telemetry coverage" is hourly-rollup PRESENCE, NOT uptime: a device enrolled mid-period
 *     (or with rollups unavailable) shows low coverage without being "down";
 *   - zero coverage rows for the whole fleet is AMBIGUOUS (rollups off / cron unavailable /
 *     nothing reported) → coverage.available = false, and the page must present it that way;
 *   - a fleet of zero devices is flagged (`fleet.devices` = 0) so the page can state that an
 *     empty report cannot tell "no devices" from "reader unavailable".
 */
declare(strict_types=1);

/**
 * Canonical positive integer, rejecting coercible or ambiguous values ('01', '+1', ' 1', '1.0',
 * '1e2', arrays, overflow). Deliberately DUPLICATED from client_dashboard_positive_id() rather than
 * required: this file's contract is ZERO dependencies — no db(), no cfg(), no requires — so the
 * hermetic suite can prove every number standalone, and a repo guard pins that. Four lines of
 * duplication is the price of that guarantee; keep the two in step if either changes.
 */
function mp_client_report_canonical_id($value): ?int
{
    if (is_int($value)) return $value > 0 ? $value : null;
    if (!is_string($value) || !preg_match('/^[1-9][0-9]*$/D', $value)) return null;
    $id = (int)$value;
    return $id > 0 && (string)$id === $value ? $id : null;
}

/**
 * Parse the client-REPORT route: a canonical `id`, optionally followed by a canonical `range` drawn
 * from the caller's whitelist. Returns [id, range] or null. PURE.
 *
 * WHY THIS EXISTS (bug fixed 2026-08-06): client_report.php renders 7/30/90-day range links but
 * parsed its id with client_dashboard_requested_id(), which enforces the DASHBOARD route contract —
 * exactly ONE query parameter. Every range link therefore returned null and rendered the neutral
 * "report is unavailable" panel; only the default `?id=N` view ever worked, and the page's own range
 * whitelist was unreachable dead code. The existing guard passed because it only checked that the
 * parse call was PRESENT, never that a rendered link resolved.
 *
 * The fix KEEPS the anti-smuggling posture rather than dropping it: the RAW query string must equal
 * one of the two canonical shapes exactly, so encoded, duplicated, reordered, or extra fields are
 * still rejected before PHP's query parsing can collapse them. An off-whitelist range is REFUSED,
 * never silently defaulted.
 *
 * @param array<string,mixed> $query         $_GET
 * @param string|null         $rawQuery      $_SERVER['QUERY_STRING'] when available
 * @param array<int,int>      $allowedRanges canonical, in the order the caller advertises them
 * @param int                 $defaultRange  used when no range is supplied
 * @return array{0:int,1:int}|null
 */
function mp_client_report_request(array $query, ?string $rawQuery, array $allowedRanges, int $defaultRange): ?array
{
    if (!array_key_exists('id', $query)) return null;

    $id = mp_client_report_canonical_id($query['id']);
    if ($id === null) return null;

    $hasRange = array_key_exists('range', $query);
    if (count($query) !== ($hasRange ? 2 : 1)) return null;

    $range = $defaultRange;
    if ($hasRange) {
        $r = mp_client_report_canonical_id($query['range']);
        if ($r === null || !in_array($r, $allowedRanges, true)) return null;
        $range = $r;
    }

    if ($rawQuery !== null) {
        $canonical = $hasRange ? ('id=' . $id . '&range=' . $range) : ('id=' . $id);
        if ($rawQuery !== $canonical) return null;
    }

    return [$id, $range];
}

/**
 * @param array $client     ['id' => int, 'name' => string]
 * @param array $agents     this client's non-archived rows: id, hostname, display_name, site,
 *                          agent_version, and the page-computed `_online` (bool)
 * @param array $alerts     rows OPENED in the period for these agents:
 *                          agent_id, severity, status, rule_key, opened_at, resolved_at
 * @param array $patchFleet patch_fleet($clientId) map: agent_id => {compliance_pct,
 *                          pending_count, critical_count, reboot_pending}
 * @param array $coverage   rows ['agent_id' => int, 'hours' => int] — distinct hourly rollup
 *                          buckets present in the period per device
 * @param array $opts       'now' => int UTC ts (default time()), 'days' => int clamped 1..365
 *                          (default 30), 'patch_on' => bool (default true)
 */
function mp_client_report(array $client, array $agents, array $alerts, array $patchFleet, array $coverage, array $opts = []): array
{
    $now     = isset($opts['now']) ? (int)$opts['now'] : time();
    $days    = isset($opts['days']) ? max(1, min(365, (int)$opts['days'])) : 30;
    $patchOn = !array_key_exists('patch_on', $opts) || (bool)$opts['patch_on'];

    // --- Fleet -----------------------------------------------------------------------------------
    $ids   = [];
    $fleet = ['devices' => 0, 'online' => 0, 'offline' => 0, 'sites' => 0,
              'versions' => [], 'version_unknown' => 0];
    $sites = [];
    foreach ($agents as $a) {
        $aid = (int)($a['id'] ?? 0);
        if ($aid <= 0) continue;
        $ids[$aid] = true;
        $fleet['devices']++;
        if (!empty($a['_online'])) $fleet['online']++; else $fleet['offline']++;
        $site = trim((string)($a['site'] ?? ''));
        $sites[$site === '' ? '(no site)' : $site] = true;
        $v = trim((string)($a['agent_version'] ?? ''));
        if ($v === '') $fleet['version_unknown']++;
        else $fleet['versions'][$v] = ($fleet['versions'][$v] ?? 0) + 1;
    }
    $fleet['sites'] = count($sites);
    uksort($fleet['versions'], static fn ($x, $y) => version_compare((string)$y, (string)$x));

    // --- Alerts opened in the period --------------------------------------------------------------
    $al = ['opened' => 0, 'critical' => 0, 'warning' => 0, 'info' => 0,
           'resolved' => 0, 'still_open' => 0, 'mttr_minutes' => null, 'top_rules' => []];
    $durSum = 0.0; $durN = 0; $rules = [];
    foreach ($alerts as $r) {
        if (!is_array($r)) continue;
        $aid = (int)($r['agent_id'] ?? 0);
        if (!isset($ids[$aid])) continue;                    // cross-client / unknown-agent drop
        $al['opened']++;
        $sev = (string)($r['severity'] ?? '');
        // Only the known severities land in a bucket; an unknown value still counts in `opened`
        // (never silently inflate one bucket to make totals reconcile).
        if ($sev === 'critical' || $sev === 'warning' || $sev === 'info') $al[$sev]++;
        $st = (string)($r['status'] ?? '');
        if ($st === 'resolved') $al['resolved']++;
        elseif ($st === 'open' || $st === 'acked') $al['still_open']++;
        $rk = trim((string)($r['rule_key'] ?? ''));
        if (str_starts_with($rk, 'bitdefender_threat:')) $rk = 'bitdefender_threat';   // the rest is one incident
        if ($rk !== '') $rules[$rk] = ($rules[$rk] ?? 0) + 1;
        // MTTR uses only rows with BOTH timestamps parseable and resolution not before open.
        $o = ($r['opened_at'] ?? '') !== '' ? strtotime(((string)$r['opened_at']) . ' UTC') : false;
        $c = ($r['resolved_at'] ?? '') !== '' && $r['resolved_at'] !== null
            ? strtotime(((string)$r['resolved_at']) . ' UTC') : false;
        if ($o !== false && $c !== false && $c >= $o) { $durSum += ($c - $o) / 60.0; $durN++; }
    }
    if ($durN > 0) $al['mttr_minutes'] = round($durSum / $durN, 1);
    $ruleRows = [];
    foreach ($rules as $k => $n) $ruleRows[] = ['rule_key' => (string)$k, 'count' => (int)$n];
    usort($ruleRows, static fn ($x, $y) => ($y['count'] <=> $x['count']) ?: strcmp($x['rule_key'], $y['rule_key']));
    $al['top_rules'] = array_slice($ruleRows, 0, 5);

    // --- Patch compliance --------------------------------------------------------------------------
    if (!$patchOn) {
        // Patch reporting is switched off: report UNAVAILABLE, never zeros pretending to be health.
        $patch = ['enabled' => false];
    } else {
        // installed_restart_pending: nothing waiting to install, but a restart is still owed. Those are in
        // 'compliant' (as they always were); a reader must not be told they are "fully up to date".
        $patch = ['enabled' => true, 'reporting' => 0, 'compliant' => 0, 'devices_pending' => 0,
                  'devices_critical' => 0, 'reboot_pending' => 0, 'installed_restart_pending' => 0, 'avg_compliance' => null];
        $cSum = 0.0; $cN = 0;
        foreach ($patchFleet as $aid => $p) {
            if (!isset($ids[(int)$aid]) || !is_array($p)) continue;   // cross-client drop
            $patch['reporting']++;
            if ((int)($p['pending_count'] ?? 0) > 0) $patch['devices_pending']++; else $patch['compliant']++;
            if ((int)($p['critical_count'] ?? 0) > 0) $patch['devices_critical']++;
            if ((int)($p['reboot_pending'] ?? 0) === 1) $patch['reboot_pending']++;
            if ((int)($p['pending_count'] ?? 0) === 0 && (int)($p['reboot_pending'] ?? 0) === 1) $patch['installed_restart_pending']++;
            if (isset($p['compliance_pct']) && $p['compliance_pct'] !== null && $p['compliance_pct'] !== '') {
                $cSum += (float)$p['compliance_pct']; $cN++;
            }
        }
        if ($cN > 0) $patch['avg_compliance'] = round($cSum / $cN, 1);
    }

    // --- Telemetry coverage (rollup presence — NOT uptime) -----------------------------------------
    $expected = $days * 24;
    $cov = ['available' => false, 'pct' => null, 'expected_hours' => $expected,
            'devices_full' => 0, 'devices_partial' => 0, 'devices_none' => 0];
    $byAgent = [];
    foreach ($coverage as $r) {
        if (!is_array($r)) continue;
        $aid = (int)($r['agent_id'] ?? 0);
        if (!isset($ids[$aid])) continue;                    // cross-client drop
        $h = (int)($r['hours'] ?? 0);
        if ($h > 0) $byAgent[$aid] = min($h, $expected);     // duplicates/late buckets cap at 100%
    }
    if ($fleet['devices'] > 0 && $byAgent !== [] && $expected > 0) {
        $cov['available'] = true;
        $sum = 0;
        $full = (int)ceil($expected * 0.95);
        foreach (array_keys($ids) as $aid) {
            $h = $byAgent[$aid] ?? 0;
            $sum += $h;
            if ($h >= $full) $cov['devices_full']++;
            elseif ($h > 0) $cov['devices_partial']++;
            else $cov['devices_none']++;
        }
        $cov['pct'] = round(100.0 * $sum / ($fleet['devices'] * $expected), 1);
    }

    return [
        'client'       => ['id' => (int)($client['id'] ?? 0), 'name' => (string)($client['name'] ?? '')],
        'period'       => ['days' => $days, 'from_ts' => $now - $days * 86400, 'to_ts' => $now],
        'fleet'        => $fleet,
        'alerts'       => $al,
        'patch'        => $patch,
        'coverage'     => $cov,
        'generated_ts' => $now,
    ];
}
