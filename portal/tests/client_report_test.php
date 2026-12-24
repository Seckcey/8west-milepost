<?php
/**
 * Phase 8.2 — per-client executive report: portal unit tests. CLI only. HERMETIC and DB-FREE.
 *
 *   php portal/tests/client_report_test.php
 *
 * lib/client_report.php is pure, so this requires the REAL file and feeds fixture fleets through
 * mp_client_report() — asserting the fleet fold, the fail-closed cross-client isolation, the alert
 * statistics (severity buckets, unknown-severity honesty, MTTR math, top-rule ordering and cap),
 * the patch aggregation (honest nulls, patch-off posture), the coverage math (cap, full/partial/
 * none split, ambiguous-empty posture), clamps, and determinism.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require_once dirname(__DIR__) . '/lib/client_report.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

function ag(int $id, bool $online, string $site = '', string $ver = '1.6.0'): array
{
    return ['id' => $id, 'hostname' => "h$id", 'display_name' => '', 'site' => $site,
            'agent_version' => $ver, '_online' => $online];
}

$NOW = 1750000000; // fixed for determinism
$CLIENT = ['id' => 10, 'name' => 'Acme'];

/* ── A. Empty inputs: honest zeros/nulls, ambiguous coverage. ───────────────────────────────── */
$r = mp_client_report($CLIENT, [], [], [], [], ['now' => $NOW, 'days' => 30]);
t('A1: zero devices', $r['fleet']['devices'] === 0 && $r['fleet']['online'] === 0);
t('A2: alert counts zero', $r['alerts']['opened'] === 0 && $r['alerts']['still_open'] === 0);
t('A3: MTTR is null, never 0', $r['alerts']['mttr_minutes'] === null);
t('A4: coverage unavailable', $r['coverage']['available'] === false && $r['coverage']['pct'] === null);
t('A5: patch avg is null, never 0', $r['patch']['avg_compliance'] === null && $r['patch']['reporting'] === 0);
t('A6: period math', $r['period']['days'] === 30 && $r['period']['to_ts'] === $NOW
    && $r['period']['from_ts'] === $NOW - 30 * 86400);
t('A7: client echoed', $r['client']['id'] === 10 && $r['client']['name'] === 'Acme');

/* ── B. Fleet fold: presence, sites, version histogram. ─────────────────────────────────────── */
$agents = [ag(1, true, 'HQ'), ag(2, false, 'HQ', '1.5.2'), ag(3, true, 'Warehouse'), ag(4, true, '', '')];
$r = mp_client_report($CLIENT, $agents, [], [], [], ['now' => $NOW, 'days' => 30]);
t('B1: device count', $r['fleet']['devices'] === 4);
t('B2: online/offline', $r['fleet']['online'] === 3 && $r['fleet']['offline'] === 1);
t('B3: sites count includes (no site)', $r['fleet']['sites'] === 3);
t('B4: version histogram', ($r['fleet']['versions']['1.6.0'] ?? 0) === 2 && ($r['fleet']['versions']['1.5.2'] ?? 0) === 1);
t('B5: unknown version counted separately', $r['fleet']['version_unknown'] === 1);
t('B6: versions ordered newest-first', array_keys($r['fleet']['versions'])[0] === '1.6.0');

/* ── C. Cross-client isolation: foreign rows are DROPPED from every section. ────────────────── */
$foreignAlert   = ['agent_id' => 99, 'severity' => 'critical', 'status' => 'open', 'rule_key' => 'cpu_high',
                   'opened_at' => '2026-07-01 00:00:00', 'resolved_at' => null];
$foreignPatch   = [99 => ['pending_count' => 5, 'critical_count' => 5, 'reboot_pending' => 1, 'compliance_pct' => 1.0]];
$foreignCov     = [['agent_id' => 99, 'hours' => 720]];
$r = mp_client_report($CLIENT, $agents, [$foreignAlert], $foreignPatch, $foreignCov, ['now' => $NOW, 'days' => 30]);
t('C1: foreign alert dropped', $r['alerts']['opened'] === 0 && $r['alerts']['critical'] === 0);
t('C2: foreign patch dropped', $r['patch']['reporting'] === 0);
t('C3: foreign coverage dropped (still ambiguous-empty)', $r['coverage']['available'] === false);

/* ── D. Alerts: buckets, statuses, MTTR, top rules. ─────────────────────────────────────────── */
$mk = static fn (int $aid, string $sev, string $st, string $rule, string $o, ?string $c) => [
    'agent_id' => $aid, 'severity' => $sev, 'status' => $st, 'rule_key' => $rule,
    'opened_at' => $o, 'resolved_at' => $c,
];
$alerts = [
    // resolved after exactly 30 minutes and 90 minutes -> MTTR 60.0
    $mk(1, 'critical', 'resolved', 'cpu_high', '2026-07-01 00:00:00', '2026-07-01 00:30:00'),
    $mk(2, 'warning',  'resolved', 'disk_low', '2026-07-02 00:00:00', '2026-07-02 01:30:00'),
    $mk(3, 'info',     'open',     'cpu_high', '2026-07-03 00:00:00', null),
    $mk(1, 'warning',  'acked',    'mem_high', '2026-07-04 00:00:00', null),
    // malformed: resolution BEFORE open — excluded from MTTR, still counted in buckets
    $mk(2, 'critical', 'resolved', 'svc_down', '2026-07-05 10:00:00', '2026-07-05 09:00:00'),
    // unknown severity: counted in opened only
    $mk(3, 'weird',    'open',     'cpu_high', '2026-07-06 00:00:00', null),
];
$r = mp_client_report($CLIENT, $agents, $alerts, [], [], ['now' => $NOW, 'days' => 30]);
t('D1: opened counts all kept rows', $r['alerts']['opened'] === 6);
t('D2: severity buckets exact-match only',
    $r['alerts']['critical'] === 2 && $r['alerts']['warning'] === 2 && $r['alerts']['info'] === 1);
t('D3: unknown severity in no bucket', ($r['alerts']['critical'] + $r['alerts']['warning'] + $r['alerts']['info']) === 5);
t('D4: resolved/still_open by status', $r['alerts']['resolved'] === 3 && $r['alerts']['still_open'] === 3);
t('D5: MTTR is the mean of valid pairs only', $r['alerts']['mttr_minutes'] === 60.0);
t('D6: top rule is the most frequent', $r['alerts']['top_rules'][0]['rule_key'] === 'cpu_high'
    && $r['alerts']['top_rules'][0]['count'] === 3);
t('D7: rule ties break alphabetically', $r['alerts']['top_rules'][1]['rule_key'] === 'disk_low');

/* cap at 5 rules */
$many = [];
foreach (['r1', 'r2', 'r3', 'r4', 'r5', 'r6'] as $i => $rk) {
    $many[] = $mk(1, 'info', 'open', $rk, '2026-07-01 00:00:00', null);
}
$r = mp_client_report($CLIENT, $agents, $many, [], [], ['now' => $NOW, 'days' => 30]);
t('D8: top_rules capped at 5', count($r['alerts']['top_rules']) === 5);
$found = array_map(static fn(int $n): array => ['agent_id' => 1, 'severity' => 'warning', 'status' => 'open', 'rule_key' => "bitdefender_threat:1:00000001:inc_$n", 'opened_at' => '2025-06-01 00:00:00', 'resolved_at' => null], [1, 2]);
t('D9: threats count as one kind of alert, not one each',
    mp_client_report($CLIENT, [ag(1, true)], $found, [], [], ['now' => $NOW, 'days' => 30])['alerts']['top_rules'] === [['rule_key' => 'bitdefender_threat', 'count' => 2]]);

/* ── E. Patch: aggregation, honest nulls, off posture. ──────────────────────────────────────── */
$patchMap = [
    1 => ['pending_count' => 0, 'critical_count' => 0, 'reboot_pending' => 0, 'compliance_pct' => 100.0],
    2 => ['pending_count' => 4, 'critical_count' => 1, 'reboot_pending' => 1, 'compliance_pct' => 80.0],
    3 => ['pending_count' => 2, 'critical_count' => 0, 'reboot_pending' => 0, 'compliance_pct' => null],
];
$r = mp_client_report($CLIENT, $agents, [], $patchMap, [], ['now' => $NOW, 'days' => 30]);
t('E1: reporting count', $r['patch']['reporting'] === 3);
t('E2: compliant = zero-pending reporters', $r['patch']['compliant'] === 1 && $r['patch']['devices_pending'] === 2);
t('E3: critical/reboot device counts', $r['patch']['devices_critical'] === 1 && $r['patch']['reboot_pending'] === 1);
t('E4: avg over NON-NULL values only', $r['patch']['avg_compliance'] === 90.0);
t('E4a: a computer with updates waiting AND a restart owed is not counted as installed-and-waiting', $r['patch']['installed_restart_pending'] === 0);
$restartMap = $patchMap; $restartMap[1]['reboot_pending'] = 1;
$rr = mp_client_report($CLIENT, $agents, [], $restartMap, [], ['now' => $NOW, 'days' => 30]);
t('E4b: nothing waiting but a restart owed: still in compliant, and counted apart so it is never called fully up to date',
    $rr['patch']['compliant'] === 1 && $rr['patch']['installed_restart_pending'] === 1 && $rr['patch']['reboot_pending'] === 2);
t('E4c: another client\'s restart is never counted', mp_client_report($CLIENT, $agents, [], $restartMap + [99 => ['pending_count' => 0, 'reboot_pending' => 1]], [], ['now' => $NOW, 'days' => 30])['patch']['installed_restart_pending'] === 1);
$r = mp_client_report($CLIENT, $agents, [], $patchMap, [], ['now' => $NOW, 'days' => 30, 'patch_on' => false]);
t('E5: patch off -> unavailable, no numbers', $r['patch'] === ['enabled' => false]);

/* ── F. Coverage: math, cap, split, ambiguity. ──────────────────────────────────────────────── */
$cov = [
    ['agent_id' => 1, 'hours' => 720],   // full 30d
    ['agent_id' => 2, 'hours' => 800],   // over-reported -> capped at 720
    ['agent_id' => 3, 'hours' => 360],   // partial
    // agent 4: no row -> none
];
$r = mp_client_report($CLIENT, $agents, [], [], $cov, ['now' => $NOW, 'days' => 30]);
t('F1: coverage available', $r['coverage']['available'] === true);
t('F2: expected hours = days*24', $r['coverage']['expected_hours'] === 720);
t('F3: pct math with cap', $r['coverage']['pct'] === round(100.0 * (720 + 720 + 360 + 0) / (4 * 720), 1));
t('F4: full/partial/none split', $r['coverage']['devices_full'] === 2
    && $r['coverage']['devices_partial'] === 1 && $r['coverage']['devices_none'] === 1);
t('F5: full threshold is 95% of expected',
    mp_client_report($CLIENT, [ag(1, true)], [], [], [['agent_id' => 1, 'hours' => 684]],
        ['now' => $NOW, 'days' => 30])['coverage']['devices_full'] === 1);
t('F6: 683h is partial, not full',
    mp_client_report($CLIENT, [ag(1, true)], [], [], [['agent_id' => 1, 'hours' => 683]],
        ['now' => $NOW, 'days' => 30])['coverage']['devices_partial'] === 1);
t('F7: zero-hour rows do not flip availability',
    mp_client_report($CLIENT, $agents, [], [], [['agent_id' => 1, 'hours' => 0]],
        ['now' => $NOW, 'days' => 30])['coverage']['available'] === false);

/* ── G. Clamps and tolerance. ───────────────────────────────────────────────────────────────── */
$r = mp_client_report($CLIENT, $agents, [], [], [], ['now' => $NOW, 'days' => 0]);
t('G1: days clamps up to 1', $r['period']['days'] === 1 && $r['coverage']['expected_hours'] === 24);
$r = mp_client_report($CLIENT, $agents, [], [], [], ['now' => $NOW, 'days' => 9999]);
t('G2: days clamps down to 365', $r['period']['days'] === 365);
$r = mp_client_report($CLIENT, [['id' => 0], ['no_id' => true], ag(1, true)], [], [], [], ['now' => $NOW]);
t('G3: malformed agent rows skipped', $r['fleet']['devices'] === 1);
$r = mp_client_report($CLIENT, $agents, ['not-a-row', 42], ['x' => 'nope'], ['bad'], ['now' => $NOW]);
t('G4: malformed section rows tolerated', $r['alerts']['opened'] === 0 && $r['patch']['reporting'] === 0);

/* ── H. Determinism. ────────────────────────────────────────────────────────────────────────── */
$a = mp_client_report($CLIENT, $agents, $alerts, $patchMap, $cov, ['now' => $NOW, 'days' => 30]);
$b = mp_client_report($CLIENT, $agents, $alerts, $patchMap, $cov, ['now' => $NOW, 'days' => 30]);
t('H1: identical inputs -> identical output', json_encode($a) === json_encode($b));

/* ── I. The report ROUTE contract (regression net for the 2026-08-06 dead-link bug). ─────────────
   client_report.php rendered 7/30/90 range links but parsed with the single-parameter DASHBOARD
   contract, so every link returned null and showed the neutral panel; only the default view worked.
   These pin BOTH halves: the links now resolve, AND every anti-smuggling property still refuses. */
$RR = [7, 30, 90];
t('I1: bare id takes the default range',
    mp_client_report_request(['id' => '5'], 'id=5', $RR, 30) === [5, 30]);
t('I2: range=7 RESOLVES (returned null before the fix)',
    mp_client_report_request(['id' => '5', 'range' => '7'], 'id=5&range=7', $RR, 30) === [5, 7]);
t('I3: range=90 RESOLVES (returned null before the fix)',
    mp_client_report_request(['id' => '5', 'range' => '90'], 'id=5&range=90', $RR, 30) === [5, 90]);
t('I4: an off-whitelist range is REFUSED, never silently defaulted',
    mp_client_report_request(['id' => '5', 'range' => '14'], 'id=5&range=14', $RR, 30) === null);
t('I5: reordered raw query refused (anti-smuggling preserved)',
    mp_client_report_request(['id' => '5', 'range' => '7'], 'range=7&id=5', $RR, 30) === null);
t('I6: an extra parameter is refused',
    mp_client_report_request(['id' => '5', 'range' => '7', 'x' => '1'], 'id=5&range=7&x=1', $RR, 30) === null);
t('I7: duplicate id refused before PHP collapses it',
    mp_client_report_request(['id' => '2'], 'id=1&id=2', $RR, 30) === null);
t('I8: percent-encoded key refused',
    mp_client_report_request(['id' => '5'], '%69d=5', $RR, 30) === null);
t('I9: non-positive id refused',
    mp_client_report_request(['id' => '0'], 'id=0', $RR, 30) === null);
t('I10: a range with no id is refused',
    mp_client_report_request(['range' => '7'], 'range=7', $RR, 30) === null);
t('I11: raw query unavailable still validates the parsed values',
    mp_client_report_request(['id' => '5', 'range' => '7'], null, $RR, 30) === [5, 7]);
t('I12: canonical-id validator rejects the coercible forms',
    mp_client_report_canonical_id('01') === null && mp_client_report_canonical_id('1e2') === null
    && mp_client_report_canonical_id(' 1') === null && mp_client_report_canonical_id(['1']) === null
    && mp_client_report_canonical_id('7') === 7);

echo "\n";
if ($FAIL > 0) { echo "PHASE 8.2 CLIENT REPORT TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " checks failed.\n"; exit(1); }
echo "PHASE 8.2 CLIENT REPORT TESTS PASSED: all $PASS checks passed.\n";
