<?php
/**
 * Milepost — Phase 2 (Step 3): smart alerting engine.
 *
 * Threshold evaluation + alert lifecycle (open -> ack -> resolve) with anti-fatigue guards:
 *   - sustained-duration thresholds ("> X for N minutes") so a momentary spike never alerts;
 *   - hysteresis on clear (auto-resolve only after the value has been good for the clear window)
 *     so a value flapping across the line does not spam open/resolve;
 *   - one active alert per (agent, rule); a warning that worsens escalates the SAME alert to
 *     critical rather than opening a second one.
 *
 * Thresholds are resolved from the device's EFFECTIVE policy (lib/policy.php, inherited
 * Client->Site->Group->Device) under the `thresholds` key, falling back to a built-in floor here
 * so alerting works with zero configuration. Detection runs inline in metrics_snapshot.php (the
 * only real-time path to MySQL) but only ENQUEUES notifications into alert_deliveries; the
 * every-minute cron/alerts_dispatch.php actually sends them, so a slow mail server never touches
 * the metrics hot path.
 *
 * ALL of this is gated by config.php `alerts.enabled`; when false the engine is a no-op.
 */
declare(strict_types=1);
if (is_file(__DIR__ . '/alert_ignore.php')) require_once __DIR__ . '/alert_ignore.php';
require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/policy.php';
/* Sprint 8.1.2: svc emission hooks (no-ops while svc.enabled is false). The require is tolerant so
   hermetic test fixtures that copy a SUBSET of lib/ (e.g. the Phase 5.1 completion fixture) keep
   working; without the module the hook degrades to a no-op. Production always ships svc_notify.php,
   so the real enqueue path is live there. */
if (is_file(__DIR__ . '/svc_notify.php')) {
    require_once __DIR__ . '/svc_notify.php';
}
/* Phase 7 / T-3: tenant_require() stamps the alert_rule_save INSERTs (R2). Tolerant for the same
   reason as svc_notify above — hermetic fixtures copy a subset of lib/. A fixture that actually
   calls alert_rule_save without tenancy.php fails LOUDLY on the undefined function, which is the
   correct direction: there is deliberately no "assume tenant 1" fallback. */
if (is_file(__DIR__ . '/tenancy.php')) {
    require_once __DIR__ . '/tenancy.php';
}
if (is_file(__DIR__ . '/snmp_network_alerts.php')) {
    require_once __DIR__ . '/snmp_network_alerts.php';
}
if (is_file(__DIR__ . '/snmp_network_rules.php')) {
    require_once __DIR__ . '/snmp_network_rules.php';
}
if (!function_exists('svc_notify_alert_event')) {
    function svc_notify_alert_event(PDO $pdo, int $alertId, string $event): void
    {
        /* svc_notify.php absent (hermetic fixture subset): emission is a no-op. */
    }
}

/** Master gate — mirrors realtime.enabled / agent_update.enabled. */
function alerts_enabled(): bool
{
    $a = cfg('alerts', []);
    return is_array($a) && !empty($a['enabled']);
}

/**
 * Built-in threshold floor, keyed by metric_key (no instance). Used when a policy doc omits a key,
 * so a fresh install alerts sensibly out-of-the-box. A policy can override per key or per
 * "key:instance". Every field is optional in a policy doc; missing fields fall back to these.
 */
function alert_default_thresholds(): array
{
    return [
        'cpu'          => ['op' => 'gt', 'warning' => 90, 'critical' => 97, 'for_min' => 10],
        'native_load' => ['op' => 'gt', 'warning' => 1.5, 'critical' => 3, 'for_min' => 15],
        'native_swap' => ['op' => 'gt', 'warning' => 50, 'critical' => 90, 'for_min' => 10],
        'native_failed_services' => ['op' => 'gte', 'warning' => 1, 'for_min' => 5],
        'native_reboot_required' => ['op' => 'gte', 'warning' => 1, 'for_min' => 1440],
        'native_containers_unhealthy' => ['op' => 'gte', 'warning' => 1, 'for_min' => 5],
        'mem'          => ['op' => 'gt', 'warning' => 90, 'critical' => 97, 'for_min' => 10],
        'disk_pct'     => ['op' => 'gt', 'warning' => 85, 'critical' => 95, 'for_min' => 0],
        'disk_free_gb' => ['op' => 'lt', 'warning' => 20, 'critical' => 5,  'for_min' => 0],
        'disk_health'  => ['op' => 'lt', 'critical' => 1, 'for_min' => 0],   // WMI predict: 0 = failing
        // svc_running samples exist ONLY for services a policy explicitly watches (Phase 2.1) —
        // watching one is the operator's statement that it must be up, so a sensible default rule
        // ships: critical when not running for 3 consecutive minutes (a policy can override).
        'svc_running'  => ['op' => 'lt', 'critical' => 1, 'for_min' => 3],
        'custom_print_jobs_stuck' => ['op' => 'gte', 'critical' => 1, 'for_min' => 10, 'clear_min' => 10],
        'custom_restart_overdue_days' => ['op' => 'gte', 'warning' => 7, 'critical' => 14, 'for_min' => 0],
        'custom_component_cleanup_due' => ['op' => 'gte', 'critical' => 1, 'for_min' => 0],
        // Smarter Alerts v1. Process samples exist only for explicitly named executables.
        'proc_running' => ['op' => 'lt', 'critical' => 1, 'for_min' => 3],
        // Enabled-by-default System/Application Event Log sensor. A single Windows error is often
        // harmless; five or more recent errors in one bounded window is treated as a burst.
        'eventlog_error_count' => ['op' => 'gte', 'critical' => 5, 'for_min' => 0],
        // Phase 6.1a AV/EDR posture (samples exist ONLY while a sensor_av_posture policy enables
        // the sensor): a sample REPORTING real-time protection off for 5+ minutes is critical —
        // missing data never alerts (the platform's missing-data doctrine).
        'av_rtp_enabled'       => ['op' => 'lt', 'critical' => 1, 'for_min' => 5],
        // Signature age: warn past a week, critical past two, sustained 6 hours so a
        // stuck-updates Tuesday doesn't page at midnight.
        'av_signature_age_days' => ['op' => 'gt', 'warning' => 7, 'critical' => 14, 'for_min' => 360],
        // Phase 6.1b ransomware sensing (samples exist ONLY while a sensor_rw_canary policy enables
        // the sensor). Canary trip: near-zero-false-positive by construction (users never touch
        // canaries), so it is the platform's ONE zero-sustain rule — critical the moment a 1
        // arrives (design §3/§7). The agent latches the 1 until the alert is human-resolved, so
        // auto-resolve's hysteresis never fires mid-incident (D4, ruled 2026-08-02).
        'rw_canary_tripped'  => ['op' => 'gte', 'critical' => 1, 'for_min' => 0],
        // Write velocity: critical-only, NO warning tier (a gauge that can be noisy must never
        // occupy the warning band — design §5.3). ≥200 events/min sustained 2 minutes (D2, ruled
        // 2026-08-02: ship conservative; tune DOWN from field data, never up).
        'rw_write_velocity'  => ['op' => 'gte', 'critical' => 200, 'for_min' => 2],
        // b4 (F4): the agent's watcher buffer overflowed — it saw MORE file activity than it
        // could count (the agent emits this INSTEAD of a knowingly-undercounted velocity).
        // Critical-only with velocity's sustain shape; auto-resolve is correct here (the same
        // asymmetry as velocity). NOT zero-sustain — the trip stays the platform's ONE (D4).
        // (rw_canary_count deliberately has NO default rule: informational coverage telemetry,
        // which also keeps it out of the Westy alert-rule vocabulary — the parity guard mirrors
        // this list's bare keys.)
        'rw_watch_overflow'  => ['op' => 'gte', 'critical' => 1, 'for_min' => 2],
        // F6 (2026-08-05): the agent LAUNCHED a self-update that never took effect. Found when a
        // laptop on battery queued its upgrade task forever — msiexec never ran, and the portal
        // showed "update pending" indefinitely with nothing anywhere reporting a failure. WARNING,
        // not critical: it is an operational failure (the endpoint keeps working on its old build),
        // but a silent one that blocks every future release, so it must be visible. No second
        // sustain window — the AGENT already served a 30-minute grace before it reports 1 at all,
        // and it reports 0 the moment the update takes, so this auto-resolves normally.
        'agent_update_stalled' => ['op' => 'gte', 'warning' => 1, 'for_min' => 0],
        'win_updates_critical_pending_days' => ['op' => 'gte', 'warning' => 14, 'critical' => 30, 'for_min' => 0],
        'win_reboot_pending_days' => ['op' => 'gte', 'warning' => 7, 'critical' => 14, 'for_min' => 0],
        'win_patch_install_failed' => ['op' => 'gte', 'warning' => 1, 'critical' => 1, 'for_min' => 0],
        // 'offline' is not a sampled metric — evaluated by alerts_sweep_offline() from last_seen_at.
        // 4320 min = 72 hours (founder decision, Frankie 2026-07-22): endpoints are routinely off for
        // evenings/weekends/travel, and sub-day windows buried the alert feed in noise. A device is
        // only alert-worthy after 3 full days dark. Override per-scope via a policy 'offline' rule or
        // globally via config 'alerts.offline_after_min' (config BEATS this default — see
        // alert_offline_rule()). Raising this is self-healing: the sweep auto-resolves open offline
        // alerts for agents now inside the window on its next pass.
        'offline'      => ['for_min' => 4320, 'severity' => 'critical'],
    ];
}

/** Patch ages use the server clock. Only a scheduled script can supply the print-queue check. */
function alert_device_series_key_allowed(string $key): bool
{
    return preg_match('/^[a-z][a-z0-9_]{0,39}$/D', $key) === 1
        && !in_array($key, ['win_updates_critical_pending_days','win_reboot_pending_days','win_patch_install_failed','custom_print_jobs_stuck','custom_restart_overdue_days','custom_component_cleanup_due'], true);
}

/**
 * Effective `thresholds` doc for one agent (merged policy; empty array if none). Per-request cached.
 * The cache key is (effective tenant, agent) — Slice B: an agent belongs to one tenant so the ids
 * never collide, but under the per-tenant cron loop a wrong-bind bug must produce a wrong-tenant
 * MISS (recomputed, correct) instead of a poisoned HIT (another tenant's cached answer).
 */
function alert_thresholds_for_agent(int $agentId): array
{
    static $cache = [];
    $ck = tenant_effective() . ':' . $agentId;
    if (array_key_exists($ck, $cache)) return $cache[$ck];
    $t = [];
    try {
        $eff = effective_policy_for_agent($agentId)['effective'];
        if (isset($eff['thresholds']) && is_array($eff['thresholds'])) $t = $eff['thresholds'];
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "default thresholds"
    catch (Throwable $e) { $t = []; }
    return $cache[$ck] = $t;
}

/**
 * Resolve the rule for a (metric_key, instance): exact "key:instance" wins, then the bare "key"
 * from the policy doc, then the built-in floor. Returns a normalized rule or null when there is
 * nothing to evaluate (rule disabled, no warning/critical set, or the synthetic offline key).
 */
function alert_lookup_rule(array $thresholds, string $mk, string $inst): ?array
{
    if ($mk === 'offline') return null;                 // handled by the offline sweep, not here
    $exact = $inst !== '' ? ($mk . ':' . $inst) : $mk;
    $raw = null;
    if (isset($thresholds[$exact]) && is_array($thresholds[$exact]))      $raw = $thresholds[$exact];
    elseif (isset($thresholds[$mk]) && is_array($thresholds[$mk]))        $raw = $thresholds[$mk];
    else { $def = alert_default_thresholds(); if (isset($def[$mk])) $raw = $def[$mk]; }
    if ($raw === null) return null;
    if (array_key_exists('enabled', $raw) && !$raw['enabled']) return null;

    $warning  = (array_key_exists('warning', $raw)  && $raw['warning']  !== null) ? (float)$raw['warning']  : null;
    $critical = (array_key_exists('critical', $raw) && $raw['critical'] !== null) ? (float)$raw['critical'] : null;
    if ($warning === null && $critical === null) return null;
    $opv = $raw['op'] ?? 'gt';
    $op  = in_array($opv, ['gt', 'lt', 'gte', 'lte', 'eq'], true) ? $opv : 'gt';
    $forMin   = max(0, (int)($raw['for_min'] ?? 0));
    $clearMin = array_key_exists('clear_min', $raw) ? max(0, (int)$raw['clear_min']) : $forMin;
    return ['op' => $op, 'warning' => $warning, 'critical' => $critical,
            'for_min' => $forMin, 'clear_min' => $clearMin];
}

/** Identity for alerts whose trigger does not come from a threshold policy. */
function alert_rule_identity(array $alert): ?array
{
    require_once __DIR__.'/alert_rule_keys.php';
    $key=(string)$alert['rule_key'];
    if ($key==='script_signal') $kind='script_signal';
    elseif (str_starts_with($key,MP_BASELINE_ALERT_PREFIX)) $kind='baseline';
    else return null;
    return [$kind,$key,(string)$alert['metric_key'],(string)$alert['instance']];
}

function alert_compare(float $v, float $thr, string $op): bool
{
    switch ($op) {
        case 'lt':  return $v <  $thr;
        case 'lte': return $v <= $thr;
        case 'gte': return $v >= $thr;
        case 'eq':  return $v == $thr;
        case 'gt':
        default:    return $v >  $thr;
    }
}

/** Breach level for a value: ['critical'|'warning'|'none', crossed_threshold|null]. Critical wins. */
function alert_level(float $v, array $rule): array
{
    if ($rule['critical'] !== null && alert_compare($v, (float)$rule['critical'], $rule['op']))
        return ['critical', (float)$rule['critical']];
    if ($rule['warning'] !== null && alert_compare($v, (float)$rule['warning'], $rule['op']))
        return ['warning', (float)$rule['warning']];
    return ['none', null];
}

/**
 * Evaluate all arrived samples for one agent and drive the state machine.
 * $samples: list of [metric_key, instance, value]. $now: UTC 'Y-m-d H:i:s'. Never throws to caller
 * intent — callers still wrap in try/catch because this is best-effort off the metrics hot path.
 */
function alerts_evaluate(PDO $pdo, int $agentId, array $samples, string $now, array $nativeDiskCapacities = []): void
{
    if (!$samples) return;
    // Old service collectors can keep forwarding telemetry after a device is archived. Never
    // reopen the incidents which the retired-device sweep just closed. Hold the device row
    // through evaluation and enqueue; concurrent callbacks must reload the committed state.
    $tenantId = tenant_require();
    mp_active_tenant_write($pdo, $tenantId, static function (PDO $pdo) use ($tenantId, $agentId, $samples, $now, $nativeDiskCapacities): void {
        $device = $pdo->prepare('SELECT is_archived FROM agents WHERE id=? AND tenant_id=?'
            . ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite' ? ' FOR UPDATE' : ''));
        $device->execute([$agentId, $tenantId]);
        $archived = $device->fetchColumn();
        if ($archived === false || (int)$archived !== 0) return;
        alerts_evaluate_active($pdo, $agentId, $samples, $now, $nativeDiskCapacities);
    });
}

/** Internal evaluator; callers must hold the active tenant and device locks above. */
function alerts_evaluate_active(PDO $pdo, int $agentId, array $samples, string $now, array $nativeDiskCapacities): void
{
    // Quiet hours pause evaluation and notifications for matching computers.
    if (maintenance_active_for_agent($agentId, strtotime($now . ' UTC'))) return;
    $thresholds = alert_thresholds_for_agent($agentId);

    // Preload this agent's state + active alerts so the loop is index lookups, not per-sample queries.
    $readLock = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite' ? ' FOR UPDATE' : '';
    $stStmt = $pdo->prepare('SELECT rule_key, breach_level, breach_since, clear_since, last_eval_at FROM alert_state WHERE agent_id=?' . $readLock);
    $stStmt->execute([$agentId]);
    $state = [];
    foreach ($stStmt as $r) $state[$r['rule_key']] = $r;

    $alStmt = $pdo->prepare("SELECT id, rule_key, severity, status FROM alerts WHERE agent_id=? AND status IN('open','acked')" . $readLock);
    $alStmt->execute([$agentId]);
    $active = [];
    foreach ($alStmt as $r) $active[$r['rule_key']] = $r;

    // Collapse duplicate samples for the same (metric_key, instance): a stock agent reports
    // disk_pct:C: via BOTH the flat disk_c field AND the generic series channel in one snapshot,
    // which — since the preloaded $active map is not refreshed between samples — would otherwise
    // open TWO alerts for one rule in a single pass (only one of which ever auto-resolves). Last
    // value wins; one evaluation per rule_key keeps the one-active-alert-per-(agent,rule) invariant.
    $byRule = [];
    foreach ($samples as $s) {
        if (!is_array($s) || count($s) < 3) continue;
        $mk = (string)$s[0]; $inst = (string)$s[1];
        if (!is_numeric($s[2])) continue;
        $rule = alert_lookup_rule($thresholds, $mk, $inst);
        $rule = alert_native_capacity_rule($rule, $thresholds, $mk, $inst, $nativeDiskCapacities);
        if ($rule === null) continue;
        $ruleKey = $inst !== '' ? ($mk . ':' . $inst) : $mk;
        $byRule[$ruleKey] = [$mk, $inst, (float)$s[2], $rule];
    }
    foreach ($byRule as $ruleKey => [$mk, $inst, $val, $rule]) {
        $previous = $state[$ruleKey] ?? null;
        // A missed check cannot sustain the built-in print alert across an outage.
        // Its 15-minute schedule allows five minutes of jitter. Authored rules keep their own dwell.
        if ($mk === 'custom_print_jobs_stuck' && $previous && !isset($active[$ruleKey])
            && !isset($thresholds[$ruleKey]) && !isset($thresholds[$mk])
            && strtotime($now . ' UTC') - strtotime($previous['last_eval_at'] . ' UTC') > 1200) $previous = null;
        alerts_apply($pdo, $agentId, $ruleKey, $mk, $inst, $val, $rule, $now,
                     $previous, $active[$ruleKey] ?? null);
    }
}

/** Native filesystems use capacity-aware defaults; authored rules and other collectors are unchanged. */
function alert_native_capacity_rule(?array $rule, array $thresholds, string $metric, string $instance, array $capacities): ?array
{
    if ($rule === null || $metric !== 'disk_free_gb' || !isset($capacities[$instance])
        || isset($thresholds[$metric . ':' . $instance]) || isset($thresholds[$metric])) return $rule;
    $capacity = $capacities[$instance];
    if (!is_numeric($capacity) || !is_finite((float)$capacity) || $capacity <= 0) return $rule;
    // A 1 GiB boot partition cannot have 5 GiB free. Keep the familiar 20/5 GiB ceilings on
    // large disks, but cap the default warning/critical levels at 15%/5% of each filesystem.
    $rule['warning'] = min((float)$rule['warning'], $capacity * .15);
    $rule['critical'] = min((float)$rule['critical'], $capacity * .05);
    return $rule;
}

/** One rule's state transition for one fresh value. Writes alert_state + opens/escalates/resolves. */
function alerts_apply(PDO $pdo, int $agentId, string $ruleKey, string $mk, string $inst,
                      float $val, array $rule, string $now, ?array $state, ?array $active): void
{
    [$level, $thr] = alert_level($val, $rule);
    $forSec   = $rule['for_min']   * 60;
    $clearSec = $rule['clear_min'] * 60;
    $nowTs    = strtotime($now . ' UTC');

    if ($level !== 'none') {
        // Breaching: start (or continue) the breach timer.
        $breachSince = ($state && $state['breach_level'] !== 'none' && !empty($state['breach_since']))
            ? (string)$state['breach_since'] : $now;
        $sustained = ($nowTs - strtotime($breachSince . ' UTC')) >= $forSec;
        alert_state_upsert($pdo, $agentId, $ruleKey, $level, $breachSince, null, $val, $now);
        if (!$sustained) return;

        if (!$active) {
            // F3 duplicate suppression: an operator resolve deliberately does NOT reset this
            // metric's alert_state (see alert_manual_resolve), so a still-latched breach arriving
            // after the resolve shows prior state != 'none' here — the SAME episode, not a new
            // incident. Opening on it minted the b3 phantom duplicate (and, with auto-resolve
            // closed, would re-assert trip_open and ping-pong the agent latch forever). A new
            // episode requires an observed non-breaching sample (state back to 'none') first.
            if (alert_human_resolve_only($mk) && $state && $state['breach_level'] !== 'none') return;
            $msg = alert_message($mk, $inst, $val, $thr, $rule['op']);
            if (function_exists('alert_ignore_blocks_open') && alert_ignore_blocks_open($pdo, $agentId, $ruleKey, $mk)) return;
            $id  = alert_insert($pdo, $agentId, $ruleKey, $mk, $inst, $level, $rule['op'], $thr, $val, $msg, $now);
            alert_enqueue($pdo, $id, 'open', [], alert_dependency_reason($pdo, $agentId));
            svc_notify_alert_event($pdo, $id, 'opened');
        } elseif ($level === 'critical' && $active['severity'] !== 'critical') {
            $msg = alert_message($mk, $inst, $val, $thr, $rule['op']);
            $pdo->prepare('UPDATE alerts SET severity=?, threshold=?, last_val=?, message=? WHERE id=?')
                ->execute(['critical', $thr, $val, $msg, (int)$active['id']]);
            alert_enqueue($pdo, (int)$active['id'], 'escalate', [], alert_dependency_reason($pdo, $agentId));
        } else {
            $pdo->prepare('UPDATE alerts SET last_val=? WHERE id=?')->execute([$val, (int)$active['id']]);
        }
    } else {
        // Cleared: auto-resolve only after the value has been good for the clear window (hysteresis).
        if ($active) {
            if (alert_human_resolve_only($mk)) {
                // F3: NEVER auto-resolve — record the clean value, keep the alert for a human.
                // State returns to 'none' so a later breach reads as a genuine new edge.
                alert_state_upsert($pdo, $agentId, $ruleKey, 'none', null, null, $val, $now);
                $pdo->prepare('UPDATE alerts SET last_val=? WHERE id=?')->execute([$val, (int)$active['id']]);
                return;
            }
            $clearSince = ($state && !empty($state['clear_since'])) ? (string)$state['clear_since'] : $now;
            $clearedFor = ($nowTs - strtotime($clearSince . ' UTC')) >= $clearSec;
            alert_state_upsert($pdo, $agentId, $ruleKey, 'none', null, $clearedFor ? null : $clearSince, $val, $now);
            if ($clearedFor) {
                alert_resolve($pdo, (int)$active['id'], $val, $now);
                alert_enqueue($pdo, (int)$active['id'], 'resolve', [], alert_dependency_reason($pdo, $agentId));
                svc_notify_alert_event($pdo, (int)$active['id'], 'resolved');
            } else {
                $pdo->prepare('UPDATE alerts SET last_val=? WHERE id=?')->execute([$val, (int)$active['id']]);
            }
        } else {
            alert_state_upsert($pdo, $agentId, $ruleKey, 'none', null, null, $val, $now);
        }
    }
}

function alert_state_upsert(PDO $pdo, int $agentId, string $ruleKey, string $level,
                            ?string $breachSince, ?string $clearSince, ?float $val, string $now): void
{
    $pdo->prepare(
        'INSERT INTO alert_state (agent_id, rule_key, breach_level, breach_since, clear_since, last_val, last_eval_at)
         VALUES (?,?,?,?,?,?,?)
         ON DUPLICATE KEY UPDATE breach_level=VALUES(breach_level), breach_since=VALUES(breach_since),
           clear_since=VALUES(clear_since), last_val=VALUES(last_val), last_eval_at=VALUES(last_eval_at)'
    )->execute([$agentId, $ruleKey, $level, $breachSince, $clearSince, $val, $now]);
    try {
        require_once __DIR__.'/repair_observation.php';
        repair_observation_record($pdo,$agentId,$ruleKey,$level,$val,$now);
    } catch (Throwable $e) { /* Missing repair evidence cannot become verified recovery. Normal monitoring continues. */ }
}

function alert_insert(PDO $pdo, int $agentId, string $ruleKey, string $mk, string $inst, string $sev,
                      string $op, ?float $thr, ?float $val, string $msg, string $now): int
{
    $pdo->prepare(
        "INSERT INTO alerts (agent_id, rule_key, metric_key, instance, severity, status, compare_op,
                             threshold, trigger_value, last_val, message, opened_at)
         VALUES (?,?,?,?,?,'open',?,?,?,?,?,?)"
    )->execute([$agentId, $ruleKey, $mk, $inst, $sev, $op, $thr, $val, $val, mb_substr($msg, 0, 255), $now]);
    return (int)$pdo->lastInsertId();
}

/**
 * Phase 6.1b b4 (F3): metrics whose alerts only a HUMAN may resolve. The engine never
 * auto-resolves them — and the predicate is keyed on metric_key in CODE, so no policy-authored
 * rule can reach it (the b3 drills proved rule fields are replaceable wholesale:
 * alert_lookup_rule() lets a policy doc override clear_min/for_min, and rw_canary_tripped is
 * Westy-authorable). An authored threshold can tune when these OPEN, never how they CLOSE.
 * D4's promise, enforced server-side.
 */
function alert_human_resolve_only(string $mk): bool
{
    return $mk === 'rw_canary_tripped';
}

/**
 * Phase 6.1b: does this device hold an unresolved (open/acked) canary-trip alert? The heartbeat
 * rides this into the sensor_rw_canary directive as `trip_open`, which is how the agent learns
 * the human has (or has not yet) resolved a trip: while true the agent keeps latching 1 and MUST
 * NOT re-plant (a mid-incident re-plant could mask the incident); on the first heartbeat after it
 * turns false the agent re-plants with new identities and reports 0 (design §7, D4 ruled).
 */
function alert_canary_trip_open(PDO $pdo, int $agentId): bool
{
    $st = $pdo->prepare("SELECT 1 FROM alerts WHERE agent_id=? AND metric_key='rw_canary_tripped'
                         AND status IN('open','acked') LIMIT 1");
    $st->execute([$agentId]);
    return (bool)$st->fetchColumn();
}

function alert_resolve(PDO $pdo, int $alertId, ?float $val, string $now): void
{
    $pdo->prepare("UPDATE alerts SET status='resolved', last_val=?, resolved_at=? WHERE id=? AND status<>'resolved'")
        ->execute([$val, $now, $alertId]);
}

/**
 * Enqueue an email delivery for an alert event. Recipients are snapshotted from config at enqueue
 * time. No recipients configured => in-app only (nothing queued, alert still shows in the portal).
 * $extraEmailTo (Phase 2.2 escalation tiers) ADDS recipients for this enqueue only — reminders for
 * an aged unacked alert widen the audience; the base recipients always stay included.
 * $suppressReason (Phase 2.3 slice 3 dependency suppression): when non-null the SAME rows are
 * written with status='skipped' and the reason instead of 'pending' — an auditable record of
 * every notification that was withheld, never a silent drop. The alert itself is untouched.
 */
function alert_enqueue(PDO $pdo, int $alertId, string $event, array $extraEmailTo = [],
                       ?string $suppressReason = null): void
{
    $now = gmdate('Y-m-d H:i:s');
    $status = $suppressReason !== null ? 'skipped' : 'pending';
    $err    = $suppressReason !== null ? mb_substr($suppressReason, 0, 255) : '';

    // Phase 7 / T-5: the delivery row's stamp is DERIVED FROM DATA LINEAGE — the alert's device
    // owner (alert → agents.tenant_id, the R3 authoritative column). That lineage must also equal
    // the tenant already admitted by the caller. This second comparison is load-bearing after a
    // reclaim: an old tenant-2 callback must never rediscover the now-house-owned device and enqueue
    // stale work as tenant 1. No lineage or any scope disagreement refuses as a tenancy error.
    $tq = $pdo->prepare('SELECT ag.tenant_id FROM alerts a JOIN agents ag ON ag.id = a.agent_id WHERE a.id = ?');
    $tq->execute([$alertId]);
    $tenantId = $tq->fetchColumn();
    if ($tenantId === false || (int)$tenantId <= 0) {
        throw new TenantScopeMissing('alert_enqueue: no device lineage for alert ' . $alertId);
    }
    $tenantId = (int)$tenantId;
    $boundTenantId = tenant_require();
    if ($tenantId !== $boundTenantId) {
        throw new TenantLifecycleInvalid('alert enqueue lineage is outside the bound tenant');
    }

    // Serialize the lineage recheck + enqueue with suspend/close. A producer admitted from an old
    // mp_active_tenants() snapshot must not insert after the lifecycle sweep has terminalized the
    // tenant's outbox. If ownership moved while we waited, the second lineage read refuses too.
    mp_active_tenant_write($pdo, $tenantId, static function (PDO $transactionPdo) use (
        $tenantId, $boundTenantId, $alertId, $event, $extraEmailTo, $status, $err, $now
    ): void {
        $lineage = $transactionPdo->prepare(
            'SELECT ag.tenant_id, ag.is_archived FROM alerts a JOIN agents ag ON ag.id = a.agent_id WHERE a.id = ?'
            . ($transactionPdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite' ? ' FOR UPDATE' : '')
        );
        if (!$lineage instanceof PDOStatement || $lineage->execute([$alertId]) !== true
            || !($owner = $lineage->fetch(PDO::FETCH_ASSOC)) || (int)$owner['tenant_id'] !== $tenantId
            || $tenantId !== $boundTenantId) {
            throw new TenantLifecycleInvalid('alert enqueue lineage changed');
        }
        if ((int)$owner['is_archived'] !== 0) return;

        $ins = tenant_prepare($transactionPdo,
            "INSERT INTO alert_deliveries (tenant_id, alert_id, event, channel, target, status, last_error, next_try_at)
             VALUES (?,?,?,?,?,?,?,?)",
            $tenantId
        );
        // Recipients resolve PER TENANT through the seam helper (Slice B): the house tenant reads
        // cfg('alerts') exactly as before — byte-identical — and any other tenant reads its own stored
        // recipients (in-app-only until T-6 stores some). Resolved for the LINEAGE tenant above.
        $rcp = mp_alert_recipients($transactionPdo, $tenantId);
        $to = array_values(array_unique(array_merge(
            $rcp['email_to'],
            array_filter(array_map('trim', $extraEmailTo), 'strlen')
        )));
        if ($to) {
            $ins->execute([$tenantId, $alertId, $event, 'email', mb_substr(implode(',', $to), 0, 255), $status, $err, $now]);
        }
        foreach ($rcp['webhooks'] as $w) {
            if (!is_array($w)) continue;
            $target = webhook_target_string($w);
            if ($target === '') continue;
            $ins->execute([$tenantId, $alertId, $event, 'webhook', mb_substr($target, 0, 255), $status, $err, $now]);
        }
    });
}

/* ── Dependency-aware notification suppression (Phase 2.3 slice 3; DEFAULT OFF) ─────────────── */

/**
 * DB glue around the pure mp_alert_dependency_decide() (lib/alert_dependency.php): resolves the
 * device's policy-declared gateway and that gateway's offline state, then decides. Per-request
 * cached. FAIL-CLOSED TOWARD DELIVERY: any error, malformed policy, or missing data means "do
 * not suppress" — a broken config can only ever mean too many notifications, never too few.
 * No `alert_dependency` policy key anywhere = byte-identical behaviour.
 */
function alert_dependency_suppression(PDO $pdo, int $agentId): array
{
    static $cache = [];
    $ck = tenant_effective() . ':' . $agentId;   // Slice B: wrong-bind = miss, never a poisoned hit
    if (isset($cache[$ck])) return $cache[$ck];
    $no = ['suppress' => false, 'reason' => '', 'lookup_failed' => true];
    try {
        // Lazy on purpose: the pure decision lib is only needed on notification paths, so
        // hermetic fixture trees that copy alerts.php but never notify need not carry it.
        require_once __DIR__ . '/alert_dependency.php';
        $eff  = effective_policy_for_agent($agentId)['effective'];
        $gwId = mp_alert_dependency_gateway(is_array($eff) ? $eff : []);
        if ($gwId === null || $gwId === $agentId) return $cache[$ck] = ['suppress' => false, 'reason' => ''];

        $chain       = policy_agent_chain($agentId);
        $agentClient = ($chain && $chain['client_id'] !== null) ? (int)$chain['client_id'] : null;

        $st = $pdo->prepare('SELECT id, client_id, is_archived, last_seen_at FROM agents WHERE tenant_id=? AND id=? AND client_id=?');
        $st->execute([tenant_require(),$gwId,$agentClient]);
        $row = $st->fetch();
        $gw  = $row ? ['id' => (int)$row['id'],
                      'client_id' => $row['client_id'] !== null ? (int)$row['client_id'] : null,
                      'is_archived' => (int)$row['is_archived'],
                      'has_checked_in' => !empty($row['last_seen_at'])] : null;

        $gwOffline = false;
        if ($gw !== null && $gw['has_checked_in']) {
            $q = $pdo->prepare("SELECT 1 FROM alerts WHERE agent_id=? AND rule_key='offline' AND status IN('open','acked')
                AND EXISTS (SELECT 1 FROM agents a WHERE a.id=alerts.agent_id AND a.tenant_id=? AND a.client_id=?) LIMIT 1");
            $q->execute([$gwId,tenant_require(),$agentClient]);
            $gwOffline = (bool)$q->fetchColumn();
            if (!$gwOffline) {
                // Same-sweep ordering must not matter: a gateway already past its own offline
                // window is down even if its own offline alert opens later in this very sweep.
                $rule = alert_offline_rule($gwId);
                $seen = strtotime((string)$row['last_seen_at'] . ' UTC');
                $gwOffline = ($seen !== false) && ((time() - $seen) >= $rule['for_min'] * 60);
            }
        }
        return $cache[$ck] = mp_alert_dependency_decide($agentId, $agentClient, $gwId, $gw, $gwOffline);
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        // The ONE exception to fail-toward-delivery: a tenancy refusal means the CALLER is
        // mis-scoped, and "deliver anyway" would deliver under the wrong tenant. The fix is binding
        // the caller, not suppressing the refusal.
        throw $e;
    } catch (Throwable $e) {
        return $cache[$ck] = $no;   // fail toward delivery — never toward silence
    }
}

/** Convenience for enqueue call sites: the suppression reason, or null to deliver normally. */
function alert_dependency_reason(PDO $pdo, int $agentId, ?bool &$available = null): ?string
{
    $s = alert_dependency_suppression($pdo, $agentId);
    $available = empty($s['lookup_failed']);
    return $s['suppress'] ? $s['reason'] : null;
}

/**
 * Serialize a configured webhook to the compact "type|…" form stored in alert_deliveries.target
 * (cron/alerts_dispatch.php parses it): "slack|<https url>", "discord|<url>", "teams|<url>",
 * "generic|<url>", or "telegram|<bot token>|<chat id>". Returns '' for an invalid/incomplete
 * config (URLs must be https).
 */
function webhook_target_string(array $w): string
{
    $type = strtolower((string)($w['type'] ?? 'generic'));
    if ($type === 'telegram') {
        $token = trim((string)($w['token'] ?? ''));
        $chat  = trim((string)($w['chat_id'] ?? ''));
        return ($token !== '' && $chat !== '') ? ('telegram|' . $token . '|' . $chat) : '';
    }
    $url = trim((string)($w['url'] ?? ''));
    if ($url === '' || !preg_match('#^https://#i', $url)) return '';
    if (!in_array($type, ['slack', 'discord', 'teams', 'generic'], true)) $type = 'generic';
    return $type . '|' . $url;
}

/* ── Human-readable labels ─────────────────────────────────────────────────────────────────── */

function alert_metric_label(string $mk, string $inst): string
{
    if ($mk === 'custom_restart_overdue_days') return 'Restart overdue';
    if ($mk === 'custom_component_cleanup_due') return 'System drive cleanup due';
    if ($mk === 'custom_print_jobs_stuck') return 'Print jobs stuck';
    if ($mk === 'bitdefender_threat') return 'Threat found by Bitdefender';
    if (preg_match('/^custom_([a-z0-9][a-z0-9_]{0,32})$/', $mk, $m)) {
        $base = 'Custom: ' . ucfirst(str_replace('_', ' ', (string)$m[1]));
        return $inst !== '' ? ($base . ' ' . $inst) : $base;
    }
    $base = [
        'cpu' => 'CPU', 'mem' => 'Memory', 'disk_pct' => 'Disk', 'disk_free_gb' => 'Disk free',
        'disk_health' => 'Disk health', 'net_up_kbps' => 'Upload', 'net_down_kbps' => 'Download',
        'temp_c' => 'Temperature', 'offline' => 'Offline', 'svc_running' => 'Service',
        'proc_running' => 'Process', 'eventlog_error_count' => 'Event Log errors',
        'av_rtp_enabled' => 'AV real-time protection', 'av_tamper_protected' => 'AV tamper protection',
        'av_signature_age_days' => 'AV signature age',
        'rw_canary_tripped' => 'Ransomware canary', 'rw_write_velocity' => 'File-write velocity',
        'rw_watch_overflow' => 'File-activity overflow', 'rw_canary_count' => 'Ransomware canaries',
        'agent_update_stalled' => 'Agent update stalled',
        'win_updates_critical_pending_days' => 'Security updates waiting',
        'win_reboot_pending_days' => 'Restart pending',
        'win_patch_install_failed' => 'Update plans with failed installs',
        'usb_storage_present' => 'USB storage devices',
    ][$mk] ?? $mk;
    return $inst !== '' ? ($base . ' ' . $inst) : $base;
}

function alert_metric_unit(string $mk): string
{
    return [
        'cpu' => '%', 'mem' => '%', 'disk_pct' => '%', 'disk_free_gb' => ' GB',
        'net_up_kbps' => ' kbps', 'net_down_kbps' => ' kbps', 'temp_c' => '°C',
        'av_signature_age_days' => ' days',
        'custom_print_jobs_stuck' => ' jobs', 'custom_restart_overdue_days' => ' days',
        'win_updates_critical_pending_days' => ' days', 'win_reboot_pending_days' => ' days',
        'rw_write_velocity' => ' writes/min',
    ][$mk] ?? '';
}

function alert_fmt(float $v): string
{
    $s = number_format($v, 1, '.', '');
    return (strpos($s, '.') !== false) ? rtrim(rtrim($s, '0'), '.') : $s;
}

function alert_message(string $mk, string $inst, float $val, ?float $thr, string $op): string
{
    $unit = alert_metric_unit($mk);
    $line = alert_metric_label($mk, $inst) . ' ' . alert_fmt($val) . $unit;
    if ($thr !== null) {
        $sym = in_array($op, ['lt', 'lte'], true) ? '≤' : '≥';
        $line .= ' (' . $sym . ' ' . alert_fmt($thr) . $unit . ')';
    }
    if ($mk === 'win_patch_install_failed') {
        // The signed case already carries this message. Give staff the same guidance as the alert page.
        require_once __DIR__.'/operator_language.php';
        $words = mp_operator_alert_language(['metric_key'=>$mk]);
        return $words['title'].' '.$words['summary'].' '.$line;
    }
    return $line;
}

/* ── Offline sweep (called by the dispatch cron; not a sampled metric) ──────────────────────── */

/** Quietly close every live alert of the archived computer(s) under the active tenant lock. */
function alerts_resolve_archived(PDO $pdo, int $tenantId, string $now, ?int $agentId = null): int
{
    $st = $pdo->prepare(
        "SELECT a.id FROM alerts a JOIN agents ag ON ag.id = a.agent_id
          WHERE a.status IN ('open','acked') AND ag.is_archived=1 AND ag.tenant_id = ?"
        . ($agentId === null ? '' : ' AND ag.id=?')
        . ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? '' : ' FOR UPDATE')
    );
    $st->execute($agentId === null ? [$tenantId] : [$tenantId, $agentId]);
    $ids = $st->fetchAll(PDO::FETCH_COLUMN);
    foreach ($ids as $id) alert_resolve($pdo, (int)$id, null, $now);
    return count($ids);
}

/**
 * Open an 'offline' alert for any non-archived agent unseen for >= offline_after_min, and resolve
 * it once the agent checks back in. Returns ['opened'=>n,'resolved'=>n].
 *
 * Slice B: the sweep is PER-TENANT — every read is bounded to the tenant in scope
 * (agents.tenant_id, the R3 owner column), so under the cron loop each active tenant's devices are
 * swept in that tenant's pass and a suspended tenant's devices are swept by nobody. With exactly
 * one active tenant every predicate matches every row — today's sweep, byte-identical.
 */
function alerts_sweep_offline(PDO $pdo, string $now): array
{
    // Share detection's transaction boundary: two cron runs cannot open the same offline
    // incident, and retired-device cleanup cannot interleave with a telemetry transition.
    return mp_active_tenant_write($pdo, tenant_require(), static fn (PDO $tx): array => alerts_sweep_offline_locked($tx, $now));
}

/** Internal sweep, under the active tenant lock. */
function alerts_sweep_offline_locked(PDO $pdo, string $now): array
{
    $nowTs  = strtotime($now . ' UTC');
    $opened = 0;
    $tid    = tenant_require();

    $resolved = alerts_resolve_archived($pdo, $tid, $now);
    if (function_exists('alert_ignore_resolve_matching')) $resolved += alert_ignore_resolve_matching($pdo, $tid, $now);

    $activeByAgent = $messages = [];
    $actSt = $pdo->prepare(
        "SELECT a.agent_id, a.id, a.message FROM alerts a JOIN agents ag ON ag.id = a.agent_id
          WHERE a.rule_key='offline' AND a.status IN('open','acked') AND ag.tenant_id = ?"
    );
    $actSt->execute([$tid]);
    foreach ($actSt as $r) {
        $activeByAgent[(int)$r['agent_id']] = (int)$r['id'];
        $messages[(int)$r['agent_id']] = (string)$r['message'];
    }
    $rowsSt = $pdo->prepare('SELECT id, hostname, display_name, last_seen_at FROM agents WHERE is_archived=0 AND tenant_id = ?');
    $rowsSt->execute([$tid]);
    $rows = $rowsSt->fetchAll();
    require_once __DIR__ . '/bitdefender_cut_off.php';
    $cutOff = mp_bd_cut_off_computers($pdo);
    foreach ($rows as $r) {
        $aid = (int)$r['id'];
        if (maintenance_active_for_agent($aid, $nowTs)) continue;   // quiet hours pause offline alerts
        $isOffline = alert_agent_offline($aid, $r['last_seen_at'], $nowTs);
        $active    = $activeByAgent[$aid] ?? null;
        $lastSeen = !empty($r['last_seen_at']) ? strtotime($r['last_seen_at'] . ' UTC') : null;
        $mins = $lastSeen ? (int)floor(($nowTs - $lastSeen) / 60) : 0;
        $plain = $lastSeen ? "Offline — last seen {$mins}m ago" : 'Offline — never checked in';
        if ($isOffline && $active) {
            // It was cut off, reconnected or confirmed after the alert opened: the same alert says so.
            $msg = mp_bd_cut_off_message($messages[$aid], $cutOff[$aid] ?? null, $r['last_seen_at'], $plain);
            if ($msg !== null) $pdo->prepare('UPDATE alerts SET message = ? WHERE id = ?')->execute([$msg, $active]);
        } elseif ($isOffline) {
            $orule = alert_offline_rule($aid);
            $offMin = $orule['for_min'];
            $msg  = mp_bd_cut_off_offline($cutOff[$aid] ?? null, $r['last_seen_at']) ?? $plain;
            if (function_exists('alert_ignore_blocks_open') && alert_ignore_blocks_open($pdo, $aid, 'offline', 'offline')) continue;
            $id   = alert_insert($pdo, $aid, 'offline', 'offline', '', $orule['severity'], 'gt', (float)$offMin, (float)$mins, $msg, $now);
            // Dependency suppression (Phase 2.3 slice 3): while this device's policy-declared
            // gateway is down, the offline page for each device BEHIND it is recorded as skipped
            // (the alert still opens). The gateway's own alert is never suppressed (self-check
            // inside the decision), so the one page that explains the outage always goes out.
            alert_enqueue($pdo, $id, 'open', [], alert_dependency_reason($pdo, $aid));
            svc_notify_alert_event($pdo, $id, 'opened');
            $opened++;
        } elseif ($active) {
            alert_resolve($pdo, $active, null, $now);
            alert_enqueue($pdo, $active, 'resolve', [], alert_dependency_reason($pdo, $aid));
            svc_notify_alert_event($pdo, $active, 'resolved');
            $resolved++;
        }
    }
    return ['opened' => $opened, 'resolved' => $resolved];
}

/** Device presence uses the effective offline threshold, independent of notification quiet hours. */
function alert_agent_offline(int $agentId, ?string $lastSeenAt, int $nowTs): bool
{
    $rule = alert_offline_rule($agentId);
    return empty($lastSeenAt) || $nowTs - strtotime($lastSeenAt . ' UTC') >= $rule['for_min'] * 60;
}

/**
 * Resolve the effective offline rule for an agent: built-in default, overridden by the config
 * `offline_after_min`, overridden by an `offline` key in the agent's inherited policy thresholds.
 * Returns ['for_min'=>int>=1, 'severity'=>'info'|'warning'|'critical'].
 */
function alert_offline_rule(int $agentId): array
{
    $def    = alert_default_thresholds()['offline'] ?? [];
    $forMin = max(1, (int)($def['for_min'] ?? 10));
    $sev    = (string)($def['severity'] ?? 'critical');

    $cfgMin = (int)(cfg('alerts', [])['offline_after_min'] ?? 0);
    if ($cfgMin > 0) $forMin = $cfgMin;

    $t = alert_thresholds_for_agent($agentId);
    if (isset($t['offline']) && is_array($t['offline'])) {
        if (isset($t['offline']['for_min']))  $forMin = max(1, (int)$t['offline']['for_min']);
        if (isset($t['offline']['severity']) && in_array($t['offline']['severity'], ['info', 'warning', 'critical'], true)) {
            $sev = (string)$t['offline']['severity'];
        }
    }
    return ['for_min' => max(1, $forMin), 'severity' => $sev];
}

/* ── Alert rule writer (shared: Alerts page AND Westy's apply path, Phase 6.2c r3) ───────────── */

/**
 * Create or update an alert rule — a policy-doc `thresholds` carrier plus its scope assignment.
 * THE single writer for alert rules: the Alerts page (alerts_action.php rule_save) and Westy's
 * apply endpoint (api/assistant_apply.php kind="alert_rule") BOTH call this — one behavior, two
 * front doors, no parallel path.
 *
 * Behavior contract (preserved exactly from the original Alerts-page rule_save):
 *   - scope in {global, client, site, group, device}; a non-global scope must name an existing
 *     target row;
 *   - thresholds are re-cleaned server-side (key-shape regex, op allowlist, numeric lines only, a
 *     line with neither warning nor critical is dropped); an empty result refuses the save;
 *   - editing (policy_id) is a read-modify-write of ONLY the `thresholds` key, preserving any
 *     operational keys the policy row already carries; creating carries ONLY
 *     ['thresholds' => …] — operational keys can never be smuggled through an alert-rule save;
 *   - is_enabled defaults ON: an alert rule executes nothing (it only alerts — never repairs), so
 *     there is no born-OFF doctrine here; the on/off toggle stays on the Alerts page.
 *
 * $in = ['policy_id'=>?int, 'name'=>?string, 'scope_type'=>?string, 'scope_id'=>?int,
 *        'thresholds'=>?array, 'is_enabled'=>mixed (the KEY's presence means "set explicitly")].
 * Returns ['ok'=>bool, 'policy_id'=>?int, 'error'=>?plain, 'code'=>?int,
 *          'scope_type'=>?string, 'scope_id'=>?int].
 */
function alert_rule_save(array $in, int $uid): array
{
    $fail = static function (string $msg, int $code): array {
        return ['ok' => false, 'policy_id' => null, 'error' => $msg, 'code' => $code, 'scope_type' => null, 'scope_id' => null];
    };

    // Scope.
    $scopeType = (string)($in['scope_type'] ?? 'global');
    if (!in_array($scopeType, ['global', 'client', 'site', 'group', 'device'], true)) return $fail('Bad scope', 400);
    $scopeId = null;
    if ($scopeType !== 'global') {
        $scopeId = (int)($in['scope_id'] ?? 0);
        if ($scopeId <= 0) return $fail('scope target required', 400);
        // T-SR remediation round 2 (2026-08-10): this is the SIBLING of the alerts_action.php
        // mw_save check, and it carried the identical defect — `SELECT id FROM $tbl WHERE id=?`
        // proves the row EXISTS, not that it is MINE. That made it a cross-tenant existence oracle
        // and let an alert rule name another tenant's scope in its policy_assignments row.
        // Ownership per type, static SQL, no interpolated table name.
        $scopeTid = tenant_require();
        if ($scopeType === 'client') {
            $chk = tenant_prepare(db(), 'SELECT id FROM clients WHERE id=? AND tenant_id=?');
            $chk->execute([$scopeId, $scopeTid]);
        } elseif ($scopeType === 'site') {
            $chk = tenant_prepare(db(), 'SELECT s.id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id = ?');
            $chk->execute([$scopeTid, $scopeId]);
        } elseif ($scopeType === 'group') {
            $chk = tenant_prepare(db(), 'SELECT g.id FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?');
            $chk->execute([$scopeTid, $scopeId]);
        } else {   // device
            $chk = db()->prepare('SELECT id FROM agents WHERE id=? AND tenant_id=?');
            $chk->execute([$scopeId, $scopeTid]);
        }
        if (!$chk->fetch()) return $fail('scope target not found', 404);
    }

    // Thresholds — cleaned server-side (never trust the caller's shape).
    $clean = [];
    if (is_array($in['thresholds'] ?? null)) {
        $i = 0;
        foreach ($in['thresholds'] as $k => $v) {
            if ($i++ >= 100) break;
            if (!is_string($k) || !preg_match('/^[a-z][a-z0-9_]{0,39}(:[A-Za-z0-9 :._\-]{1,64})?$/', $k)) continue;
            if (!is_array($v)) continue;
            $opv   = $v['op'] ?? 'gt';
            $op    = in_array($opv, ['gt', 'lt', 'gte', 'lte', 'eq'], true) ? $opv : 'gt';
            $entry = ['op' => $op];
            if (isset($v['warning'])  && is_numeric($v['warning']))  $entry['warning']  = (float)$v['warning'];
            if (isset($v['critical']) && is_numeric($v['critical'])) $entry['critical'] = (float)$v['critical'];
            $entry['for_min'] = max(0, (int)($v['for_min'] ?? 0));
            if (isset($v['clear_min']) && is_numeric($v['clear_min'])) $entry['clear_min'] = max(0, (int)$v['clear_min']);
            if (array_key_exists('enabled', $v)) $entry['enabled'] = (bool)$v['enabled'];
            if (!isset($entry['warning']) && !isset($entry['critical'])) continue;   // nothing to compare
            $clean[$k] = $entry;
        }
    }
    if (!$clean) return $fail('No valid thresholds provided', 400);

    $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 128);
    if ($name === '') {
        $name = 'Alerts — ' . ($scopeType === 'global' ? 'Global' : ucfirst($scopeType) . ' #' . $scopeId);
    }
    $isEnabled = array_key_exists('is_enabled', $in) ? (int)!!$in['is_enabled'] : 1;

    $pdo      = db();
    $policyId = (int)($in['policy_id'] ?? 0);
    // Stamped (R2): alert_rule_save is reached only from session-authed admin paths, so the
    // acting operator's tenant is the tenant these rows belong to — and scope every read/write.
    $tenantId = tenant_require();
    return mp_active_tenant_write($pdo, $tenantId, static function (PDO $transactionPdo) use (
        $policyId, $tenantId, $clean, $name, $scopeType, $scopeId, $isEnabled, $uid
    ): array {
        if ($policyId > 0) {
            // Read-modify-write under the same tenant lock used by autonomous dispatch. Set ONLY
            // thresholds, preserving the operational and patch dimensions of this shared policy.
            $sel = tenant_prepare($transactionPdo, 'SELECT doc_json FROM policies WHERE id=? AND tenant_id=? FOR UPDATE');
            $sel->execute([$policyId, $tenantId]);
            $cur = $sel->fetchColumn();
            if ($cur === false) {
                return ['ok' => false, 'policy_id' => null, 'error' => 'That alert rule no longer exists.',
                        'code' => 404, 'scope_type' => null, 'scope_id' => null];
            }
            $decoded = json_decode((string)$cur, true);
            if (!is_array($decoded)) $decoded = [];
            $decoded['thresholds'] = $clean;
            $doc = json_encode($decoded, JSON_UNESCAPED_SLASHES);
            tenant_query($transactionPdo, 'UPDATE policies SET name=?, doc_json=? WHERE id=? AND tenant_id=?',
                [$name, $doc, $policyId, $tenantId]);
            tenant_query($transactionPdo, 'UPDATE policy_assignments SET scope_type=?, scope_id=?, is_enabled=? WHERE policy_id=? AND tenant_id=?',
                [$scopeType, $scopeId, $isEnabled, $policyId, $tenantId]);
            $savedId = $policyId;
        } else {
            $doc = json_encode(['thresholds' => $clean], JSON_UNESCAPED_SLASHES);
            tenant_query($transactionPdo, 'INSERT INTO policies (tenant_id, name, description, doc_json, created_by) VALUES (?,?,?,?,?)',
                [$tenantId, $name, 'Alert thresholds', $doc, $uid], $tenantId);
            $savedId = (int)$transactionPdo->lastInsertId();
            try {
                tenant_query($transactionPdo, 'INSERT INTO policy_assignments (tenant_id, policy_id, scope_type, scope_id, priority, is_enabled) VALUES (?,?,?,?,?,?)',
                    [$tenantId, $savedId, $scopeType, $scopeId, 100, $isEnabled], $tenantId);
            } catch (PDOException $e) { /* uq_assign collision — assignment already exists */ }
        }
        return ['ok' => true, 'policy_id' => $savedId, 'error' => null, 'code' => 200,
                'scope_type' => $scopeType, 'scope_id' => $scopeId];
    });
}

/* ── Read + action helpers (Alerts UI) ──────────────────────────────────────────────────────── */

/** Count of currently-open (un-acked) alerts, for the nav badge. Tolerant of a pre-migration DB.
 *  Tenant-bounded via the alert's device lineage (T-7, pre-flight finding #8): a count that
 *  includes another tenant's rows is a real disclosure even though no row is rendered. */
function alerts_open_count(): int
{
    $endpointCount = 0;
    try {
        if (function_exists('alert_ignore_available') && alert_ignore_available(db())) {
            $st = tenant_prepare(db(),
                "SELECT COUNT(*) FROM alerts a JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                  WHERE a.status='open' AND ag.is_archived=0
                    AND NOT EXISTS (SELECT 1 FROM alert_ignores i WHERE i.tenant_id=ag.tenant_id
            AND i.restored_at IS NULL AND HEX(i.rule_key)=HEX(a.rule_key)
            AND ((i.scope='once' AND i.agent_id=a.agent_id AND i.alert_id=a.id)
              OR (i.scope='device' AND i.agent_id=a.agent_id)
              OR (i.scope='client' AND i.client_id=ag.client_id)))");
        } else {
            $st = db()->prepare("SELECT COUNT(*) FROM alerts a JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                                  WHERE a.status='open' AND ag.is_archived=0");
        }
        $st->execute([tenant_require()]);
        $endpointCount = (int)$st->fetchColumn();
    }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "0 open alerts"
    catch (Throwable $e) { $endpointCount = 0; }
    return $endpointCount
        + (function_exists('snmp_network_alerts_open_count')?snmp_network_alerts_open_count():0)
        + (function_exists('snmp_network_rule_alerts_open_count')?snmp_network_rule_alerts_open_count():0);
}

/**
 * How many alerts the Needs attention page lists. The rail lights its dot beside "Needs attention"
 * when this is above zero; it shows no number there, because that page's own number also counts
 * computers that stopped checking in, waiting updates and failed commands.
 * It uses the SAME rule as alerts_list('active', ..., true) below (open or acknowledged, on a computer
 * that is not archived, and not covered by an ignore rule), so an ignored alert never lights the dot.
 * Network alerts are left out because that page does not list them (they are in Alerts).
 * tests/repo/navigation_map.test.js fails if this predicate and alerts_list()'s drift apart.
 *
 * One tenant-scoped COUNT. A failed read shows no badge (0); a tenancy refusal is never swallowed.
 */
function alerts_attention_count(): int
{
    try {
        if (function_exists('alert_ignore_available') && alert_ignore_available(db())) {
            $st = tenant_prepare(db(),
                "SELECT COUNT(*)
                   FROM alerts a
                   JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                  WHERE a.status IN('open','acked') AND ag.is_archived=0
                    AND NOT EXISTS (SELECT 1 FROM alert_ignores i WHERE i.tenant_id=ag.tenant_id
            AND i.restored_at IS NULL AND HEX(i.rule_key)=HEX(a.rule_key)
            AND ((i.scope='once' AND i.agent_id=a.agent_id AND i.alert_id=a.id)
              OR (i.scope='device' AND i.agent_id=a.agent_id)
              OR (i.scope='client' AND i.client_id=ag.client_id)))");
        } else {
            // Before the ignore table exists there is nothing to leave out (same as alerts_list()).
            $st = db()->prepare("SELECT COUNT(*) FROM alerts a JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                                  WHERE a.status IN('open','acked') AND ag.is_archived=0");
        }
        $st->execute([tenant_require()]);
        return (int)$st->fetchColumn();
    }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "nothing needs attention"
    catch (Throwable $e) { return 0; }
}

/** List alerts for the UI, joined to agent names. $status: 'active' (open+acked) | 'resolved' | 'all'.
 *  SQL is INLINE in the seam call (T-7, pre-flight finding #5: assembled-into-a-variable SQL is
 *  invisible to every static guard, and this query joins the scoped `users` table). $where comes
 *  from the closed vocabulary below and $limit is int-clamped — the predicate tokens are static. */
function alerts_list(string $status = 'active', int $limit = 200, bool $attentionOnly = false, ?int $agentId = null, ?int $clientId = null): array
{
    $limit = max(1, min(500, $limit));
    $where = "a.status IN('open','acked')";
    if ($status === 'resolved') $where = "a.status='resolved'";
    elseif ($status === 'all')  $where = '1=1';
    // Filter before LIMIT so ignored incidents cannot crowd actionable work out of the queue.
    if ($attentionOnly) $where .= ' AND ag.is_archived=0';
    if ($attentionOnly && function_exists('alert_ignore_available') && alert_ignore_available(db())) {
        $where .= " AND NOT EXISTS (SELECT 1 FROM alert_ignores i WHERE i.tenant_id=ag.tenant_id
            AND i.restored_at IS NULL AND HEX(i.rule_key)=HEX(a.rule_key)
            AND ((i.scope='once' AND i.agent_id=a.agent_id AND i.alert_id=a.id)
              OR (i.scope='device' AND i.agent_id=a.agent_id)
              OR (i.scope='client' AND i.client_id=ag.client_id)))";
    }
    // $agentId narrows the list to one computer INSIDE this workspace-scoped query and before the cap, so
    // a busy workspace cannot crowd that computer's alerts out of its own list. The workspace join below
    // is unchanged: a computer in another workspace matches nothing. $clientId does the same for one client's
    // computers (the client filter on the Alerts page, audit D D12): bound as a parameter, before the cap.
    $params = [tenant_require(), tenant_require()];
    $narrow = '';
    if ($agentId !== null) { $narrow .= ' AND a.agent_id = ?'; $params[] = $agentId; }
    if ($clientId !== null) { $narrow .= ' AND ag.client_id = ?'; $params[] = $clientId; }
    $st = tenant_prepare(db(),
           "SELECT a.id, a.agent_id, a.rule_key, a.metric_key, a.instance, a.severity, a.status,
                   a.threshold, a.trigger_value, a.last_val, a.message,
                   a.opened_at, a.acked_at, a.resolved_at,
                   ag.hostname, ag.display_name, ag.tenant_id, ag.client_id, u.username AS acked_by_name
              FROM alerts a
              JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
              LEFT JOIN users u ON u.id = a.acked_by AND u.tenant_id = ?
             WHERE ($where)" . $narrow . "
             ORDER BY (a.status='open') DESC,
                      FIELD(a.severity,'critical','warning','info'),
                      a.opened_at DESC
             LIMIT $limit");
    $st->execute($params);
    $rows = $st->fetchAll();
    return function_exists('alert_ignore_attach') ? alert_ignore_attach(db(), tenant_require(), $rows) : $rows;
}

/**
 * How many alerts one computer has that are open or being reviewed. The computer page compares it with
 * the rows it could list, and says so when they differ. Same workspace boundary as alerts_list(): the
 * join on agents carries tenant_id, so a computer in another workspace counts as none.
 */
function alerts_active_count_for_agent(int $agentId): int
{
    $st = db()->prepare("SELECT COUNT(*) FROM alerts a JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = ?
                          WHERE a.status IN('open','acked') AND a.agent_id = ? AND ag.is_archived=0");
    $st->execute([tenant_require(), $agentId]);
    return (int)$st->fetchColumn();
}

/** Ack an open alert (records who + when for MTTA). Returns true if it transitioned.
 *  T-SR remediation (2026-08-10, executed leak #1): the UPDATE carries the alert's lineage
 *  predicate — alert → agents.tenant_id, the same derivation the T-5 outbox stamps trust — so a
 *  cross-tenant id transitions ZERO rows and reads outward as "not found". `alerts` inherits its
 *  tenant and is outside the closed world, which is exactly why the seam could not catch this.
 *  EXISTS-correlated on purpose: portable to the state-machine suite's SQLite (the alert_state
 *  reset below set the precedent), and MySQL only forbids subqueries on the UPDATEd table itself. */
function alert_ack(int $alertId, int $userId): bool
{
    $st = db()->prepare("UPDATE alerts SET status='acked', acked_at=?, acked_by=? WHERE id=? AND status='open'
                           AND EXISTS (SELECT 1 FROM agents g WHERE g.id = alerts.agent_id AND g.tenant_id = ?)");
    $st->execute([gmdate('Y-m-d H:i:s'), $userId, $alertId, tenant_require()]);
    return $st->rowCount() > 0;
}

/**
 * Manually resolve an active alert and reset its state so a still-breaching condition starts a
 * fresh for_min timer (a new episode) rather than immediately re-opening. The reset also clears
 * last_eval_at: a human-forced `none` state is not telemetry and must never be reused as proof that an
 * automated repair healed the condition; only a later real evaluation can establish fresh evidence.
 * Human-resolve-only metrics (Phase 6.1b b4, F3) skip the state reset ON PURPOSE: the agent keeps
 * asserting the latched value until its next heartbeat sees trip_open=false, and the un-reset
 * state is what lets alerts_apply() recognize those in-flight samples as the same episode instead
 * of minting a duplicate (the b3 phantom). Their state returns to 'none' only when a genuine
 * non-breaching sample arrives.
 * $pdo is injectable for the hermetic state-machine suite; production callers omit it.
 */
function alert_manual_resolve(int $alertId, ?PDO $pdo = null): bool
{
    $pdo  = $pdo ?? db();
    // T-SR remediation (2026-08-10, executed leak #1): same lineage predicate as alert_ack() —
    // a cross-tenant id resolves ZERO rows, so the state reset below never runs for it either.
    $tid  = tenant_require();
    $mkSt = $pdo->prepare('SELECT metric_key FROM alerts WHERE id=?');
    $mkSt->execute([$alertId]);
    $mk = $mkSt->fetchColumn();
    $st = $pdo->prepare("UPDATE alerts SET status='resolved', resolved_at=? WHERE id=? AND status IN('open','acked')
                           AND EXISTS (SELECT 1 FROM agents g WHERE g.id = alerts.agent_id AND g.tenant_id = ?)");
    $st->execute([gmdate('Y-m-d H:i:s'), $alertId, $tid]);
    if ($st->rowCount() === 0) return false;
    if ($mk !== false && alert_human_resolve_only((string)$mk)) return true;
    // Correlated-subquery form of the old UPDATE..JOIN (same rows; portable to the suite's SQLite).
    $pdo->prepare(
        "UPDATE alert_state SET breach_level='none', breach_since=NULL, clear_since=NULL, last_eval_at=NULL
          WHERE EXISTS (SELECT 1 FROM alerts a WHERE a.id=? AND a.agent_id=alert_state.agent_id
                        AND a.rule_key=alert_state.rule_key)"
    )->execute([$alertId]);
    return true;
}

/* ── Maintenance windows ─────────────────────────────────────────────────────────────────────── */

/**
 * True if any ENABLED maintenance window whose scope matches the agent's chain
 * (global/client/site/group/device) is active at $nowTs for the requested use. Per-request cached. Tolerant of a
 * pre-migration DB (no table -> not in maintenance). With a through time, authorize only
 * one complete interval using a fresh locked read. Storage errors cannot establish a window.
 */
function maintenance_active_for_agent(int $agentId, int $nowTs, ?int $throughTs = null, string $for = 'quiet'): bool
{
    static $cache = [];
    if (!in_array($for, ['quiet', 'restart'], true)) throw new InvalidArgumentException('Unknown maintenance window use');
    $ck = tenant_effective() . ':' . $agentId . ':' . $for;
    if ($throughTs === null && array_key_exists($ck, $cache)) return $cache[$ck];
    try {
        $chain  = policy_agent_chain($agentId);
        $scopes = [['global', null]];
        if ($throughTs !== null && (!$chain || $throughTs < $nowTs || !db()->inTransaction())) return false;
        if ($chain) {
            if (!empty($chain['client_id'])) $scopes[] = ['client', (int)$chain['client_id']];
            if (!empty($chain['site_id']))   $scopes[] = ['site',   (int)$chain['site_id']];
            if (!empty($chain['group_id']))  $scopes[] = ['group',  (int)$chain['group_id']];
            $scopes[] = ['device', (int)$chain['id']];
        }
        $conds = []; $args = [];
        foreach ($scopes as [$type, $sid]) {
            $conds[] = '(scope_type=? AND ' . ($sid === null ? 'scope_id IS NULL' : 'scope_id=?') . ')';
            $args[]  = $type;
            if ($sid !== null) $args[] = $sid;
        }
        // The scope conditions form an OR chain — parenthesised, so the tenant predicate ANDs onto
        // the whole disjunction, never just its last branch (the §4 precedence trap).
        $st = tenant_prepare(db(),
            'SELECT * FROM maintenance_windows
              WHERE tenant_id=? AND is_enabled=1 AND (' . implode(' OR ', $conds) . ')' . ($throughTs === null ? '' : ' FOR UPDATE')
        );
        $st->execute(array_merge([tenant_require()], $args));
        foreach ($st as $w) {
            if ($throughTs !== null) {
                // One occurrence must cover the entire warning. Do not reuse or populate the alert reader's cache.
                if (mw_is_active_now($w, $nowTs, $throughTs, $for)) return true;
            } elseif (mw_is_active_now($w, $nowTs, null, $for)) return $cache[$ck] = true;
        }
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        throw $e;   // a refusal must never read as "not in maintenance" — alerts would page during a real window
    } catch (Throwable $e) {
        if ($throughTs !== null) return false;
        return $cache[$ck] = false;   // table not present yet
    }
    return $throughTs === null ? ($cache[$ck] = false) : false;
}

/** Evaluate the kind and a single UTC occurrence. Older tables have no purpose column. */
function mw_is_active_now(array $w, int $nowTs, ?int $throughTs = null, string $for = 'quiet'): bool
{
    $purpose = array_key_exists('purpose', $w) ? $w['purpose'] : 'quiet_hours';
    $applies = match ($for) {
        'quiet' => $purpose !== 'restarts_only',
        'restart' => in_array($purpose, ['quiet_hours', 'restarts_only'], true),
        default => throw new InvalidArgumentException('Unknown maintenance window use'),
    };
    if (!$applies) return false;
    $throughTs ??= $nowTs;
    $start = strtotime((string)$w['starts_at'] . ' UTC');
    $end   = strtotime((string)$w['ends_at'] . ' UTC');
    if ($start === false || $end === false || $end <= $start) return false;
    $dur = $end - $start;

    switch ((string)$w['recurrence']) {
        case 'none':
            return $nowTs >= $start && $throughTs <= $end;
        case 'daily':
            // check today's and yesterday's occurrence (covers windows that span midnight)
            for ($d = 0; $d <= 1; $d++) {
                $occ = strtotime(gmdate('Y-m-d', $nowTs - $d * 86400) . ' ' . gmdate('H:i:s', $start) . ' UTC');
                if ($occ >= $start && $nowTs >= $occ && $throughTs <= $occ + $dur) return true;
            }
            return false;
        case 'weekly':
            $wday = (int)gmdate('w', $start);
            for ($d = 0; $d <= 7; $d++) {
                $dayTs = $nowTs - $d * 86400;
                if ((int)gmdate('w', $dayTs) !== $wday) continue;
                $occ = strtotime(gmdate('Y-m-d', $dayTs) . ' ' . gmdate('H:i:s', $start) . ' UTC');
                if ($occ >= $start && $nowTs >= $occ && $throughTs <= $occ + $dur) return true;
            }
            return false;
    }
    return false;
}

/** List maintenance windows for the UI. Tolerant of a pre-migration DB. */
function maintenance_windows_list(): array
{
    try {
        return tenant_query(db(),
            'SELECT * FROM maintenance_windows WHERE tenant_id = ? ORDER BY is_enabled DESC, starts_at DESC',
            [tenant_require()]
        )->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no windows"
    catch (Throwable $e) { return []; }
}
