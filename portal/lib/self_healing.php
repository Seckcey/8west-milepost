<?php
/**
 * Milepost Self-Healing v2 — outcome verification and bounded runtime helpers.
 *
 * This module does not dispatch work, approve an automation, flip a feature gate, retry a repair,
 * or disable an automation.  It supplies the exact-trigger, endpoint, circuit, and outcome seams
 * used by those existing guarded paths.  The schema is deliberately additive:
 *
 *   automation_v2_policies   — one optional v2 policy per legacy automations row
 *   automation_run_outcomes — one optional outcome per legacy automation_runs row
 *
 * Both child tables inherit tenant ownership through automations.  Every DB read/write below is
 * anchored to automations.tenant_id; neither child table copies tenant_id.
 *
 * The pure helpers have no I/O and can be required in a hermetic fixture.  DB-backed callers must
 * have loaded tenancy.php and bound one tenant before invoking the integration helpers.
 */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';

const MP_SELF_HEALING_V2_POLICY_KEY = 'v2_policy';
const MP_SELF_HEALING_V2_CLAIM_TTL_SECONDS = 300;
const MP_SELF_HEALING_V2_RUNNING_TTL_SECONDS = 900;
// Original threshold metrics, retained for callers that enumerate metrics.
const MP_SELF_HEAL_DEVICE_WIDE_METRICS = ['mem', 'cpu'];
const MP_SELF_HEAL_EMPTY_INSTANCE_FORMS = [
    ['mem', 'mem', 2],
    ['cpu', 'cpu', 2],
    ['baseline:mem', 'mem', 3],
    ['baseline:cpu', 'cpu', 3],
    ['win_patch_install_failed', 'win_patch_install_failed', 3],
];

function self_healing_v2_empty_instance_form(mixed $rule, mixed $metric): ?int
{
    foreach (MP_SELF_HEAL_EMPTY_INSTANCE_FORMS as [$key, $metricKey, $schema]) {
        if ($rule === $key && $metric === $metricKey) return $schema;
    }
    return null;
}

/**
 * Both the policy and snapshot constraints must be enforced in the current schema.
 * Any missing metadata returns false. A successful result is cached on this PDO connection.
 */
function self_healing_v2_device_wide_ready(PDO $pdo, int $schema = 2): bool
{
    static $ready;
    $ready ??= new WeakMap();
    if (!in_array($schema, [2, 3], true)) return false;
    if (($ready[$pdo] ?? 0) >= $schema) return true;
    try {
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql') return false;
        $checks = $pdo->query("SELECT c.CONSTRAINT_NAME, t.ENFORCED FROM information_schema.CHECK_CONSTRAINTS c
            JOIN information_schema.TABLE_CONSTRAINTS t USING (CONSTRAINT_SCHEMA, CONSTRAINT_NAME)
            WHERE c.CONSTRAINT_SCHEMA=DATABASE() AND t.CONSTRAINT_TYPE='CHECK'
              AND ((t.TABLE_NAME='automation_v2_policies' AND c.CONSTRAINT_NAME IN ('ck_autov2policy_trigger','ck_autov2policy_trigger_v2','ck_autov2policy_trigger_v3'))
                OR (t.TABLE_NAME='automation_run_outcomes' AND c.CONSTRAINT_NAME IN ('ck_autorunoutcome_snapshot','ck_autorunoutcome_snapshot_v2','ck_autorunoutcome_snapshot_v3')))
            ORDER BY c.CONSTRAINT_NAME")->fetchAll(PDO::FETCH_KEY_PAIR);
        foreach ([3, 2] as $version) {
            if ($checks === ["ck_autorunoutcome_snapshot_v$version"=>'YES',"ck_autov2policy_trigger_v$version"=>'YES']) {
                $ready[$pdo] = $version;
                return $version >= $schema;
            }
        }
    } catch (Throwable $e) {
        return false;
    }
    return false;
}

/** @return list<string> */
function self_healing_v2_states(): array
{
    return ['dispatched', 'job_done', 'verification_pending', 'healed',
            'not_healed', 'no_fresh_evidence', 'failed'];
}

/** @return list<string> */
function self_healing_v2_terminal_states(): array
{
    return ['healed', 'not_healed', 'no_fresh_evidence', 'failed'];
}

/** @return list<string> */
function self_healing_v2_failure_states(): array
{
    return ['not_healed', 'no_fresh_evidence', 'failed'];
}

/** Closed enum stored in automation_run_outcomes.reason_code. */
function self_healing_v2_outcome_reason_codes(): array
{
    return ['none', 'job_error', 'job_expired', 'job_missing', 'alert_resolved',
            'alert_still_open', 'no_fresh_evidence', 'verification_timeout', 'internal_error'];
}

/** Bounded, presentation-safe runtime refusal codes; these are never persisted as outcome reasons. */
function self_healing_v2_dispatch_reason_codes(): array
{
    return ['ok', 'waiting_job', 'policy_invalid', 'trigger_invalid', 'trigger_mismatch',
            'endpoint_invalid', 'endpoint_archived', 'endpoint_offline', 'endpoint_stale',
            'endpoint_maintenance', 'endpoint_isolated', 'platform_not_allowed',
            'capability_missing', 'storage_invalid', 'no_outcome', 'already_terminal',
            'circuit_closed', 'circuit_open', 'tenant_hourly_cap', 'internal_error'];
}

/** Closed, presentation-safe reasons returned only by the queued-job claim gate. */
function self_healing_v2_claim_reason_codes(): array
{
    return ['ok', 'legacy_unmanaged', 'claim_input_invalid', 'claim_not_queued',
            'claim_outcome_state', 'claim_ttl_expired', 'claim_automation_off',
            'claim_master_off', 'claim_contract_stale', 'claim_approval_stale',
            'claim_agent_missing', 'claim_agent_archived', 'claim_agent_isolated',
            'claim_tenant_mismatch', 'claim_scope_mismatch', 'claim_alert_not_open',
            'claim_maintenance'];
}

/** Never persist caller/driver text as an outcome reason. */
function self_healing_v2_outcome_reason_code(string $reason): string
{
    return in_array($reason, self_healing_v2_outcome_reason_codes(), true) ? $reason : 'internal_error';
}

function self_healing_v2_utc_parse($value): ?int
{
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $value)) return null;
    $dt = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, new DateTimeZone('UTC'));
    $errors = DateTimeImmutable::getLastErrors();
    if (!$dt || (is_array($errors) && (($errors['warning_count'] ?? 0) > 0 || ($errors['error_count'] ?? 0) > 0))) return null;
    return $dt->format('Y-m-d H:i:s') === $value ? $dt->getTimestamp() : null;
}

function self_healing_v2_utc(int $timestamp): string
{
    return gmdate('Y-m-d H:i:s', $timestamp);
}

function self_healing_v2_positive_int($value): int
{
    if (is_int($value)) return $value;
    if (is_string($value) && preg_match('/^[0-9]+$/D', $value)) return (int)$value;
    return 0;
}

function self_healing_v2_nonnegative_int($value): ?int
{
    return is_int($value) && $value >= 0 ? $value : null;
}

function self_healing_v2_device_wide_trigger(mixed $rule, mixed $metric, mixed $instance): bool
{
    return ($instance === '' || $instance === null) && self_healing_v2_empty_instance_form($rule, $metric) !== null;
}

function self_healing_v2_nullable_instance($value, $rule = null, $metric = null): ?string
{
    if (self_healing_v2_device_wide_trigger($rule, $metric, $value)) return '';
    if ($value === null) return null;
    if (!is_string($value)) return null;
    $value = trim($value);
    return $value === '' ? null : $value;
}

/** The rule and metric already agree on both rows. A bare device-wide key requires two empty instances. */
function self_healing_v2_snapshot_instances_match($rule, $metric, $stored, $observed): bool
{
    if (self_healing_v2_empty_instance_form($rule, $metric) !== null) {
        return self_healing_v2_device_wide_trigger($rule, $metric, $stored)
            && self_healing_v2_device_wide_trigger($rule, $metric, $observed);
    }
    return self_healing_v2_nullable_instance($stored) === self_healing_v2_nullable_instance($observed);
}

/** Normalize representation only; unsafe values remain invalid and are never silently clamped. */
function self_healing_v2_policy_normalize(array $input, ?int $automationId = null): array
{
    $instance = array_key_exists('match_instance', $input)
        ? self_healing_v2_nullable_instance($input['match_instance'], $input['match_rule_key'] ?? null, $input['match_metric_key'] ?? null)
        : null;
    return [
        'automation_id' => $automationId ?? self_healing_v2_positive_int($input['automation_id'] ?? 0),
        'match_rule_key' => is_string($input['match_rule_key'] ?? null) ? trim($input['match_rule_key']) : '',
        'match_metric_key' => is_string($input['match_metric_key'] ?? null) ? trim($input['match_metric_key']) : '',
        // A literal empty string identifies a whole-computer trigger. Null is invalid.
        'match_instance' => $instance,
        'verification_timeout_min' => self_healing_v2_positive_int($input['verification_timeout_min'] ?? 0),
        'circuit_failure_limit' => self_healing_v2_positive_int($input['circuit_failure_limit'] ?? 0),
        'circuit_window_min' => self_healing_v2_positive_int($input['circuit_window_min'] ?? 0),
        'tenant_hourly_cap' => self_healing_v2_positive_int($input['tenant_hourly_cap'] ?? 0),
        'eligible_seen_within_min' => self_healing_v2_positive_int($input['eligible_seen_within_min'] ?? 0),
    ];
}

/** @return array{ok:bool,reason_code:string,policy:array} */
function self_healing_v2_policy_validate(array $input, ?int $automationId = null): array
{
    $p = self_healing_v2_policy_normalize($input, $automationId);
    $rule = $p['match_rule_key'];
    $metric = $p['match_metric_key'];
    $instance = $p['match_instance'];
    $exactRule = $instance === '' ? self_healing_v2_device_wide_trigger($rule, $metric, $instance)
        : hash_equals($metric . ':' . (string)$instance, $rule);

    $ok = $p['automation_id'] > 0
        && $rule !== '' && strlen($rule) <= 80 && !preg_match('/[\x00-\x1f\x7f]/', $rule)
        && (bool)preg_match('/^[A-Za-z][A-Za-z0-9_.-]{0,39}$/D', $metric)
        && $instance !== null && strlen($instance) <= 64 && !preg_match('/[\x00-\x1f\x7f]/', $instance)
        && $exactRule
        && $p['verification_timeout_min'] >= 1 && $p['verification_timeout_min'] <= 1440
        && $p['circuit_failure_limit'] >= 1 && $p['circuit_failure_limit'] <= 20
        && $p['circuit_window_min'] >= 1 && $p['circuit_window_min'] <= 1440
        && $p['tenant_hourly_cap'] >= 1 && $p['tenant_hourly_cap'] <= 1000
        && $p['eligible_seen_within_min'] >= 1 && $p['eligible_seen_within_min'] <= 1440;

    return ['ok' => $ok, 'reason_code' => $ok ? 'ok' : 'policy_invalid', 'policy' => $p];
}

/**
 * Bind one automation to one exact trigger from a code-defined catalogue self_heal profile.
 * $profile may be the self_heal block itself or a full catalogue entry carrying that block.
 *
 * @return array{ok:bool,reason_code:string,policy:array}
 */
function self_healing_v2_profile_bind(int $automationId, array $profile, string $ruleKey, ?PDO $pdo = null): array
{
    if (isset($profile['self_heal']) && is_array($profile['self_heal'])) $profile = $profile['self_heal'];
    $requested = $ruleKey;
    $ruleKey = trim($ruleKey);
    $found = null;
    foreach (($profile['triggers'] ?? []) as $trigger) {
        if (!is_array($trigger) || !is_string($trigger['rule_key'] ?? null)) continue;
        if (!hash_equals((string)$trigger['rule_key'], $ruleKey)) continue;
        if ($found !== null) return ['ok' => false, 'reason_code' => 'trigger_invalid', 'policy' => []];
        $found = $trigger;
    }
    if ($automationId <= 0 || $found === null || !array_key_exists('instance', $found)) {
        return ['ok' => false, 'reason_code' => 'trigger_invalid', 'policy' => []];
    }
    if (self_healing_v2_device_wide_trigger($found['rule_key'], $found['metric_key'] ?? null, $found['instance'])) {
        if ($found['instance'] !== '' || $requested !== $ruleKey) return ['ok'=>false, 'reason_code'=>'trigger_invalid', 'policy'=>[]];
        try {
            $pdo ??= function_exists('db') ? db() : null;
            $ready = $pdo !== null && self_healing_v2_device_wide_ready($pdo, self_healing_v2_empty_instance_form($ruleKey, $found['metric_key']));
        } catch (Throwable $e) {
            $ready = false;
        }
        if (!$ready) return ['ok'=>false, 'reason_code'=>'device_wide_unavailable', 'policy'=>[]];
    }

    return self_healing_v2_policy_validate([
        'automation_id' => $automationId,
        'match_rule_key' => $found['rule_key'] ?? '',
        'match_metric_key' => $found['metric_key'] ?? '',
        'match_instance' => $found['instance'] ?? null,
        'verification_timeout_min' => $profile['verification_timeout_min'] ?? 0,
        'circuit_failure_limit' => $profile['circuit_failure_limit'] ?? 0,
        'circuit_window_min' => $profile['circuit_window_min'] ?? 0,
        'tenant_hourly_cap' => $profile['tenant_hourly_cap'] ?? 0,
        'eligible_seen_within_min' => $profile['eligible_seen_within_min'] ?? 0,
    ], $automationId);
}

/** Exact v2 identity plus the existing caller-injected scope/severity decision. */
function self_healing_v2_trigger_matches(array $automation, array $alert, callable $legacyScopeSeverity): bool
{
    $policy = $automation[MP_SELF_HEALING_V2_POLICY_KEY] ?? null;
    if (!is_array($policy)) return false;
    $valid = self_healing_v2_policy_validate($policy, (int)($automation['id'] ?? 0));
    if (!$valid['ok']) return false;
    $p = $valid['policy'];
    if (!array_key_exists('instance', $alert)) return false;
    $instance = self_healing_v2_nullable_instance($alert['instance'], $alert['rule_key'] ?? null, $alert['metric_key'] ?? null);
    if (!is_string($alert['rule_key'] ?? null) || !hash_equals($p['match_rule_key'], (string)$alert['rule_key'])) return false;
    if (!is_string($alert['metric_key'] ?? null) || !hash_equals($p['match_metric_key'], (string)$alert['metric_key'])) return false;
    if ($instance !== $p['match_instance']) return false;
    try {
        return (bool)$legacyScopeSeverity($automation, $alert);
    } catch (Throwable $e) {
        return false;
    }
}

/**
 * PURE endpoint gate.  $jobDecision is the injected result of mp_agent_job_decision(...,'powershell').
 * The strict maintenance DB lookup throws on storage failure, so this function receives a real bool.
 *
 * @return array{ok:bool,reason_code:string}
 */
function self_healing_v2_endpoint_eligibility(
    array $agent,
    array $policy,
    array $jobDecision,
    bool $maintenanceActive,
    int $nowTs
): array {
    $valid = self_healing_v2_policy_validate($policy);
    if (!$valid['ok'] || (int)($agent['id'] ?? 0) <= 0 || $nowTs <= 0) return ['ok' => false, 'reason_code' => 'endpoint_invalid'];
    if (!empty($agent['is_archived'])) return ['ok' => false, 'reason_code' => 'endpoint_archived'];
    if ($maintenanceActive) return ['ok' => false, 'reason_code' => 'endpoint_maintenance'];
    if (!empty($agent['isolated'])) return ['ok' => false, 'reason_code' => 'endpoint_isolated'];
    // Autonomous repair needs affirmative current presence, not merely the absence of an "offline" label.
    if (strtolower(trim((string)($agent['presence'] ?? ''))) !== 'online') return ['ok' => false, 'reason_code' => 'endpoint_offline'];
    if (empty($jobDecision['ok'])) {
        $reason = (string)($jobDecision['reason'] ?? '');
        return ['ok' => false, 'reason_code' => $reason === 'capability_missing' ? 'capability_missing' : 'platform_not_allowed'];
    }
    if (($jobDecision['platform'] ?? null) !== 'windows') return ['ok' => false, 'reason_code' => 'platform_not_allowed'];
    if (($jobDecision['capability'] ?? null) !== 'powershell_jobs') return ['ok' => false, 'reason_code' => 'capability_missing'];

    $seen = self_healing_v2_utc_parse($agent['last_seen_at'] ?? null);
    $age = $seen === null ? null : $nowTs - $seen;
    $maxAge = $valid['policy']['eligible_seen_within_min'] * 60;
    if ($age === null || $age < 0 || $age > $maxAge) return ['ok' => false, 'reason_code' => 'endpoint_stale'];
    return ['ok' => true, 'reason_code' => 'ok'];
}

/** PURE exact current automation-scope check against a locked agent snapshot. */
function self_healing_v2_scope_matches(array $automation, array $agent): bool
{
    $agentId = self_healing_v2_positive_int($agent['id'] ?? 0);
    if ($agentId <= 0) return false;
    $type = $automation['scope_type'] ?? null;
    if (!is_string($type)) return false;
    if ($type === 'global') return true;
    $scopeId = self_healing_v2_positive_int($automation['scope_id'] ?? 0);
    if ($scopeId <= 0) return false;
    if ($type === 'device') return $agentId === $scopeId;
    $column = ['client' => 'client_id', 'site' => 'site_id', 'group' => 'group_id'][$type] ?? null;
    return $column !== null && self_healing_v2_positive_int($agent[$column] ?? 0) === $scopeId;
}

/**
 * PURE claim-time gate for one already-selected, locked queued job.
 *
 * A real job with `managed=false` is intentionally outside Self-Healing v2 and passes through
 * unchanged.  Every managed fact and caller-supplied gate is strict: omitted/loosely-true values do
 * not authorize autonomous code execution.  The immutable outcome creation time starts a fixed
 * five-minute half-open lease: age 0..299 seconds is claimable; age 300 is expired.
 *
 * Refusals include the compare-and-set work an endpoint must apply in its existing transaction.
 * `outcome_transition` is deliberately limited to the migration's persisted vocabulary.
 *
 * @return array{managed:bool,allow:bool,reason_code:string,expire_job:bool,
 *   terminalize_outcome:bool,outcome_transition:?array}
 */
function self_healing_v2_claim_decision(array $provenance, array $gates, int $nowTs, string $jobBody = ''): array
{
    $managed = $provenance['managed'] ?? null;
    $jobPresent = ($provenance['job_present'] ?? null) === true;
    $jobQueued = ($provenance['job_status'] ?? null) === 'queued';

    $result = static function (bool $isManaged, bool $allow, string $reason, bool $expire, bool $terminalize): array {
        if (!in_array($reason, self_healing_v2_claim_reason_codes(), true)) $reason = 'claim_input_invalid';
        return [
            'managed' => $isManaged,
            'allow' => $allow,
            'reason_code' => $reason,
            'expire_job' => $expire,
            'terminalize_outcome' => $terminalize,
            'outcome_transition' => $terminalize ? [
                'expected_state' => 'dispatched',
                'state' => 'failed',
                'reason_code' => 'job_expired',
            ] : null,
        ];
    };

    if (!is_bool($managed) || !$jobPresent || $nowTs <= 0) {
        return $result($managed === true, false, 'claim_input_invalid', false, false);
    }
    if ($managed === false) {
        // Do not make legacy job availability depend on v2 gates which have no provenance row.
        return $jobQueued
            ? $result(false, true, 'legacy_unmanaged', false, false)
            : $result(false, false, 'claim_not_queued', false, false);
    }

    $state = $provenance['outcome_state'] ?? null;
    $canExpire = $jobQueued;
    $canTerminalize = $state === 'dispatched'
        && ($provenance['outcome_lineage_valid'] ?? null) === true;
    if (!$jobQueued) return $result(true, false, 'claim_not_queued', false, false);
    if ($state !== 'dispatched') return $result(true, false, 'claim_outcome_state', true, false);

    $createdAt = self_healing_v2_utc_parse($provenance['outcome_created_at'] ?? null);
    $shapeValid = (int)($provenance['automation_run_id'] ?? 0) > 0
        && (int)($provenance['automation_id'] ?? 0) > 0
        && is_bool($provenance['outcome_lineage_valid'] ?? null)
        && is_bool($provenance['lineage_valid'] ?? null)
        && is_bool($provenance['scope_valid'] ?? null)
        && is_bool($provenance['automation_enabled'] ?? null)
        && is_bool($provenance['agent_present'] ?? null)
        && is_bool($provenance['agent_tenant_owned'] ?? null)
        && is_bool($provenance['agent_archived'] ?? null)
        && is_bool($provenance['agent_isolated'] ?? null)
        && is_bool($provenance['alert_present'] ?? null)
        && is_string($provenance['alert_status'] ?? null)
        && in_array($provenance['alert_status'], ['open', 'acked', 'resolved'], true)
        && array_key_exists('master_enabled', $gates) && is_bool($gates['master_enabled'])
        && array_key_exists('contract_current', $gates) && is_bool($gates['contract_current'])
        && array_key_exists('approval_current', $gates) && is_bool($gates['approval_current'])
        && array_key_exists('maintenance_active', $gates) && is_bool($gates['maintenance_active']);
    if (!$shapeValid || $createdAt === null || $createdAt > $nowTs) {
        return $result(true, false, 'claim_input_invalid', $canExpire, $canTerminalize);
    }
    if ($provenance['alert_present'] !== true || $provenance['alert_status'] !== 'open') {
        return $result(true, false, 'claim_alert_not_open', $canExpire, $canTerminalize);
    }
    if ($provenance['outcome_lineage_valid'] !== true
        || $provenance['agent_tenant_owned'] !== true) {
        return $result(true, false, 'claim_tenant_mismatch', $canExpire, $canTerminalize);
    }
    if ($provenance['scope_valid'] !== true) {
        return $result(true, false, 'claim_scope_mismatch', $canExpire, $canTerminalize);
    }
    if ($provenance['lineage_valid'] !== true) {
        return $result(true, false, 'claim_tenant_mismatch', $canExpire, $canTerminalize);
    }
    if (($nowTs - $createdAt) >= MP_SELF_HEALING_V2_CLAIM_TTL_SECONDS) {
        return $result(true, false, 'claim_ttl_expired', $canExpire, $canTerminalize);
    }
    if ($provenance['automation_enabled'] !== true) return $result(true, false, 'claim_automation_off', $canExpire, $canTerminalize);
    if ($gates['master_enabled'] !== true) return $result(true, false, 'claim_master_off', $canExpire, $canTerminalize);
    if ($gates['contract_current'] !== true) return $result(true, false, 'claim_contract_stale', $canExpire, $canTerminalize);
    if ($gates['approval_current'] !== true) return $result(true, false, 'claim_approval_stale', $canExpire, $canTerminalize);
    if ($provenance['agent_present'] !== true) return $result(true, false, 'claim_agent_missing', $canExpire, $canTerminalize);
    if ($provenance['agent_archived'] !== false) return $result(true, false, 'claim_agent_archived', $canExpire, $canTerminalize);
    if ($provenance['agent_isolated'] !== false) return $result(true, false, 'claim_agent_isolated', $canExpire, $canTerminalize);
    if ($gates['maintenance_active']) {
        require_once __DIR__.'/script_catalog.php';
        if (!mp_catalog_window_restart((string)($provenance['trigger_rule_key'] ?? ''), $jobBody))
            return $result(true, false, 'claim_maintenance', $canExpire, $canTerminalize);
    }
    return $result(true, true, 'ok', false, false);
}

/** Consecutive recent terminal failures open; a more recent healed result resets the sequence. */
function self_healing_v2_circuit_decision(array $outcomes, array $policy, int $nowTs): array
{
    $valid = self_healing_v2_policy_validate($policy);
    if (!$valid['ok'] || $nowTs <= 0) {
        return ['open' => true, 'reason_code' => 'policy_invalid', 'consecutive_failures' => 0, 'limit' => 0];
    }
    $p = $valid['policy'];
    $cutoff = $nowTs - $p['circuit_window_min'] * 60;
    $rows = [];
    foreach ($outcomes as $row) {
        if (!is_array($row)) return ['open' => true, 'reason_code' => 'storage_invalid', 'consecutive_failures' => 0, 'limit' => $p['circuit_failure_limit']];
        $state = (string)($row['outcome_state'] ?? $row['state'] ?? '');
        if (!in_array($state, self_healing_v2_terminal_states(), true)) continue;
        $at = self_healing_v2_utc_parse($row['terminal_at'] ?? null);
        if ($at === null || $at > $nowTs) return ['open' => true, 'reason_code' => 'storage_invalid', 'consecutive_failures' => 0, 'limit' => $p['circuit_failure_limit']];
        if ($at >= $cutoff) $rows[] = ['state' => $state, 'at' => $at, 'id' => (int)($row['automation_run_id'] ?? 0)];
    }
    usort($rows, static fn(array $a, array $b): int => ($b['at'] <=> $a['at']) ?: ($b['id'] <=> $a['id']));

    $failures = 0;
    foreach ($rows as $row) {
        if ($row['state'] === 'healed') break;
        if (!in_array($row['state'], self_healing_v2_failure_states(), true)) {
            return ['open' => true, 'reason_code' => 'storage_invalid', 'consecutive_failures' => $failures, 'limit' => $p['circuit_failure_limit']];
        }
        $failures++;
        if ($failures >= $p['circuit_failure_limit']) {
            return ['open' => true, 'reason_code' => 'circuit_open', 'consecutive_failures' => $failures, 'limit' => $p['circuit_failure_limit']];
        }
    }
    return ['open' => false, 'reason_code' => 'circuit_closed', 'consecutive_failures' => $failures, 'limit' => $p['circuit_failure_limit']];
}

/** @return array{complete:bool,state:?string,reason_code:string} */
function self_healing_v2_job_completion_classify(?array $job): array
{
    if ($job === null) return ['complete' => true, 'state' => 'failed', 'reason_code' => 'job_missing'];
    $status = (string)($job['status'] ?? $job['job_status'] ?? '');
    if ($status === 'queued' || $status === 'running') return ['complete' => false, 'state' => null, 'reason_code' => 'none'];
    if ($status === 'error') return ['complete' => true, 'state' => 'failed', 'reason_code' => 'job_error'];
    if ($status === 'expired') return ['complete' => true, 'state' => 'failed', 'reason_code' => 'job_expired'];
    if ($status !== 'done') return ['complete' => true, 'state' => 'failed', 'reason_code' => 'internal_error'];

    $exit = $job['exit_code'] ?? null;
    if ($exit === null || (!(is_int($exit)) && !(is_string($exit) && preg_match('/^-?[0-9]+$/D', $exit)))) {
        return ['complete' => true, 'state' => 'failed', 'reason_code' => 'job_error'];
    }
    if ((int)$exit !== 0) return ['complete' => true, 'state' => 'failed', 'reason_code' => 'job_error'];
    return ['complete' => true, 'state' => 'job_done', 'reason_code' => 'none'];
}

/** PURE abandoned-job decision used when no future agent poll/result can be relied upon. */
function self_healing_v2_job_abandoned(array $row, int $nowTs): bool
{
    if ($nowTs <= 0 || (string)($row['outcome_state'] ?? '') !== 'dispatched') return false;
    $status = (string)($row['job_status'] ?? '');
    if ($status === 'queued') {
        $createdAt = self_healing_v2_utc_parse($row['outcome_created_at'] ?? null);
        return $createdAt !== null && $createdAt <= $nowTs
            && ($nowTs - $createdAt) >= MP_SELF_HEALING_V2_CLAIM_TTL_SECONDS;
    }
    if ($status === 'running' && in_array((string)($row['job_type'] ?? ''), ['powershell', 'cmd'], true)) {
        $pickedAt = self_healing_v2_utc_parse($row['picked_at'] ?? null);
        return $pickedAt !== null && $pickedAt <= $nowTs
            && ($nowTs - $pickedAt) >= MP_SELF_HEALING_V2_RUNNING_TTL_SECONDS;
    }
    return false;
}

/** Stable transition shape used by the DB reconciler. */
function self_healing_v2_transition(array $outcome, bool $changed = false): array
{
    return [
        'changed' => $changed,
        'state' => (string)($outcome['outcome_state'] ?? $outcome['state'] ?? ''),
        'reason_code' => self_healing_v2_outcome_reason_code((string)($outcome['reason_code'] ?? 'internal_error')),
        'verification_timeout_min' => self_healing_v2_positive_int($outcome['verification_timeout_min'] ?? 0),
        'job_terminal_at' => $outcome['job_terminal_at'] ?? null,
        'verification_due_at' => $outcome['verification_due_at'] ?? null,
        'evidence_observed_at' => $outcome['evidence_observed_at'] ?? null,
        'terminal_at' => $outcome['terminal_at'] ?? null,
    ];
}

/**
 * PURE verification state machine.  Fresh means strictly later than job_terminal_at; equal-second
 * evidence is deliberately unprovable.  Healing requires all four facts at once: a fresh eval,
 * breach_level=none, the original alert resolved after the job, and no active same-rule alert.
 */
function self_healing_v2_outcome_reconcile(array $outcome, array $evidence, int $nowTs): array
{
    $current = self_healing_v2_transition($outcome);
    $state = $current['state'];
    if (in_array($state, self_healing_v2_terminal_states(), true)) return $current;
    if ($state === 'dispatched') return $current; // job completion is a separate, idempotent transition.
    if ($state === 'job_done') {
        $jobAt = self_healing_v2_utc_parse($current['job_terminal_at']);
        $timeout = $current['verification_timeout_min'];
        if ($jobAt === null || $timeout < 1 || $timeout > 1440) {
            $current['changed'] = true;
            $current['state'] = 'failed';
            $current['reason_code'] = 'internal_error';
            $current['terminal_at'] = self_healing_v2_utc(max(1, $nowTs));
            return $current;
        }
        $current['changed'] = true;
        $current['state'] = 'verification_pending';
        $current['reason_code'] = 'none';
        $current['verification_due_at'] = self_healing_v2_utc($jobAt + $timeout * 60);
        return $current;
    }
    if ($state !== 'verification_pending' || $nowTs <= 0) {
        $current['changed'] = true;
        $current['state'] = 'failed';
        $current['reason_code'] = 'internal_error';
        $current['terminal_at'] = self_healing_v2_utc(max(1, $nowTs));
        return $current;
    }

    $jobAt = self_healing_v2_utc_parse($current['job_terminal_at']);
    $dueAt = self_healing_v2_utc_parse($current['verification_due_at']);
    if ($jobAt === null || $dueAt === null || $dueAt <= $jobAt) {
        $current['changed'] = true;
        $current['state'] = 'failed';
        $current['reason_code'] = 'internal_error';
        $current['terminal_at'] = self_healing_v2_utc($nowTs);
        return $current;
    }
    if (!array_key_exists('lineage_valid', $evidence) || $evidence['lineage_valid'] !== true
        || !array_key_exists('alert_present', $evidence) || $evidence['alert_present'] !== true) {
        $current['changed'] = true;
        $current['state'] = 'failed';
        $current['reason_code'] = 'internal_error';
        $current['terminal_at'] = self_healing_v2_utc($nowTs);
        return $current;
    }
    if (!array_key_exists('alert_status', $evidence) || !is_string($evidence['alert_status'])
        || !in_array($evidence['alert_status'], ['open', 'acked', 'resolved'], true)) {
        $current['changed'] = true;
        $current['state'] = 'failed';
        $current['reason_code'] = 'internal_error';
        $current['terminal_at'] = self_healing_v2_utc($nowTs);
        return $current;
    }

    $evalAt = self_healing_v2_utc_parse($evidence['last_eval_at'] ?? null);
    $resolvedAt = self_healing_v2_utc_parse($evidence['resolved_at'] ?? null);
    $activeCount = array_key_exists('active_same_rule_count', $evidence)
        ? self_healing_v2_nonnegative_int($evidence['active_same_rule_count']) : null;
    if (($evalAt !== null && $evalAt > $nowTs) || ($resolvedAt !== null && $resolvedAt > $nowTs) || $activeCount === null) {
        $current['changed'] = true;
        $current['state'] = 'failed';
        $current['reason_code'] = 'internal_error';
        $current['terminal_at'] = self_healing_v2_utc($nowTs);
        return $current;
    }
    $fresh = $evalAt !== null && $evalAt > $jobAt;
    $resolvedFresh = $resolvedAt !== null && $resolvedAt > $jobAt;
    // The immutable verification window is inclusive at its due timestamp. Evidence arriving one
    // second later is real telemetry, but it cannot be credited to this repair attempt.
    $evalInWindow = $fresh && $evalAt <= $dueAt;
    $resolvedInWindow = $resolvedFresh && $resolvedAt <= $dueAt;
    $alertResolved = $evidence['alert_status'] === 'resolved';
    $breachNone = ($evidence['breach_level'] ?? null) === 'none';

    if ($evalInWindow && $resolvedInWindow && $alertResolved && $breachNone && $activeCount === 0) {
        $current['changed'] = true;
        $current['state'] = 'healed';
        $current['reason_code'] = 'alert_resolved';
        $current['evidence_observed_at'] = self_healing_v2_utc($evalAt);
        $current['terminal_at'] = self_healing_v2_utc($nowTs);
        return $current;
    }
    if ($nowTs < $dueAt) return $current;

    $current['changed'] = true;
    $current['terminal_at'] = self_healing_v2_utc($nowTs);
    if (!$fresh) {
        $current['state'] = 'no_fresh_evidence';
        $current['reason_code'] = 'no_fresh_evidence';
        return $current;
    }
    $current['state'] = 'not_healed';
    $current['evidence_observed_at'] = self_healing_v2_utc($evalAt);
    if (!$evalInWindow || ($resolvedFresh && !$resolvedInWindow)) $current['reason_code'] = 'verification_timeout';
    elseif (!$alertResolved || $activeCount > 0 || !$breachNone) $current['reason_code'] = 'alert_still_open';
    else $current['reason_code'] = 'verification_timeout';
    return $current;
}

/** @return array{ok:bool,reason_code:string,count:int,cap:int} */
function self_healing_v2_tenant_hourly_decision(int $count, array $policy): array
{
    $valid = self_healing_v2_policy_validate($policy);
    if (!$valid['ok'] || $count < 0) return ['ok' => false, 'reason_code' => 'policy_invalid', 'count' => max(0, $count), 'cap' => 0];
    $cap = $valid['policy']['tenant_hourly_cap'];
    return ['ok' => $count < $cap, 'reason_code' => $count < $cap ? 'ok' : 'tenant_hourly_cap', 'count' => $count, 'cap' => $cap];
}

/** PURE selection seam for passive verification work which can make progress on this sweep. */
function self_healing_v2_outcome_actionable(array $row, int $nowTs): bool
{
    if ($nowTs <= 0) return false;
    $state = (string)($row['outcome_state'] ?? '');
    if ($state === 'job_done') return true;
    if ($state === 'dispatched') {
        if (!array_key_exists('job_present', $row) || !is_bool($row['job_present'])) return false;
        if ($row['job_present'] === false) return true;
        if (self_healing_v2_job_abandoned($row, $nowTs)) return true;
        return in_array((string)($row['job_status'] ?? ''), ['done', 'error', 'expired'], true);
    }
    if ($state !== 'verification_pending') return false;
    $dueAt = self_healing_v2_utc_parse($row['verification_due_at'] ?? null);
    return ($dueAt !== null && $dueAt <= $nowTs) || ($row['healing_evidence_ready'] ?? null) === true;
}

/** @return list<int> PURE bounded filter used to prove non-actionable prefixes cannot consume LIMIT. */
function self_healing_v2_outcome_actionable_ids(array $rows, int $limit, int $nowTs): array
{
    $limit = max(1, min(500, $limit));
    $ids = [];
    foreach ($rows as $row) {
        if (!is_array($row) || !self_healing_v2_outcome_actionable($row, $nowTs)) continue;
        $id = (int)($row['automation_run_id'] ?? 0);
        if ($id <= 0) continue;
        $ids[] = $id;
        if (count($ids) >= $limit) break;
    }
    return $ids;
}

/* ── Tenant-anchored DB integration helpers. ─────────────────────────────────────────────── */

function self_healing_v2_require_transaction(PDO $pdo): void
{
    if (!$pdo->inTransaction()) throw new LogicException('self-healing v2 mutation requires an existing transaction');
    if (!function_exists('tenant_require') || !function_exists('tenant_query')) {
        throw new LogicException('self-healing v2 DB helpers require tenancy.php');
    }
    tenant_require(); // fail closed before touching a table
}

/** Acquire/assert the canonical tenant row lock before any automation/job/outcome row lock. */
function self_healing_v2_tenant_lock_current(PDO $pdo): int
{
    self_healing_v2_require_transaction($pdo);
    $tid = tenant_require();
    $st = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
    if (!$st || !$st->execute([$tid]) || $st->fetchColumn() === false) {
        throw new UnexpectedValueException('self-healing tenant lineage is invalid');
    }
    return $tid;
}

/** Execute one atomic unit without committing a transaction owned by the caller. */
function self_healing_v2_in_transaction(PDO $pdo, callable $callback)
{
    $owns = !$pdo->inTransaction();
    if ($owns && !$pdo->beginTransaction()) throw new RuntimeException('self-healing v2 transaction unavailable');
    try {
        $result = $callback();
        if ($owns && !$pdo->commit()) throw new RuntimeException('self-healing v2 transaction commit failed');
        return $result;
    } catch (Throwable $e) {
        if ($owns && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/**
 * Lock and map the provenance needed by the pure claim gate.  The caller owns the transaction and
 * has already bound the authenticated agent's tenant.  A manual/legacy job is returned explicitly
 * as `managed=false`; a current v2 policy without its required outcome is managed but malformed and
 * therefore cannot fall through to the legacy path.
 */
function self_healing_v2_claim_context_lock(PDO $pdo, int $jobId, int $agentId): array
{
    script_runs_assert_legacy_job($pdo, $jobId, $agentId);
    $tid = self_healing_v2_tenant_lock_current($pdo);
    if ($jobId <= 0 || $agentId <= 0) throw new InvalidArgumentException('invalid self-healing claim identity');
    $rows = tenant_query(
        $pdo,
        'SELECT j.id AS job_id, j.agent_id AS job_agent_id, j.status AS job_status,
                ag.id AS confirmed_agent_id, ag.tenant_id AS agent_tenant_id,
                ag.client_id AS agent_client_id, ag.site_id AS agent_site_id,
                ag.group_id AS agent_group_id,
                ag.is_archived AS agent_archived, ag.isolated AS agent_isolated,
                ar.id AS automation_run_id, ar.automation_id, ar.agent_id AS run_agent_id, ar.alert_id,
                a.id AS confirmed_automation_id, a.is_enabled AS automation_enabled,
                a.match_severity, a.scope_type, a.scope_id,
                p.automation_id AS policy_automation_id,
                al.id AS confirmed_alert_id, al.status AS alert_status,
                al.rule_key AS alert_rule_key, al.metric_key AS alert_metric_key,
                al.instance AS alert_instance, al.severity AS alert_severity,
                o.automation_run_id AS outcome_run_id, o.outcome_state,
                o.created_at AS outcome_created_at, o.approval_fingerprint,
                o.trigger_rule_key, o.trigger_metric_key, o.trigger_instance,
                o.verification_timeout_min
           FROM jobs j
           JOIN agents ag ON ag.id = j.agent_id
      LEFT JOIN automation_runs ar ON ar.job_id = j.id AND ar.agent_id = j.agent_id
      LEFT JOIN automations a ON a.id = ar.automation_id AND a.tenant_id = ?
      LEFT JOIN automation_v2_policies p ON p.automation_id = a.id
      LEFT JOIN alerts al ON al.id = ar.alert_id AND al.agent_id = ar.agent_id
      LEFT JOIN automation_run_outcomes o ON o.automation_run_id = ar.id
          WHERE j.id = ? AND j.agent_id = ?
          FOR UPDATE',
        [$tid, $jobId, $agentId]
    )->fetchAll();

    if ($rows === []) {
        return ['job_present' => false, 'managed' => false, 'job_id' => $jobId,
                'agent_id' => $agentId, 'job_status' => null];
    }

    $linked = [];
    foreach ($rows as $row) {
        if (!is_array($row)) continue;
        if ((int)($row['automation_run_id'] ?? 0) > 0) $linked[] = $row;
    }
    $owner = $rows[0];
    $ownedAgent = (int)($owner['confirmed_agent_id'] ?? 0) === $agentId
        && (int)($owner['agent_tenant_id'] ?? 0) === $tid;
    if ($linked === [] && $ownedAgent) {
        return ['job_present' => true, 'managed' => false, 'job_id' => $jobId,
                'agent_id' => $agentId, 'job_status' => (string)($rows[0]['job_status'] ?? '')];
    }
    $candidate = $linked[0] ?? $owner;
    $row = $candidate;
    $runId = (int)($row['automation_run_id'] ?? 0);
    $automationId = (int)($row['automation_id'] ?? 0);
    $uniqueRun = count($linked) === 1;
    $runOwnership = $uniqueRun && $runId > 0 && $automationId > 0
        && (int)($row['confirmed_automation_id'] ?? 0) === $automationId
        && (int)($row['run_agent_id'] ?? 0) === $agentId
        && (int)($row['job_agent_id'] ?? 0) === $agentId;
    $hasPolicy = (int)($row['policy_automation_id'] ?? 0) === $automationId && $automationId > 0;
    $hasOutcome = (int)($row['outcome_run_id'] ?? 0) === $runId && $runId > 0;
    $outcomeLineage = $runOwnership && $hasOutcome;

    // A unique, tenant-owned v1 automation run has neither v2 child row. Preserve it exactly like a
    // manual legacy job. One-sided policy/outcome storage is not legacy; it is managed corruption.
    if ($runOwnership && $ownedAgent && !$hasPolicy && !$hasOutcome) {
        return ['job_present' => true, 'managed' => false, 'job_id' => $jobId,
                'agent_id' => $agentId, 'job_status' => (string)($row['job_status'] ?? '')];
    }

    $matchSeverity = (string)($row['match_severity'] ?? '');
    $alertSeverity = (string)($row['alert_severity'] ?? '');
    $alertIdentity = (int)($row['confirmed_alert_id'] ?? 0) === (int)($row['alert_id'] ?? 0)
        && is_string($row['alert_rule_key'] ?? null)
        && is_string($row['alert_metric_key'] ?? null)
        && hash_equals((string)($row['trigger_rule_key'] ?? ''), (string)$row['alert_rule_key'])
        && hash_equals((string)($row['trigger_metric_key'] ?? ''), (string)$row['alert_metric_key'])
        && self_healing_v2_snapshot_instances_match($row['trigger_rule_key'], $row['trigger_metric_key'],
            $row['trigger_instance'], $row['alert_instance']);
    $severityMatches = in_array($matchSeverity, ['any', 'warning', 'critical'], true)
        && in_array($alertSeverity, ['info', 'warning', 'critical'], true)
        && ($matchSeverity === 'any' || hash_equals($matchSeverity, $alertSeverity));
    $scopeValid = self_healing_v2_scope_matches([
        'scope_type' => $row['scope_type'] ?? null,
        'scope_id' => $row['scope_id'] ?? null,
    ], [
        'id' => $row['confirmed_agent_id'] ?? 0,
        'client_id' => $row['agent_client_id'] ?? null,
        'site_id' => $row['agent_site_id'] ?? null,
        'group_id' => $row['agent_group_id'] ?? null,
    ]);
    $currentAgentLineage = (int)($row['confirmed_agent_id'] ?? 0) === $agentId
        && (int)($row['agent_tenant_id'] ?? 0) === $tid;
    // Alert status is deliberately NOT folded into lineage: status is a separate current gate, while
    // a resolved owned alert must still allow atomic terminalization of the dispatched outcome.
    $lineage = $outcomeLineage && $hasPolicy && $currentAgentLineage
        && $alertIdentity && $severityMatches && $scopeValid;
    return [
        'job_present' => true,
        'managed' => true,
        'job_id' => $jobId,
        'agent_id' => $agentId,
        'job_status' => (string)($row['job_status'] ?? ''),
        'automation_run_id' => $runId,
        'automation_id' => $automationId,
        'outcome_state' => (string)($row['outcome_state'] ?? ''),
        'outcome_created_at' => $row['outcome_created_at'] ?? null,
        'outcome_lineage_valid' => $outcomeLineage,
        'lineage_valid' => $lineage,
        'scope_valid' => $scopeValid,
        'automation_enabled' => (int)($row['automation_enabled'] ?? 0) === 1,
        'agent_present' => (int)($row['confirmed_agent_id'] ?? 0) === $agentId,
        'agent_tenant_owned' => (int)($row['agent_tenant_id'] ?? 0) === $tid,
        'agent_archived' => (int)($row['agent_archived'] ?? 1) !== 0,
        'agent_isolated' => (int)($row['agent_isolated'] ?? 1) !== 0,
        'alert_present' => (int)($row['confirmed_alert_id'] ?? 0) > 0,
        'alert_status' => (string)($row['alert_status'] ?? ''),
        // Internal comparison material only. Callers must never log or present the fingerprint.
        'approval_fingerprint' => (string)($row['approval_fingerprint'] ?? ''),
        'trigger_rule_key' => (string)($row['trigger_rule_key'] ?? ''),
        'trigger_metric_key' => (string)($row['trigger_metric_key'] ?? ''),
        'trigger_instance' => self_healing_v2_nullable_instance($row['trigger_instance'], $row['trigger_rule_key'], $row['trigger_metric_key']),
        'verification_timeout_min' => self_healing_v2_positive_int($row['verification_timeout_min'] ?? 0),
    ];
}

/** One validated v2 policy or null when this automation intentionally remains legacy. */
function self_healing_v2_policy_fetch(PDO $pdo, int $automationId, bool $current = false): ?array
{
    if ($automationId <= 0 || !function_exists('tenant_require') || !function_exists('tenant_query')) {
        throw new LogicException('self-healing v2 policy fetch is not tenant-scoped');
    }
    $tid = tenant_require();
    $row = tenant_query(
        $pdo,
        'SELECT p.automation_id, p.match_rule_key, p.match_metric_key, p.match_instance,
                p.verification_timeout_min, p.circuit_failure_limit, p.circuit_window_min,
                p.tenant_hourly_cap, p.eligible_seen_within_min
           FROM automation_v2_policies p
           JOIN automations a ON a.id = p.automation_id
          WHERE p.automation_id = ? AND a.tenant_id = ?' . ($current && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR SHARE' : ''),
        [$automationId, $tid]
    )->fetch();
    if (!$row) return null;
    $valid = self_healing_v2_policy_validate($row, $automationId);
    if (!$valid['ok']) throw new UnexpectedValueException('self-healing v2 policy storage is invalid');
    return $valid['policy'];
}

/** @return array<int,array> validated policies keyed by automation id */
function self_healing_v2_policy_map(PDO $pdo, array $automationIds): array
{
    if (!function_exists('tenant_require') || !function_exists('tenant_query')) {
        throw new LogicException('self-healing v2 policy map is not tenant-scoped');
    }
    $ids = [];
    foreach ($automationIds as $id) { $id = (int)$id; if ($id > 0) $ids[$id] = $id; }
    if ($ids === []) return [];
    $ids = array_values($ids);
    $tid = tenant_require();
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $rows = tenant_query(
        $pdo,
        'SELECT p.automation_id, p.match_rule_key, p.match_metric_key, p.match_instance,
                p.verification_timeout_min, p.circuit_failure_limit, p.circuit_window_min,
                p.tenant_hourly_cap, p.eligible_seen_within_min
           FROM automation_v2_policies p
           JOIN automations a ON a.id = p.automation_id
          WHERE a.tenant_id = ? AND p.automation_id IN (' . $marks . ')',
        array_merge([$tid], $ids)
    )->fetchAll();
    $out = [];
    foreach ($rows as $row) {
        $id = (int)($row['automation_id'] ?? 0);
        $valid = self_healing_v2_policy_validate($row, $id);
        if ($id <= 0 || !$valid['ok']) throw new UnexpectedValueException('self-healing v2 policy storage is invalid');
        $out[$id] = $valid['policy'];
    }
    return $out;
}

/** Stable approval/dispatch seam: always attach v2_policy, null means a real legacy row. */
function self_healing_v2_policy_attach(PDO $pdo, array $automation, bool $current = false): array
{
    $id = (int)($automation['id'] ?? 0);
    if ($id <= 0) throw new InvalidArgumentException('self-healing v2 policy attach needs an automation id');
    $automation[MP_SELF_HEALING_V2_POLICY_KEY] = self_healing_v2_policy_fetch($pdo, $id, $current);
    return $automation;
}

/** @return list<array> */
function self_healing_v2_policy_attach_many(PDO $pdo, array $automations): array
{
    $ids = [];
    foreach ($automations as $row) { if (is_array($row)) $ids[] = (int)($row['id'] ?? 0); }
    $map = self_healing_v2_policy_map($pdo, $ids);
    $out = [];
    foreach ($automations as $row) {
        if (!is_array($row)) continue;
        $row[MP_SELF_HEALING_V2_POLICY_KEY] = $map[(int)($row['id'] ?? 0)] ?? null;
        $out[] = $row;
    }
    return $out;
}

/** The caller owns the transaction. A missing database capability is returned in $storageReason. */
function self_healing_v2_policy_save(PDO $pdo, int $automationId, array $policy, ?string &$storageReason = null): bool
{
    $storageReason = null;
    self_healing_v2_require_transaction($pdo);
    $valid = self_healing_v2_policy_validate($policy, $automationId);
    if ($automationId <= 0 || !$valid['ok']) return false;
    $p = $valid['policy'];
    if ($p['match_instance'] === '' && !self_healing_v2_device_wide_ready($pdo, self_healing_v2_empty_instance_form($p['match_rule_key'], $p['match_metric_key']))) {
        $storageReason = 'device_wide_unavailable';
        return false;
    }
    $tid = tenant_require();
    $owner = tenant_query(
        $pdo,
        'SELECT a.id FROM automations a WHERE a.id = ? AND a.tenant_id = ? FOR UPDATE',
        [$automationId, $tid]
    )->fetchColumn();
    if ((int)$owner !== $automationId) return false;

    $st = tenant_query(
        $pdo,
        'INSERT INTO automation_v2_policies
            (automation_id, match_rule_key, match_metric_key, match_instance,
             verification_timeout_min, circuit_failure_limit, circuit_window_min,
             tenant_hourly_cap, eligible_seen_within_min, created_at, updated_at)
         SELECT a.id, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP()
           FROM automations a
          WHERE a.id = ? AND a.tenant_id = ?
         ON DUPLICATE KEY UPDATE
            match_rule_key = VALUES(match_rule_key), match_metric_key = VALUES(match_metric_key),
            match_instance = VALUES(match_instance), verification_timeout_min = VALUES(verification_timeout_min),
            circuit_failure_limit = VALUES(circuit_failure_limit), circuit_window_min = VALUES(circuit_window_min),
            tenant_hourly_cap = VALUES(tenant_hourly_cap), eligible_seen_within_min = VALUES(eligible_seen_within_min),
            updated_at = UTC_TIMESTAMP()',
        [$p['match_rule_key'], $p['match_metric_key'], $p['match_instance'],
         $p['verification_timeout_min'], $p['circuit_failure_limit'], $p['circuit_window_min'],
         $p['tenant_hourly_cap'], $p['eligible_seen_within_min'], $automationId, $tid]
    );
    return $st instanceof PDOStatement;
}

/**
 * Reserve the v2 outcome beside an already-reserved automation run.  Trigger fields are derived
 * from the alert row and must exactly match the current policy; caller-provided trigger fields, when
 * present, are cross-checks only.  Existing identical rows are an idempotent success, never reset.
 */
function self_healing_v2_outcome_reserve(PDO $pdo, int $automationRunId, array $snapshot): bool
{
    $tid = self_healing_v2_tenant_lock_current($pdo);
    if ($automationRunId <= 0) return false;
    $fingerprint = strtolower(trim((string)($snapshot['approval_fingerprint'] ?? '')));
    if (!preg_match('/^[0-9a-f]{64}$/D', $fingerprint)) return false;
    $row = tenant_query(
        $pdo,
        'SELECT ar.id, ar.automation_id, ar.agent_id, ar.alert_id, ar.job_id,
                a.match_severity, al.rule_key, al.metric_key, al.instance, al.severity,
                p.match_rule_key, p.match_metric_key, p.match_instance,
                p.verification_timeout_min, p.circuit_failure_limit, p.circuit_window_min,
                p.tenant_hourly_cap, p.eligible_seen_within_min,
                o.approval_fingerprint AS existing_fingerprint,
                o.trigger_rule_key AS existing_rule_key,
                o.trigger_metric_key AS existing_metric_key,
                o.trigger_instance AS existing_instance,
                o.verification_timeout_min AS existing_timeout
           FROM automation_runs ar
           JOIN automations a ON a.id = ar.automation_id
           JOIN agents current_ag ON current_ag.id = ar.agent_id
                AND current_ag.tenant_id = a.tenant_id
                AND current_ag.is_archived = 0 AND current_ag.isolated = 0
           JOIN automation_v2_policies p ON p.automation_id = a.id
           JOIN alerts al ON al.id = ar.alert_id AND al.agent_id = ar.agent_id AND al.status = \'open\'
           JOIN jobs j ON j.id = ar.job_id AND j.agent_id = ar.agent_id
      LEFT JOIN automation_run_outcomes o ON o.automation_run_id = ar.id
          WHERE ar.id = ? AND a.tenant_id = ?
          FOR UPDATE',
        [$automationRunId, $tid]
    )->fetch();
    if (!$row) return false;
    $valid = self_healing_v2_policy_validate($row, (int)$row['automation_id']);
    if (!$valid['ok']) return false;
    $p = $valid['policy'];
    $actualInstance = self_healing_v2_nullable_instance($row['instance'], $row['rule_key'], $row['metric_key']);
    $matchSeverity = (string)($row['match_severity'] ?? '');
    $alertSeverity = (string)($row['severity'] ?? '');
    if (!in_array($matchSeverity, ['any', 'warning', 'critical'], true)
        || !in_array($alertSeverity, ['info', 'warning', 'critical'], true)
        || ($matchSeverity !== 'any' && !hash_equals($matchSeverity, $alertSeverity))) return false;
    if (!hash_equals($p['match_rule_key'], (string)$row['rule_key'])
        || !hash_equals($p['match_metric_key'], (string)$row['metric_key'])
        || $p['match_instance'] !== $actualInstance) return false;
    foreach (['trigger_rule_key' => 'rule_key', 'trigger_metric_key' => 'metric_key'] as $provided => $actual) {
        if (array_key_exists($provided, $snapshot) && !hash_equals((string)$snapshot[$provided], (string)$row[$actual])) return false;
    }
    if (array_key_exists('trigger_instance', $snapshot)
        && self_healing_v2_nullable_instance($snapshot['trigger_instance'], $row['rule_key'], $row['metric_key']) !== $actualInstance) return false;
    if (array_key_exists('verification_timeout_min', $snapshot)
        && self_healing_v2_positive_int($snapshot['verification_timeout_min']) !== $p['verification_timeout_min']) return false;

    if ($row['existing_fingerprint'] !== null) {
        return hash_equals((string)$row['existing_fingerprint'], $fingerprint)
            && hash_equals((string)$row['existing_rule_key'], (string)$row['rule_key'])
            && hash_equals((string)$row['existing_metric_key'], (string)$row['metric_key'])
            && self_healing_v2_nullable_instance($row['existing_instance'], $row['existing_rule_key'], $row['existing_metric_key']) === $actualInstance
            && (int)$row['existing_timeout'] === $p['verification_timeout_min'];
    }

    $insert = tenant_query(
        $pdo,
        "INSERT INTO automation_run_outcomes
            (automation_run_id, approval_fingerprint, trigger_rule_key, trigger_metric_key,
             trigger_instance, verification_timeout_min, outcome_state, reason_code,
             job_terminal_at, verification_due_at, evidence_observed_at, terminal_at,
             created_at, updated_at)
         SELECT ar.id, ?, al.rule_key, al.metric_key, COALESCE(al.instance, ''), ?,
                'dispatched', 'none', NULL, NULL, NULL, NULL, UTC_TIMESTAMP(), UTC_TIMESTAMP()
           FROM automation_runs ar
           JOIN automations a ON a.id = ar.automation_id
           JOIN agents current_ag ON current_ag.id = ar.agent_id
                AND current_ag.tenant_id = a.tenant_id
                AND current_ag.is_archived = 0 AND current_ag.isolated = 0
           JOIN alerts al ON al.id = ar.alert_id AND al.agent_id = ar.agent_id AND al.status = 'open'
          WHERE ar.id = ? AND a.tenant_id = ?
            AND (a.match_severity = 'any' OR a.match_severity = al.severity)",
        [$fingerprint, $p['verification_timeout_min'], $automationRunId, $tid]
    );
    return $insert->rowCount() === 1;
}

/** Lock every matching current row before counting it as a tenant dispatch ceiling. */
function self_healing_v2_tenant_hourly_count(PDO $pdo, string $sinceUtc): int
{
    self_healing_v2_require_transaction($pdo);
    if (self_healing_v2_utc_parse($sinceUtc) === null) throw new InvalidArgumentException('invalid hourly cutoff');
    $tid = tenant_require();
    $ids = tenant_query(
        $pdo,
        'SELECT o.automation_run_id
           FROM automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
          WHERE a.tenant_id = ? AND o.created_at >= ?
          FOR UPDATE',
        [$tid, $sinceUtc]
    )->fetchAll(PDO::FETCH_COLUMN);
    return count($ids);
}

/** Recent terminal outcomes for one automation, newest first, bounded to the policy window. */
function self_healing_v2_recent_terminal_outcomes(PDO $pdo, int $automationId, array $policy, int $nowTs): array
{
    self_healing_v2_require_transaction($pdo);
    $valid = self_healing_v2_policy_validate($policy, $automationId);
    if ($automationId <= 0 || !$valid['ok'] || $nowTs <= 0) throw new InvalidArgumentException('invalid circuit query');
    $p = $valid['policy'];
    $tid = tenant_require();
    $cutoff = self_healing_v2_utc($nowTs - $p['circuit_window_min'] * 60);
    $limit = max(1, min(20, $p['circuit_failure_limit']));
    return tenant_query(
        $pdo,
        "SELECT o.automation_run_id, o.outcome_state, o.terminal_at
           FROM automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
          WHERE a.id = ? AND a.tenant_id = ? AND o.terminal_at >= ?
            AND o.outcome_state IN ('healed','not_healed','no_fresh_evidence','failed')
          ORDER BY o.terminal_at DESC, o.automation_run_id DESC
          LIMIT $limit
          FOR UPDATE",
        [$automationId, $tid, $cutoff]
    )->fetchAll();
}

function self_healing_v2_circuit_status(PDO $pdo, int $automationId, array $policy, int $nowTs): array
{
    return self_healing_v2_circuit_decision(
        self_healing_v2_recent_terminal_outcomes($pdo, $automationId, $policy, $nowTs),
        $policy,
        $nowTs
    );
}

/** Validate one matching enabled maintenance-window row, or refuse its corrupt stored shape. */
function self_healing_v2_window_require_valid(array $window): array
{
    $start = self_healing_v2_utc_parse($window['starts_at'] ?? null);
    $end = self_healing_v2_utc_parse($window['ends_at'] ?? null);
    $recurrence = $window['recurrence'] ?? null;
    $purpose = array_key_exists('purpose', $window) ? $window['purpose'] : 'quiet_hours';
    if ($start === null || $end === null || $end <= $start
        || !in_array($purpose, ['quiet_hours', 'restarts_only'], true)
        || !is_string($recurrence) || !in_array($recurrence, ['none', 'daily', 'weekly'], true)) {
        throw new UnexpectedValueException('self-healing maintenance window storage is invalid');
    }
    return ['starts_at' => self_healing_v2_utc($start), 'ends_at' => self_healing_v2_utc($end),
            'recurrence' => $recurrence, 'purpose' => $purpose];
}

/** Pure tolerant evaluator API; malformed rows are inactive, never plausibly active. */
function self_healing_v2_window_active(array $window, int $nowTs): bool
{
    if ($nowTs <= 0 || ($window['purpose'] ?? null) === 'restarts_only') return false;
    // The tolerant repair reader treats an unknown kind as quiet hours. Strict callers validate it first.
    $window['purpose'] = 'quiet_hours';
    try {
        $window = self_healing_v2_window_require_valid($window);
    } catch (UnexpectedValueException $e) {
        return false;
    }
    $start = self_healing_v2_utc_parse($window['starts_at']);
    $end = self_healing_v2_utc_parse($window['ends_at']);
    if ($start === null || $end === null) return false; // unreachable after validation; retain totality.
    $duration = $end - $start;
    $recurrence = $window['recurrence'];
    if ($recurrence === 'none') return $nowTs >= $start && $nowTs <= $end;
    if ($recurrence === 'daily') {
        for ($d = 0; $d <= 1; $d++) {
            $occ = strtotime(gmdate('Y-m-d', $nowTs - $d * 86400) . ' ' . gmdate('H:i:s', $start) . ' UTC');
            if ($occ !== false && $occ >= $start && $nowTs >= $occ && $nowTs <= $occ + $duration) return true;
        }
        return false;
    }
    if ($recurrence === 'weekly') {
        $weekday = (int)gmdate('w', $start);
        for ($d = 0; $d <= 7; $d++) {
            $day = $nowTs - $d * 86400;
            if ((int)gmdate('w', $day) !== $weekday) continue;
            $occ = strtotime(gmdate('Y-m-d', $day) . ' ' . gmdate('H:i:s', $start) . ' UTC');
            if ($occ !== false && $occ >= $start && $nowTs >= $occ && $nowTs <= $occ + $duration) return true;
        }
    }
    return false;
}

/**
 * Strict collection seam used by autonomous dispatch. Validate EVERY relevant blocking row before
 * evaluating any of them, so an active valid row cannot hide a later corrupt row via early return.
 */
function self_healing_v2_matching_windows_active(array $windows, int $nowTs): bool
{
    if ($nowTs <= 0) throw new InvalidArgumentException('invalid maintenance evaluation time');
    $valid = [];
    foreach ($windows as $window) {
        if (!is_array($window)) throw new UnexpectedValueException('self-healing maintenance window storage is invalid');
        if (($window['purpose'] ?? null) === 'restarts_only') continue;
        $valid[] = self_healing_v2_window_require_valid($window);
    }
    foreach ($valid as $window) if (self_healing_v2_window_active($window, $nowTs)) return true;
    return false;
}

/** Strict maintenance lookup: missing/unavailable storage throws, so dispatch fails closed. */
function self_healing_v2_maintenance_active(PDO $pdo, int $automationId, int $agentId, int $nowTs): bool
{
    self_healing_v2_require_transaction($pdo);
    if ($automationId <= 0 || $agentId <= 0 || $nowTs <= 0) throw new InvalidArgumentException('invalid maintenance lookup');
    $tid = tenant_require();
    $agent = tenant_query(
        $pdo,
        'SELECT ag.id, ag.client_id, ag.site_id, ag.group_id
           FROM automations a
           JOIN agents ag ON ag.tenant_id = a.tenant_id
          WHERE a.id = ? AND a.tenant_id = ? AND ag.id = ? AND ag.is_archived = 0
          FOR UPDATE',
        [$automationId, $tid, $agentId]
    )->fetch();
    if (!$agent) throw new UnexpectedValueException('self-healing endpoint lineage is invalid');

    $scopes = [['global', null], ['device', $agentId]];
    foreach (['client' => 'client_id', 'site' => 'site_id', 'group' => 'group_id'] as $type => $field) {
        if (!empty($agent[$field])) $scopes[] = [$type, (int)$agent[$field]];
    }
    $conditions = [];
    $args = [$automationId, $tid];
    foreach ($scopes as [$type, $scopeId]) {
        $conditions[] = '(mw.scope_type = ? AND ' . ($scopeId === null ? 'mw.scope_id IS NULL' : 'mw.scope_id = ?') . ')';
        $args[] = $type;
        if ($scopeId !== null) $args[] = $scopeId;
    }
    $windows = tenant_query(
        $pdo,
        'SELECT mw.*
           FROM automations a
           JOIN maintenance_windows mw ON mw.tenant_id = a.tenant_id
          WHERE a.id = ? AND a.tenant_id = ? AND mw.is_enabled = 1
            AND (' . implode(' OR ', $conditions) . ')
          FOR UPDATE',
        $args
    )->fetchAll();
    return self_healing_v2_matching_windows_active($windows, $nowTs);
}

/** Internal scoped compare-and-set; all text stored is from closed vocabularies above. */
function self_healing_v2_outcome_update(PDO $pdo, int $runId, string $expectedState, array $next): bool
{
    $state = (string)($next['state'] ?? '');
    if (!in_array($expectedState, self_healing_v2_states(), true)
        || !in_array($state, self_healing_v2_states(), true)) return false;
    $reason = self_healing_v2_outcome_reason_code((string)($next['reason_code'] ?? 'internal_error'));
    $tid = tenant_require();
    $st = tenant_query(
        $pdo,
        'UPDATE automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
            SET o.outcome_state = ?, o.reason_code = ?, o.job_terminal_at = ?,
                o.verification_due_at = ?, o.evidence_observed_at = ?, o.terminal_at = ?,
                o.updated_at = UTC_TIMESTAMP()
          WHERE o.automation_run_id = ? AND a.tenant_id = ? AND o.outcome_state = ?',
        [$state, $reason, $next['job_terminal_at'] ?? null, $next['verification_due_at'] ?? null,
         $next['evidence_observed_at'] ?? null, $next['terminal_at'] ?? null,
         $runId, $tid, $expectedState]
    );
    return $st->rowCount() === 1;
}

/**
 * Apply a pure claim refusal inside the caller's existing transaction.  The job compare-and-set and
 * dispatched-outcome terminalization either both succeed or this helper throws so the caller can
 * roll the transaction back.  It never retries and never owns/commits the transaction.
 *
 * @return array{applied:bool,job_expired:bool,outcome_terminalized:bool}
 */
function self_healing_v2_claim_refusal_apply(
    PDO $pdo,
    array $context,
    array $decision,
    ?int $nowTs = null
): array {
    script_runs_assert_legacy_job($pdo, (int)($context['job_id'] ?? 0), (int)($context['agent_id'] ?? 0));
    $tid = self_healing_v2_tenant_lock_current($pdo);
    if (($decision['managed'] ?? null) !== true || ($decision['allow'] ?? null) !== false
        || ($decision['expire_job'] ?? null) !== true
        || !is_string($decision['reason_code'] ?? null)
        || !in_array($decision['reason_code'], self_healing_v2_claim_reason_codes(), true)) {
        throw new InvalidArgumentException('invalid self-healing claim refusal');
    }
    $jobId = (int)($context['job_id'] ?? 0);
    $agentId = (int)($context['agent_id'] ?? 0);
    $runId = (int)($context['automation_run_id'] ?? 0);
    $automationId = (int)($context['automation_id'] ?? 0);
    if ($jobId <= 0 || $agentId <= 0 || ($context['job_status'] ?? null) !== 'queued') {
        throw new InvalidArgumentException('invalid self-healing claim refusal context');
    }
    $effectiveNowTs = $nowTs ?? time();
    if ($effectiveNowTs <= 0) throw new InvalidArgumentException('invalid self-healing claim refusal time');
    $at = self_healing_v2_utc($effectiveNowTs);
    // Jobs inherit live tenant ownership through their agent. This intentionally does not depend on
    // an automation join: malformed/foreign run provenance must still not leave executable work in
    // the authenticated tenant's queue. No payload or output column is selected or returned.
    $job = $pdo->prepare(
        script_runs_legacy_sql($pdo, "UPDATE jobs j
           JOIN agents ag ON ag.id = j.agent_id
            SET j.status = 'expired', j.finished_at = ?
          WHERE j.id = ? AND j.agent_id = ? AND ag.tenant_id = ? AND j.status = 'queued'/*script_run_legacy*/", 'j')
    );
    if (!$job || !$job->execute([$at, $jobId, $agentId, $tid])) {
        throw new RuntimeException('self-healing claim refusal job expiry failed');
    }
    if ($job->rowCount() !== 1) return ['applied' => false, 'job_expired' => false, 'outcome_terminalized' => false];
    require_once __DIR__ . '/repair_execution.php';
    repair_execution_refuse_unsent($pdo, $agentId, $jobId, 'claim_refused');

    $createdAt = self_healing_v2_utc_parse($context['outcome_created_at'] ?? null);
    $terminalize = ($decision['terminalize_outcome'] ?? null) === true
        && ($context['outcome_lineage_valid'] ?? null) === true
        && $runId > 0 && $automationId > 0
        && ($context['outcome_state'] ?? null) === 'dispatched'
        && $createdAt !== null && $createdAt <= $effectiveNowTs;
    if ($terminalize) {
        $transition = $decision['outcome_transition'] ?? null;
        if (!is_array($transition) || ($transition['expected_state'] ?? null) !== 'dispatched'
            || ($transition['state'] ?? null) !== 'failed'
            || ($transition['reason_code'] ?? null) !== 'job_expired') {
            throw new InvalidArgumentException('invalid self-healing outcome refusal transition');
        }
        $updated = self_healing_v2_outcome_update($pdo, $runId, 'dispatched', [
            'state' => 'failed',
            'reason_code' => 'job_expired',
            'job_terminal_at' => $at,
            'verification_due_at' => null,
            'evidence_observed_at' => null,
            'terminal_at' => $at,
        ]);
        if (!$updated) throw new RuntimeException('self-healing claim refusal outcome transition failed');
    }
    return ['applied' => true, 'job_expired' => true, 'outcome_terminalized' => $terminalize];
}

/** Expire one locked abandoned queued/running repair and its dispatched outcome in this transaction. */
function self_healing_v2_apply_abandoned_job_row(PDO $pdo, array $row, int $nowTs): array
{
    if (script_runs_job_is_linked($pdo, (int)($row['confirmed_job_id'] ?? 0))) {
        return ['updated' => false, 'state' => (string)($row['outcome_state'] ?? 'dispatched'), 'reason_code' => 'script_run_linked'];
    }
    self_healing_v2_require_transaction($pdo);
    if (!self_healing_v2_job_abandoned($row, $nowTs)) {
        return ['updated' => false, 'state' => 'dispatched', 'reason_code' => 'waiting_job'];
    }
    $runId = (int)($row['automation_run_id'] ?? 0);
    $jobId = (int)($row['confirmed_job_id'] ?? 0);
    $agentId = (int)($row['agent_id'] ?? 0);
    $status = (string)($row['job_status'] ?? '');
    if ($runId <= 0 || $jobId <= 0 || $agentId <= 0 || !in_array($status, ['queued', 'running'], true)) {
        throw new UnexpectedValueException('invalid abandoned self-healing job lineage');
    }
    $at = self_healing_v2_utc($nowTs);
    $tid = tenant_require();
    $job = tenant_query(
        $pdo,
        script_runs_legacy_sql($pdo, "UPDATE jobs j
           JOIN automation_runs ar ON ar.id = ? AND ar.job_id = j.id AND ar.agent_id = j.agent_id
           JOIN automations a ON a.id = ar.automation_id
            SET j.status = 'expired', j.finished_at = ?
          WHERE j.id = ? AND j.agent_id = ? AND a.tenant_id = ? AND j.status = ?/*script_run_legacy*/", 'j'),
        [$runId, $at, $jobId, $agentId, $tid, $status]
    );
    if ($job->rowCount() !== 1) return ['updated' => false, 'state' => 'dispatched', 'reason_code' => 'waiting_job'];
    if ($status === 'queued') {
        require_once __DIR__ . '/repair_execution.php';
        repair_execution_refuse_unsent($pdo, $agentId, $jobId, 'job_abandoned');
    }
    $updated = self_healing_v2_outcome_update($pdo, $runId, 'dispatched', [
        'state' => 'failed',
        'reason_code' => 'job_expired',
        'job_terminal_at' => $at,
        'verification_due_at' => null,
        'evidence_observed_at' => null,
        'terminal_at' => $at,
    ]);
    if (!$updated) throw new RuntimeException('abandoned self-healing outcome transition failed');
    return ['updated' => true, 'state' => 'failed', 'reason_code' => 'job_expired'];
}

/** Convert a locked dispatched row and its job evidence into one compare-and-set transition. */
function self_healing_v2_apply_job_row(PDO $pdo, array $row, int $nowTs): array
{
    if (script_runs_job_is_linked($pdo, (int)($row['confirmed_job_id'] ?? 0))) {
        return ['updated' => false, 'state' => (string)($row['outcome_state'] ?? 'dispatched'), 'reason_code' => 'script_run_linked'];
    }
    $runId = (int)($row['automation_run_id'] ?? 0);
    $job = !empty($row['confirmed_job_id']) ? [
        'status' => $row['job_status'] ?? null,
        'exit_code' => $row['exit_code'] ?? null,
    ] : null;
    $classification = self_healing_v2_job_completion_classify($job);
    if (!$classification['complete']) return ['updated' => false, 'state' => 'dispatched', 'reason_code' => 'waiting_job'];

    $jobAt = self_healing_v2_utc_parse($row['finished_at'] ?? null);
    $state = (string)$classification['state'];
    $reason = (string)$classification['reason_code'];
    if ($reason === 'job_missing') {
        // There is no job row and therefore no honest job terminal timestamp.
        $jobAt = null;
    } elseif ($jobAt === null || $jobAt > $nowTs) {
        $jobAt = $nowTs;
        $state = 'failed';
        $reason = 'internal_error';
    }
    $timeout = self_healing_v2_positive_int($row['verification_timeout_min'] ?? 0);
    if ($timeout < 1 || $timeout > 1440) {
        $state = 'failed';
        $reason = 'internal_error';
    }
    $next = [
        'state' => $state,
        'reason_code' => $reason,
        'job_terminal_at' => $jobAt === null ? null : self_healing_v2_utc($jobAt),
        // The immutable snapshot drives this later: job_done has no deadline; the explicit
        // job_done -> verification_pending transition computes it from job_terminal_at.
        'verification_due_at' => null,
        'evidence_observed_at' => null,
        'terminal_at' => $state === 'failed' ? self_healing_v2_utc($jobAt ?? $nowTs) : null,
    ];
    $updated = self_healing_v2_outcome_update($pdo, $runId, 'dispatched', $next);
    return ['updated' => $updated, 'state' => $state, 'reason_code' => self_healing_v2_outcome_reason_code($reason)];
}

/** Idempotent result-hook helper.  It owns a transaction only when the caller does not. */
function self_healing_v2_job_completion_update(PDO $pdo, int $jobId, int $agentId, ?int $nowTs = null): array
{
    script_runs_assert_legacy_job($pdo, $jobId, $agentId);
    if ($jobId <= 0 || $agentId <= 0) return ['updated' => false, 'state' => '', 'reason_code' => 'no_outcome'];
    return self_healing_v2_in_transaction($pdo, static function () use ($pdo, $jobId, $agentId, $nowTs): array {
        $tid = self_healing_v2_tenant_lock_current($pdo);
        $row = tenant_query(
            $pdo,
            'SELECT o.automation_run_id, o.outcome_state, o.verification_timeout_min,
                    j.id AS confirmed_job_id, j.status AS job_status, j.exit_code, j.finished_at
               FROM automation_run_outcomes o
               JOIN automation_runs ar ON ar.id = o.automation_run_id
               JOIN automations a ON a.id = ar.automation_id
          LEFT JOIN jobs j ON j.id = ar.job_id AND j.agent_id = ar.agent_id
              WHERE ar.job_id = ? AND ar.agent_id = ? AND a.tenant_id = ?
              FOR UPDATE',
            [$jobId, $agentId, $tid]
        )->fetch();
        if (!$row) return ['updated' => false, 'state' => '', 'reason_code' => 'no_outcome'];
        $effectiveNowTs = $nowTs ?? time();
        $state = (string)$row['outcome_state'];
        if ($state !== 'dispatched') {
            return ['updated' => false, 'state' => $state, 'reason_code' => in_array($state, self_healing_v2_terminal_states(), true) ? 'already_terminal' : 'ok'];
        }
        return self_healing_v2_apply_job_row($pdo, $row, $effectiveNowTs);
    });
}

/** Reconcile one outcome under a row lock; used by the passive tenant sweeper. */
function self_healing_v2_outcome_reconcile_one(PDO $pdo, int $automationRunId, ?int $nowTs = null): array
{
    if ($automationRunId <= 0) return ['updated' => false, 'state' => '', 'reason_code' => 'no_outcome'];
    return self_healing_v2_in_transaction($pdo, static function () use ($pdo, $automationRunId, $nowTs): array {
        $tid = self_healing_v2_tenant_lock_current($pdo);
        $row = tenant_query(
            $pdo,
            'SELECT o.automation_run_id, o.outcome_state, o.reason_code, o.job_terminal_at,
                    o.verification_due_at, o.evidence_observed_at, o.terminal_at,
                    o.created_at AS outcome_created_at,
                    o.trigger_rule_key, o.trigger_metric_key, o.trigger_instance,
                    o.verification_timeout_min, ar.agent_id, ar.alert_id, ar.job_id,
                    current_ag.id AS confirmed_current_agent_id,
                    j.id AS confirmed_job_id, j.status AS job_status, j.job_type,
                    j.picked_at, j.exit_code, j.finished_at,
                    al.id AS confirmed_alert_id, al.rule_key AS alert_rule_key,
                    al.metric_key AS alert_metric_key, al.instance AS alert_instance,
                    al.status AS alert_status, al.resolved_at,
                    ast.breach_level, ast.last_eval_at
               FROM automation_run_outcomes o
               JOIN automation_runs ar ON ar.id = o.automation_run_id
               JOIN automations a ON a.id = ar.automation_id
          LEFT JOIN agents current_ag ON current_ag.id = ar.agent_id
                AND current_ag.tenant_id = a.tenant_id AND current_ag.is_archived = 0
          LEFT JOIN jobs j ON j.id = ar.job_id AND j.agent_id = ar.agent_id
          LEFT JOIN alerts al ON al.id = ar.alert_id AND al.agent_id = ar.agent_id
          LEFT JOIN alert_state ast ON ast.agent_id = ar.agent_id AND ast.rule_key = o.trigger_rule_key
              WHERE o.automation_run_id = ? AND a.tenant_id = ?
              FOR UPDATE',
            [$automationRunId, $tid]
        )->fetch();
        if (!$row) return ['updated' => false, 'state' => '', 'reason_code' => 'no_outcome'];
        if (script_runs_job_is_linked($pdo, (int)($row['job_id'] ?? $row['confirmed_job_id'] ?? 0))) {
            return ['updated' => false, 'state' => (string)$row['outcome_state'], 'reason_code' => 'script_run_linked'];
        }
        // Sample default wall time only after the authoritative job/evidence snapshot is locked. A
        // completion committed at the next second can therefore never appear to be future evidence.
        // The tenant sweep passes NULL through so a long batch also cannot freeze time across rows.
        $effectiveNowTs = $nowTs ?? time();
        $state = (string)$row['outcome_state'];
        if (in_array($state, self_healing_v2_terminal_states(), true)) {
            return ['updated' => false, 'state' => $state, 'reason_code' => 'already_terminal'];
        }
        // Evidence is attributable only while the historical endpoint is still an active member of the
        // automation's tenant. A suspension/reclaim/reassignment must terminally refuse rather than consume
        // another tenant's later job, alert, or alert_state telemetry.
        if (empty($row['confirmed_current_agent_id'])) {
            $next = self_healing_v2_transition($row, true);
            $next['state'] = 'failed';
            $next['reason_code'] = 'internal_error';
            $next['terminal_at'] = self_healing_v2_utc($effectiveNowTs);
            $updated = self_healing_v2_outcome_update($pdo, $automationRunId, $state, $next);
            return ['updated' => $updated, 'state' => 'failed', 'reason_code' => 'internal_error'];
        }
        if ($state === 'dispatched') {
            if (self_healing_v2_job_abandoned($row, $effectiveNowTs)) {
                return self_healing_v2_apply_abandoned_job_row($pdo, $row, $effectiveNowTs);
            }
            return self_healing_v2_apply_job_row($pdo, $row, $effectiveNowTs);
        }

        $active = (int)tenant_query(
            $pdo,
            "SELECT COUNT(*)
               FROM automation_run_outcomes o
               JOIN automation_runs ar ON ar.id = o.automation_run_id
               JOIN automations a ON a.id = ar.automation_id
               JOIN alerts newer ON newer.agent_id = ar.agent_id AND newer.rule_key = o.trigger_rule_key
              WHERE o.automation_run_id = ? AND a.tenant_id = ?
                AND newer.status IN ('open','acked')",
            [$automationRunId, $tid]
        )->fetchColumn();
        $lineage = !empty($row['confirmed_alert_id'])
            && hash_equals((string)$row['trigger_rule_key'], (string)$row['alert_rule_key'])
            && hash_equals((string)$row['trigger_metric_key'], (string)$row['alert_metric_key'])
            && self_healing_v2_snapshot_instances_match($row['trigger_rule_key'], $row['trigger_metric_key'],
                $row['trigger_instance'], $row['alert_instance']);
        require_once __DIR__.'/baseline_alerts.php';
        if ($lineage && mp_baseline_alert_metric($row['trigger_rule_key'])!==null) {
            require_once __DIR__.'/baseline_repair.php';
            $sample = baseline_repair_evidence($pdo,$automationRunId);
            $row['last_eval_at'] = $sample['last_eval_at'] ?? null;
            $row['breach_level'] = $sample['breach_level'] ?? null;
            if ($row['resolved_at'] !== null
                && (baseline_repair_evidence($pdo,$automationRunId,$row['resolved_at'])['breach_level']??null) !== 'none')
                $row['resolved_at'] = null;
        }
        $next = self_healing_v2_outcome_reconcile($row, [
            'lineage_valid' => $lineage,
            'alert_present' => !empty($row['confirmed_alert_id']),
            'alert_status' => $row['alert_status'] ?? null,
            'last_eval_at' => $row['last_eval_at'] ?? null,
            'resolved_at' => $row['resolved_at'] ?? null,
            'breach_level' => $row['breach_level'] ?? null,
            'active_same_rule_count' => $active,
        ], $effectiveNowTs);
        if (!$next['changed']) return ['updated' => false, 'state' => $next['state'], 'reason_code' => $next['reason_code']];
        $updated = self_healing_v2_outcome_update($pdo, $automationRunId, $state, $next);
        return ['updated' => $updated, 'state' => $next['state'], 'reason_code' => $next['reason_code']];
    });
}

/** Bounded passive convergence for the currently-bound tenant. */
function self_healing_v2_outcomes_reconcile_tenant(PDO $pdo, int $limit = 100, ?int $nowTs = null): array
{
    $limit = max(1, min(500, $limit));
    if ($nowTs !== null && $nowTs <= 0) throw new InvalidArgumentException('invalid reconciliation selection time');
    $selectionAt = $nowTs === null ? null : self_healing_v2_utc($nowTs);
    $tid = tenant_require();
    $ids = tenant_query(
        $pdo,
        "SELECT o.automation_run_id
           FROM automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
      LEFT JOIN jobs j ON j.id = ar.job_id AND j.agent_id = ar.agent_id
      LEFT JOIN alerts al ON al.id = ar.alert_id AND al.agent_id = ar.agent_id
      LEFT JOIN alert_state ast ON ast.agent_id = ar.agent_id AND ast.rule_key = o.trigger_rule_key
          WHERE a.tenant_id = ?
            AND (
              (o.outcome_state = 'dispatched'
                AND (j.id IS NULL OR j.status IN ('done','error','expired')
                  OR (j.status = 'queued'
                    AND o.created_at <= DATE_SUB(COALESCE(?, UTC_TIMESTAMP()), INTERVAL 5 MINUTE))
                  OR (j.status = 'running' AND j.job_type IN ('powershell','cmd')
                    AND j.picked_at <= DATE_SUB(COALESCE(?, UTC_TIMESTAMP()), INTERVAL 15 MINUTE))))
              OR o.outcome_state = 'job_done'
              OR (o.outcome_state = 'verification_pending' AND (
                o.verification_due_at <= COALESCE(?, UTC_TIMESTAMP())
                OR (
                  ast.last_eval_at > o.job_terminal_at
                  AND ast.last_eval_at <= o.verification_due_at
                  AND ast.breach_level = 'none'
                  AND al.status = 'resolved'
                  AND al.resolved_at > o.job_terminal_at
                  AND al.resolved_at <= o.verification_due_at
                  AND NOT EXISTS (
                    SELECT 1 FROM alerts newer
                     WHERE newer.agent_id = ar.agent_id
                       AND newer.rule_key = o.trigger_rule_key
                       AND newer.status IN ('open','acked')
                  )
                )
              ))
            )
          ORDER BY CASE o.outcome_state
                     WHEN 'job_done' THEN 0 WHEN 'dispatched' THEN 1 ELSE 2 END,
                   COALESCE(o.verification_due_at, j.finished_at, o.updated_at), o.automation_run_id
          LIMIT $limit",
        [$tid, $selectionAt, $selectionAt, $selectionAt]
    )->fetchAll(PDO::FETCH_COLUMN);
    $counts = ['attempted' => 0, 'updated' => 0, 'unchanged' => 0, 'failed' => 0];
    $linkedLogged = false;
    foreach ($ids as $id) {
        $counts['attempted']++;
        try {
            $result = self_healing_v2_outcome_reconcile_one($pdo, (int)$id, $nowTs);
            if (($result['reason_code'] ?? '') === 'script_run_linked' && !$linkedLogged) {
                error_log('[milepost] Self-healing sweep skipped linked script-run jobs for tenant ' . $tid);
                $linkedLogged = true;
            }
            $counts[!empty($result['updated']) ? 'updated' : 'unchanged']++;
        } catch (Throwable $e) {
            $counts['failed']++;
        }
    }
    return $counts;
}

/** Presentation-safe recent outcomes keyed by automation_run_id; no trigger/fingerprint/payload. */
function self_healing_v2_recent_outcome_map(PDO $pdo, array $automationRunIds): array
{
    $ids = [];
    foreach ($automationRunIds as $id) { $id = (int)$id; if ($id > 0) $ids[$id] = $id; }
    if ($ids === []) return [];
    $ids = array_values($ids);
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $tid = tenant_require();
    $rows = tenant_query(
        $pdo,
        'SELECT o.automation_run_id, o.outcome_state, o.reason_code, o.job_terminal_at,
                o.verification_due_at, o.evidence_observed_at, o.terminal_at, o.updated_at
           FROM automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
          WHERE a.tenant_id = ? AND o.automation_run_id IN (' . $marks . ')',
        array_merge([$tid], $ids)
    )->fetchAll();
    $out = [];
    foreach ($rows as $row) {
        $id = (int)($row['automation_run_id'] ?? 0);
        $state = (string)($row['outcome_state'] ?? '');
        $reason = (string)($row['reason_code'] ?? '');
        if (!in_array($state, self_healing_v2_states(), true) || !in_array($reason, self_healing_v2_outcome_reason_codes(), true)) {
            $state = 'failed'; $reason = 'internal_error';
        }
        $out[$id] = [
            'outcome_state' => $state,
            'reason_code' => $reason,
            'job_terminal_at' => $row['job_terminal_at'] ?? null,
            'verification_due_at' => $row['verification_due_at'] ?? null,
            'evidence_observed_at' => $row['evidence_observed_at'] ?? null,
            'terminal_at' => $row['terminal_at'] ?? null,
            'updated_at' => $row['updated_at'] ?? null,
        ];
    }
    return $out;
}

/** Presentation-safe recent outcomes keyed by the already-visible jobs.id used by the legacy activity list. */
function self_healing_v2_recent_outcome_map_by_job(PDO $pdo, array $jobIds): array
{
    $ids = [];
    foreach ($jobIds as $id) { $id = (int)$id; if ($id > 0) $ids[$id] = $id; }
    if ($ids === []) return [];
    $ids = array_values($ids);
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $tid = tenant_require();
    $rows = tenant_query(
        $pdo,
        'SELECT ar.job_id, o.outcome_state, o.reason_code, o.job_terminal_at,
                o.verification_due_at, o.evidence_observed_at, o.terminal_at, o.updated_at
           FROM automation_run_outcomes o
           JOIN automation_runs ar ON ar.id = o.automation_run_id
           JOIN automations a ON a.id = ar.automation_id
          WHERE a.tenant_id = ? AND ar.job_id IN (' . $marks . ')',
        array_merge([$tid], $ids)
    )->fetchAll();
    $out = [];
    foreach ($rows as $row) {
        $jobId = (int)($row['job_id'] ?? 0);
        $state = (string)($row['outcome_state'] ?? '');
        $reason = (string)($row['reason_code'] ?? '');
        if ($jobId <= 0) continue;
        if (!in_array($state, self_healing_v2_states(), true)
            || !in_array($reason, self_healing_v2_outcome_reason_codes(), true)) {
            $state = 'failed';
            $reason = 'internal_error';
        }
        $out[$jobId] = [
            'outcome_state' => $state,
            'reason_code' => $reason,
            'job_terminal_at' => $row['job_terminal_at'] ?? null,
            'verification_due_at' => $row['verification_due_at'] ?? null,
            'evidence_observed_at' => $row['evidence_observed_at'] ?? null,
            'terminal_at' => $row['terminal_at'] ?? null,
            'updated_at' => $row['updated_at'] ?? null,
        ];
    }
    return $out;
}
