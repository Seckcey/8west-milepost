<?php
/** Self-Healing v2 pure runtime tests — CLI, DB-free, isolated from portal config. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false) { fwrite(STDERR, "no temp dir\n"); exit(2); }
$prefix = 'mp-self-heal-v2-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $prefix . bin2hex(random_bytes(8));
$cleanup = static function () use (&$root, $tmpParent, $prefix): void {
    $real = is_dir($root) ? realpath($root) : false;
    if ($real === false || is_link($root)) return;
    $realN = str_replace('\\', '/', $real); $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0 || strncmp(basename($realN), $prefix, strlen($prefix)) !== 0) return;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $p) { if ($p->isFile() || is_link($p->getPathname())) @unlink($p->getPathname()); else @rmdir($p->getPathname()); }
    @rmdir($real);
};
register_shutdown_function($cleanup);
if (!@mkdir($root . '/portal/lib', 0700, true)) {
    fwrite(STDERR, "fixture setup failed\n"); exit(2);
}
foreach (['script_runs.php','script_catalog.php','self_healing.php','script_catalog_pins.php',
    'baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','repair_observation.php','repair_execution.php',
    'repair_recipes.php','westy_case_check_parser.php','westy_alert_queue.php','westy_queue_policy.php'] as $file) {
    if (!copy(dirname(__DIR__) . '/lib/' . $file, $root . '/portal/lib/' . $file)) {
        fwrite(STDERR, "fixture copy failed: $file\n"); exit(2);
    }
}
echo "MP_TEMP_ROOT=$root\n";
require_once $root . '/portal/lib/self_healing.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $ok): void
{
    global $PASS, $FAIL;
    if ($ok) { $PASS++; echo "  ok  $name\n"; } else { $FAIL++; echo "FAIL  $name\n"; }
}
function mut(array $base, array $over): array { return array_merge($base, $over); }

/* Minimal tenancy/PDO doubles for locked-query contract tests; no driver or database is used. */
$SELF_HEALING_V2_TEST_TENANT = 71;
function tenant_require(): int
{
    global $SELF_HEALING_V2_TEST_TENANT;
    return $SELF_HEALING_V2_TEST_TENANT;
}
function tenant_query(PDO $pdo, string $sql, array $params = [], ?int $tenantId = null): PDOStatement
{
    if (!$pdo instanceof SelfHealingV2FakePdo) throw new RuntimeException('unexpected PDO in hermetic test');
    return $pdo->selfHealingQuery($sql, $params);
}

final class SelfHealingV2FakeStmt extends PDOStatement
{
    /** @var list<mixed> */
    private array $rows;
    private int $affected;
    /** @param list<mixed> $rows */
    public function __construct(array $rows = [], int $affected = 0)
    {
        $this->rows = $rows;
        $this->affected = $affected;
    }
    public function execute(?array $params = null): bool { return true; }
    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        return array_shift($this->rows) ?? false;
    }
    public function fetchAll(int $mode = PDO::FETCH_DEFAULT, mixed ...$args): array
    {
        if ($mode === PDO::FETCH_COLUMN) {
            return array_map(static function ($row) {
                if (!is_array($row)) return $row;
                $values = array_values($row);
                return $values[0] ?? false;
            }, $this->rows);
        }
        return $this->rows;
    }
    public function fetchColumn(int $column = 0): mixed
    {
        $row = $this->rows[0] ?? false;
        if (!is_array($row)) return $row;
        $values = array_values($row);
        return $values[$column] ?? false;
    }
    public function rowCount(): int { return $this->affected; }
}

final class SelfHealingV2FakePdo extends PDO
{
    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        if ($query !== 'SELECT script_run_id FROM jobs LIMIT 0') throw new LogicException('Unexpected probe');
        $e = new PDOException('Legacy fixture has no script-run column');
        $e->errorInfo = ['42S22', 1054, 'column absent']; throw $e;
    }
    /** @var list<array{rows?:list<mixed>,row_count?:int}> */
    private array $responses;
    /** @var list<array{sql:string,params:array}> */
    public array $queries = [];
    /** @var list<string> */
    public array $rawQueries = [];
    /** @var list<string> */
    public array $events = [];
    /** @var list<int> */
    public array $rawUpdateCounts = [];
    private bool $transaction;
    /** @param list<array{rows?:list<mixed>,row_count?:int}> $responses */
    public function __construct(array $responses = [], bool $transaction = true)
    {
        $this->responses = $responses;
        $this->transaction = $transaction;
    }
    public function inTransaction(): bool { return $this->transaction; }
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        $this->rawQueries[] = $query;
        if (stripos($query, 'UPDATE jobs') !== false) {
            $this->events[] = 'raw_job_update';
            return new SelfHealingV2FakeStmt([], array_shift($this->rawUpdateCounts) ?? 0);
        }
        $this->events[] = 'tenant_lock';
        return new SelfHealingV2FakeStmt([['status' => 'active']]);
    }
    public function selfHealingQuery(string $sql, array $params): PDOStatement
    {
        if ($sql === 'SELECT generation FROM repair_executions WHERE tenant_id=? LIMIT 0' && $params === [tenant_require()]) {
            $e = new PDOException('Legacy fixture has no execution receipts');
            $e->errorInfo = ['42S02', 1146, 'table absent'];
            throw $e;
        }
        $this->queries[] = ['sql' => $sql, 'params' => $params];
        $this->events[] = 'tenant_query';
        $response = array_shift($this->responses) ?? [];
        return new SelfHealingV2FakeStmt($response['rows'] ?? [], $response['row_count'] ?? 0);
    }
}

function self_healing_v2_test_throws(callable $call, string $class): bool
{
    try { $call(); return false; }
    catch (Throwable $e) { return $e instanceof $class; }
}

function self_healing_v2_test_source_function(string $source, string $name, ?string $next = null): string
{
    $start = strpos($source, 'function ' . $name);
    if ($start === false) return '';
    $end = $next === null ? strlen($source) : strpos($source, 'function ' . $next, $start + 1);
    if ($end === false) $end = strlen($source);
    return substr($source, $start, $end - $start);
}

$policy = [
    'automation_id' => 7,
    'match_rule_key' => 'disk_pct:C:',
    'match_metric_key' => 'disk_pct',
    'match_instance' => 'C:',
    'verification_timeout_min' => 15,
    'circuit_failure_limit' => 2,
    'circuit_window_min' => 1440,
    'tenant_hourly_cap' => 10,
    'eligible_seen_within_min' => 5,
];
$v = self_healing_v2_policy_validate($policy);
t('policy: canonical exact policy accepted', $v['ok'] && $v['policy'] === $policy);
t('policy: owning automation id is mandatory', !self_healing_v2_policy_validate(mut($policy, ['automation_id' => 0]))['ok']);
t('policy: NULL instance rejected (never wildcard)', !self_healing_v2_policy_validate(mut($policy, ['match_instance' => null, 'match_rule_key' => 'disk_pct']))['ok']);
t('policy: blank instance rejected', !self_healing_v2_policy_validate(mut($policy, ['match_instance' => '', 'match_rule_key' => 'disk_pct']))['ok']);
t('policy: rule must equal metric:instance byte-for-byte', !self_healing_v2_policy_validate(mut($policy, ['match_rule_key' => 'disk_pct:c:']))['ok']);
t('policy: circuit window migration maximum accepted', self_healing_v2_policy_validate(mut($policy, ['circuit_window_min' => 1440]))['ok']);
t('policy: circuit window over migration maximum refused', !self_healing_v2_policy_validate(mut($policy, ['circuit_window_min' => 1441]))['ok']);
t('policy: seen window migration maximum accepted', self_healing_v2_policy_validate(mut($policy, ['eligible_seen_within_min' => 1440]))['ok']);
t('policy: seen window over migration maximum refused', !self_healing_v2_policy_validate(mut($policy, ['eligible_seen_within_min' => 1441]))['ok']);

$profile = ['self_heal' => [
    'triggers' => [
        ['rule_key' => 'disk_pct:C:', 'metric_key' => 'disk_pct', 'instance' => 'C:'],
        ['rule_key' => 'disk_free_gb:C:', 'metric_key' => 'disk_free_gb', 'instance' => 'C:'],
    ],
    'verification_timeout_min' => 15, 'circuit_failure_limit' => 2,
    'circuit_window_min' => 1440, 'tenant_hourly_cap' => 10, 'eligible_seen_within_min' => 5,
]];
$bound = self_healing_v2_profile_bind(7, $profile, 'disk_pct:C:');
t('profile: binds only a listed exact trigger', $bound['ok'] && $bound['policy'] === $policy);
t('profile: unlisted trigger refused', !self_healing_v2_profile_bind(7, $profile, 'disk_pct:D:')['ok']);
$dupe = $profile; $dupe['self_heal']['triggers'][] = $dupe['self_heal']['triggers'][0];
t('profile: ambiguous duplicate trigger refused', !self_healing_v2_profile_bind(7, $dupe, 'disk_pct:C:')['ok']);

$automation = ['id' => 7, MP_SELF_HEALING_V2_POLICY_KEY => $policy];
$alert = ['rule_key' => 'disk_pct:C:', 'metric_key' => 'disk_pct', 'instance' => 'C:', 'severity' => 'critical'];
$calls = 0;
$allow = static function () use (&$calls): bool { $calls++; return true; };
t('trigger: exact identity + legacy scope/severity callback matches', self_healing_v2_trigger_matches($automation, $alert, $allow));
t('trigger: callback invoked after identity proof', $calls === 1);
$calls = 0;
t('trigger: case difference fails exact match', !self_healing_v2_trigger_matches($automation, mut($alert, ['instance' => 'c:']), $allow) && $calls === 0);
t('trigger: metric mismatch fails before callback', !self_healing_v2_trigger_matches($automation, mut($alert, ['metric_key' => 'disk_free_gb']), $allow) && $calls === 0);
t('trigger: legacy scope/severity refusal is retained', !self_healing_v2_trigger_matches($automation, $alert, static fn(): bool => false));
t('trigger: callback exception fails closed', !self_healing_v2_trigger_matches($automation, $alert, static function (): bool { throw new RuntimeException('x'); }));

$now = strtotime('2026-08-21 12:00:00 UTC');
$agent = ['id' => 9, 'is_archived' => 0, 'isolated' => 0, 'presence' => 'online', 'last_seen_at' => '2026-08-21 11:56:00'];
$jobOk = ['ok' => true, 'reason' => 'ok', 'platform' => 'windows', 'capability' => 'powershell_jobs'];
t('endpoint: current Windows capability snapshot eligible', self_healing_v2_endpoint_eligibility($agent, $policy, $jobOk, false, $now)['ok']);
t('endpoint: archived refused', self_healing_v2_endpoint_eligibility(mut($agent, ['is_archived' => 1]), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_archived');
t('endpoint: maintenance refused', self_healing_v2_endpoint_eligibility($agent, $policy, $jobOk, true, $now)['reason_code'] === 'endpoint_maintenance');
t('endpoint: isolation refused', self_healing_v2_endpoint_eligibility(mut($agent, ['isolated' => 1]), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_isolated');
t('endpoint: explicit offline presence refused', self_healing_v2_endpoint_eligibility(mut($agent, ['presence' => 'offline']), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_offline');
t('endpoint: missing/unknown presence is not affirmative online evidence', self_healing_v2_endpoint_eligibility(mut($agent, ['presence' => 'unknown']), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_offline');
t('endpoint: stale refused', self_healing_v2_endpoint_eligibility(mut($agent, ['last_seen_at' => '2026-08-21 11:54:59']), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_stale');
t('endpoint: future timestamp refused', self_healing_v2_endpoint_eligibility(mut($agent, ['last_seen_at' => '2026-08-21 12:00:01']), $policy, $jobOk, false, $now)['reason_code'] === 'endpoint_stale');
t('endpoint: Mac decision refused', self_healing_v2_endpoint_eligibility($agent, $policy, mut($jobOk, ['platform' => 'macos']), false, $now)['reason_code'] === 'platform_not_allowed');
t('endpoint: missing capability refused', self_healing_v2_endpoint_eligibility($agent, $policy, ['ok' => false, 'reason' => 'capability_missing'], false, $now)['reason_code'] === 'capability_missing');

$claim = [
    'job_present' => true, 'managed' => true, 'job_id' => 91, 'agent_id' => 9,
    'job_status' => 'queued', 'automation_run_id' => 81, 'automation_id' => 7,
    'outcome_state' => 'dispatched', 'outcome_created_at' => '2026-08-21 11:56:00',
    'outcome_lineage_valid' => true, 'lineage_valid' => true, 'scope_valid' => true,
    'automation_enabled' => true, 'agent_present' => true,
    'agent_tenant_owned' => true, 'agent_archived' => false, 'agent_isolated' => false,
    'alert_present' => true, 'alert_status' => 'open',
];
$claimGates = ['master_enabled' => true, 'contract_current' => true,
               'approval_current' => true, 'maintenance_active' => false];
require_once $root . '/portal/lib/script_catalog.php';
$catalogBodies = array_column(mp_builtin_script_catalog(), 'body', 'key');
$restartRule = 'custom_restart_overdue_days:Windows';
foreach ([[$restartRule,'fix_restart_overdue',true], ['custom_component_cleanup_due:C:','fix_component_cleanup_low_disk',false],
    [$restartRule,'fix_component_cleanup_low_disk',false], ['custom_component_cleanup_due:C:','fix_restart_overdue',false], ['custom_print_jobs_stuck:Spooler','maint_clear_print_queue',false],
    ['svc_running:Spooler','fix_restart_spooler',false], [$restartRule,'maint_clear_print_queue',false],
    ['svc_running:Spooler','fix_restart_overdue',false], ['custom_restart_overdue_days:windows','fix_restart_overdue',false]] as [$rule,$key,$inside]) {
    foreach ([false,true] as $maintenance) {
        $d=self_healing_v2_claim_decision($claim+['trigger_rule_key'=>$rule],mut($claimGates,['maintenance_active'=>$maintenance]),$now,$catalogBodies[$key]);
        t('claim window and exact job '.$rule.' '.$key.' '.(int)$maintenance,$d['allow']===(!$maintenance || $inside));
    }
}
$d = self_healing_v2_claim_decision($claim+['trigger_rule_key'=>$restartRule],mut($claimGates,['maintenance_active'=>true]),$now,$catalogBodies['fix_restart_overdue'].' ');
t('one byte of drift loses the restart window exception',!$d['allow'] && $d['reason_code']==='claim_maintenance');
$d = self_healing_v2_claim_decision($claim, $claimGates, $now);
t('claim: current managed dispatched job is allowed', $d['allow'] && $d['managed'] && $d['reason_code'] === 'ok');
t('claim: allowed job carries no refusal mutation', !$d['expire_job'] && !$d['terminalize_outcome'] && $d['outcome_transition'] === null);
$d = self_healing_v2_claim_decision(mut($claim, ['outcome_created_at' => '2026-08-21 11:55:01']), $claimGates, $now);
t('claim: queued lease remains valid at age 299 seconds', $d['allow']);
$d = self_healing_v2_claim_decision(mut($claim, ['outcome_created_at' => '2026-08-21 11:55:00']), $claimGates, $now);
t('claim: queued lease expires exactly at fixed five-minute TTL', !$d['allow'] && $d['reason_code'] === 'claim_ttl_expired');
t('claim: TTL refusal prescribes atomic job/outcome expiry', $d['expire_job'] && $d['terminalize_outcome']
    && $d['outcome_transition'] === ['expected_state' => 'dispatched', 'state' => 'failed', 'reason_code' => 'job_expired']);
$d = self_healing_v2_claim_decision(mut($claim, ['outcome_created_at' => '2026-08-21 12:00:01']), $claimGates, $now);
t('claim: future immutable creation time fails closed', !$d['allow'] && $d['reason_code'] === 'claim_input_invalid');
$d = self_healing_v2_claim_decision(mut($claim, ['automation_enabled' => false]), $claimGates, $now);
t('claim: current automation row off refuses', !$d['allow'] && $d['reason_code'] === 'claim_automation_off');
$d = self_healing_v2_claim_decision($claim, mut($claimGates, ['master_enabled' => false]), $now);
t('claim: current master gate off refuses', !$d['allow'] && $d['reason_code'] === 'claim_master_off');
$d = self_healing_v2_claim_decision($claim, mut($claimGates, ['contract_current' => false]), $now);
t('claim: exact contract or fingerprint drift refuses', !$d['allow'] && $d['reason_code'] === 'claim_contract_stale');
$d = self_healing_v2_claim_decision($claim, mut($claimGates, ['approval_current' => false]), $now);
t('claim: current approval drift refuses', !$d['allow'] && $d['reason_code'] === 'claim_approval_stale');
$d = self_healing_v2_claim_decision(mut($claim, ['agent_present' => false]), $claimGates, $now);
t('claim: missing current agent refuses', !$d['allow'] && $d['reason_code'] === 'claim_agent_missing');
$d = self_healing_v2_claim_decision(mut($claim, ['agent_archived' => true]), $claimGates, $now);
t('claim: archived current agent refuses', !$d['allow'] && $d['reason_code'] === 'claim_agent_archived');
$d = self_healing_v2_claim_decision(mut($claim, ['agent_isolated' => true]), $claimGates, $now);
t('claim: isolated current agent refuses', !$d['allow'] && $d['reason_code'] === 'claim_agent_isolated');
$d = self_healing_v2_claim_decision(mut($claim, ['agent_tenant_owned' => false]), $claimGates, $now);
t('claim: wrong agent tenant lineage refuses', !$d['allow'] && $d['reason_code'] === 'claim_tenant_mismatch');
$d = self_healing_v2_claim_decision(mut($claim, ['lineage_valid' => false]), $claimGates, $now);
t('claim: broken run/automation lineage refuses', !$d['allow'] && $d['reason_code'] === 'claim_tenant_mismatch');
$d = self_healing_v2_claim_decision(mut($claim, ['alert_status' => 'resolved']), $claimGates, $now);
t('claim: natural recovery before polling suppresses repair', !$d['allow'] && $d['reason_code'] === 'claim_alert_not_open');
$d = self_healing_v2_claim_decision(mut($claim, ['alert_status' => 'acked']), $claimGates, $now);
t('claim: acknowledged original alert is not currently open', !$d['allow'] && $d['reason_code'] === 'claim_alert_not_open');
$missingClaimAlert = $claim; unset($missingClaimAlert['alert_status']);
$d = self_healing_v2_claim_decision($missingClaimAlert, $claimGates, $now);
t('claim: omitted current alert status fails closed', !$d['allow'] && $d['reason_code'] === 'claim_input_invalid');
$d = self_healing_v2_claim_decision($claim, mut($claimGates, ['maintenance_active' => true]), $now);
t('claim: current matching maintenance refuses', !$d['allow'] && $d['reason_code'] === 'claim_maintenance');
$d = self_healing_v2_claim_decision($claim, ['master_enabled' => true], $now);
t('claim: omitted caller gates cannot authorize execution', !$d['allow'] && $d['reason_code'] === 'claim_input_invalid');
$missingOutcomeLineage = $claim; unset($missingOutcomeLineage['outcome_lineage_valid']);
$d = self_healing_v2_claim_decision($missingOutcomeLineage, $claimGates, $now);
t('claim: omitted outcome ownership proof fails closed without terminalization', !$d['allow']
    && $d['reason_code'] === 'claim_input_invalid' && !$d['terminalize_outcome']);
$d = self_healing_v2_claim_decision(mut($claim, ['outcome_lineage_valid' => false]), $claimGates, $now);
t('claim: unproven outcome ownership refuses and cannot prescribe terminalization', !$d['allow']
    && $d['reason_code'] === 'claim_tenant_mismatch' && !$d['terminalize_outcome']);
$d = self_healing_v2_claim_decision(mut($claim, ['scope_valid' => false, 'lineage_valid' => false]), $claimGates, $now);
t('claim: current scope drift refuses but safely owned outcome may terminalize', !$d['allow']
    && $d['reason_code'] === 'claim_scope_mismatch' && $d['terminalize_outcome']);
$d = self_healing_v2_claim_decision($claim, mut($claimGates, ['approval_current' => 1]), $now);
t('claim: loosely truthy approval cannot authorize execution', !$d['allow'] && $d['reason_code'] === 'claim_input_invalid');
$d = self_healing_v2_claim_decision(mut($claim, ['outcome_state' => 'job_done']), $claimGates, $now);
t('claim: managed outcome must still be dispatched', !$d['allow'] && $d['reason_code'] === 'claim_outcome_state'
    && $d['expire_job'] && !$d['terminalize_outcome']);
$legacy = ['job_present' => true, 'managed' => false, 'job_status' => 'queued'];
$d = self_healing_v2_claim_decision($legacy, [], $now);
t('claim: no v2 provenance is explicitly legacy and unaffected', $d['allow'] && !$d['managed']
    && $d['reason_code'] === 'legacy_unmanaged' && !$d['expire_job'] && !$d['terminalize_outcome']);
t('claim: refusal vocabulary is closed and bounded', count(array_unique(self_healing_v2_claim_reason_codes())) === count(self_healing_v2_claim_reason_codes())
    && max(array_map('strlen', self_healing_v2_claim_reason_codes())) <= 32
    && in_array($d['reason_code'], self_healing_v2_claim_reason_codes(), true));

$term = static fn(string $state, string $at, int $id): array => ['outcome_state' => $state, 'terminal_at' => $at, 'automation_run_id' => $id];
$c = self_healing_v2_circuit_decision([
    $term('not_healed', '2026-08-21 11:59:00', 3), $term('failed', '2026-08-21 11:58:00', 2),
], $policy, $now);
t('circuit: configured consecutive failure limit opens', $c['open'] && $c['consecutive_failures'] === 2);
$c = self_healing_v2_circuit_decision([
    $term('failed', '2026-08-21 11:59:00', 4), $term('healed', '2026-08-21 11:58:00', 3),
    $term('failed', '2026-08-21 11:57:00', 2),
], $policy, $now);
t('circuit: healed resets older failures', !$c['open'] && $c['consecutive_failures'] === 1);
$c = self_healing_v2_circuit_decision([$term('failed', '2026-08-22 00:00:00', 1)], $policy, $now);
t('circuit: future/corrupt evidence fails closed', $c['open'] && $c['reason_code'] === 'storage_invalid');

t('job: queued is not complete', !self_healing_v2_job_completion_classify(['status' => 'queued'])['complete']);
t('job: done + zero becomes job_done/none', self_healing_v2_job_completion_classify(['status' => 'done', 'exit_code' => 0]) === ['complete' => true, 'state' => 'job_done', 'reason_code' => 'none']);
t('job: done + nonzero maps to failed/job_error', self_healing_v2_job_completion_classify(['status' => 'done', 'exit_code' => 1])['reason_code'] === 'job_error');
t('job: done + missing exit maps to failed/job_error', self_healing_v2_job_completion_classify(['status' => 'done'])['reason_code'] === 'job_error');
t('job: error maps to job_error', self_healing_v2_job_completion_classify(['status' => 'error', 'exit_code' => 1])['reason_code'] === 'job_error');
t('job: expired maps to job_expired', self_healing_v2_job_completion_classify(['status' => 'expired'])['reason_code'] === 'job_expired');
t('job: missing row maps to job_missing', self_healing_v2_job_completion_classify(null)['reason_code'] === 'job_missing');

$jobAt = '2026-08-21 12:00:00'; $due = '2026-08-21 12:15:00';
$jobDone = ['outcome_state' => 'job_done', 'reason_code' => 'none', 'job_terminal_at' => $jobAt,
            'verification_due_at' => null, 'verification_timeout_min' => 15];
$r = self_healing_v2_outcome_reconcile($jobDone, [], strtotime('2026-08-21 12:10:00 UTC'));
t('outcome: job_done advances to pending', $r['changed'] && $r['state'] === 'verification_pending' && $r['reason_code'] === 'none');
t('outcome: deadline derives from immutable job time + snapshot', $r['verification_due_at'] === $due);
$pending = ['outcome_state' => 'verification_pending', 'reason_code' => 'none', 'job_terminal_at' => $jobAt,
            'verification_due_at' => $due, 'verification_timeout_min' => 15];
$freshHealed = ['lineage_valid' => true, 'alert_present' => true, 'alert_status' => 'resolved',
                'last_eval_at' => '2026-08-21 12:01:00', 'resolved_at' => '2026-08-21 12:02:00',
                'breach_level' => 'none', 'active_same_rule_count' => 0];
$r = self_healing_v2_outcome_reconcile($pending, $freshHealed, strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: fresh resolved clean evidence heals', $r['state'] === 'healed' && $r['reason_code'] === 'alert_resolved');
t('outcome: healed records the evaluation timestamp', $r['evidence_observed_at'] === '2026-08-21 12:01:00');
foreach (['baseline:mem'=>'mem','baseline:cpu'=>'cpu'] as $rule=>$metric) {
    $snapshot=$pending+['trigger_rule_key'=>$rule,'trigger_metric_key'=>$metric,'trigger_instance'=>''];
    $deadline=strtotime($due.' UTC');
    t('baseline clean sweep in the window heals '.$rule,self_healing_v2_outcome_reconcile($snapshot,$freshHealed,$deadline)['state']==='healed');
    foreach ([null,$jobAt,'2026-08-21 12:15:01'] as $invalidAt) {
        $evidence=mut($freshHealed,['last_eval_at'=>$invalidAt,'resolved_at'=>null]);
        t('baseline requires a fresh in-window sweep '.$rule.' '.($invalidAt??'missing'),
            self_healing_v2_outcome_reconcile($snapshot,$evidence,$deadline+1)['state']!=='healed');
    }
}
$sameSecond = mut($freshHealed, ['last_eval_at' => $jobAt]);
$r = self_healing_v2_outcome_reconcile($pending, $sameSecond, strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: evidence equal to terminal time is not fresh', $r['state'] === 'no_fresh_evidence' && $r['reason_code'] === 'no_fresh_evidence');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['breach_level' => 'critical', 'resolved_at' => null]), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: fresh continuing breach is not healed', $r['state'] === 'not_healed' && $r['reason_code'] === 'alert_still_open');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['active_same_rule_count' => 1]), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: newer active same-rule alert blocks healing', $r['state'] === 'not_healed' && $r['reason_code'] === 'alert_still_open');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['active_same_rule_count' => -1]), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: malformed active-alert evidence fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['active_same_rule_count' => '0']), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: numeric-string active-alert evidence is not a strict int', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['last_eval_at' => '2026-08-21 12:16:00']), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: future evaluation evidence fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['alert_status' => 'open', 'resolved_at' => null]), strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: fresh clean but explicitly open alert is not healed', $r['state'] === 'not_healed' && $r['reason_code'] === 'alert_still_open');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['last_eval_at' => null, 'resolved_at' => null,
    'alert_status' => 'open']), strtotime('2026-08-21 12:14:59 UTC'));
t('outcome: before deadline stays pending', !$r['changed'] && $r['state'] === 'verification_pending');
$r = self_healing_v2_outcome_reconcile($pending, [
    'lineage_valid' => true, 'alert_present' => true, 'alert_status' => 'resolved',
    'last_eval_at' => null, 'resolved_at' => '2026-08-21 12:05:00',
    'breach_level' => 'none', 'active_same_rule_count' => 0,
], strtotime('2026-08-21 12:06:00 UTC'));
t('outcome: a manual resolve reset has no telemetry timestamp and cannot be credited as healed',
    !$r['changed'] && $r['state'] === 'verification_pending');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['lineage_valid' => false]), strtotime('2026-08-21 12:01:00 UTC'));
t('outcome: broken lineage fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$missing = $freshHealed; unset($missing['lineage_valid']);
$r = self_healing_v2_outcome_reconcile($pending, $missing, strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: omitted lineage proof fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$missing = $freshHealed; unset($missing['alert_present']);
$r = self_healing_v2_outcome_reconcile($pending, $missing, strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: omitted alert-presence proof fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$missing = $freshHealed; unset($missing['active_same_rule_count']);
$r = self_healing_v2_outcome_reconcile($pending, $missing, strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: omitted active-alert count fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$missing = $freshHealed; unset($missing['alert_status']);
$r = self_healing_v2_outcome_reconcile($pending, $missing, strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: omitted alert status fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['alert_status' => 'open']), strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: open status blocks healing even with populated resolved_at', !$r['changed'] && $r['state'] === 'verification_pending');
$r = self_healing_v2_outcome_reconcile($pending, mut($freshHealed, ['alert_status' => 'bogus']), strtotime('2026-08-21 12:03:00 UTC'));
t('outcome: corrupt alert status fails closed', $r['state'] === 'failed' && $r['reason_code'] === 'internal_error');

$atDue = mut($freshHealed, ['last_eval_at' => $due, 'resolved_at' => $due]);
$r = self_healing_v2_outcome_reconcile($pending, $atDue, strtotime('2026-08-21 12:15:00 UTC'));
t('outcome: evidence exactly at due is inclusively healable', $r['state'] === 'healed');
$late = mut($freshHealed, ['last_eval_at' => '2026-08-21 12:15:01', 'resolved_at' => '2026-08-21 12:15:01']);
$r = self_healing_v2_outcome_reconcile($pending, $late, strtotime('2026-08-21 12:15:01 UTC'));
t('outcome: evidence at due plus one second terminally times out', $r['state'] === 'not_healed' && $r['reason_code'] === 'verification_timeout');
$r = self_healing_v2_outcome_reconcile($pending, $atDue, strtotime('2026-08-21 12:20:00 UTC'));
t('outcome: delayed verifier still credits evidence captured within the window', $r['state'] === 'healed');
$r = self_healing_v2_outcome_reconcile($pending, $late, strtotime('2026-08-21 12:20:00 UTC'));
t('outcome: delayed verifier never credits late natural recovery', $r['state'] === 'not_healed' && $r['reason_code'] === 'verification_timeout');
$terminal = mut($pending, ['outcome_state' => 'failed', 'reason_code' => 'job_error', 'terminal_at' => '2026-08-21 12:01:00']);
$r = self_healing_v2_outcome_reconcile($terminal, $freshHealed, strtotime('2026-08-21 12:20:00 UTC'));
t('outcome: terminal state never reopens', !$r['changed'] && $r['state'] === 'failed');

$selectionRows = [];
for ($i = 1; $i <= 100; $i++) {
    $selectionRows[] = ['automation_run_id' => $i, 'outcome_state' => 'dispatched',
                        'job_present' => true, 'job_status' => 'queued'];
}
$selectionRows[] = ['automation_run_id' => 101, 'outcome_state' => 'dispatched',
                    'job_present' => true, 'job_status' => 'done'];
t('sweep: 100 unchanged queued rows cannot hide actionable row 101',
    self_healing_v2_outcome_actionable_ids($selectionRows, 100, $now) === [101]);
$abandonedQueued = ['automation_run_id' => 101, 'outcome_state' => 'dispatched',
    'job_present' => true, 'job_status' => 'queued', 'outcome_created_at' => '2026-08-21 11:55:00'];
$selectionRows[100] = $abandonedQueued;
t('sweep: row 101 abandoned without a future poll crosses 100 unchanged queued rows',
    self_healing_v2_outcome_actionable_ids($selectionRows, 100, $now) === [101]);
t('sweep: queued claim TTL is half-open at 299/300 seconds',
    !self_healing_v2_job_abandoned(mut($abandonedQueued, ['outcome_created_at' => '2026-08-21 11:55:01']), $now)
    && self_healing_v2_job_abandoned($abandonedQueued, $now));
$abandonedRunning = ['outcome_state' => 'dispatched', 'job_status' => 'running',
    'job_type' => 'powershell', 'picked_at' => '2026-08-21 11:45:00'];
t('sweep: running shell cutoff is half-open at 899/900 seconds',
    !self_healing_v2_job_abandoned(mut($abandonedRunning, ['picked_at' => '2026-08-21 11:45:01']), $now)
    && self_healing_v2_job_abandoned($abandonedRunning, $now));
t('sweep: long-running non-shell job is never shortened by v2 shell cutoff',
    !self_healing_v2_job_abandoned(mut($abandonedRunning, ['job_type' => 'patch_install']), $now));
t('sweep: missing job and job_done states are actionable',
    self_healing_v2_outcome_actionable(['outcome_state' => 'dispatched', 'job_present' => false], $now)
    && self_healing_v2_outcome_actionable(['outcome_state' => 'job_done'], $now));
t('sweep: pre-due pending work waits unless healing evidence is ready',
    !self_healing_v2_outcome_actionable(['outcome_state' => 'verification_pending',
        'verification_due_at' => '2026-08-21 12:01:00'], $now)
    && self_healing_v2_outcome_actionable(['outcome_state' => 'verification_pending',
        'verification_due_at' => '2026-08-21 12:01:00', 'healing_evidence_ready' => true], $now));
t('sweep: due pending work is actionable', self_healing_v2_outcome_actionable([
    'outcome_state' => 'verification_pending', 'verification_due_at' => '2026-08-21 12:00:00',
], $now));

t('hourly cap: below cap allowed', self_healing_v2_tenant_hourly_decision(9, $policy)['ok']);
t('hourly cap: boundary refuses', self_healing_v2_tenant_hourly_decision(10, $policy)['reason_code'] === 'tenant_hourly_cap');
$validWindow = ['starts_at' => '2026-08-21 11:00:00', 'ends_at' => '2026-08-21 13:00:00', 'recurrence' => 'none'];
t('window: active one-off recognized', self_healing_v2_window_active($validWindow, $now));
t('window: malformed recurrence fails closed as inactive pure value', !self_healing_v2_window_active(['starts_at' => 'bad', 'ends_at' => 'bad', 'recurrence' => 'none'], $now));
$strictWindowThrows = static function (array $windows) use ($now): bool {
    try { self_healing_v2_matching_windows_active($windows, $now); return false; }
    catch (UnexpectedValueException $e) { return true; }
};
t('window: strict lookup refuses malformed date storage', $strictWindowThrows([mut($validWindow, ['starts_at' => 'bad'])]));
t('window: strict lookup refuses end not after start', $strictWindowThrows([mut($validWindow, ['ends_at' => '2026-08-21 10:00:00'])]));
t('window: strict lookup refuses unknown recurrence', $strictWindowThrows([mut($validWindow, ['recurrence' => 'monthly'])]));
foreach (['quiet_hours' => true, 'restarts_only' => false] as $purpose => $blocks) {
    $row = $validWindow + ['purpose' => $purpose];
    t("window: strict validator accepts $purpose", (self_healing_v2_window_require_valid($row)['purpose'] ?? null) === $purpose);
    t("window: strict and tolerant blockers honor $purpose", self_healing_v2_matching_windows_active([$row], $now) === $blocks
        && self_healing_v2_window_active($row, $now) === $blocks);
}
foreach (['other', null, ''] as $badPurpose) {
    t('window: strict collection refuses corrupt purpose even after an active row',
        $strictWindowThrows([$validWindow, $validWindow + ['purpose' => $badPurpose]]));
}
t('window: tolerant blocker treats unknown purpose as quiet hours', self_healing_v2_window_active($validWindow + ['purpose'=>'other'], $now));
t('window: valid active row cannot hide a later malformed matching row', $strictWindowThrows([$validWindow, mut($validWindow, ['recurrence' => 'monthly'])]));

$managedDbRow = [
    'job_id' => '91', 'job_agent_id' => '9', 'job_status' => 'queued',
    'confirmed_agent_id' => '9', 'agent_tenant_id' => '71', 'agent_archived' => '0', 'agent_isolated' => '0',
    'agent_client_id' => '21', 'agent_site_id' => '31', 'agent_group_id' => '41',
    'automation_run_id' => '81', 'automation_id' => '7', 'run_agent_id' => '9',
    'alert_id' => '61', 'confirmed_alert_id' => '61', 'alert_status' => 'open',
    'alert_rule_key' => 'disk_pct:C:', 'alert_metric_key' => 'disk_pct',
    'alert_instance' => 'C:', 'alert_severity' => 'critical',
    'confirmed_automation_id' => '7', 'automation_enabled' => '1',
    'match_severity' => 'critical', 'scope_type' => 'global', 'scope_id' => null,
    'policy_automation_id' => '7',
    'outcome_run_id' => '81', 'outcome_state' => 'dispatched',
    'outcome_created_at' => '2026-08-21 11:56:00', 'approval_fingerprint' => str_repeat('a', 64),
    'trigger_rule_key' => 'disk_pct:C:', 'trigger_metric_key' => 'disk_pct',
    'trigger_instance' => 'C:', 'verification_timeout_min' => '15',
];
$fake = new SelfHealingV2FakePdo([['rows' => [$managedDbRow]]]);
$lockedClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: managed provenance maps strict current booleans', $lockedClaim['managed'] && $lockedClaim['lineage_valid']
    && $lockedClaim['outcome_lineage_valid'] && $lockedClaim['scope_valid']
    && $lockedClaim['automation_enabled'] && !$lockedClaim['agent_archived'] && !$lockedClaim['agent_isolated']);
t('claim DB: locked context feeds pure decision without coercion at the gate',
    self_healing_v2_claim_decision($lockedClaim, $claimGates, $now)['allow']);
t('claim DB: lookup is tenant-anchored and locking', count($fake->queries) === 1
    && stripos($fake->queries[0]['sql'], 'a.tenant_id = ?') !== false
    && stripos($fake->queries[0]['sql'], 'a.scope_type') !== false
    && stripos($fake->queries[0]['sql'], 'ag.client_id') !== false
    && stripos($fake->queries[0]['sql'], 'ag.site_id') !== false
    && stripos($fake->queries[0]['sql'], 'ag.group_id') !== false
    && stripos($fake->queries[0]['sql'], 'FOR UPDATE') !== false
    && $fake->queries[0]['params'] === [71, 91, 9]);
$legacyDbRow = $managedDbRow;
foreach (['automation_run_id','automation_id','run_agent_id','confirmed_automation_id','automation_enabled',
          'policy_automation_id','outcome_run_id','outcome_state','outcome_created_at','approval_fingerprint',
          'trigger_rule_key','trigger_metric_key','trigger_instance','verification_timeout_min'] as $key) $legacyDbRow[$key] = null;
$fake = new SelfHealingV2FakePdo([['rows' => [$legacyDbRow]]]);
$legacyClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: a real job with no v2 policy/outcome remains explicit legacy', !$legacyClaim['managed']
    && self_healing_v2_claim_decision($legacyClaim, [], $now)['allow']);
$legacyRunRow = $managedDbRow;
foreach (['policy_automation_id','outcome_run_id','outcome_state','outcome_created_at','approval_fingerprint',
          'trigger_rule_key','trigger_metric_key','trigger_instance','verification_timeout_min'] as $key) $legacyRunRow[$key] = null;
$fake = new SelfHealingV2FakePdo([['rows' => [$legacyRunRow]]]);
$legacyRunClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: unique legitimate v1 automation run remains unmanaged', !$legacyRunClaim['managed']
    && self_healing_v2_claim_decision($legacyRunClaim, [], $now)['reason_code'] === 'legacy_unmanaged');
$secondLegacyRun = $legacyRunRow; $secondLegacyRun['automation_run_id'] = '82';
$fake = new SelfHealingV2FakePdo([['rows' => [$legacyRunRow, $secondLegacyRun]]]);
$ambiguousLegacy = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: malformed multiple run linkage never passes as legacy', $ambiguousLegacy['managed']
    && !$ambiguousLegacy['outcome_lineage_valid']);
$missingOutcome = $managedDbRow;
$missingOutcome['outcome_run_id'] = null; $missingOutcome['outcome_state'] = null;
$missingOutcome['outcome_created_at'] = null; $missingOutcome['approval_fingerprint'] = null;
$fake = new SelfHealingV2FakePdo([['rows' => [$missingOutcome]]]);
$brokenClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: current v2 policy with missing outcome never downgrades to legacy', $brokenClaim['managed']
    && !$brokenClaim['outcome_lineage_valid']
    && !self_healing_v2_claim_decision($brokenClaim, $claimGates, $now)['allow']);
$missingPolicy = $managedDbRow; $missingPolicy['policy_automation_id'] = null;
$fake = new SelfHealingV2FakePdo([['rows' => [$missingPolicy]]]);
$missingPolicyClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
$missingPolicyDecision = self_healing_v2_claim_decision($missingPolicyClaim, $claimGates, $now);
t('claim DB: outcome-without-policy asymmetry is managed invalid but safely terminalizable',
    $missingPolicyClaim['managed'] && $missingPolicyClaim['outcome_lineage_valid']
    && !$missingPolicyClaim['lineage_valid'] && !$missingPolicyDecision['allow']
    && $missingPolicyDecision['terminalize_outcome']);
$foreignAutomation = $managedDbRow;
$foreignAutomation['confirmed_automation_id'] = null; $foreignAutomation['automation_enabled'] = null;
$foreignAutomation['policy_automation_id'] = null;
$fake = new SelfHealingV2FakePdo([['rows' => [$foreignAutomation]]]);
$foreignClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: linked foreign/missing automation is managed invalid, never legacy', $foreignClaim['managed']
    && !$foreignClaim['outcome_lineage_valid'] && !$foreignClaim['lineage_valid']
    && !self_healing_v2_claim_decision($foreignClaim, $claimGates, $now)['allow']);
$foreignAgent = $managedDbRow; $foreignAgent['agent_tenant_id'] = '72';
$fake = new SelfHealingV2FakePdo([['rows' => [$foreignAgent]]]);
$foreignAgentClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: current agent reassigned to another tenant is managed invalid', $foreignAgentClaim['managed']
    && $foreignAgentClaim['outcome_lineage_valid'] && !$foreignAgentClaim['lineage_valid']
    && !$foreignAgentClaim['agent_tenant_owned']
    && self_healing_v2_claim_decision($foreignAgentClaim, $claimGates, $now)['reason_code'] === 'claim_tenant_mismatch');
foreach ([['','',true],['',null,true],[' ',' ',false],['x','x',false],['','x',false]] as [$stored,$observed,$expected]) {
    $memoryRow = array_replace($managedDbRow, ['trigger_rule_key'=>'mem','trigger_metric_key'=>'mem','trigger_instance'=>$stored,
        'alert_rule_key'=>'mem','alert_metric_key'=>'mem','alert_instance'=>$observed]);
    $memoryDb = new SelfHealingV2FakePdo([['rows'=>[$memoryRow]]]);
    t('claim DB: bare memory requires two empty instances '.json_encode([$stored,$observed]),
        self_healing_v2_claim_context_lock($memoryDb,91,9)['lineage_valid'] === $expected);
}
$cpuClaimRow = array_replace($managedDbRow, ['trigger_rule_key'=>'cpu','trigger_metric_key'=>'cpu','trigger_instance'=>'',
    'alert_rule_key'=>'cpu','alert_metric_key'=>'cpu','alert_instance'=>'']);
foreach ([
    'whole computer' => [[], true],
    'legacy null alert instance' => [['alert_instance'=>null], true],
    'memory alert' => [['alert_rule_key'=>'mem','alert_metric_key'=>'mem'], false],
    'different metric' => [['alert_metric_key'=>'mem'], false],
    'named alert instance' => [['alert_instance'=>'Processor0'], false],
    'named snapshot instance' => [['trigger_instance'=>'Processor0'], false],
] as $label => [$changes,$expected]) {
    $cpuDb = new SelfHealingV2FakePdo([['rows'=>[array_replace($cpuClaimRow,$changes)]]]);
    t('claim DB: CPU delivery checks '.$label, self_healing_v2_claim_context_lock($cpuDb,91,9)['lineage_valid'] === $expected);
}
$retargetedAlert = $managedDbRow; $retargetedAlert['alert_metric_key'] = 'disk_free_gb';
$fake = new SelfHealingV2FakePdo([['rows' => [$retargetedAlert]]]);
$retargetedClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: retargeted live alert breaks exact retained trigger lineage', !$retargetedClaim['lineage_valid']
    && $retargetedClaim['outcome_lineage_valid']
    && self_healing_v2_claim_decision($retargetedClaim, $claimGates, $now)['terminalize_outcome']);
$downgradedAlert = $managedDbRow; $downgradedAlert['alert_severity'] = 'warning';
$fake = new SelfHealingV2FakePdo([['rows' => [$downgradedAlert]]]);
$downgradedClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
t('claim DB: downgraded live severity breaks current automation severity contract', !$downgradedClaim['lineage_valid']
    && $downgradedClaim['outcome_lineage_valid']
    && self_healing_v2_claim_decision($downgradedClaim, $claimGates, $now)['terminalize_outcome']);
$resolvedAlert = $managedDbRow; $resolvedAlert['alert_status'] = 'resolved';
$fake = new SelfHealingV2FakePdo([['rows' => [$resolvedAlert]]]);
$resolvedClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
$resolvedDecision = self_healing_v2_claim_decision($resolvedClaim, $claimGates, $now);
t('claim DB: resolved alert is a separate gate, not broken outcome/execution lineage',
    $resolvedClaim['outcome_lineage_valid'] && $resolvedClaim['lineage_valid']
    && !$resolvedDecision['allow'] && $resolvedDecision['reason_code'] === 'claim_alert_not_open'
    && $resolvedDecision['terminalize_outcome']);
$scopeCases = [
    'client' => 22,
    'site' => 32,
    'group' => 42,
    'device' => 10,
];
foreach ($scopeCases as $scopeType => $oldScopeId) {
    $movedScope = $managedDbRow;
    $movedScope['scope_type'] = $scopeType;
    $movedScope['scope_id'] = (string)$oldScopeId;
    $fake = new SelfHealingV2FakePdo([['rows' => [$movedScope]]]);
    $scopeClaim = self_healing_v2_claim_context_lock($fake, 91, 9);
    $scopeDecision = self_healing_v2_claim_decision($scopeClaim, $claimGates, $now);
    t("claim DB: current $scopeType scope drift refuses execution", $scopeClaim['outcome_lineage_valid']
        && !$scopeClaim['scope_valid'] && !$scopeClaim['lineage_valid']
        && !$scopeDecision['allow'] && $scopeDecision['reason_code'] === 'claim_scope_mismatch'
        && $scopeDecision['terminalize_outcome']);
}
t('claim scope: pure exact matcher covers all supported current scopes',
    self_healing_v2_scope_matches(['scope_type' => 'global', 'scope_id' => null], ['id' => 9])
    && self_healing_v2_scope_matches(['scope_type' => 'device', 'scope_id' => 9], ['id' => 9])
    && self_healing_v2_scope_matches(['scope_type' => 'client', 'scope_id' => 21], ['id' => 9, 'client_id' => 21])
    && self_healing_v2_scope_matches(['scope_type' => 'site', 'scope_id' => 31], ['id' => 9, 'site_id' => 31])
    && self_healing_v2_scope_matches(['scope_type' => 'group', 'scope_id' => 41], ['id' => 9, 'group_id' => 41])
    && !self_healing_v2_scope_matches(['scope_type' => 'bogus', 'scope_id' => 41], ['id' => 9, 'group_id' => 41]));
$fake = new SelfHealingV2FakePdo([], false);
t('claim DB: provenance lock requires caller transaction', self_healing_v2_test_throws(
    static fn() => self_healing_v2_claim_context_lock($fake, 91, 9), LogicException::class));

$fake = new SelfHealingV2FakePdo([['rows' => [['automation_run_id' => 1], ['automation_run_id' => 2]]]]);
t('hourly DB: locked current row IDs are counted without aggregate snapshot',
    self_healing_v2_tenant_hourly_count($fake, '2026-08-21 11:00:00') === 2
    && stripos($fake->queries[0]['sql'], 'SELECT COUNT') === false
    && stripos($fake->queries[0]['sql'], 'FOR UPDATE') !== false);
$fake = new SelfHealingV2FakePdo([['rows' => [[
    'automation_run_id' => 81, 'outcome_state' => 'failed', 'terminal_at' => '2026-08-21 11:59:00',
]]]]);
self_healing_v2_recent_terminal_outcomes($fake, 7, $policy, $now);
t('circuit DB: recent terminal evidence uses a locking current read',
    stripos($fake->queries[0]['sql'], 'FOR UPDATE') !== false);
$fake = new SelfHealingV2FakePdo([
    ['rows' => [['id' => 9, 'client_id' => null, 'site_id' => null, 'group_id' => null]]],
    ['rows' => []],
]);
t('maintenance DB: strict matching-window lookup remains false with no rows',
    !self_healing_v2_maintenance_active($fake, 7, 9, $now));
t('maintenance DB: agent and matching-window reads are both locking', count($fake->queries) === 2
    && stripos($fake->queries[0]['sql'], 'FOR UPDATE') !== false
    && stripos($fake->queries[1]['sql'], 'FOR UPDATE') !== false);

$reserveRow = [
    'id' => 81, 'automation_id' => 7, 'agent_id' => 9, 'alert_id' => 61, 'job_id' => 91,
    'match_severity' => 'warning', 'severity' => 'warning',
    'rule_key' => 'disk_pct:C:', 'metric_key' => 'disk_pct', 'instance' => 'C:',
    'match_rule_key' => 'disk_pct:C:', 'match_metric_key' => 'disk_pct', 'match_instance' => 'C:',
    'verification_timeout_min' => 15, 'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
    'tenant_hourly_cap' => 10, 'eligible_seen_within_min' => 5,
    'existing_fingerprint' => null, 'existing_rule_key' => null, 'existing_metric_key' => null,
    'existing_instance' => null, 'existing_timeout' => null,
];
$fake = new SelfHealingV2FakePdo([['rows' => [$reserveRow]], ['row_count' => 1]]);
t('reserve DB: unchanged open exact-severity alert can reserve outcome',
    self_healing_v2_outcome_reserve($fake, 81, ['approval_fingerprint' => str_repeat('a', 64)]));
t('reserve DB: final locked read and insert reassert current open agent lineage', count($fake->queries) === 2
    && $fake->events === ['tenant_lock', 'tenant_query', 'tenant_query']
    && substr_count($fake->queries[0]['sql'], 'current_ag') >= 2
    && stripos($fake->queries[0]['sql'], "al.status = 'open'") !== false
    && stripos($fake->queries[0]['sql'], 'current_ag.isolated = 0') !== false
    && substr_count($fake->queries[1]['sql'], 'current_ag') >= 2
    && stripos($fake->queries[1]['sql'], "al.status = 'open'") !== false
    && stripos($fake->queries[1]['sql'], 'current_ag.isolated = 0') !== false);
t('reserve DB: final insert reasserts current severity contract',
    stripos($fake->queries[1]['sql'], "a.match_severity = 'any' OR a.match_severity = al.severity") !== false);
$escalated = $reserveRow; $escalated['severity'] = 'critical';
$fake = new SelfHealingV2FakePdo([['rows' => [$escalated]]]);
t('reserve DB: warning-to-critical escalation between match and reserve refuses',
    !self_healing_v2_outcome_reserve($fake, 81, ['approval_fingerprint' => str_repeat('a', 64)])
    && count($fake->queries) === 1);

$refusal = self_healing_v2_claim_decision($lockedClaim, mut($claimGates, ['master_enabled' => false]), $now);
$fake = new SelfHealingV2FakePdo([['row_count' => 1]]); $fake->rawUpdateCounts = [1];
$applied = self_healing_v2_claim_refusal_apply($fake, $lockedClaim, $refusal, $now);
t('claim DB: refusal atomically expires job and terminalizes dispatched outcome',
    $applied === ['applied' => true, 'job_expired' => true, 'outcome_terminalized' => true]
    && count($fake->queries) === 1 && $fake->events === ['tenant_lock', 'raw_job_update', 'tenant_query']);
t('claim DB: refusal writes only failed/job_expired through scoped compare-and-set',
    stripos($fake->rawQueries[1], "j.status = 'expired'") !== false
    && stripos($fake->rawQueries[1], 'ag.tenant_id = ?') !== false
    && stripos($fake->rawQueries[1], 'payload') === false
    && $fake->queries[0]['params'][0] === 'failed' && $fake->queries[0]['params'][1] === 'job_expired');
$invalidRefusal = self_healing_v2_claim_decision($foreignClaim, $claimGates, $now);
$fake = new SelfHealingV2FakePdo(); $fake->rawUpdateCounts = [1];
$invalidApplied = self_healing_v2_claim_refusal_apply($fake, $foreignClaim, $invalidRefusal, $now);
t('claim DB: invalid managed provenance still expires tenant-owned queued job',
    $invalidApplied === ['applied' => true, 'job_expired' => true, 'outcome_terminalized' => false]
    && $fake->events === ['tenant_lock', 'raw_job_update']);
t('claim DB: invalid lineage never terminalizes an unproven outcome', count($fake->queries) === 0);
$resolvedRefusal = self_healing_v2_claim_decision($resolvedClaim, $claimGates, $now);
$fake = new SelfHealingV2FakePdo([['row_count' => 1]]); $fake->rawUpdateCounts = [1];
$resolvedApplied = self_healing_v2_claim_refusal_apply($fake, $resolvedClaim, $resolvedRefusal, $now);
t('claim DB: resolved live alert still atomically closes safely owned dispatched outcome',
    $resolvedApplied === ['applied' => true, 'job_expired' => true, 'outcome_terminalized' => true]);
$retargetedRefusal = self_healing_v2_claim_decision($retargetedClaim, $claimGates, $now);
$fake = new SelfHealingV2FakePdo([['row_count' => 0]]); $fake->rawUpdateCounts = [1];
t('claim DB: outcome CAS failure throws so caller can roll back prior job expiry', self_healing_v2_test_throws(
    static fn() => self_healing_v2_claim_refusal_apply($fake, $retargetedClaim, $retargetedRefusal, $now),
    RuntimeException::class));
$movedAgentRefusal = self_healing_v2_claim_decision($foreignAgentClaim, $claimGates, $now);
$fake = new SelfHealingV2FakePdo(); $fake->rawUpdateCounts = [0];
$movedApplied = self_healing_v2_claim_refusal_apply($fake, $foreignAgentClaim, $movedAgentRefusal, $now);
t('claim DB: moved agent job CAS miss never terminalizes outcome alone',
    $movedApplied === ['applied' => false, 'job_expired' => false, 'outcome_terminalized' => false]
    && count($fake->queries) === 0);
$missingOutcomeRefusal = self_healing_v2_claim_decision($brokenClaim, $claimGates, $now);
$fake = new SelfHealingV2FakePdo(); $fake->rawUpdateCounts = [1];
$missingOutcomeApplied = self_healing_v2_claim_refusal_apply($fake, $brokenClaim, $missingOutcomeRefusal, $now);
t('claim DB: missing outcome expires job without inventing terminal provenance',
    $missingOutcomeApplied === ['applied' => true, 'job_expired' => true, 'outcome_terminalized' => false]
    && count($fake->queries) === 0);
$abandonedDbRow = $abandonedQueued + ['confirmed_job_id' => 91, 'agent_id' => 9];
$fake = new SelfHealingV2FakePdo([['row_count' => 1], ['row_count' => 1]]);
$expired = self_healing_v2_apply_abandoned_job_row($fake, $abandonedDbRow, $now);
t('sweep DB: abandoned queued repair converges without another agent poll',
    $expired === ['updated' => true, 'state' => 'failed', 'reason_code' => 'job_expired']);
t('sweep DB: abandoned job and outcome use one scoped transactional terminal time', count($fake->queries) === 2
    && stripos($fake->queries[0]['sql'], "j.status = 'expired'") !== false
    && $fake->queries[0]['params'][1] === '2026-08-21 12:00:00'
    && $fake->queries[1]['params'][0] === 'failed' && $fake->queries[1]['params'][1] === 'job_expired'
    && $fake->queries[1]['params'][2] === '2026-08-21 12:00:00');

$libSource = (string)file_get_contents($root . '/portal/lib/self_healing.php');
$sweepStart = strpos($libSource, 'function self_healing_v2_outcomes_reconcile_tenant');
$sweepEnd = strpos($libSource, 'function self_healing_v2_recent_outcome_map', $sweepStart);
$sweepSource = ($sweepStart !== false && $sweepEnd !== false) ? substr($libSource, $sweepStart, $sweepEnd - $sweepStart) : '';
t('clock: tenant sweep does not freeze a default timestamp before its row loop',
    $sweepSource !== '' && strpos($sweepSource, '$nowTs = $nowTs ?? time()') === false);
$reconcileOneSource = self_healing_v2_test_source_function(
    $libSource, 'self_healing_v2_outcome_reconcile_one', 'self_healing_v2_outcomes_reconcile_tenant'
);
$lockedFetch = strpos($reconcileOneSource, ')->fetch();');
$sampleClock = strpos($reconcileOneSource, '$effectiveNowTs = $nowTs ?? time();');
t('clock: each row samples default time only after its outcome/job/evidence lock',
    $lockedFetch !== false && $sampleClock !== false && $sampleClock > $lockedFetch);
$completionSource = self_healing_v2_test_source_function(
    $libSource, 'self_healing_v2_job_completion_update', 'self_healing_v2_outcome_reconcile_one'
);
t('clock: result hook also samples default time after its locked job snapshot',
    strpos($completionSource, '$effectiveNowTs = $nowTs ?? time();')
        > strpos($completionSource, ')->fetch();'));
t('sweep: production selection filters actionability before LIMIT',
    $sweepSource !== '' && strpos($sweepSource, "j.status IN ('done','error','expired')") !== false
    && strpos($sweepSource, "j.status = 'queued'") !== false
    && strpos($sweepSource, 'INTERVAL 5 MINUTE') !== false
    && strpos($sweepSource, "j.status = 'running'") !== false
    && strpos($sweepSource, 'INTERVAL 15 MINUTE') !== false
    && strpos($sweepSource, 'LIMIT $limit') > strpos($sweepSource, "o.outcome_state = 'dispatched'"));

$tenantFirstFns = [
    ['self_healing_v2_claim_context_lock', 'self_healing_v2_policy_fetch'],
    ['self_healing_v2_outcome_reserve', 'self_healing_v2_tenant_hourly_count'],
    ['self_healing_v2_claim_refusal_apply', 'self_healing_v2_apply_abandoned_job_row'],
    ['self_healing_v2_job_completion_update', 'self_healing_v2_outcome_reconcile_one'],
    ['self_healing_v2_outcome_reconcile_one', 'self_healing_v2_outcomes_reconcile_tenant'],
];
foreach ($tenantFirstFns as [$fn, $nextFn]) {
    $source = self_healing_v2_test_source_function($libSource, $fn, $nextFn);
    $tenantLock = strpos($source, 'self_healing_v2_tenant_lock_current($pdo)');
    $childPositions = array_values(array_filter([
        strpos($source, 'tenant_query('), strpos($source, '$pdo->prepare('),
    ], static fn($p): bool => $p !== false));
    $childLock = $childPositions === [] ? false : min($childPositions);
    t("lock order: $fn locks tenant before child rows", $tenantLock !== false && $childLock !== false && $tenantLock < $childLock);
}

$dbApi = ['self_healing_v2_policy_fetch', 'self_healing_v2_policy_map', 'self_healing_v2_policy_attach',
          'self_healing_v2_policy_attach_many', 'self_healing_v2_policy_save',
          'self_healing_v2_tenant_lock_current', 'self_healing_v2_claim_context_lock',
          'self_healing_v2_claim_refusal_apply', 'self_healing_v2_outcome_reserve',
          'self_healing_v2_tenant_hourly_count',
          'self_healing_v2_circuit_status', 'self_healing_v2_maintenance_active',
          'self_healing_v2_apply_abandoned_job_row',
          'self_healing_v2_job_completion_update', 'self_healing_v2_outcome_reconcile_one',
          'self_healing_v2_outcomes_reconcile_tenant', 'self_healing_v2_recent_outcome_map',
          'self_healing_v2_recent_outcome_map_by_job'];
foreach ($dbApi as $fn) t("api: $fn exists", function_exists($fn));
t('safety: no policy-delete API can erase v2 mode from an enabled row',
    !function_exists('self_healing_v2_policy_delete'));
t('safety: persisted reason enum exactly matches migration contract', self_healing_v2_outcome_reason_codes() ===
  ['none','job_error','job_expired','job_missing','alert_resolved','alert_still_open','no_fresh_evidence','verification_timeout','internal_error']);

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
