<?php
/**
 * Phase 3.2 — health-gated ring promotion: hermetic decisions and synthetic SQLite audit/tick tests.
 *
 *   php portal/tests/patch_health_gate_test.php
 *
 * lib/patch_health_gate.php is pure, so this proves the fail-closed config parsing and the
 * promotion verdict for both block_on modes.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require_once dirname(__DIR__) . '/lib/patch_health_gate.php';
require_once dirname(__DIR__) . '/lib/patch_schedule.php';
require_once dirname(__DIR__) . '/lib/patch_hold.php';
require_once dirname(__DIR__) . '/lib/patch_restart_gate.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/* ── A. Config parsing fails CLOSED to off. ─────────────────────────────────────────────────── */
t('A: absent => OFF', mp_ring_gate_config([]) === null);
t('A: not an array => OFF', mp_ring_gate_config(['rollout_health_gate' => true]) === null);
t('A: enabled missing => OFF', mp_ring_gate_config(['rollout_health_gate' => ['block_on' => 'any']]) === null);
t('A: enabled false => OFF', mp_ring_gate_config(['rollout_health_gate' => ['enabled' => false]]) === null);
t('A: unrelated patch config alone => OFF', mp_ring_gate_config(['enabled' => true, 'scan_interval_hours' => 8]) === null);

/* ── B. Valid config normalizes. ────────────────────────────────────────────────────────────── */
$crit = mp_ring_gate_config(['rollout_health_gate' => ['enabled' => true]]);
t('B: default block_on is critical (the narrow choice)', $crit === ['block_on' => 'critical']);
$any = mp_ring_gate_config(['rollout_health_gate' => ['enabled' => true, 'block_on' => 'any']]);
t('B: any accepted', $any === ['block_on' => 'any']);
$bogus = mp_ring_gate_config(['rollout_health_gate' => ['enabled' => true, 'block_on' => 'bogus']]);
t('B: unknown block_on clamps to critical', $bogus === ['block_on' => 'critical']);

/* ── C. Verdicts — critical mode. ───────────────────────────────────────────────────────────── */
t('C: quiet ring promotes', mp_ring_gate_verdict($crit, [])['blocked'] === false);
t('C: warnings alone do not hold in critical mode', mp_ring_gate_verdict($crit, ['warning', 'info'])['blocked'] === false);
$v = mp_ring_gate_verdict($crit, ['warning', 'critical', 'critical']);
t('C: criticals hold, with an honest count', $v['blocked'] === true && strpos($v['reason'], '2 active critical') === 0);

/* ── D. Verdicts — any mode. ────────────────────────────────────────────────────────────────── */
t('D: quiet ring promotes', mp_ring_gate_verdict($any, [])['blocked'] === false);
$v2 = mp_ring_gate_verdict($any, ['warning']);
t('D: a single warning holds in any mode', $v2['blocked'] === true && strpos($v2['reason'], '1 active alert') === 0);
$v3 = mp_ring_gate_verdict($any, ['critical', 'warning']);
t('D: criticals still reported as criticals in any mode', $v3['blocked'] === true && strpos($v3['reason'], '1 active critical') === 0);

/* Observations cannot invent a start or turn retained history into an active hold. */
$ro = ['id'=>42, 'status'=>'running', 'current_ring'=>'canary', 'ring_started_at'=>'2026-10-01 00:00:00'];
$first = mp_ring_gate_observation_next(null, $ro, 'canary', $v, '2026-10-10 12:00:00');
t('E: hold start is actual observation, never ring start', $first['started_at'] === '2026-10-10 12:00:00');
t('E: repeated same verdict is deduplicated', mp_ring_gate_observation_next($first, $ro, 'canary', $v, '2026-10-10 12:01:00') === null);
$changed = mp_ring_gate_observation_next($first, $ro, 'canary', $v2, '2026-10-10 12:02:00');
t('E: reason changes retain first observed start', $changed['started_at'] === $first['started_at'] && $changed['reason'] === $v2['reason']);
$view = mp_ring_gate_observation_view($changed, $ro, strtotime('2026-10-10 12:05:00 UTC'));
t('E: held age and recovery guidance are truthful', $view['held'] && $view['age_seconds'] === 300 && str_contains($view['action'], "“I'm on it” does not clear an alert.") && !str_contains($view['action'], 'Acknowledg'));
$released = mp_ring_gate_observation_next($changed, $ro, 'canary', ['blocked'=>false, 'reason'=>''], '2026-10-10 12:06:00');
$view = mp_ring_gate_observation_view($released, $ro, strtotime('2026-10-10 14:00:00 UTC'));
t('E: release freezes episode duration, never asserts active hold', !$view['held'] && $view['age_seconds'] === 360);
$again = mp_ring_gate_observation_next($released, $ro, 'canary', $v, '2026-10-10 12:07:00');
t('E: a later hold starts a new episode', $again['started_at'] === '2026-10-10 12:07:00');
foreach (['paused','halted','completed'] as $status) {
    $view = mp_ring_gate_observation_view($first, array_replace($ro, ['status'=>$status]), time());
    t("E: $status preserves evidence without asserting current hold/age", !$view['held'] && $view['age_seconds'] === null && $view['started_at'] === $first['started_at']);
}
t('E: changed ring does not inherit hold', !mp_ring_gate_observation_view($first, array_replace($ro, ['current_ring'=>'early']), time())['held']);
t('E: no history means unknown start/age, not clear health', mp_ring_gate_observation_view(null, $ro, time())['started_at'] === null && mp_ring_gate_observation_view(null, $ro, time())['state'] === 'not_recorded');
t('E: malformed or foreign record rejected', mp_ring_gate_observation_decode(42, 'rollout#43 {}') === null && mp_ring_gate_observation_decode(42, 'rollout#42 {') === null);
$detail = 'rollout#42 ' . json_encode($first);
t('E: bounded audit round trip', strlen($detail) < 512 && mp_ring_gate_observation_decode(42, $detail) === $first);
$bad = $first; $bad['started_at'] = '2026-02-31 00:00:00';
t('E: invalid timestamp cannot invent age', mp_ring_gate_observation_decode(42, 'rollout#42 ' . json_encode($bad)) === null);

/* Exercise actual patch audit adapters and locked tick against synthetic rows only.
   Extract named functions to avoid bootstrapping real config, sessions, cron or databases. */
if (!extension_loaded('pdo_sqlite')) { fwrite(STDERR, "pdo_sqlite required for health observation tests\n"); exit(2); }
$bootstrap = file_get_contents(dirname(__DIR__) . '/lib/bootstrap.php');
$start = strpos($bootstrap, 'function mp_audit_has_tenant_column(');
$end = strpos($bootstrap, 'function audit(', $start);
eval(substr($bootstrap, $start, $end - $start));
$patch = file_get_contents(dirname(__DIR__) . '/lib/patch.php');
$start = strpos($patch, 'function patch_rollout_health_history(');
$end = strpos($patch, 'function patch_rollout_schedules_list(', $start);
eval(substr($patch, $start, $end - $start));
$cron = file_get_contents(dirname(__DIR__) . '/cron/patch_rollout.php');
$start = strpos($cron, 'function patch_rollout_tick(');
$end = strpos($cron, 'function patch_target_step(', $start);
eval(substr($cron, $start, $end - $start));
$testTenant = 1; $testConfig = [];
function tenant_require(): int { return $GLOBALS['testTenant']; }
function patch_client_block(PDO $pdo, int $clientId, int $now): ?array { return null; }
function tenant_prepare(PDO $pdo, string $sql): PDOStatement { return $pdo->prepare($sql); }
function tenant_query(PDO $pdo, string $sql, array $bind): PDOStatement { $st=$pdo->prepare($sql); $st->execute($bind); return $st; }
function cfg(string $key, mixed $default): mixed { return $GLOBALS['testConfig']; }
function patch_ring_agents(array $ro, string $ring): array { return []; }
function patch_target_step(PDO $pdo, array $ro, array $target, int $now, array &$failed, callable $blocked, ?array &$hold): void {
    $id = (int)$target['agent_id'];
    $GLOBALS['stepped'][] = $id;
    $hold = $GLOBALS['targetHolds'][$id] ?? null;
}
function mp_feature_config_scope(mixed $cfg): array { return []; }
function mp_feature_scoped_clients(PDO $pdo, array $scope, int $tenant): ?array { return null; }
class HealthFixturePDO extends PDO {
    public function prepare(string $query, array $options = []): PDOStatement|false {
        return parent::prepare(str_replace([' FOR UPDATE OF t', ' FOR UPDATE'], '', $query), $options);
    }
}
$pdo = new HealthFixturePDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, tenant_id INTEGER, user_id INTEGER, agent_id INTEGER, action TEXT, detail TEXT, ip TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)');
$pdo->exec('CREATE TABLE patch_rollouts (id INTEGER PRIMARY KEY, tenant_id INTEGER, status TEXT, current_ring TEXT, ring_started_at TEXT, created_at TEXT)');
$pdo->exec('CREATE TABLE patch_rollout_targets (id INTEGER PRIMARY KEY, rollout_id INTEGER, agent_id INTEGER, ring TEXT, state TEXT)');
$pdo->exec('CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER)');
$pdo->exec('INSERT INTO agents VALUES (99,1,1)');
$pdo->exec('CREATE TABLE alerts (agent_id INTEGER, severity TEXT, status TEXT)');
$pdo->exec("INSERT INTO patch_rollouts VALUES (42,1,'running','canary','2026-10-01 00:00:00','2000-01-01 00:00:00')");
$pdo->exec("INSERT INTO patch_rollout_targets VALUES (1,42,99,'canary','verified')");
$pdo->exec("INSERT INTO alerts VALUES (99,'critical','open')");
$ro += ['ring_order'=>'["canary","early"]', 'advance_after_min'=>0, 'max_failure_pct'=>20];
$testConfig = ['rollout_health_gate'=>['enabled'=>true]];
$failures=0; $lines=[]; $line=static function(string $s) use (&$lines): void { $lines[]=$s; };
$now=gmdate('Y-m-d H:i:s'); $nowTs=strtotime($now.' UTC');
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: actual blocked tick records hold without promotion', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'canary' && patch_rollout_health_view($pdo,$ro,$nowTs)['held']);
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: actual repeated tick does not flood audit', (int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 1);
$pdo->exec("UPDATE alerts SET severity='warning'");
$testConfig['rollout_health_gate']['block_on']='any';
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
$history=patch_rollout_health_view($pdo,$ro,$nowTs);
t('F: actual reason change retained with same start', count($history['history']) === 2 && str_contains($history['reason'],'active alert(s)') && $history['history'][0]['started_at'] === $history['history'][1]['started_at']);
$pdo->exec("UPDATE alerts SET status='acked'");
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: acknowledged alert still holds', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'canary');
$pdo->exec("UPDATE alerts SET status='closed'");
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
$history=patch_rollout_health_view($pdo,$ro,$nowTs);
t('F: actual clear tick promotes and retains release+hold history', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'early' && $history['state'] === 'released' && count($history['history']) === 3);
$testTenant=2;
t('F: other tenant cannot read hold evidence', patch_rollout_health_view($pdo,$ro,$nowTs)['state'] === 'not_recorded');
$testTenant=1;
$pdo->exec("CREATE TRIGGER refuse_health_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'fixture audit refusal'); END");
$pdo->exec("UPDATE patch_rollouts SET current_ring='canary'");
$pdo->exec("UPDATE alerts SET status='open',severity='critical'");
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: audit write refusal still holds on the original verdict', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'canary' && (int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 3);
$pdo->exec('DROP TRIGGER refuse_health_audit');
$pdo->exec("UPDATE patch_rollouts SET current_ring='canary'");
$pdo->exec("UPDATE alerts SET status='open',severity='critical'");
$testConfig=[];
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: default-off still promotes despite critical alerts', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'early');
$pdo->exec("UPDATE patch_rollouts SET current_ring='canary'");
$pdo->exec("UPDATE patch_rollout_targets SET state='failed'");
$pdo->exec('INSERT INTO agents VALUES (100,1,1)');
$pdo->exec("INSERT INTO patch_rollout_targets VALUES (2,42,100,'canary','failed')");
$testConfig=['rollout_health_gate'=>['enabled'=>true]];
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: failure threshold still halts before health gate', $pdo->query('SELECT status FROM patch_rollouts')->fetchColumn() === 'halted');
$pdo->exec("UPDATE patch_rollouts SET status='running'");
$pdo->exec("UPDATE patch_rollout_targets SET state='pending'");
$countHolds = static fn() => (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='patch_rollout_target_hold'")->fetchColumn();
$observeTwice = static function (string $until) use ($pdo, $ro, $now, $nowTs, $line, &$failures): void {
    $GLOBALS['targetHolds'] = [99=>['reason'=>'earlier_command','until'=>$until]];
    for ($i = 0; $i < 2; ++$i) {
        $pdo->beginTransaction();
        patch_rollout_tick($pdo, $ro + ['tenant_id'=>1], $now, $nowTs, $line, $failures);
        $pdo->commit();
    }
    unset($GLOBALS['targetHolds']);
};
$observeTwice('2026-13-99 08:00:00');
t('F: two ticks with a malformed deadline write zero hold rows', $countHolds() === 0);
$observeTwice('2027-01-01 00:00:00.500000');
$valid = patch_rollout_hold_latest($pdo, 42)[99] ?? null;
t('F: a fractional UTC deadline produces one readable row over two ticks',
    $countHolds() === 1 && ($valid['until'] ?? null) === '2027-01-01 00:00:01');
$stale = 'rollout#42 '.json_encode(patch_hold_event_next(null, 1, patch_hold_make('offline'), $now, ''), PATCH_HOLD_JSON);
$seed = $pdo->prepare("INSERT INTO audit_log(tenant_id,agent_id,action,detail,created_at) VALUES(?,?,'patch_rollout_target_hold',?,?)");
foreach ([[1,99,'1999-12-31 23:59:59'],[1,101,$now],[2,99,$now]] as [$tenant,$agent,$created]) {
    $seed->execute([$tenant,$agent,$stale,$created]);
}
t('F: only this rollout lifetime, enrolled computers and tenant contribute history',
    $valid !== null && patch_rollout_hold_latest($pdo, 42) === [99=>$valid]);
$pdo->exec('DROP TABLE audit_log');
t('F: unavailable audit is reported as unknown, not healthy', patch_rollout_health_view($pdo,$ro,$nowTs)['state'] === 'unavailable');
$pdo->exec("UPDATE patch_rollouts SET status='running',current_ring='canary'");
$pdo->exec("UPDATE patch_rollout_targets SET state='verified'");
$pdo->exec("UPDATE alerts SET status='closed'");
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('F: audit outage does not add a promotion guard', $pdo->query('SELECT current_ring FROM patch_rollouts')->fetchColumn() === 'early');

// Both targets belong to the previous ring. An empty final ring must still account for them.
$pdo->exec('CREATE TABLE patch_rollout_schedules (id INTEGER PRIMARY KEY, tenant_id INTEGER, is_default INTEGER)');
$pdo->exec('INSERT INTO patch_rollout_schedules VALUES (7,1,1)');
$ro['current_ring'] = 'early';
$ro['schedule_id'] = 7;
$ro['advance_after_min'] = 1440;
$pdo->exec("UPDATE patch_rollout_targets SET state='installed' WHERE agent_id=99");
$pdo->exec("UPDATE patch_rollout_targets SET state='failed' WHERE agent_id=100");
$stepped = [];
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('G: recurring tick steps an earlier restart-waiting computer and keeps the last ring open',
    $stepped === [99] && $pdo->query('SELECT status FROM patch_rollouts')->fetchColumn() === 'running');
$pdo->exec("UPDATE patch_rollout_targets SET state='failed' WHERE agent_id=99");
$lines = [];
$pdo->beginTransaction(); patch_rollout_tick($pdo,$ro,$now,$nowTs,$line,$failures); $pdo->commit();
t('G: a late failure still halts the recurring plan at the failure limit of its original ring',
    $pdo->query('SELECT status FROM patch_rollouts')->fetchColumn() === 'halted');
t('G: the late-failure tick logs the canary ring as the reason for halting',
    str_contains(implode("\n", $lines), "ring 'canary' HALTED"));

echo "\n";
if ($FAIL > 0) { echo "PHASE 3.2 HEALTH-GATE TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " failed.\n"; exit(1); }
echo "PHASE 3.2 HEALTH-GATE TESTS PASSED: all $PASS checks passed.\n";
exit(0);
