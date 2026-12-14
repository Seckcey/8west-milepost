<?php
/** Exercise the real rollout tick against synthetic devices and an in-memory SQLite database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require_once dirname(__DIR__) . '/lib/patch_schedule.php';
require_once dirname(__DIR__) . '/lib/patch_health_gate.php';
require_once dirname(__DIR__) . '/lib/patch_outcome.php';
if (!extension_loaded('pdo_sqlite')) { fwrite(STDERR, "pdo_sqlite required for rollout tick tests\n"); exit(2); }

// Load only the tick, without starting the cron driver or loading site configuration.
$cron = file_get_contents(dirname(__DIR__) . '/cron/patch_rollout.php');
$start = strpos($cron, 'function patch_rollout_tick(');
$end = strpos($cron, 'function patch_target_step(', $start);
eval(substr($cron, $start, $end - $start));

class SmallFleetPDO extends PDO
{
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        return parent::prepare(str_replace([' FOR UPDATE OF t', ' FOR UPDATE'], '', $query), $options);
    }
}
class TenantNotScoped extends RuntimeException {}
function tenant_require(): int { return 1; }
function patch_client_block(PDO $pdo, int $clientId, int $now): ?array {
    if ($GLOBALS['unreadableClient'] ?? false) throw new RuntimeException('Cannot read client stops');
    return null;
}
function tenant_query(PDO $pdo, string $sql, array $params): PDOStatement {
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
}
function cfg(string $key, mixed $default): mixed { return $default; }
function patch_rollout_health_observe(PDO $pdo, array $ro, string $ring, array $verdict, string $now): void {}
function patch_rollout_hold_latest(PDO $pdo, int $rolloutId): array { return []; }
function patch_rollout_hold_observe(PDO $pdo, array $ro, array $target, ?array $previous, ?array $hold, string $now): void {
    if (($GLOBALS['refuseObservation'] ?? null) === (int)$target['agent_id']) throw new TenantNotScoped('fixture observation refusal');
}
function patch_ring_agents(array $ro, string $ring): array { return $GLOBALS['ringAgents'][$ring]; }
function patch_target_step(PDO $pdo, array $ro, array $target, int $now, array &$failedInstallAgents, callable $clientBlocked, ?array &$hold): void
{
    $hold = null;
    if ($target['state'] === 'installing') {
        $verdict = patch_install_job_verdict('patch_install', 'error', 'Install timed out', (int)$target['attempts']);
        $next = $verdict === 'retry' ? 'pending' : 'failed';
        $pdo->prepare('UPDATE patch_rollout_targets SET state=? WHERE id=?')->execute([$next, $target['id']]);
        return;
    }
    if ($target['state'] !== 'pending') return;
    if (($hold = $clientBlocked((int)$target['client_id'])) !== null) return;
    $agent = (int)$target['agent_id'];
    $GLOBALS['stepped'][] = $agent;
    $state = $GLOBALS['agentOutcomes'][$agent] ?? 'verified';
    if ($state === 'refuse_step') throw new TenantNotScoped('fixture step refusal');
    if ($state !== 'pending') {
        $pdo->prepare('UPDATE patch_rollout_targets SET state=?, attempts=attempts+? WHERE id=?')
            ->execute([$state, (int)($state === 'installing'), $target['id']]);
    }
}

function fleet(array $ringAgents, array $agentOutcomes, int $threshold = 20, bool $recurring = true): PDO
{
    $GLOBALS['ringAgents'] = $ringAgents;
    $GLOBALS['agentOutcomes'] = $agentOutcomes;
    $GLOBALS['stepped'] = [];
    $pdo = new SmallFleetPDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->exec('CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER)');
    $pdo->exec('CREATE TABLE patch_rollout_schedules (id INTEGER PRIMARY KEY, tenant_id INTEGER, is_default INTEGER)');
    $pdo->exec('CREATE TABLE patch_rollouts (id INTEGER PRIMARY KEY, tenant_id INTEGER, schedule_id INTEGER,
        status TEXT, ring_order TEXT, current_ring TEXT, ring_started_at TEXT, advance_after_min INTEGER, max_failure_pct INTEGER)');
    $pdo->exec('CREATE TABLE patch_rollout_targets (id INTEGER PRIMARY KEY, rollout_id INTEGER, agent_id INTEGER,
        ring TEXT, state TEXT, attempts INTEGER DEFAULT 0, UNIQUE (rollout_id, agent_id))');
    $pdo->exec('INSERT INTO patch_rollout_schedules VALUES (7,1,1)');
    $pdo->prepare("INSERT INTO patch_rollouts VALUES (1,1,?,'running',?,'',NULL,1440,?)")
        ->execute([$recurring ? 7 : null, json_encode(array_keys($ringAgents), JSON_THROW_ON_ERROR), $threshold]);
    $agent = $pdo->prepare('INSERT INTO agents VALUES (?,1,1)');
    foreach ($ringAgents as $members) {
        foreach ($members as $id) $agent->execute([$id]);
    }
    return $pdo;
}

function fleet_tick(PDO $pdo, int $minutes = 0, array &$log = []): array
{
    $ro = $pdo->query('SELECT * FROM patch_rollouts WHERE id=1')->fetch(PDO::FETCH_ASSOC);
    if ($ro['status'] !== 'running') return $ro; // The cron only selects running rollouts.
    $ts = strtotime('2026-12-02 18:00:00 UTC') + 60 * $minutes;
    $errors = 0;
    $line = static function (string $message) use (&$log): void { $log[] = $message; };
    $pdo->beginTransaction();
    patch_rollout_tick($pdo, $ro, gmdate('Y-m-d H:i:s', $ts), $ts, $line, $errors);
    $pdo->commit();
    if ($errors !== 0) throw new RuntimeException("Tick reported $errors internal errors");
    return $pdo->query('SELECT * FROM patch_rollouts WHERE id=1')->fetch(PDO::FETCH_ASSOC);
}

$failedChecks = 0;
function fleet_check(bool $ok, string $case): void {
    if (!$ok) { ++$GLOBALS['failedChecks']; echo "FAIL: $case\n"; }
}

// The first failure is visible while two devices are offline. They can still finish on a later tick.
$pdo = fleet(['broad' => [1, 2, 3]], [1 => 'failed', 2 => 'pending', 3 => 'pending']);
fleet_check(fleet_tick($pdo)['status'] === 'running', 'one failure with two pending keeps running');
fleet_check($pdo->query('SELECT state FROM patch_rollout_targets ORDER BY agent_id')->fetchAll(PDO::FETCH_COLUMN)
    === ['failed', 'pending', 'pending'], 'the first failure is recorded before its peers finish');
$agentOutcomes = [1 => 'failed'];
fleet_check(fleet_tick($pdo, 1)['status'] === 'running', 'one failure does not interrupt the bake');
fleet_check(fleet_tick($pdo, 1440)['status'] === 'completed', 'one failed and two verified completes the weekly run');
fleet_check($pdo->query('SELECT state FROM patch_rollout_targets ORDER BY agent_id')->fetchAll(PDO::FETCH_COLUMN)
    === ['failed', 'verified', 'verified'], 'both remaining devices verified');
$tried = array_values(array_unique($stepped));
sort($tried);
fleet_check($tried === [1, 2, 3], 'all three devices stepped');

// A second failure would halt this ring. A first timeout still has an attempt left.
$pdo = fleet(['broad'=>[1, 2]], [1=>'failed', 2=>'installing']);
fleet_tick($pdo);
fleet_check(fleet_tick($pdo, 15)['status'] === 'running'
    && $pdo->query('SELECT state FROM patch_rollout_targets WHERE agent_id=2')->fetchColumn() === 'pending',
    'the retry remains pending without adding a failure to the ring or run');
fleet_tick($pdo, 30);
fleet_check(fleet_tick($pdo, 45)['status'] === 'halted', 'only the exhausted retry becomes the second failure');

// Both paths use the same exception. Its origin determines whether the tick can commit.
foreach (['step','observation'] as $origin) {
    $outcomes = $origin === 'step' ? [1=>'refuse_step',2=>'failed'] : [1=>'failed',2=>'pending'];
    $pdo = fleet(['broad'=>[1,2]], $outcomes, 0);
    $refuseObservation = $origin === 'observation' ? 2 : null;
    $ro = $pdo->query('SELECT * FROM patch_rollouts WHERE id=1')->fetch(PDO::FETCH_ASSOC);
    $errors = 0;
    $refusal = null;
    $pdo->beginTransaction();
    try {
        patch_rollout_tick($pdo, $ro, '2026-12-02 18:00:00', strtotime('2026-12-02 18:00:00 UTC'), static function () {}, $errors);
        $pdo->commit();
    } catch (TenantNotScoped $e) {
        $refusal = $e->getMessage();
        $pdo->rollBack();
    }
    $status = $pdo->query('SELECT status FROM patch_rollouts')->fetchColumn();
    $states = $pdo->query('SELECT state FROM patch_rollout_targets ORDER BY agent_id')->fetchAll(PDO::FETCH_COLUMN);
    if ($origin === 'step') {
        fleet_check($refusal === null && $errors === 1 && $status === 'halted' && $states === ['pending','failed'],
            'a step tenant refusal counts exactly once and commits the other target and the halt');
    } else {
        fleet_check($refusal === 'fixture observation refusal' && $errors === 0 && $status === 'running' && $states === [],
            'an observation tenant refusal propagates and rolls back the whole tick');
    }
}
unset($refuseObservation);

foreach (['refuse_step'=>'early','check_client'=>'canary'] as $failure=>$expected) {
    $pdo = fleet(['canary'=>[1,2],'early'=>[3]], [1=>'pending',2=>'verified']);
    $before = fleet_tick($pdo);
    $agentOutcomes[1] = $failure;
    $unreadableClient = $failure === 'check_client';
    $errors = 0;
    $pdo->beginTransaction();
    patch_rollout_tick($pdo,$before,'2026-12-05 18:00:00',strtotime('2026-12-05 18:00:00 UTC'),static function () {},$errors);
    $pdo->commit();
    $after = $pdo->query('SELECT * FROM patch_rollouts WHERE id=1')->fetch(PDO::FETCH_ASSOC);
    fleet_check($errors===1 && $after['current_ring']===$expected
        && (!$unreadableClient || $after['ring_started_at']===$before['ring_started_at']),
        'only an unreadable stop prevents promotion without resetting the soak: '.$failure);
}
unset($unreadableClient);

foreach ([[2,3,20,'halted'], [3,4,20,'halted'], [1,10,20,'running'], [2,10,20,'halted'],
          [3,10,20,'halted'], [5,20,20,'halted'], [2,11,20,'running'], [0,3,0,'running'],
          [1,10,0,'halted'], [2,2,100,'halted'], [1,1,100,'running']] as [$failed, $size, $threshold, $status]) {
    $members = range(1, $size);
    $outcomes = array_fill_keys($members, 'pending');
    for ($id = 1; $id <= $failed; ++$id) $outcomes[$id] = 'failed';
    $pdo = fleet(['broad' => $members], $outcomes, $threshold);
    $log = [];
    fleet_check(fleet_tick($pdo, 0, $log)['status'] === $status, "$failed/$size with remaining devices pending at $threshold% => $status");
    if ($failed === 2 && $size === 3) {
        $message = implode("\n", $log);
        fleet_check(str_contains($message, 'broad') && str_contains($message, '2/3')
            && preg_match('/66\.\d+%/', $message) && str_contains($message, '20%'), 'ring halt log gives scope, fraction, rate and threshold');
    }
}

foreach ([true, false] as $recurring) {
    $kind = $recurring ? 'recurring' : 'one-off';
    $pdo = fleet(['canary' => [1], 'early' => [2], 'broad' => [3]], [1 => 'failed', 2 => 'failed'], 20, $recurring);
    fleet_tick($pdo);
    $ro = fleet_tick($pdo, 1440);
    fleet_check($ro['status'] === 'running' && $ro['current_ring'] === 'early', "$kind advances after its single failed canary bakes");
    $log = [];
    $ro = fleet_tick($pdo, 1441, $log);
    fleet_check($ro['status'] === 'halted' && $ro['current_ring'] === 'early', "$kind halts across two single-device rings");
    fleet_check((int)$pdo->query("SELECT COUNT(*) FROM patch_rollout_targets WHERE ring='broad'")->fetchColumn() === 0
        && !in_array(3, $stepped, true), "$kind halts before broad enrollment or stepping");
    $message = implode("\n", $log);
    fleet_check(str_contains($message, 'run') && str_contains($message, '2/2')
        && preg_match('/100(?:\.0+)?%/', $message) && str_contains($message, '20%'), "$kind logs the run-wide halt");
}

// All worked examples, including the inclusive threshold and the pending part of each denominator.
foreach ([[1,3,false], [1,5,false], [2,3,true], [3,4,true], [2,10,true], [3,10,true],
          [5,20,true], [1,10,false], [1,1,false]] as [$failed, $total, $halt]) {
    $v = patch_rollout_halt_verdict(['broad' => ['failed' => $failed, 'pending' => $total - $failed]], 20);
    fleet_check($halt ? ($v !== null && $v['scope'] === 'broad' && $v['failed'] === $failed && $v['total'] === $total
        && abs($v['pct'] - 100 * $failed / $total) < 0.000001) : $v === null, "helper ring verdict for $failed/$total");
}
$split = ['canary' => ['failed' => 1], 'early' => ['failed' => 1]];
$v = patch_rollout_halt_verdict($split, 20);
fleet_check($v !== null && $v['scope'] === 'run' && $v['failed'] === 2 && $v['total'] === 2 && $v['pct'] == 100,
    'helper returns the run-wide 2/2 verdict');
$split['early']['installing'] = 8;
$v = patch_rollout_halt_verdict($split, 20);
fleet_check($v !== null && $v['scope'] === 'run' && $v['total'] === 10 && $v['pct'] == 20, 'run-wide equality includes in-flight devices');
$split['early']['installed'] = 1;
fleet_check(patch_rollout_halt_verdict($split, 20) === null, '2/11 across rings continues while another device waits to restart');
$v = patch_rollout_halt_verdict(['canary' => ['verified' => 18], 'early' => ['failed' => 2, 'pending' => 1]], 20);
fleet_check($v !== null && $v['scope'] === 'early' && $v['failed'] === 2 && $v['total'] === 3,
    'a hard-hit stage halts even when only 2/21 devices failed across the run');
fleet_check(patch_rollout_halt_verdict([], 0) === null && patch_rollout_halt_verdict(['empty' => ['failed' => 0]], 0) === null,
    'an empty run or ring never halts, even in strict mode');

if ($failedChecks) { echo "$failedChecks failed checks\n"; exit(1); }
echo "SMALL FLEET HALT TESTS PASSED\n";
