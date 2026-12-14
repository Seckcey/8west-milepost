<?php
/**
 * The by-id claim an agent makes after a realtime wake-up, against real MySQL: the REAL api/jobs.php
 * (GET ?job_id=N) and lib/job_rt_claim.php, with their real SQL and row locks. Synthetic data only.
 *
 *   php portal/tests/job_rt_claim_mysql_test.php      (MILEPOST_TEST_DB_* as for the other MySQL tests)
 *
 * The fixture (schema, config, endpoint runner) is the one agent_update_policy_mysql_test.php uses.
 * What matters:
 *   - only this agent's job, only while it is realtime-dispatched (running + delivered_via realtime),
 *     only within 300 s of the push, is handed out, with the portal's type, payload and deadline;
 *   - another tenant's agent, a queued or finished or polled job, an unknown or malformed id and a bad
 *     bearer all get nothing, and no claim ever changes a row;
 *   - the claim takes the job's row lock: it waits for a transaction that holds the row (the portal's
 *     own push) instead of reading around it.
 */
declare(strict_types=1);
require __DIR__ . '/job_delivery_mysql_fixture.php';
function jrc_claim(string $token, $jobId): array {
    $r = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>$token, 'get'=>['job_id'=>$jobId]]);
    if (!is_array($r)) throw new RuntimeException('Claim not JSON: '.substr((string)$r, 0, 300));
    return $r;
}
function jrc_job(int $id): array { global $p; $q = $p->prepare('SELECT * FROM jobs WHERE id=?'); $q->execute([$id]); return $q->fetch(); }
$p->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id IN (1,16,20)");
$t1 = 'synthetic-token-1'; $t16 = 'synthetic-token-16'; $t20 = 'synthetic-token-20';

$p->exec("UPDATE agents SET os_name='Windows 11 Pro' WHERE tenant_id=1 AND id=1");
$p->exec("INSERT INTO inventory(agent_id,data_json,updated_at)
    SELECT id,JSON_OBJECT('system',JSON_OBJECT('os',os_name)),UTC_TIMESTAMP() FROM agents WHERE tenant_id=1 AND id=1");
$restart = jrc_insert(1, 'restart', '', 'running', 'realtime', 'NOW()');
$shell   = jrc_insert(1, 'powershell', 'Get-Service Spooler', 'running', 'realtime', 'NOW()');
$queued  = jrc_insert(1, 'powershell', 'Get-Date', 'queued', 'poll', 'NULL');
$polled  = jrc_insert(1, 'powershell', 'Get-Date', 'running', 'poll', 'NOW()');
$done    = jrc_insert(1, 'powershell', 'Get-Date', 'done', 'realtime', 'NOW()');
$late    = jrc_insert(1, 'powershell', 'Get-Date', 'running', 'realtime', 'NOW() - INTERVAL 301 SECOND');
$other   = jrc_insert(20, 'powershell', 'Get-Date', 'running', 'realtime', 'NOW()');
$before  = $p->query('SELECT id,status,delivered_via,picked_at,finished_at,output FROM jobs ORDER BY id')->fetchAll();

$deadline = static function (int $id) use ($p): int { $q = $p->prepare('SELECT UNIX_TIMESTAMP(picked_at) + 300 FROM jobs WHERE id=?'); $q->execute([$id]); return (int)$q->fetchColumn(); };

$r = jrc_claim($t1, (string)$restart);
au_check(($r['ok'] ?? null) === true && ($r['reason'] ?? null) === 'ok'
    && ($r['job'] ?? null) === ['id'=>$restart, 'job_type'=>'restart', 'payload'=>'', 'not_after'=>$deadline($restart)],
    'a realtime-dispatched job is handed out to its own agent with the portal type, payload and push-time deadline');
$r = jrc_claim($t1, (string)$shell);
au_check(($r['job']['payload'] ?? null) === 'Get-Service Spooler' && ($r['job']['job_type'] ?? null) === 'powershell'
    && $r['job']['not_after'] === $deadline($shell), 'a powershell job is handed out too (no cleanup stop in this fixture)');
au_check(jrc_claim($t1, (string)$restart)['reason'] === 'ok', 'the claim can be repeated: it changes nothing (the agent dedupes by job id)');

foreach ([[$t1, (string)$queued, 'a queued (polling) job'], [$t1, (string)$polled, 'a job the poller already claimed'],
          [$t1, (string)$done, 'a finished job'], [$t1, '999999', 'an unknown job id'],
          [$t16, (string)$restart, 'another agent of the same tenant'], [$t20, (string)$restart, 'an agent of another tenant'],
          [$t1, (string)$other, 'another tenant\'s job']] as [$token, $id, $what]) {
    $r = jrc_claim($token, $id);
    au_check(($r['ok'] ?? null) === true && array_key_exists('job', $r) && $r['job'] === null && $r['reason'] === 'not_claimable', "$what gets nothing");
}
$r = jrc_claim($t1, (string)$late);
au_check($r['job'] === null && $r['reason'] === 'expired', 'a job pushed more than 300 s ago gets nothing');
foreach (['abc', '-1', '5 OR 1=1', ''] as $bad) {
    $r = jrc_claim($t1, $bad);
    au_check($r['job'] === null && $r['reason'] === 'bad_id', 'a malformed job id is refused before any query: '.json_encode($bad));
}
$r = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>'not-a-real-token', 'get'=>['job_id'=>(string)$restart]]);
au_check(is_array($r) && empty($r['ok']) && !array_key_exists('job', $r), 'a bad bearer token gets no job');
$p->exec("UPDATE agents SET capabilities_json='[]' WHERE id=1");
au_check(jrc_claim($t1, (string)$restart)['reason'] === 'job_type_refused', 'an agent whose capability contract does not allow the type gets nothing');
$p->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id=1");
au_check($p->query('SELECT id,status,delivered_via,picked_at,finished_at,output FROM jobs ORDER BY id')->fetchAll() === $before,
    'after every claim above, no job row has changed');

/* ── the row lock: the claim waits for a transaction that holds the job row ── */
$holder = new PDO("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4", $user, $pass, $opts);
$holder->beginTransaction();
$lock = $holder->prepare('SELECT id FROM jobs WHERE id=? FOR UPDATE'); $lock->execute([$restart]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/jobs.php',
    base64_encode(json_encode(['method'=>'GET', 'auth'=>$t1, 'get'=>['job_id'=>(string)$restart]]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fclose($pipes[0]);
usleep(2500000);
au_check(proc_get_status($child)['running'] === true, 'while another transaction holds the job row, the claim waits (it locks the row, it does not read around it)');
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
$r = json_decode($out, true);
au_check($err === '' && is_array($r) && ($r['job']['id'] ?? null) === $restart && $r['reason'] === 'ok', 'and completes with the job once that transaction commits');

/* ── a claim that waited sees the committed state: a job requeued meanwhile is not handed out ── */
$holder->beginTransaction();
$holder->prepare('SELECT id FROM jobs WHERE id=? FOR UPDATE')->execute([$shell]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/jobs.php',
    base64_encode(json_encode(['method'=>'GET', 'auth'=>$t1, 'get'=>['job_id'=>(string)$shell]]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fclose($pipes[0]);
usleep(2500000);
$holder->prepare("UPDATE jobs SET status='queued', picked_at=NULL, delivered_via='poll' WHERE id=?")->execute([$shell]);
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
$r = json_decode($out, true);
au_check($err === '' && is_array($r) && $r['job'] === null && $r['reason'] === 'not_claimable',
    'a job that was requeued to polling while the claim waited is not handed out');
require __DIR__ . '/script_runs_legacy_mysql_cases.php';

// An ordinary poll between rotation and the next heartbeat expires queued Linux work.
require_once $root . '/lib/rt_hello.php';
$linuxJob = jrc_insert(17, 'linux_operation', '{"schema":"milepost.native_job.v1","operation":"diagnostics","args":{},"timeout_seconds":30}', 'queued', 'poll', 'NULL');
$p->prepare("UPDATE agents SET agent_version='0.3.0', capabilities_json=? WHERE id=17")
    ->execute([mp_enroll_capabilities_json('0.3.0', 'linux')]);
$poll = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>'synthetic-token-17']);
$expired = jrc_job($linuxJob);
au_check(json_decode(au_agent(17)['capabilities_json'], true) === [MP_TOKEN_ROTATED_MARKER]
    && ($poll['ok'] ?? false) && $poll['job'] === null && $expired['status'] === 'expired'
    && $expired['output'] === 'Refused by the agent platform and capability contract.',
    'a marker-only Linux poll expires a queued linux_operation before delivery');
echo "Job realtime claim and script-run compatibility MySQL: $checks checks passed\n";
