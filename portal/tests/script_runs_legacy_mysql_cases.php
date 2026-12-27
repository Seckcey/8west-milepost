<?php
/** PR 2a-i, using the real controllers in job_rt_claim_mysql_test.php's disposable fixture. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || getenv('CI') !== 'true'
    || !in_array((string)getenv('MILEPOST_TEST_DB_HOST'), ['127.0.0.1', 'localhost'], true)
    || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D', (string)getenv('MILEPOST_TEST_DB_NAME'))
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES' || !isset($root, $schema, $p)) exit(2);
require_once __DIR__ . '/script_run_writer_scan.php';
require_once __DIR__ . '/lan_install_mysql_fixture.php';
require_once $root . '/lib/self_healing.php';
require_once $root . '/lib/customer_security_installations.php';
require_once $root . '/lib/customer_security_order_recovery.php';
require_once $root . '/lib/customer_device_operations.php';
require_once $root . '/lib/endpoint_shell_alert.php';
require_once $root . '/lib/job_rt_claim.php';
require_once $root . '/lib/tools.php';
$inventory = sr_scan_repository(dirname(__DIR__, 2));
$manifest = json_decode(file_get_contents(__DIR__ . '/script_run_writers.json'), true, 512, JSON_THROW_ON_ERROR);
sr_scan_verify($inventory, $manifest);
$legacySignatures = array_column(array_filter($manifest, static fn(array $w): bool => $w['handling'] === 'exclude'), 'signature');
$inventory = array_values(array_filter($inventory, static fn(array $w): bool => in_array($w['signature'], $legacySignatures, true)));
$connect = static fn() => new PDO("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4", $user, $pass, $opts);
// Each phase uses a new connection/request: request-local negative probes are never reused across DDL.
// Ordinary receipts consult the existing attribution table even without multi-computer run storage.
mp_test_execute_sql_file($p, mp_test_migration('2026-07-29_phase6a_script_signal.sql'));
$p->exec('DELETE FROM jobs');
// The service refusal and the reviewed install writer run against the real, post-P1 ENUM.
li_test_apply_job_enum($p);
// The legacy-writer matrix also executes the transfer receipt against linked and unlinked jobs.
$transferSql = file_get_contents(mp_test_migration('2026-12-10_file_transfers.sql'));
foreach (mp_test_sql_statements($transferSql) as $statement) {
    if (preg_match('/^ALTER TABLE jobs\b/im',$statement)) $p->exec($statement);
}
mp_test_execute_sql_file($p, mp_test_migration('2026-12-22_computer_rename.sql'));
mp_test_execute_sql_file($p, mp_test_migration('2026-12-26_job_launch.sql'));
$p->exec('ALTER TABLE agents ADD COLUMN site_id INT NULL, ADD COLUMN group_id INT NULL');
$p->exec("ALTER TABLE tenants ADD COLUMN name VARCHAR(80) NOT NULL DEFAULT 'Synthetic tenant'");
$p->exec('CREATE TABLE automations(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_enabled INT,match_severity VARCHAR(20),scope_type VARCHAR(20),scope_id INT)');
$p->exec('CREATE TABLE automation_runs(id INT UNSIGNED PRIMARY KEY,automation_id INT UNSIGNED,agent_id INT UNSIGNED,job_id INT UNSIGNED,alert_id INT)');
$p->exec('CREATE TABLE automation_v2_policies(automation_id INT UNSIGNED PRIMARY KEY)');
$p->exec('CREATE TABLE alerts(id INT UNSIGNED PRIMARY KEY,agent_id INT UNSIGNED,status VARCHAR(20),rule_key VARCHAR(50),metric_key VARCHAR(50),instance VARCHAR(50),severity VARCHAR(20))');
$p->exec('CREATE TABLE automation_run_outcomes(automation_run_id INT UNSIGNED PRIMARY KEY,outcome_state VARCHAR(30),created_at DATETIME,approval_fingerprint CHAR(64),trigger_rule_key VARCHAR(50),trigger_metric_key VARCHAR(50),trigger_instance VARCHAR(50),verification_timeout_min INT)');
$p->exec("INSERT INTO automations VALUES(9001,1,1,'any','all',NULL)");
$p->exec('INSERT INTO automation_runs VALUES(9001,9001,1,9000,NULL)');

/** Baseline and guarded statements must match on legacy rows and affect NO linked evidence. */
function sr_writer_matrix(PDO $db, array $inventory, bool $column, bool $storage): void
{
    $db->exec('SET timestamp=1800000000');
    $db->exec('CREATE TABLE repair_executions(generation INT PRIMARY KEY,tenant_id INT,agent_id INT,job_id INT,delivered_at DATETIME NULL,refused_at DATETIME NULL,expires_at DATETIME)');
    $db->exec("INSERT INTO repair_executions VALUES(9001,1,1,9000,NULL,NULL,'2001-01-01')");
    $db->exec("INSERT INTO jobs(id,agent_id,job_type,payload,status) VALUES(9000,1,'powershell','synthetic script','queued')");
    $snapshot = static function () use ($db, $storage): array {
        $rows = [$db->query('SELECT * FROM jobs WHERE id=9000')->fetch(), $db->query('SELECT * FROM repair_executions')->fetchAll()];
        if ($storage) { $rows[] = $db->query('SELECT * FROM script_runs')->fetchAll(); $rows[] = $db->query('SELECT * FROM script_run_targets')->fetchAll(); }
        return $rows;
    };
    foreach ($inventory as $writer) {
        if ($writer['context'] !== 'patch_restart_expire') continue;
        foreach (['powershell', 'cmd'] as $shell) $inventory[] = $writer + ['test_type' => $shell];
    }
    foreach ($inventory as $writer) {
        $sql = str_replace(['{{mp_short_job_running_timeout_minutes}}', '{{bd_install_running_minutes}}', '{{$marks}}'], ['15', '60', '?'], $writer['sql']);
        if (str_contains($sql, '{{')) throw new RuntimeException('Unreviewed dynamic SQL in fixture');
        $where = preg_split('/\bwhere\b/', $sql, 2)[1];
        preg_match('/(?:j\.)?status\s*(?:=|in\s*\()\s*[\'"]([a-z]+)[\'"]/', $where, $statusMatch);
        $status = $statusMatch[1] ?? 'queued';
        $type = str_contains($sql, 'interval 90 minute') ? 'patch_install' : 'powershell';
        if ($writer['context'] === 'patch_restart_expire') $type = $writer['test_type'] ?? 'restart';
        if (str_contains($where, 'job_type="lan_install"')) $type = 'lan_install';
        if (str_contains($where, 'job_type="bitdefender_install"')) $type = 'bitdefender_install';
        if ($writer['context'] === 'patch_stop_refuse_realtime_install') $type = 'patch_install';
        if ($writer['context'] === 'ft_write_job') $type = 'file_pull';
        if ($writer['context'] === 'cr_refuse_job') $type = 'computer_rename';
        $reset = static function (?int $link) use ($db, $column, $status, $type, $writer): void {
            $db->prepare("UPDATE jobs SET job_type=?,status=?,exit_code=NULL,output=NULL,launch=NULL,finished_at=NULL,
                picked_at=" . ($status === 'queued' ? 'NULL' : "'2001-01-01'") . ",delivered_via='realtime'"
                . ($column ? ',script_run_id=?' : '') . ' WHERE id=9000')->execute($column ? [$type, $status, $link] : [$type, $status]);
            if ($writer['context']==='execution_review_apply') $db->exec("UPDATE jobs SET delivered_via='poll' WHERE id=9000");
            $db->exec('UPDATE repair_executions SET refused_at=NULL');
        };
        $params = [];
        foreach (str_split($sql) as $offset => $char) if ($char === '?') {
            $prefix = substr($sql, 0, $offset);
            if (preg_match('/([a-z_][a-z0-9_.]*)\s*=\s*$/', $prefix, $match)) {
                $field = $match[1]; $columnName = substr($field, strrpos('.' . $field, '.'));
                $params[] = match ($columnName) {
                    'id' => match ($field) { 'ar.id' => 9001, 'a.id' => 1, default => 9000 },
                    'agent_id', 'tenant_id' => 1,
                    'job_type' => $type,
                    'client_id' => 10, // Agent 1 belongs to this client in the writer matrix.
                    'status' => str_contains($prefix, 'where') ? $status : 'done',
                    'exit_code' => 0,
                    'output' => 'synthetic result',
                    'launch' => '{"way": "encoded"}',
                    'finished_at' => '2027-01-15 08:00:00',
                    default => throw new RuntimeException('Unknown writer parameter: ' . $field),
                };
            } elseif (preg_match('/job_type not in\s*\(\s*$/', $prefix)) $params[] = 'inventory';
            else throw new RuntimeException('Unknown dynamic writer parameter');
        }
        $reset(null);
        $db->beginTransaction();
        $old = $db->prepare(str_replace('/*script_run_legacy*/', '', $sql)); $old->execute($params);
        au_check($old->rowCount() > 0, 'writer fixture reaches original mutation: ' . $writer['file'] . ':' . $writer['context']);
        $expected = $snapshot(); $db->rollBack();
        $db->beginTransaction();
        $guarded = $db->prepare(script_runs_legacy_sql($db, $sql, $writer['alias'])); $guarded->execute($params);
        au_check($snapshot() === $expected, 'legacy behavior unchanged: ' . $writer['signature']); $db->rollBack();
        if ($column) {
            $reset(7000); $before = $snapshot();
            $guarded->execute($params);
            au_check($guarded->rowCount() === 0 && $snapshot() === $before, 'linked job and all related evidence unchanged: ' . $writer['signature']);
        }
    }
    $db->exec('DELETE FROM jobs WHERE id=9000');
    $db->exec('DROP TABLE repair_executions');
    $db->exec('SET timestamp=DEFAULT');
}

/** Actual ordinary controllers: queued count, claim, by-id handoff and delivered result. */
function sr_ordinary_routes(string $stage): void
{
    global $p;
    $p->exec('DELETE FROM jobs');
    $id = jrc_insert(1, 'restart', '', 'queued', 'poll', 'NULL');
    $heartbeat = au_heartbeat(1, '1.24.0', ['powershell_jobs']);
    au_check(($heartbeat['ok'] ?? false) && $heartbeat['pending_jobs'] === 1, "$stage: ordinary heartbeat");
    $claim = au_page('api/jobs.php', ['method' => 'GET', 'auth' => 'synthetic-token-1']);
    au_check(($claim['job']['id'] ?? null) === $id && jrc_job($id)['status'] === 'running', "$stage: ordinary poll claim");
    $receipt = au_page('api/jobs.php', ['method' => 'POST', 'auth' => 'synthetic-token-1'], ['job_id' => $id, 'status' => 'done', 'exit_code' => 0, 'output' => 'Synthetic result']);
    au_check(($receipt['ok'] ?? false) && jrc_job($id)['exit_code'] === 0, "$stage: ordinary result");
    $rt = jrc_insert(1, 'restart', '', 'running', 'realtime', 'NOW()');
    au_check(jrc_claim('synthetic-token-1', (string)$rt)['reason'] === 'ok', "$stage: ordinary by-id claim");
    $p->exec('DELETE FROM jobs');
}

/** Actual service routes with a synthetic authenticated service, retaining real tenant/job gates. */
mkdir($root . '/public/api/svc', 0700, true);
foreach (['job_result', 'job_requeue'] as $route) copy(__DIR__ . '/../public/api/svc/' . $route . '.php', $root . '/public/api/svc/' . $route . '.php');
file_put_contents($root . '/lib/svc_auth.php', "<?php require_once __DIR__.'/bootstrap.php'; function require_service(): void {}\n");

function sr_service_routes(string $stage, bool $linked): void
{
    global $p;
    foreach (['job_requeue', 'job_result'] as $route) {
        $id = jrc_insert(1, 'restart', 'synthetic service', 'running', 'realtime', 'NOW()');
        if ($linked) $p->exec('UPDATE jobs SET script_run_id=7000 WHERE id=' . $id);
        $before = jrc_job($id);
        $r = au_page('api/svc/' . $route . '.php', ['method' => 'POST'], ['agent_id' => 1, 'tenant_id' => 1, 'job_id' => $id, 'status' => 'done', 'exit_code' => 0, 'output' => 'Synthetic service result']);
        if ($linked) au_check(($r['ok'] ?? null) === false && ($r['error'] ?? '') === 'Polling result required' && jrc_job($id) === $before, "$stage: linked $route refuses before mutations");
        else au_check(($r['ok'] ?? false) && jrc_job($id)['status'] === ($route === 'job_requeue' ? 'queued' : 'done'), "$stage: ordinary $route");
        $p->exec('DELETE FROM jobs WHERE id=' . $id);
    }
    if (!$linked) {
        $id = jrc_insert(1, 'powershell', 'synthetic poll', 'running', 'poll', 'NOW()');
        $before = jrc_job($id);
        $r = au_page('api/svc/job_requeue.php', ['method'=>'POST'], ['agent_id'=>1,'tenant_id'=>1,'job_id'=>$id]);
        au_check(($r['requeued'] ?? null) === false && ($r['refused'] ?? null) === false && jrc_job($id) === $before,
            "$stage: realtime requeue never clears a poll pickup");
        $p->exec('DELETE FROM jobs WHERE id=' . $id);
        $id = jrc_insert(1, 'lan_install', '{}', 'running', 'poll', 'NOW()');
        $before = jrc_job($id);
        $r = au_page('api/svc/job_result.php', ['method'=>'POST'], ['agent_id'=>1,'tenant_id'=>1,'job_id'=>$id,
            'status'=>'done','exit_code'=>0,'output'=>'synthetic unfiltered result']);
        au_check(($r['error'] ?? '') === 'Polling result required' && jrc_job($id) === $before,
            "$stage: polling-only install refuses the service result before storing output");
        $p->exec('DELETE FROM jobs WHERE id=' . $id);
    }
}

function sr_linked_routes(string $stage): void
{
    global $p;
    $id = jrc_insert(1, 'restart', 'synthetic linked', 'queued', 'realtime', 'NULL');
    $p->exec('UPDATE jobs SET script_run_id=7000 WHERE id=' . $id); $before = jrc_job($id);
    au_check(au_heartbeat(1, '1.24.0', ['powershell_jobs'])['pending_jobs'] === 0, "$stage: no linked heartbeat hint");
    $poll = au_page('api/jobs.php', ['method' => 'GET', 'auth' => 'synthetic-token-1']);
    au_check(($poll['ok'] ?? false) && $poll['job'] === null && jrc_job($id) === $before, "$stage: linked poll skipped");
    $p->exec("UPDATE jobs SET status='running',picked_at=NOW()-INTERVAL 2 HOUR WHERE id=$id"); $before = jrc_job($id);
    au_page('api/jobs.php', ['method' => 'GET', 'auth' => 'synthetic-token-1']);
    au_check(jrc_job($id) === $before, "$stage: timeout sweep preserves linked evidence");
    au_check(jrc_claim('synthetic-token-1', (string)$id)['reason'] === 'polling_required', "$stage: forged realtime provenance refused");
    $r = au_page('api/jobs.php', ['method' => 'POST', 'auth' => 'synthetic-token-1'], ['job_id' => $id, 'status' => 'done', 'exit_code' => 0]);
    au_check(($r['ok'] ?? null) === false && jrc_job($id) === $before, "$stage: orphan linked receipt cannot bypass canonical delivery evidence");
    $p->exec('DELETE FROM jobs WHERE id=' . $id);
    sr_service_routes($stage, true);
}

foreach (['absent', 'column_only', 'partial', 'complete'] as $stage) {
    if ($stage === 'column_only') $p->exec('ALTER TABLE jobs ADD COLUMN script_run_id INT UNSIGNED NULL');
    if ($stage === 'partial') $p->exec('CREATE TABLE script_runs(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED)');
    if ($stage === 'complete') {
        $p->exec('DROP TABLE script_runs');
        $source = file_get_contents(__DIR__ . '/../db/schema.sql');
        preg_match('/CREATE TABLE IF NOT EXISTS scripts \([\s\S]*?\) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;/', $source, $scripts);
        $p->exec($scripts[0]);
        mp_test_execute_sql_file($p, mp_test_migration('2026-11-15_multi_computer_script_runs.sql'));
        $p->exec("INSERT INTO script_runs(id,tenant_id,creator_snapshot_json,request_key,request_sha256,script_name,script_description,
            script_version,script_language,script_platform,script_risk,script_sha256,approval_fingerprint,approval_snapshot_json,
            script_body,selection_json,target_count,offline_policy,phase,expires_at,admission_actor_json)
            VALUES(7000,1,'{}','00000000-0000-4000-8000-000000007000',REPEAT('a',64),'Synthetic','Synthetic',1,'powershell','windows','low',
                REPEAT('b',64),REPEAT('c',64),'{}','synthetic','{}',1,'wait','active','2030-01-01','{}')");
        $p->exec("INSERT INTO script_run_targets(run_id,tenant_id,agent_id,agent_uid_snapshot,computer_name,client_name,credential_sha256,job_id)
            VALUES(7000,1,1,'synthetic','Synthetic computer','Synthetic client',REPEAT('d',64),9000)");
    }
    $probe = $connect();
    au_check(script_runs_storage_available($probe) === ($stage === 'complete'), "$stage: correct independent full-storage probe");
    au_check(script_runs_job_column($probe) === ($stage !== 'absent'), "$stage: correct independent link-column probe");
    foreach ([false, true] as $enabled) {
        $config['script_runs'] = ['enabled' => $enabled]; au_config_save();
        sr_ordinary_routes($stage . ($enabled ? '/on' : '/off'));
        sr_service_routes($stage, false);
        if ($stage !== 'absent') sr_linked_routes($stage);
    }
    $config['script_runs'] = ['enabled' => false]; au_config_save();
    sr_writer_matrix($connect(), $inventory, $stage !== 'absent', $stage === 'complete');
    // The lifecycle predicate must also work without parent/target storage.
    if ($stage === 'absent') {
        script_runs_assert_legacy_tenant($probe, 1);
        au_check(true, 'absent schema does not block legacy tenant lifecycle');
    } else {
        $history = jrc_insert(1, 'powershell', 'synthetic linked history', 'done', 'poll', 'NOW()');
        $p->exec("UPDATE jobs SET script_run_id=7000,exit_code=0 WHERE id=$history");
        script_runs_assert_legacy_tenant($probe, 1);
        au_check(true, "$stage: settled history permits tenant lifecycle");
        $p->exec("UPDATE jobs SET status='running',exit_code=NULL WHERE id=$history");
        try { script_runs_assert_legacy_tenant($probe, 1); throw new LogicException('Unsettled linked history accepted'); }
        catch (ScriptRunLinkedJob) { au_check(true, "$stage: unsettled history still refuses lifecycle"); }
        $p->exec('DELETE FROM jobs WHERE id=' . $history);
    }
}

// Real helper refusals happen before callbacks, repair receipts or domain mutations.
$db = $connect();
$linked = jrc_insert(1, 'powershell', 'synthetic linked', 'queued', 'poll', 'NULL');
$p->exec('UPDATE jobs SET script_run_id=7000 WHERE id=' . $linked);
$row = ['job_id' => $linked, 'agent_id' => 1];
$db->exec('CREATE TABLE customer_security_installations(id INT PRIMARY KEY,tenant_id INT,order_id INT,agent_id INT,job_id INT)');
$db->prepare('INSERT INTO customer_security_installations VALUES(1,1,1,1,?)')->execute([$linked]);
$db->exec("CREATE TABLE repair_executions(generation INT PRIMARY KEY,tenant_id INT,agent_id INT,job_id INT,session_id INT,
    owner_kind VARCHAR(20) NOT NULL DEFAULT 'operator',owner_token CHAR(64) NOT NULL,
    delivered_at DATETIME NULL,refused_at DATETIME NULL)");
$db->prepare('INSERT INTO repair_executions(generation,tenant_id,agent_id,job_id,session_id,owner_token)
    VALUES(1,1,1,?,1,SHA2(1,256))')->execute([$linked]);
$domainBefore = [$db->query('SELECT * FROM customer_security_installations')->fetchAll(), $db->query('SELECT * FROM repair_executions')->fetchAll()];
$db->exec('CREATE TABLE tool_invocations(id INT PRIMARY KEY,job_id INT,status VARCHAR(20),reason VARCHAR(100),decided_at DATETIME NULL)');
$db->prepare("INSERT INTO tool_invocations VALUES(1,?,'dispatched','synthetic',NULL)")->execute([$linked]);
$toolsBefore = $db->query('SELECT * FROM tool_invocations')->fetchAll();
$before = $p->query('SELECT * FROM jobs')->fetchAll();
$auditBefore = $p->query('SELECT * FROM audit_log')->fetchAll();
$callback = false;
$effects = [
    'realtime effect' => static fn() => mp_job_active_tenant_effect($db, 1, $linked, static function () use (&$callback) { $callback = true; }),
    'demotion' => static fn() => mp_job_demote_to_poll($db, $linked),
    'shell binding' => static fn() => endpoint_shell_alert_binding($db, $row),
    'shell start' => static fn() => endpoint_shell_alert_start($db, $row),
    'shell completion/expiry' => static fn() => endpoint_shell_alert_settle($db, $row),
    'background receipt' => static fn() => endpoint_shell_background_result($db, 1, $linked, static function () use (&$callback) { $callback = true; }),
    'installation claim' => static fn() => mp_csi_claim($db, $row, ['id' => $linked]),
    'installation result' => static fn() => mp_csi_report($db, $row, [], true),
    'installation supersession' => static fn() => mp_cso_recovery_safe($db, ['tenant_id' => 1, 'id' => 1, 'agent_id' => 1], true),
    'customer operation job' => static fn() => mp_co_job($db, $row, $linked),
    'native result' => static fn() => mp_native_result($db, ['id' => 1], $linked, 'done', 0, 'synthetic'),
    'automation refusal' => static fn() => self_healing_v2_claim_refusal_apply($db, $row, []),
    'automation receipt' => static fn() => self_healing_v2_job_completion_update($db, $linked, 1),
    'tenant lifecycle' => static fn() => script_runs_assert_legacy_tenant($db, 1),
    'tool expiry' => static fn() => tool_invocation_expire_for_job($db, $linked),
];
foreach ($effects as $label => $call) {
    try { $call(); throw new LogicException('Linked helper accepted: ' . $label); }
    catch (ScriptRunLinkedJob) { au_check(true, 'linked helper refused before side effects: ' . $label); }
}
foreach (['self_healing_v2_apply_abandoned_job_row', 'self_healing_v2_apply_job_row'] as $helper) {
    $skipped = $helper($db, ['confirmed_job_id' => $linked, 'outcome_state' => 'dispatched'], time());
    au_check($skipped === ['updated' => false, 'state' => 'dispatched', 'reason_code' => 'script_run_linked'], 'sweep row skips before side effects: ' . $helper);
}
au_check(!repair_execution_claim($db, $linked, 1), 'linked repair claim refused before repair locks/writes');
au_check(!mp_native_claim_allowed($db, ['id' => 1], ['id' => $linked]), 'forged native claimant refused');
au_check(native_update_claim_deferred($db, ['id' => 1], ['id' => $linked]), 'native update cannot authorize a linked job');
au_check(!$callback && $p->query('SELECT * FROM jobs')->fetchAll() === $before
    && $p->query('SELECT * FROM audit_log')->fetchAll() === $auditBefore, 'callbacks and linked history unchanged');
au_check([$db->query('SELECT * FROM customer_security_installations')->fetchAll(), $db->query('SELECT * FROM repair_executions')->fetchAll()] === $domainBefore,
    'installation and repair records unchanged by helper refusals');

// Mixed sweeps must preserve every linked row and continue through ordinary work.
$linkedDone = jrc_insert(1, 'powershell', 'synthetic linked result', 'done', 'poll', 'NOW()');
$ordinary = jrc_insert(1, 'powershell', 'synthetic ordinary sweep', 'queued', 'poll', 'NULL');
$p->exec("UPDATE jobs SET script_run_id=7001,exit_code=0,finished_at=NOW() WHERE id=$linkedDone");
$db->prepare('INSERT INTO repair_executions(generation,tenant_id,agent_id,job_id,session_id,owner_token)
    VALUES(2,1,1,?,1,SHA2(2,256)),(3,1,1,?,1,SHA2(3,256))')->execute([$linkedDone, $ordinary]);
$linkedBefore = $db->query("SELECT * FROM jobs WHERE id IN ($linked,$linkedDone) ORDER BY id")->fetchAll();
$repairBefore = $db->query('SELECT * FROM repair_executions WHERE generation IN (1,2) ORDER BY generation')->fetchAll();
$runBefore = [$db->query('SELECT * FROM script_runs ORDER BY id')->fetchAll(), $db->query('SELECT * FROM script_run_targets ORDER BY run_id,agent_id')->fetchAll()];
$logFile = $root . '/script-run-sweep.log';
$previousLog = ini_get('error_log');
ini_set('error_log', $logFile);
try {
    au_check(westy_queue_unsettled($db, ['agent_id' => 1, 'session_id' => 1], true), 'Westy retains linked work as unsettled without aborting cancellation sweep');
    au_check(jrc_job($ordinary)['status'] === 'expired'
        && $db->query('SELECT refused_at FROM repair_executions WHERE generation=3')->fetchColumn() !== null, 'Westy continues cancellation of ordinary work after linked rows');
    au_check($db->query('SELECT * FROM repair_executions WHERE generation IN (1,2) ORDER BY generation')->fetchAll() === $repairBefore, 'Westy preserves linked reservations');

    $db->exec('ALTER TABLE alerts ADD COLUMN resolved_at DATETIME NULL');
    $db->exec('CREATE TABLE alert_state(agent_id INT,rule_key VARCHAR(50),breach_level VARCHAR(20),last_eval_at DATETIME)');
    $db->exec("ALTER TABLE automation_run_outcomes ADD COLUMN reason_code VARCHAR(40) NOT NULL DEFAULT 'none',
        ADD COLUMN job_terminal_at DATETIME NULL, ADD COLUMN verification_due_at DATETIME NULL,
        ADD COLUMN evidence_observed_at DATETIME NULL, ADD COLUMN terminal_at DATETIME NULL,
        ADD COLUMN updated_at DATETIME NULL");
    $db->prepare('INSERT INTO automation_runs(id,automation_id,agent_id,job_id,alert_id) VALUES(9002,9001,1,?,NULL),(9003,9001,1,?,NULL),(9004,9001,1,?,NULL)')->execute([$linked, $linkedDone, $ordinary]);
    $db->exec("INSERT INTO automation_run_outcomes(automation_run_id,outcome_state,created_at,verification_timeout_min)
        VALUES(9002,'dispatched','2001-01-01',5),(9003,'dispatched','2001-01-01',5),(9004,'dispatched','2001-01-01',5)");
    $outcomesBefore = $db->query('SELECT * FROM automation_run_outcomes WHERE automation_run_id IN (9002,9003) ORDER BY automation_run_id')->fetchAll();
    $p->exec("UPDATE jobs SET status='queued',finished_at=NULL WHERE id=$ordinary");
    $sweep = self_healing_v2_outcomes_reconcile_tenant($db, 100, time());
    au_check($sweep === ['attempted' => 3, 'updated' => 1, 'unchanged' => 2, 'failed' => 0], 'self-healing skips linked rows without failures and processes ordinary work');
    au_check(jrc_job($ordinary)['status'] === 'expired'
        && $db->query('SELECT outcome_state FROM automation_run_outcomes WHERE automation_run_id=9004')->fetchColumn() === 'failed', 'ordinary abandoned job and outcome still settle');
    au_check($db->query('SELECT * FROM automation_run_outcomes WHERE automation_run_id IN (9002,9003) ORDER BY automation_run_id')->fetchAll() === $outcomesBefore, 'linked automation evidence stays unchanged');
} finally {
    ini_set('error_log', (string)$previousLog);
}
$sweepLog = file_get_contents($logFile);
au_check(substr_count($sweepLog, 'Westy queue sweep skipped linked script-run jobs') === 1
    && substr_count($sweepLog, 'Self-healing sweep skipped linked script-run jobs') === 1, 'each sweep logs once for multiple linked rows');
unlink($logFile);
au_check($db->query("SELECT * FROM jobs WHERE id IN ($linked,$linkedDone) ORDER BY id")->fetchAll() === $linkedBefore
    && [$db->query('SELECT * FROM script_runs ORDER BY id')->fetchAll(), $db->query('SELECT * FROM script_run_targets ORDER BY run_id,agent_id')->fetchAll()] === $runBefore, 'sweeps preserve linked jobs, runs and targets');
$db->exec('DELETE FROM automation_run_outcomes WHERE automation_run_id IN (9002,9003,9004)');
$db->exec('DELETE FROM automation_runs WHERE id IN (9002,9003,9004)');
$db->exec('DELETE FROM repair_executions WHERE generation IN (2,3)');
$p->exec("DELETE FROM jobs WHERE id IN ($linkedDone,$ordinary)");

// Settled linked history is not a permanent tenant lifecycle ban, including
// link-column-only schemas. Unknown delivered results still need the delegate.
foreach ([
    ['queued', null, null, true], ['running', null, '2001-01-01', true],
    ['done', 0, '2001-01-01', false], ['error', 1, '2001-01-01', false],
    ['done', null, '2001-01-01', true], ['error', null, '2001-01-01', true],
    ['expired', null, null, false], ['expired', null, '2001-01-01', true],
] as [$status, $exitCode, $pickedAt, $blocked]) {
    $p->prepare('UPDATE jobs SET status=?,exit_code=?,picked_at=? WHERE id=?')->execute([$status, $exitCode, $pickedAt, $linked]);
    $refused = false;
    try { script_runs_assert_legacy_tenant($db, 1); } catch (ScriptRunLinkedJob) { $refused = true; }
    au_check($refused === $blocked, 'tenant lifecycle unsettled predicate: ' . $status . '/' . ($exitCode ?? 'NULL') . '/' . ($pickedAt ?? 'unsent'));
}
$p->prepare('UPDATE jobs SET picked_at=NULL,exit_code=NULL WHERE id=?')->execute([$linked]);
$p->exec("UPDATE jobs SET status='expired' WHERE id=$linked");
au_page('api/jobs.php', ['method' => 'GET', 'auth' => 'synthetic-token-1']);
au_check($db->query('SELECT * FROM tool_invocations')->fetchAll() === $toolsBefore, 'poll tool-expiry sweep skips forged linked tool provenance');
$foreignLink = jrc_insert(20, 'powershell', 'synthetic forged tenant link', 'queued', 'poll', 'NULL');
$p->exec('UPDATE jobs SET script_run_id=7000 WHERE id=' . $foreignLink);
$ownership = [$db->query('SELECT * FROM tenants ORDER BY id')->fetchAll(), $db->query('SELECT * FROM agents ORDER BY id')->fetchAll()];
try { mp_tenant_lifecycle_atomic($db, 2, 'suspend', static function () use (&$callback) { $callback = true; }); throw new LogicException('Linked tenant reclaimed'); }
catch (ScriptRunLinkedJob) { au_check(true, 'real tenant lifecycle refuses before domain writes and agent reassignment'); }
au_check(!$callback && [$db->query('SELECT * FROM tenants ORDER BY id')->fetchAll(), $db->query('SELECT * FROM agents ORDER BY id')->fetchAll()] === $ownership,
    'linked tenant refusal leaves tenant/agent ownership unchanged');

// A different tenant's unsettled job must not block either real lifecycle operation.
// Supply the ordinary lifecycle surfaces absent from this job-focused fixture.
foreach ([
    "ALTER TABLE agents ADD COLUMN origin_tenant_id INT UNSIGNED NULL, ADD COLUMN origin_client_id INT UNSIGNED NULL,
        ADD COLUMN origin_client_name VARCHAR(128) NOT NULL DEFAULT '', ADD COLUMN reclaimed_at DATETIME NULL",
    'ALTER TABLE tool_invocations ADD COLUMN agent_id INT UNSIGNED NULL',
    'CREATE TABLE alert_deliveries(tenant_id INT UNSIGNED,status VARCHAR(20),last_error TEXT) ENGINE=InnoDB',
    'CREATE TABLE svc_outbox(tenant_id INT UNSIGNED,attempts INT,max_attempts INT,last_error TEXT,next_attempt_at DATETIME,delivered_at DATETIME) ENGINE=InnoDB',
    'CREATE TABLE patch_rollout_schedules(tenant_id INT UNSIGNED,is_enabled INT) ENGINE=InnoDB',
] as $sql) $db->exec($sql);
// clients.id is not auto-incrementing here and is already referenced by foreign keys.
// Seed the reserved reclaim client explicitly so lifecycle can reuse it without DDL.
$db->prepare('INSERT INTO clients (id,tenant_id,name,notes) VALUES (30,?,?,?)')->execute([
    MP_SINGLE_TENANT_ID, MP_HOUSE_RECLAIM_CLIENT_NAME, MP_HOUSE_RECLAIM_CLIENT_NOTE,
]);
$p->exec('DELETE FROM jobs WHERE id=' . $foreignLink);
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,exit_code=NULL WHERE id=$linked");
$unsettledBefore = jrc_job($linked);
foreach (['suspend' => 'suspended', 'close' => 'closed'] as $action => $status) {
    $audited = false;
    $result = mp_tenant_lifecycle_atomic($db, 2, $action,
        static function (array $tenant, string $done) use (&$audited, $action): void {
            $audited = (int)$tenant['id'] === 2 && $done === $action;
        });
    au_check($audited && $result['status'] === $status
        && $db->query('SELECT status FROM tenants WHERE id=2')->fetchColumn() === $status
        && !$db->inTransaction(), "tenant 1 unsettled job does not block tenant 2 $action");
    au_check(jrc_job($linked) === $unsettledBefore, "tenant 2 $action preserves tenant 1 unsettled linked job");
}
$p->exec('ALTER TABLE script_run_targets DROP INDEX idx_script_run_targets_agent_state');
au_check(!script_runs_storage_available($connect()) && script_runs_job_column($connect()), 'missing required index refuses full storage but retains link ownership');
$p->exec('ALTER TABLE script_run_targets ADD INDEX idx_script_run_targets_agent_state(agent_id,state,last_considered_at,run_id)');
$p->exec('ALTER TABLE script_run_targets DROP COLUMN result_sha256');
au_check(!script_runs_storage_available($connect()) && script_runs_job_column($connect()), '1054 partial target storage retains independent ownership');
echo 'Script-run legacy compatibility: all '.count($inventory)." writers, four schema states, both switch values and helper refusals checked\n";
