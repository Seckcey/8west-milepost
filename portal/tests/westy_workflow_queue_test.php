<?php
/** Execute the actual cron with real workflow/tenancy code and isolated driver edges. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$checks=0;
function queue_check(bool $condition,string $name): void {
    global $checks;
    if (!$condition) throw new RuntimeException($name);
    $checks++;
}
function queue_php(string $path, string ...$args): array {
    // No runtime config is copied. Disabling curl additionally prevents an accidental send.
    $process=proc_open([PHP_BINARY,'-d','allow_url_fopen=0','-d','disable_functions=curl_init',$path,...$args],
        [0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if (!is_resource($process)) throw new RuntimeException('Fixture process unavailable');
    fclose($pipes[0]); $out=stream_get_contents($pipes[1]); $err=stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return ['code'=>proc_close($process),'out'=>$out,'err'=>$err];
}
$temp=sys_get_temp_dir().'/mp-westy-queue-'.bin2hex(random_bytes(8));
mkdir($temp.'/lib',0700,true); mkdir($temp.'/cron',0700,true);
$pdo=null;
try {
    foreach (['tenancy.php','script_runs.php','westy_workflow.php','westy_workflow_continuation.php','westy_repair_continuation.php','westy_takeback.php','endpoint_shell_policy.php','westy_workflow_policy.php','westy_workflow_learning.php','westy_queue_policy.php','westy_alert_queue.php','westy_capability_policy.php','westy_automatic_queue.php','automation_alert_age.php','westy_hardware.php','westy_hardware_contract.php','ai_staff.php','westy_stop.php',
        'baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php'] as $file) copy(__DIR__.'/../lib/'.$file,$temp.'/lib/'.$file);
    copy(__DIR__.'/../cron/westy_workflow.php',$temp.'/cron/westy_workflow.php');
    copy(__DIR__.'/../lib/repair_settlement.php',$temp.'/lib/repair_settlement.php');
    copy(__DIR__.'/../lib/execution_review.php',$temp.'/lib/execution_review.php');
    $repair = str_replace('function repair_execution_expire_stale_queue_tick(',
        'function fixture_unused_queue_tick(',file_get_contents(__DIR__.'/../lib/repair_execution.php'),$replaced);
    queue_check($replaced===1,'The SQLite workflow fixture substitutes only the MySQL queue pass');
    file_put_contents($temp.'/lib/repair_execution.php',$repair."\n".<<<'PHP'
function repair_execution_expire_stale_queue_tick(PDO $pdo, int $limit=100): array {
    return ['expired'=>0,'computers'=>0,'skipped'=>0,'errors'=>0];
}
PHP);
    copy(__DIR__.'/../lib/westy_automatic_retry.php',$temp.'/lib/westy_automatic_retry.php');
    copy(__DIR__.'/../lib/westy_self_recovery.php',$temp.'/lib/westy_self_recovery.php');
    copy(__DIR__.'/../lib/terminal_grant.php',$temp.'/lib/terminal_grant.php');
    queue_check(hash_file('sha256',$temp.'/cron/westy_workflow.php')===hash_file('sha256',__DIR__.'/../cron/westy_workflow.php'),'cron source runs byte-for-byte');
    $source = file_get_contents($temp.'/cron/westy_workflow.php');
    $locked = strpos($source, 'if ($queueLock === null) return;');
    $notice = strpos($source, 'ai_assistant_notice_tick($pdo)');
    $queueTick = strpos($source, 'westy_workflow_schedule_tick($pdo)');
    $schedule = file_get_contents($temp.'/lib/westy_automatic_queue.php');
    $observe = strpos($schedule, 'westy_queue_tick($pdo,$observerSlot)');
    $continue = strpos($schedule, 'westy_continuation_tick($pdo)');
    $admit = strpos($schedule, 'westy_automatic_queue_start($pdo,$refusal)');
    queue_check($observe !== false && $continue !== false && $admit !== false && $observe < $continue && $continue < $admit,
        'the locked scheduler reconciles observers and checks continuations before admission');
    queue_check(!str_contains(file_get_contents($temp.'/lib/westy_alert_queue.php'),'westy_automatic_queue_start('),
        'the queue driver cannot bypass the scheduler to start unattended work');
    $unlock = strpos($source, 'diag_unlock($pdo, $queueLock)');
    queue_check($locked !== false && $queueTick !== false && $notice !== false && $unlock !== false
        && $locked < $queueTick && $queueTick < $notice && $notice < $unlock, 'notice follows queue processing under the lock');
    file_put_contents($temp.'/observer-schedule.php', <<<'PHP'
<?php
require __DIR__.'/lib/westy_automatic_queue.php';
$visits=[];
function westy_queue_tick(PDO $pdo,?bool &$observerSlot=null):bool { $GLOBALS['visits'][]='observer'; $observerSlot=true; return true; }
function westy_continuation_tick(PDO $pdo):bool { $GLOBALS['visits'][]='continuation'; return true; }
function westy_repair_fact_sweep(PDO $pdo):void { $GLOBALS['visits'][]='facts'; }
function westy_repair_rollback_outcomes(PDO $pdo):void { $GLOBALS['visits'][]='undo'; }
$pass=westy_workflow_schedule_tick(new PDO('sqlite::memory:'));
echo json_encode([$visits,$pass]);
PHP);
    $continued=queue_php($temp.'/observer-schedule.php');
    queue_check($continued['code']===0 && $continued['err']==='' && json_decode($continued['out'],true)===[
        ['observer','continuation','facts','undo'],['drive'=>false,'policy'=>null,'refused'=>false,'blocked'=>null,'read_failed'=>false],
    ],'an active continuation prevents intake after the observer tick and still records terminal repairs');
    file_put_contents($temp.'/lib/ai_assistant_notice.php', <<<'PHP'
<?php
function ai_assistant_notice_tick(PDO $pdo): string {
    $pdo->exec("INSERT INTO queue_events(kind,scope) SELECT 'notice',scope FROM active_locks WHERE scope='queue'");
    if (($GLOBALS['argv'][1] ?? '') === 'notice-error') throw new RuntimeException('private notice error');
    if (($GLOBALS['argv'][1] ?? '') === 'notice-tenancy') throw new TenantNotScoped('private tenancy error');
    return 'not_due';
}
PHP);
    file_put_contents($temp.'/lib/bootstrap.php', <<<'PHP'
<?php
declare(strict_types=1);
date_default_timezone_set('UTC');
define('APP_ROOT',dirname(__DIR__));
final class QueueFixturePdo extends PDO {
    public ?string $reconcileFault = null;

    public function prepare(string $query, array $options = []): PDOStatement|false {
        if ($this->reconcileFault !== null) {
            // Fail either the work-log schema probe inside sync's savepoint or reconcile's own session lookup.
            $target = $this->reconcileFault === 'workflow' ? 'SELECT * FROM westy_alert_workflows' : 'FROM westy_case_log_entries';
            if (str_contains($query, $target)) {
                if ($this->reconcileFault === 'rolled-back') $this->rollBack();
                $this->reconcileFault = null;
                $error = new PDOException('Synthetic deadlock');
                $error->errorInfo = ['40001', 1213, 'Synthetic deadlock'];
                throw $error;
            }
        }
        return parent::prepare($query, $options);
    }
}
function db(): PDO {
    static $pdo;
    return $pdo??=new QueueFixturePdo('sqlite:'.APP_ROOT.'/queue.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
}
function cfg(string $key,$default=null) {
    return ['tenancy'=>['mode'=>'pool'],'repair_execution'=>['auto_settle'=>false],'westy_workflow'=>['enabled'=>true,'auto_start'=>[],
        'tenant_slugs'=>['fixture'],'customer_ids'=>['33333333-3333-4333-8333-333333333333'],'agent_ids'=>[4,5]]][$key]??$default;
}
PHP);
    file_put_contents($temp.'/lib/westy_diag_driver.php', <<<'PHP'
<?php
declare(strict_types=1);
require_once __DIR__.'/westy_workflow.php';
require_once __DIR__.'/westy_alert_queue.php';
function westy_repair_recurrences(PDO $pdo): void {}
function westy_repair_fact_sweep(PDO $pdo): void {}
function westy_repair_rollback_outcomes(PDO $pdo): void {}
function ai_enabled(): bool {
    $mode = $GLOBALS['argv'][1] ?? '';
    if (!in_array($mode, ['early-return','case-error','notice-error','notice-tenancy'], true)) return true;
    db()->exec("INSERT INTO queue_events(kind,scope) VALUES('case','gate')");
    if ($mode === 'case-error') throw new LogicException('private case error');
    return false;
}
function ai_assistant_approval_state(): array { return ['state'=>'approved']; }
function ai_assistant_gate(string $state): array { return ['ok'=>$state==='approved']; }
function diag_lock(PDO $pdo,string $scope): ?string {
    $pdo->prepare('INSERT INTO active_locks(scope) VALUES(?)')->execute([$scope]);
    $pdo->prepare('INSERT INTO queue_events(kind,scope) VALUES(?,?)')->execute(['lock',$scope]);
    return $scope;
}
function diag_unlock(PDO $pdo,?string $scope): void {
    $pdo->prepare('DELETE FROM active_locks WHERE scope=?')->execute([$scope]);
    $pdo->prepare('INSERT INTO queue_events(kind,scope) VALUES(?,?)')->execute(['unlock',$scope]);
}
function westy_diag_session_get(PDO $pdo,int $tid,int $sid): array {
    $q=$pdo->prepare('SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=?'); $q->execute([$tid,$sid]);
    return $q->fetch();
}
function westy_diag_session_close(PDO $pdo,int $tid,int $sid,string $state,$report): void {
    $pdo->prepare('INSERT INTO queue_events(kind,scope) VALUES(?,?)')->execute(['close',(string)$sid]);
    $pdo->prepare('UPDATE westy_diag_sessions SET status=? WHERE tenant_id=? AND id=?')->execute([$state,$tid,$sid]);
}
function diag_poll_step(PDO $pdo,int $tid,int $uid,array $session): void {
    // The first fixture has a wrong computer binding. Use the actual guard to throw.
    westy_workflow_for_session($pdo,(int)$session['id']);
    // The external diagnostic edge only advances to waiting for approval: no command runs.
    $pdo->prepare("UPDATE westy_diag_sessions SET polls=polls+1,status='awaiting_approval' WHERE tenant_id=? AND id=?")->execute([$tid,$session['id']]);
    $pdo->prepare('INSERT INTO queue_events(kind,scope) VALUES(?,?)')->execute(['progress',(string)$session['id']]);
    if ((int)$session['id'] === 1 && isset($GLOBALS['argv'][1])) {
        $pdo->reconcileFault = $GLOBALS['argv'][1];
        if ($pdo->reconcileFault !== 'workflow') {
            ini_set('error_log', APP_ROOT.'/hook.log');
            $pdo->beginTransaction();
            $pdo->exec("INSERT INTO queue_events(kind,scope) VALUES('uncommitted','session:1')");
        }
    }
}
PHP);
    $pdo=new PDO('sqlite:'.$temp.'/queue.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE tenants(id INTEGER PRIMARY KEY,slug TEXT,status TEXT);
CREATE TABLE users(id INTEGER PRIMARY KEY,tenant_id INTEGER,is_active INTEGER,role TEXT);
CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,suite_customer_id TEXT);
CREATE TABLE agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER);
CREATE TABLE jobs(id INTEGER PRIMARY KEY,agent_id INTEGER,job_type TEXT,status TEXT,exit_code INTEGER);
CREATE TABLE alerts(id INTEGER PRIMARY KEY,agent_id INTEGER,status TEXT);
CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,agent_id INTEGER,workflow_key TEXT,status TEXT,created_at TEXT,closed_at TEXT,polls INTEGER DEFAULT 0);
CREATE TABLE westy_alert_workflows(id TEXT PRIMARY KEY,tenant_id INTEGER,agent_id INTEGER,alert_id INTEGER,session_id INTEGER,tenant_slug TEXT,customer_id TEXT,remote_state TEXT,remote_version INTEGER DEFAULT 1,pending_payload TEXT,attempts INTEGER DEFAULT 0,last_error TEXT,next_attempt_at TEXT,updated_at TEXT,ticket_id INTEGER,ticket_url TEXT);
CREATE TABLE audit_log(id INTEGER PRIMARY KEY,tenant_id INTEGER,agent_id INTEGER,action TEXT,detail TEXT);
CREATE TABLE active_locks(scope TEXT PRIMARY KEY);
CREATE TABLE queue_events(id INTEGER PRIMARY KEY,kind TEXT,scope TEXT);
INSERT INTO tenants VALUES(1,'fixture','active');
INSERT INTO users VALUES(1,1,1,'tech');
INSERT INTO clients VALUES(1,1,'33333333-3333-4333-8333-333333333333');
INSERT INTO agents VALUES(4,1,1,0),(5,1,1,0);
INSERT INTO alerts VALUES(41,4,'open'),(42,5,'open');
INSERT INTO westy_diag_sessions VALUES(1,1,1,999,'11111111-1111-4111-8111-111111111111','active',CURRENT_TIMESTAMP,NULL,0),(2,1,1,5,'22222222-2222-4222-8222-222222222222','active',CURRENT_TIMESTAMP,NULL,0);
INSERT INTO westy_alert_workflows(id,tenant_id,agent_id,alert_id,session_id,tenant_slug,customer_id,remote_state,pending_payload,updated_at)
VALUES('11111111-1111-4111-8111-111111111111',1,4,41,1,'fixture','33333333-3333-4333-8333-333333333333','working','{\"frozen\":\"poisoned-request\"}','2000-01-01 00:00:00'),
('22222222-2222-4222-8222-222222222222',1,5,42,2,'fixture','33333333-3333-4333-8333-333333333333','working',NULL,'2000-01-02 00:00:00');");
    $first=queue_php($temp.'/cron/westy_workflow.php');
    queue_check((int)$pdo->query("SELECT COUNT(*) FROM queue_events WHERE kind='notice' AND scope='queue'")->fetchColumn()===1,
        'one notice tick observes the held queue lock');
    queue_check($first['code']===1,'a contained poisoned row remains observable through exit one');
    queue_check(str_contains($first['out'],'tenants=1 failed=0 start_failed=0 held=1 intake_refused=0 intake_blocked=0'),'held count does not become a failed tenant or skip the rest');
    queue_check(trim($first['err'])==='Westy stopped session 1; operator review required.','fixed error message reveals no underlying exception data');
    $held=$pdo->query('SELECT * FROM westy_alert_workflows WHERE session_id=1')->fetch();
    queue_check((int)$held['attempts']===10 && $held['last_error']==='workflow_needs_operator','real hold is durable');
    queue_check($held['pending_payload']==='{"frozen":"poisoned-request"}' && $held['remote_state']==='working','held ownership and frozen pending request retained for review');
    queue_check((int)$pdo->query('SELECT polls FROM westy_diag_sessions WHERE id=1')->fetchColumn()===0,'unknown computer ownership never reaches a diagnostic action');
    queue_check((int)$pdo->query('SELECT polls FROM westy_diag_sessions WHERE id=2')->fetchColumn()===1,'healthy second row reaches the driver after first row throws');
    queue_check($pdo->query('SELECT status FROM westy_diag_sessions WHERE id=2')->fetchColumn()==='awaiting_approval','healthy row progresses only to human approval');
    queue_check($pdo->query('SELECT updated_at FROM westy_alert_workflows WHERE session_id=2')->fetchColumn()!=='2000-01-02 00:00:00','second row reconciliation and queue rotation complete');
    queue_check((int)$pdo->query('SELECT COUNT(*) FROM active_locks')->fetchColumn()===0,'finally releases failed and healthy session locks');
    queue_check($pdo->query("SELECT kind||':'||scope FROM queue_events WHERE kind IN ('lock','unlock','notice') ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)===['lock:queue','lock:session:1','unlock:session:1','lock:session:2','unlock:session:2','notice:queue','unlock:queue'],'case locks release in order before the notice and queue unlock');
    queue_check((int)$pdo->query("SELECT COUNT(*) FROM queue_events WHERE kind='close'")->fetchColumn()===0,'unknown ownership does not automatically close either session');

    // Execute the actual held-delivery gate with a recording transport. It must never be called.
    file_put_contents($temp.'/held-probe.php', <<<'PHP'
<?php
require __DIR__.'/lib/westy_diag_driver.php';
$calls=0;
tenant_scope(1,static function() use(&$calls): void {
    $held=westy_workflow_deliver(db(),1,static function(string $body) use(&$calls): array { $calls++; return ['ok'=>false]; });
    if ((int)$held['attempts']!==10) exit(2);
    try { westy_workflow_can_work(db(),1); exit(3); } catch (RuntimeException $error) {}
});
echo json_encode(['remote_calls'=>$calls,'scope_released'=>tenant_current()===null]);
exit($calls===0?0:4);
PHP);
    $probe=queue_php($temp.'/held-probe.php');
    queue_check($probe['code']===0 && $probe['err']==='','held real delivery and ownership probes succeed without network');
    queue_check(json_decode($probe['out'],true)===['remote_calls'=>0,'scope_released'=>true],'held request cannot retry remotely and tenant scope releases');

    $second=queue_php($temp.'/cron/westy_workflow.php');
    queue_check($second['code']===0 && $second['err']==='','next worker invocation remains healthy');
    queue_check(str_contains($second['out'],'tenants=1 failed=0 start_failed=0 held=0 intake_refused=0 intake_blocked=0'),'already-held row is skipped rather than repeatedly reported');
    queue_check((int)$pdo->query('SELECT polls FROM westy_diag_sessions WHERE id=2')->fetchColumn()===2,'healthy row continues on subsequent invocation');
    queue_check((int)$pdo->query("SELECT COUNT(*) FROM queue_events WHERE kind='lock' AND scope='session:1'")->fetchColumn()===1,'held row never re-enters bounded session queue');
    queue_check((int)$pdo->query('SELECT COUNT(*) FROM active_locks')->fetchColumn()===0,'all locks released after second invocation');
    queue_check((int)$pdo->query("SELECT COUNT(*) FROM queue_events WHERE kind='close'")->fetchColumn()===0,'no automatic close while ownership remains unknown');

    foreach (['early-return', 'case-error', 'notice-error', 'notice-tenancy'] as $mode) {
        $last = (int)$pdo->query('SELECT MAX(id) FROM queue_events')->fetchColumn();
        $run = queue_php($temp.'/cron/westy_workflow.php', $mode);
        $events = $pdo->prepare("SELECT kind||':'||scope FROM queue_events WHERE id>? ORDER BY id");
        $events->execute([$last]);
        $order = ['lock:queue', 'case:gate'];
        if ($mode !== 'case-error') $order[] = 'notice:queue';
        $order[] = 'unlock:queue';
        $failed = in_array($mode, ['case-error','notice-tenancy'], true) ? 1 : 0;
        queue_check($events->fetchAll(PDO::FETCH_COLUMN) === $order && $run['code'] === $failed
            && str_contains($run['out'], "tenants=1 failed=$failed start_failed=0 held=0 intake_refused=0 intake_blocked=0"), "$mode preserves the case result and lock order");
        queue_check(trim($run['err']) === ($mode === 'notice-error' ? '[milepost] assistant approval notice unavailable: RuntimeException' : ''),
            "$mode logs only the guarded notice exception class");
    }

    // The earlier runs cover a pre-S5 fixture. Now let the real work-log hook classify a synthetic 1213.
    foreach (['westy_case_log.php', 'repair_recipes.php','westy_case_check_parser.php', 'script_catalog.php','script_catalog_pins.php',
        'westy_lesson_sources.php', 'westy_routes.php'] as $file) copy(__DIR__.'/../lib/'.$file, $temp.'/lib/'.$file);
    $pdo->exec('UPDATE westy_diag_sessions SET agent_id=4 WHERE id=1');
    $readWorkflow = static fn(PDO $db) => $db->query('SELECT * FROM westy_alert_workflows WHERE session_id=1')->fetch();
    $cron = $temp.'/cron/westy_workflow.php';
    $summary = "Westy workflow: settled=0 settle_held=0 settle_unattributed=0 settle_errors=0 takeback_sent=0 takeback_granted=0 takeback_final=0 takeback_waiting=0 takeback_held=0 takeback_unbound=0 resume_expired=0 tenants=1 failed=0 start_failed=0 held=0 intake_refused=0 intake_blocked=0\n";
    foreach (['rolled-back', 'still-open', 'workflow'] as $fault) {
        $pdo->exec("UPDATE westy_alert_workflows SET attempts=3,last_error=NULL,pending_payload=NULL,next_attempt_at=NULL,
            updated_at='2000-01-01 00:00:00' WHERE session_id=1");
        $before = $readWorkflow($pdo);
        $peerPolls = (int)$pdo->query('SELECT polls FROM westy_diag_sessions WHERE id=2')->fetchColumn();
        $run = queue_php($cron, $fault);
        if ($fault === 'workflow') {
            queue_check($run['code'] === 1 && $run['out'] === "Westy workflow: settled=0 settle_held=0 settle_unattributed=0 settle_errors=0 takeback_sent=0 takeback_granted=0 takeback_final=0 takeback_waiting=0 takeback_held=0 takeback_unbound=0 resume_expired=0 tenants=1 failed=0 start_failed=0 held=1 intake_refused=0 intake_blocked=0\n"
                && $run['err'] === 'Westy stopped session 1; operator review required.'.PHP_EOL, 'ordinary reconcile deadlock reports the operator hold');
            $held = $readWorkflow($pdo);
            queue_check((int)$held['attempts'] === 10 && $held['last_error'] === 'workflow_needs_operator', 'ordinary reconcile deadlock still writes the durable hold');
            continue;
        }
        queue_check($run['code'] === 0 && $run['out'] === $summary, "$fault work-log conflict leaves cron counts and exit status healthy");
        queue_check($run['err'] === 'Westy will retry session 1 after a work-log lock conflict.'.PHP_EOL, "$fault work-log conflict prints only the fixed retry line");
        $hookLines = file($temp.'/hook.log', FILE_IGNORE_NEW_LINES);
        queue_check(is_array($hookLines) && count($hookLines) === 1 && str_ends_with($hookLines[0], '[milepost] case_log_sync_unavailable'),
            "$fault sync logs its existing fixed diagnostic once");
        unlink($temp.'/hook.log');
        queue_check($readWorkflow($pdo) === $before, "$fault work-log conflict preserves the full workflow including its three attempts");
        queue_check((int)$pdo->query("SELECT COUNT(*) FROM queue_events WHERE kind='uncommitted'")->fetchColumn() === 0
            && (int)$pdo->query('SELECT COUNT(*) FROM active_locks')->fetchColumn() === 0
            && (int)$pdo->query('SELECT polls FROM westy_diag_sessions WHERE id=2')->fetchColumn() === $peerPolls + 1,
            "$fault partial write rolls back, locks release and the next session progresses in the same run");
        $retry = queue_php($cron);
        $after = $readWorkflow($pdo);
        $request = json_decode($after['pending_payload'] ?? '', true);
        queue_check($retry['code'] === 0 && $retry['out'] === $summary && $retry['err'] === ''
            && $after['updated_at'] !== $before['updated_at'] && ($request['action'] ?? null) === 'status',
            "$fault session is selected on the next cron run and reconciles a fresh status request");
    }
    echo "Westy workflow queue: $checks passed.\n";
} finally {
    $pdo=null;
    $resolved=realpath($temp); $parent=realpath(sys_get_temp_dir());
    if (!$resolved || !$parent || !str_starts_with($resolved,$parent.DIRECTORY_SEPARATOR) || !str_starts_with(basename($resolved),'mp-westy-queue-')) throw new RuntimeException('Fixture cleanup scope changed');
    foreach (['bootstrap.php','tenancy.php','script_runs.php','westy_workflow.php','westy_workflow_continuation.php','westy_repair_continuation.php','westy_takeback.php','endpoint_shell_policy.php','westy_workflow_policy.php','westy_workflow_learning.php','westy_queue_policy.php','westy_alert_queue.php','westy_diag_driver.php','westy_capability_policy.php','westy_automatic_queue.php','automation_alert_age.php','westy_hardware.php','westy_hardware_contract.php','ai_staff.php','westy_stop.php'] as $file) @unlink($temp.'/lib/'.$file);
    foreach (['westy_case_log.php', 'repair_execution.php', 'repair_settlement.php','execution_review.php', 'westy_automatic_retry.php', 'westy_self_recovery.php', 'terminal_grant.php', 'repair_recipes.php','westy_case_check_parser.php', 'script_catalog.php','script_catalog_pins.php','baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php','westy_lesson_sources.php','westy_routes.php', 'ai_assistant_notice.php'] as $file) @unlink($temp.'/lib/'.$file);
    foreach (['queue.sqlite','queue.sqlite-journal','queue.sqlite-wal','queue.sqlite-shm','held-probe.php','observer-schedule.php','hook.log'] as $file) @unlink($temp.'/'.$file);
    @unlink($temp.'/cron/westy_workflow.php'); @rmdir($temp.'/lib'); @rmdir($temp.'/cron'); @rmdir($temp);
}
