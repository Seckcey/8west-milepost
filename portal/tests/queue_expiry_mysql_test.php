<?php
/** Seven-day command expiry in the disposable repair database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
require_once $root.'/lib/repair_execution.php';

$p->exec('ALTER TABLE jobs ADD script_run_id INT UNSIGNED NULL');
$p->exec("INSERT INTO agents(id,tenant_id,client_id,is_archived) VALUES (71,1,1,0),(72,1,1,0),(73,1,1,1),(74,1,1,0)");
$GLOBALS['CONFIG']['automation']['scheduled_enabled'] = false;

$sweeper = new class($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options) extends PDO {
    public ?Closure $beforeLock = null;
    public bool $invocationInsideTransaction = false;
    public function beginTransaction(): bool
    {
        if ($this->beforeLock) {
            $hook = $this->beforeLock;
            $this->beforeLock = null;
            $hook();
        }
        return parent::beginTransaction();
    }
    public function prepare(string $query, array $options=[]): PDOStatement|false
    {
        if (str_contains($query,'UPDATE tool_invocations') && $this->inTransaction()) $this->invocationInsideTransaction = true;
        return parent::prepare($query,$options);
    }
};
$sweeper->exec("SET time_zone='+00:00'");
$tick = static fn(): array => repair_execution_expire_stale_queue_tick($sweeper);
$seed = static function (int $id, int $agent=71, string $type='powershell', int $age=604801) use ($p): void {
    repair_test_seed_unknown_job($p,$id,$agent,'Synthetic command');
    $p->prepare("UPDATE jobs SET job_type=?,status='queued',picked_at=NULL,finished_at=NULL,
        created_at=TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()) WHERE id=?")->execute([$type,-$age,$id]);
};
$job = static fn(int $id): array => $p->query("SELECT * FROM jobs WHERE id=$id")->fetch();
$audits = static fn(): array => $p->query("SELECT agent_id,actor_type,user_id,detail FROM audit_log
    WHERE tenant_id=1 AND action='queue_jobs_expired' ORDER BY id")->fetchAll();
$receipt = static function (int $id, string $kind='operator', int $tenant=1) use ($p): void {
    $p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,client_id,job_id,owner_kind,owner_token,
        subject_id,session_id,ai_staff_id,script_sha256,expires_at)
        SELECT ?,agent_id,1,id,?,SHA2(CONCAT('sample-',id),256),1,?,IF(?='westy',
        (SELECT id FROM ai_staff_members WHERE tenant_id=1 AND role_key='l1_tech' LIMIT 1),NULL),
        SHA2(payload,256),UTC_TIMESTAMP()-INTERVAL 1 DAY FROM jobs WHERE id=?")
        ->execute([$tenant,$kind,$kind==='westy'?1:null,$kind,$id]);
};

$seed(701);
$p->exec('UPDATE jobs SET queued_at=NULL WHERE id=701');
$r = $tick();
$row = $job(701);
check($r['expired']===1 && $r['computers']===1 && $r['errors']===0 && $row['status']==='expired'
    && $row['picked_at']===null && $row['finished_at']!==null && $row['exit_code']===null
    && $row['output']==='Expired: this command waited 7 days and this computer never picked it up. Nothing was run. You can send it again.',
    'A seven-day-old command expires from its creation time');
check($audits()===[['agent_id'=>71,'actor_type'=>'system','user_id'=>null,'detail'=>'count=1 first_job=701 last_job=701 days=7']],
    'One system audit for the computer');
$p->beginTransaction();
try { repair_execution_assert_idle($p,71,false); }
finally { $p->rollBack(); }
check($tick()['expired']===0 && $job(701)===$row && count($audits())===1,'Second pass preserves the completed job and audit');

foreach (['operator','westy','automation'] as $index=>$kind) {
    $seed(710+$index,1);
    $receipt(710+$index,$kind);
}
$p->exec('INSERT INTO automation_runs(id,automation_id,agent_id,alert_id,job_id) VALUES(71,1,1,1,712)');
$p->exec("INSERT INTO automation_run_outcomes(automation_run_id,approval_fingerprint,trigger_rule_key,
    trigger_metric_key,trigger_instance,verification_timeout_min) VALUES(71,SHA2('sample',256),'sample','sample','sample',5)");
check($tick()['expired']===3 && (int)$p->query('SELECT COUNT(*) FROM repair_executions WHERE job_id IN (710,711,712)
    AND refused_at IS NOT NULL AND delivered_at IS NULL')->fetchColumn()===3,'Operator, Westy and automation reservations end together');
check($p->query("SELECT outcome FROM ai_actions WHERE job_id=711 AND phase='refused' AND action='execution'")->fetchColumn()==='reservation_expired',
    'Westy records the reservation event');
check($p->query('SELECT outcome_state,reason_code FROM automation_run_outcomes WHERE automation_run_id=71')->fetch()
    ===['outcome_state'=>'failed','reason_code'=>'job_expired'],'The automation reaches its terminal outcome');
check($audits()[1]['detail']==='count=3 first_job=710 last_job=712 days=7','One audit covers the computer batch');

foreach ([
    'tool_invocations(job_id INT PRIMARY KEY,status VARCHAR(24),reason VARCHAR(80),decided_at DATETIME)',
    'lan_install_targets(job_id INT,state VARCHAR(24),reason_code VARCHAR(64),detail TEXT,started_at DATETIME,finished_at DATETIME)',
    'lan_install_job_secrets(job_id INT PRIMARY KEY)',
    'patch_rollout_targets(reboot_job_id INT PRIMARY KEY)',
    'agent_auto_updates(job_id INT PRIMARY KEY,tenant_id INT)',
    'customer_security_installations(job_id INT PRIMARY KEY,tenant_id INT)',
    'customer_benefit_protection_intents(job_id INT PRIMARY KEY,tenant_id INT,deployment_id INT,disposition VARCHAR(32))',
    'endpoint_shell_actions(job_id INT PRIMARY KEY,tenant_id INT)',
] as $definition) $p->exec('CREATE TABLE '.$definition.' ENGINE=InnoDB');
$ledger = file_get_contents(mp_test_migration('2026-09-11_bitdefender_deployments.sql'));
mp_test_execute_sql($p,explode('ALTER TABLE jobs',$ledger,2)[0]);
$deployment = static function (int $id) use ($p): void {
    $p->prepare("INSERT INTO bitdefender_deployments(id,tenant_id,agent_id,job_id,package_ref,package_name,state,
        correlation_id,idempotency_key,requested_by,ticket_hash) SELECT id,1,agent_id,id,'sample','Sample package',
        'authorized',id,id,1,SHA2('sample',256) FROM jobs WHERE id=?")->execute([$id]);
};
$seed(720,71,'cmd');
$seed(721,71,'lan_install');
$seed(722,71,'bitdefender_install');
$seed(723,72,'restart');
$seed(724,73,'message');
$seed(725,72);
$p->exec("UPDATE jobs SET tool_action_id='sample' WHERE id=720");
$p->exec("INSERT INTO tool_invocations(job_id,status) VALUES(720,'dispatched')");
$p->exec("INSERT INTO lan_install_targets(job_id,state) VALUES(721,'queued'),(721,'checking'),(721,'installed')");
$p->exec('INSERT INTO lan_install_job_secrets VALUES(721)');
$deployment(722);
$p->exec('INSERT INTO patch_rollout_targets VALUES(723)');
mp_audit_write($p,1,null,72,'job_requeue','job=725','',true);
$r=$tick();
check($r['expired']===6 && $r['computers']===3 && $r['errors']===0,'Linked commands expire in three computer batches');
check(!$sweeper->invocationInsideTransaction && $p->query('SELECT status FROM tool_invocations WHERE job_id=720')->fetchColumn()==='expired',
    'The governed command closes after commit');
check((int)$p->query("SELECT COUNT(*) FROM lan_install_targets WHERE state='failed' AND detail='No result was reported.'
    AND finished_at IS NOT NULL")->fetchColumn()===2 && (int)$p->query("SELECT COUNT(*) FROM lan_install_targets WHERE state='installed'")->fetchColumn()===1
    && !$p->query('SELECT 1 FROM lan_install_job_secrets WHERE job_id=721')->fetchColumn(),'Unfinished LAN targets close and the account is discarded');
check($p->query('SELECT state,state_reason FROM bitdefender_deployments WHERE id=722')->fetch()
    ===['state'=>'failed','state_reason'=>'Not picked up within 7 days. Nothing was installed.']
    && $p->query('SELECT source FROM bitdefender_deployment_events WHERE deployment_id=722')->fetchColumn()==='portal',
    'Staff install records the portal transition');
check($job(723)['status']==='expired' && $job(724)['status']==='expired' && $job(725)['status']==='expired',
    'Rollout restart, archived computer and requeued command expire');

$seed(730);
$before=$audits();
$sweeper->beforeLock=static function () use ($p): void {
    $p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=730 AND status='queued'");
};
$r=$tick();
check($job(730)['status']==='running' && $r['expired']===0 && $r['skipped']===1 && $audits()===$before,
    'Pickup between discovery and locking takes priority');

foreach ([740=>71,741=>72,742=>72,743=>74] as $id=>$agent) $seed($id,$agent);
$receipt(741);
$p->exec("INSERT INTO tool_invocations(job_id,status) VALUES(742,'dispatched')");
$p->exec("CREATE TRIGGER sample_batch BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='queue_jobs_expired' AND NEW.agent_id=72 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Sample batch'; END IF;
END");
try { $r=$tick(); }
finally { $p->exec('DROP TRIGGER sample_batch'); }
check($r['errors']===1 && $r['expired']===2 && count($audits())===count($before)+2 && $job(740)['status']==='expired'
    && $job(743)['status']==='expired' && $job(741)['status']==='queued' && $job(742)['status']==='queued'
    && $p->query('SELECT refused_at FROM repair_executions WHERE job_id=741')->fetchColumn()===null
    && $p->query('SELECT status FROM tool_invocations WHERE job_id=742')->fetchColumn()==='dispatched',
    'Each computer commits independently, including the receipt and audit');
check($tick()['expired']===2,'The next pass completes the remaining computer');

foreach (range(800,900) as $id) $seed($id,71,'message');
check($tick()['expired']===100 && $job(899)['status']==='expired' && $job(900)['status']==='queued'
    && $tick()['expired']===1 && $job(900)['status']==='expired','101 commands drain in order in two passes');

$seed(901,2);
$before=$audits();
$p->exec("UPDATE tenants SET status='suspended' WHERE id=2");
tenant_unbind();
$r=tenant_scope(2,static fn():array=>repair_execution_expire_stale_queue_tick($sweeper));
tenant_bind(1);
check($r['expired']===0 && $r['skipped']===1 && $job(901)['status']==='queued'
    && !$p->query("SELECT 1 FROM audit_log WHERE tenant_id=2 AND action='queue_jobs_expired'")->fetchColumn(),
    'An inactive tenant receives no writes');
$p->exec("UPDATE tenants SET status='active' WHERE id=2");

$seed(910,71,'cmd',604740);
foreach (['running','done','error','queued'] as $i=>$state) {
    $seed(911+$i);
    $p->prepare('UPDATE jobs SET status=?,picked_at=UTC_TIMESTAMP() WHERE id=?')->execute([$state,911+$i]);
}
foreach ([920=>'host_isolate',921=>'host_isolate_lift',922=>'macos_operation',923=>'bitdefender_install',
    924=>'file_push',925=>'file_pull',926=>'cmd',927=>'powershell',928=>'bitdefender_install'] as $id=>$type) $seed($id,71,$type);
$p->exec("INSERT INTO tool_invocations(job_id,status) VALUES(920,'dispatched')");
$p->exec('INSERT INTO agent_auto_updates VALUES(922,1)');
$p->exec('INSERT INTO customer_security_installations VALUES(923,1)');
$p->exec('UPDATE jobs SET script_run_id=12 WHERE id=926');
$p->exec('INSERT INTO endpoint_shell_actions VALUES(927,1)');
$deployment(928);
$p->exec("INSERT INTO customer_benefit_protection_intents VALUES(928,1,928,'job_created')");
foreach ([930,931,932,933] as $id) {
    $seed($id,73);
    $receipt($id,'operator',$id===930?2:1);
}
$p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=931');
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id=932');
$p->exec('UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE job_id=933');
$protected = [901=>'other tenant',910=>'six days and 23 hours 59 minutes',911=>'running',912=>'done',913=>'error',
    914=>'queued with pickup',920=>'isolate',921=>'lift',922=>'automatic update',923=>'customer installation',
    924=>'file push',925=>'file pull',926=>'saved run',927=>'Companion',928=>'benefit installation',
    930=>'prior tenant receipt',931=>'delivered receipt',932=>'live lease',933=>'refused receipt'];
$priorJobs=array_map($job,array_keys($protected));
$receipts=$p->query('SELECT * FROM repair_executions ORDER BY generation')->fetchAll();
$r=$tick();
check($r['expired']===0 && $r['skipped']===4 && $r['errors']===0 && $audits()===$before
    && $receipts===$p->query('SELECT * FROM repair_executions ORDER BY generation')->fetchAll(),'Receipt checks leave the batch unchanged');
foreach ($protected as $id=>$label) check($job($id)===array_shift($priorJobs),'Retained '.$label);
check($p->query('SELECT status FROM tool_invocations WHERE job_id=920')->fetchColumn()==='dispatched','Isolate stays dispatched');
check($p->query('SELECT state FROM bitdefender_deployments WHERE id=928')->fetchColumn()==='authorized'
    && $p->query('SELECT disposition FROM customer_benefit_protection_intents WHERE job_id=928')->fetchColumn()==='job_created',
    'Benefit installation keeps its intent');
