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
$sweeper->exec("SET time_zone='+00:00', innodb_lock_wait_timeout=1");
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
check($audits()===[['agent_id'=>71,'actor_type'=>'system','user_id'=>null,'detail'=>'count=1 first_job=701 last_job=701 days=7 unconfirmed=0']],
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
check($audits()[1]['detail']==='count=3 first_job=710 last_job=712 days=7 unconfirmed=0','One audit covers the computer batch');

foreach ([
    'tool_actions(id VARCHAR(64) PRIMARY KEY,tenant_id INT,display_name VARCHAR(64))',
    "tool_invocations(job_id INT PRIMARY KEY,agent_id INT,approved_by INT DEFAULT 1,action_id VARCHAR(64) DEFAULT 'sample',
        status VARCHAR(24),reason VARCHAR(80),decided_at DATETIME)",
    'lan_install_targets(job_id INT,client_id INT DEFAULT 1,state VARCHAR(24),reason_code VARCHAR(64),detail TEXT,started_at DATETIME,finished_at DATETIME)',
    'lan_install_job_secrets(job_id INT PRIMARY KEY)',
    'patch_rollout_targets(reboot_job_id INT PRIMARY KEY)',
    'agent_auto_updates(job_id INT PRIMARY KEY,tenant_id INT,agent_id INT,client_id INT)',
    'native_job_requests(job_id INT PRIMARY KEY,tenant_id INT,agent_id INT,client_id INT)',
    'customer_security_installations(job_id INT PRIMARY KEY,tenant_id INT)',
    'customer_benefit_protection_intents(job_id INT PRIMARY KEY,tenant_id INT,deployment_id INT,disposition VARCHAR(32))',
    'endpoint_shell_actions(job_id INT PRIMARY KEY,tenant_id INT)',
] as $definition) $p->exec('CREATE TABLE '.$definition.' ENGINE=InnoDB');
$p->exec("INSERT INTO tool_actions VALUES('sample',NULL,'Sample action'),('other',2,'Other action')");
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
$p->exec("INSERT INTO tool_invocations(job_id,agent_id,status) VALUES(720,71,'dispatched')");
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
$uncertain="Expired: this command waited 7 days. Milepost can't confirm whether this computer ran it. Check the computer before sending it again.";
check($job(725)['output']===$uncertain && $job(725)['picked_at']===null
    && $audits()[3]['detail']==='count=2 first_job=723 last_job=725 days=7 unconfirmed=1',
    'Mixed history records the exact number of unconfirmed commands');
$seed(726,73);
mp_audit_write($p,1,null,73,'job_requeue','job=726','',true);
check($tick()['expired']===1 && $job(726)['output']===$uncertain
    && tenant_recent_job_prior_claims($p,73,[$job(724),$job(726)])===[726=>true],
    'Archived computers retain their requeue history');

$seed(727,72);
$seed(728,72);
$seed(729,72);
foreach ([727,728,729] as $id) mp_audit_write($p,1,null,72,'job_requeue','job='.$id,'',true);
mp_audit_write($p,1,null,71,'job_requeue','job=723','',true);
$p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP(),output='Sample result' WHERE id IN (727,728)");
$p->exec('UPDATE jobs SET picked_at=UTC_TIMESTAMP() WHERE id=728');
$p->exec('UPDATE jobs SET created_at=UTC_TIMESTAMP() WHERE id=729');
$recent=array_map($job,[723,725,727,728,729]);
check(tenant_recent_job_prior_claims($p,72,$recent)===[725=>true,727=>true]
    && tenant_recent_job_prior_claims($p,71,$recent)===[],'Only expired unpicked jobs for the current computer use requeue history');
tenant_unbind();
check(tenant_scope(2,static fn()=>tenant_recent_job_prior_claims($p,72,$recent))===[],'History lookup follows current tenant ownership');
tenant_bind(1);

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
$p->exec("INSERT INTO tool_invocations(job_id,agent_id,status) VALUES(742,72,'dispatched')");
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

$seed(750,1);
$receipt(750,'westy');
$p->exec('UPDATE repair_executions SET refused_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE job_id=750');
$refused=$p->query('SELECT * FROM repair_executions WHERE job_id=750')->fetch();
check($tick()['expired']===1 && $job(750)['status']==='expired'
    && $p->query('SELECT * FROM repair_executions WHERE job_id=750')->fetch()===$refused
    && !$p->query("SELECT 1 FROM ai_actions WHERE job_id=750 AND phase='refused'")->fetchColumn(),
    'An existing refusal is final and the job expires without another event');

$seed(751,71);
$receipt(751);
$seed(752,72);
$before=$audits();
$other->beginTransaction();
try {
    $other->query('SELECT id FROM agents WHERE id=71 FOR UPDATE')->fetchColumn();
    $r=$tick();
    check($r['expired']===1 && $r['skipped']===1 && $r['errors']===0 && count($audits())===count($before)+1
        && $job(751)['status']==='queued' && $job(752)['status']==='expired'
        && $p->query('SELECT refused_at FROM repair_executions WHERE job_id=751')->fetchColumn()===null,
        'A computer held on another connection stays untouched while its peer completes');
} finally { $other->rollBack(); }
check($tick()['expired']===1 && $job(751)['status']==='expired','The next pass can acquire the released computer');

$seed(753,71);
$receipt(753);
$sweeper->beforeLock=static function () use ($p): void {
    $p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=753');
};
$before=$audits();
$r=$tick();
check($r['expired']===0 && $r['skipped']===1 && $r['errors']===0 && $audits()===$before
    && $job(753)['status']==='queued' && $p->query('SELECT refused_at FROM repair_executions WHERE job_id=753')->fetchColumn()===null,
    'The locked receipt recheck respects delivery on an active computer');
$p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=753");

foreach (range(800,900) as $id) $seed($id,71,'message');
check($tick()['expired']===100 && $job(899)['status']==='expired' && $job(900)['status']==='queued'
    && $tick()['expired']===1 && $job(900)['status']==='expired','101 commands drain in order in two passes');

foreach (range(1001,1101) as $id) $seed($id,71,'message');
$seed(1102,72,'message');
$p->exec("CREATE TRIGGER sample_repeated_batch BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='queue_jobs_expired' AND NEW.agent_id=71 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Sample batch'; END IF;
END");
try {
    $r=$tick();
    check($r['errors']===1 && $r['expired']===1 && $job(1001)['status']==='queued' && $job(1101)['status']==='queued'
        && $job(1102)['status']==='expired','A full page from one rolled-back computer leaves room for the next computer');
} finally { $p->exec('DROP TRIGGER sample_repeated_batch'); }
check($tick()['expired']===100 && $tick()['expired']===1,'Remaining work drains after recovery');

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
$p->exec("INSERT INTO tool_invocations(job_id,agent_id,status) VALUES(920,71,'dispatched')");
$p->exec('INSERT INTO agent_auto_updates VALUES(922,1,71,1)');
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
$p->exec('UPDATE repair_executions SET refused_at=UTC_TIMESTAMP(),delivered_at=UTC_TIMESTAMP() WHERE job_id=933');
$protected = [901=>'other tenant',910=>'six days and 23 hours 59 minutes',911=>'running',912=>'done',913=>'error',
    914=>'queued with pickup',920=>'isolate',921=>'lift',922=>'automatic update',923=>'customer installation',
    924=>'file push',925=>'file pull',926=>'saved run',927=>'Companion',928=>'benefit installation',
    930=>'prior tenant receipt',931=>'delivered receipt',932=>'live lease',933=>'refused receipt with delivery'];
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

foreach (range(1201,1301) as $id) {
    $seed($id,71);
    $receipt($id,'operator',$id%3===0?2:1);
}
$p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id BETWEEN 1201 AND 1301 AND MOD(job_id,3)=1');
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id BETWEEN 1201 AND 1301 AND MOD(job_id,3)=2');
$seed(1302,71);
$r=$tick();
check($r['expired']===1 && $r['skipped']===105 && $r['errors']===0 && $job(1302)['status']==='expired'
    && (int)$p->query("SELECT COUNT(*) FROM jobs WHERE id BETWEEN 1201 AND 1301 AND status='queued'")->fetchColumn()===101,
    'Eligible work on the same computer follows more than 100 retained receipts');

$p->exec("INSERT INTO clients(id,tenant_id) VALUES(77,2)");
$p->exec("INSERT INTO users(id,tenant_id,is_active,role) VALUES(77,2,1,'admin')");
$seed(1310,74,'lan_install');
$seed(1311,74,'cmd');
$seed(1312,74,'cmd');
$p->exec("INSERT INTO lan_install_targets(job_id,client_id,state) VALUES(1310,77,'queued')");
$p->exec('INSERT INTO lan_install_job_secrets VALUES(1310)');
$p->exec("INSERT INTO tool_invocations(job_id,agent_id,approved_by,action_id,status)
    VALUES(1311,74,77,'sample','dispatched'),(1312,74,1,'other','dispatched')");
$before=$audits();
$r=$tick();
check($r['expired']===0 && $r['errors']===0 && $audits()===$before && $job(1310)['status']==='queued'
    && $job(1311)['status']==='queued' && $job(1312)['status']==='queued'
    && $p->query('SELECT state FROM lan_install_targets WHERE job_id=1310')->fetchColumn()==='queued'
    && $p->query('SELECT 1 FROM lan_install_job_secrets WHERE job_id=1310')->fetchColumn()
    && (int)$p->query("SELECT COUNT(*) FROM tool_invocations WHERE job_id IN (1311,1312) AND status='dispatched'")->fetchColumn()===2,
    'Previous tenant targets, installation account and invocations stay with their original owners');

$seed(1313,74,'cmd');
$p->exec("INSERT INTO tool_invocations(job_id,agent_id,approved_by,status) VALUES(1313,74,NULL,'dispatched')");
check($tick()['expired']===1 && $job(1313)['status']==='expired'
    && $p->query('SELECT status FROM tool_invocations WHERE job_id=1313')->fetchColumn()==='expired',
    'A command with a null approver expires with its invocation');

// Exercise the actual table closure and list endpoint against the same history.
if (!is_dir($root.'/public')) mkdir($root.'/public',0700);
copy(__DIR__.'/../public/agent_jobs.php',$root.'/public/agent_jobs.php');
file_put_contents($root.'/lib/render.php', <<<'PHP'
<?php
require_once __DIR__.'/tenancy.php';
tenant_bind(1);
function current_user(): array { return ['id'=>1,'tenant_id'=>1,'role'=>'admin']; }
function mp_job_type_label(string $type): string { return $type; }
function time_ago(?string $utc): string { return 'Sample time'; }
$_GET['id']=72;
PHP);
$page=file_get_contents(__DIR__.'/../public/agent.php');
$start=strpos($page,'$render_recent = function');
$end=strpos($page,'$render_software_inventory = function');
check($start!==false && $end>$start,'Recent commands renderer is available');
$setup=<<<'PHP'
<?php
require __DIR__.'/../lib/render.php';
$id=(int)$argv[1];
$isAdmin=true;
$jobRows=db()->query("SELECT * FROM jobs WHERE agent_id=$id ORDER BY id DESC LIMIT 20")->fetchAll();
PHP;
file_put_contents($root.'/public/recent.php',$setup."\n".substr($page,$start,$end-$start).'$render_recent();');
$run=static function (string $file,int $agent) use ($root): string {
    $proc=proc_open([PHP_BINARY,$root.'/public/'.$file,$agent],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if (!is_resource($proc)) throw new RuntimeException('Sample page did not start');
    $out=stream_get_contents($pipes[1]);
    $err=stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    check(proc_close($proc)===0 && $err==='','Sample page completed: '.$file);
    return $out;
};
$wire=json_decode($run('agent_jobs.php',72),true,flags:JSON_THROW_ON_ERROR);
$flags=array_column($wire['jobs'],'prior_claim','id');
check($flags[723]===false && $flags[725]===true && $flags[727]===true && $flags[728]===false && $flags[729]===false,
    'The feed marks only expired unpicked requeues across both writers');
$html=$run('recent.php',72);
$archived=$run('recent.php',73);
foreach ([723=>'Not sent Nothing was run',725=>"Expired Can't confirm whether it ran",
    726=>"Expired Can't confirm whether it ran",727=>"Expired Can't confirm whether it ran",
    728=>'Did not finish in time No result came back',729=>'Waiting Not finished yet'] as $id=>$words) {
    check(preg_match('~<tr data-job="'.$id.'">(.*?)</tr>~s',$id===726?$archived:$html,$m)===1
        && str_contains(preg_replace('/\s+/',' ',html_entity_decode(strip_tags($m[1]),ENT_QUOTES,'UTF-8')),$words),
        'Recent commands shows the expected status and result for sample '.$id);
}
