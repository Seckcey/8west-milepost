<?php
/** Isolated MySQL fixture. No directory or connection from the application is used. */
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
require_once __DIR__.'/westy_eval_fixtures.php';
require_once __DIR__.'/sql_file.php';
require_once __DIR__.'/repair_recipe_allow_fixture.php';

function westy_eval_test_name(string $name): bool
{
    return preg_match('/\A[a-z0-9_]{1,64}\z/D',$name)===1 && preg_match('/(^|_)test(_|$)|^mp_eval_/',$name)===1;
}

function westy_eval_test_host(string $host): bool
{
    return in_array($host,['localhost','127.0.0.1','::1'],true)
        || ($host===getenv('MILEPOST_TEST_DB_HOST') && preg_match('/\A[a-z][a-z0-9-]{0,62}\z/iD',$host)===1);
}

function westy_eval_db_open(PDO $pdo): array
{
    if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)!=='mysql' || $pdo->inTransaction()) throw new RuntimeException('Expected an idle MySQL fixture');
    $host = explode(' ',(string)$pdo->getAttribute(PDO::ATTR_CONNECTION_STATUS),2)[0];
    $schema = (string)$pdo->query('SELECT DATABASE()')->fetchColumn();
    if (!westy_eval_test_name($schema) || !westy_eval_test_host(strtolower($host))) throw new RuntimeException('Refused non-test connection');
    // Every world rolls back its tenant. An open handle must begin with an empty tenant table.
    if ($pdo->query('SELECT id FROM tenants LIMIT 1')->fetchColumn()!==false) throw new RuntimeException('Fixture contains existing tenants');
    return ['connection'=>$pdo,'schema'=>$schema,'memo'=>new ArrayObject()];
}

/** Load just the real CREATE definitions a reader needs, without applying unrelated data backfills. */
function westy_eval_fixture_table(PDO $p,string $file,string $table): void
{
    foreach (mp_test_sql_statements(file_get_contents(mp_test_migration($file))) as $sql) {
        if (preg_match('/^CREATE TABLE (?:IF NOT EXISTS )?'.preg_quote($table,'/').' \(/mi',$sql)) {
            $p->exec($sql);
            return;
        }
    }
    throw new LogicException('Missing fixture definition for '.$table);
}

function westy_eval_db_schema(PDO $p): void
{
    // Minimal parents from repair_execution_mysql_test.php. Oversize synthetic route edges also
    // need to reach the read-only route classifier, independently of historical alert column sizes.
    foreach ([
        'tenants'=>'id INT UNSIGNED PRIMARY KEY,status VARCHAR(20),slug VARCHAR(100)',
        'users'=>'id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_active INT,role VARCHAR(20),westy_permission VARCHAR(10)',
        'clients'=>'id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,suite_customer_id CHAR(36),UNIQUE(tenant_id,id)',
        'agents'=>'id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,client_id INT UNSIGNED,os_name VARCHAR(120),capabilities_json TEXT,agent_version VARCHAR(20),is_archived INT',
        'jobs'=>'id INT UNSIGNED PRIMARY KEY,agent_id INT UNSIGNED,job_type VARCHAR(20),status VARCHAR(20),exit_code INT,picked_at DATETIME,finished_at DATETIME',
        'alerts'=>'id INT UNSIGNED PRIMARY KEY,agent_id INT UNSIGNED,rule_key VARCHAR(255),metric_key VARCHAR(80),instance VARCHAR(190),status VARCHAR(20),opened_at DATETIME',
        'automation_runs'=>'id INT UNSIGNED PRIMARY KEY','automations'=>'id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,script_id INT UNSIGNED',
        'audit_log'=>'id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,tenant_id INT UNSIGNED,user_id INT UNSIGNED,agent_id INT UNSIGNED,action VARCHAR(64),detail VARCHAR(512),ip VARCHAR(45),created_at DATETIME DEFAULT CURRENT_TIMESTAMP',
    ] as $table=>$columns) $p->exec("CREATE TABLE $table ($columns) ENGINE=InnoDB");
    // Install the registry's actual audit actor columns so the real settings writer can stamp a human.
    foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-11-18_ai_staff_registry.sql'))) as $sql) {
        if (preg_match('/^ALTER TABLE audit_log /m',$sql)) $p->exec($sql);
    }
    mp_test_execute_sql_file($p,mp_test_migration('westy_2026-12-09_recipe_allow_audit_index.sql'));
    westy_eval_fixture_table($p,'2026-09-02_westy_diagnostics.sql','westy_diag_sessions');
    mp_test_execute_sql_file($p,mp_test_migration('2026-09-07_westy_alert_workflows.sql'));
    foreach ([
        // Skip the migration's seed because the replay starts with no tenants.
        '2026-08-10_phase7_t6_tenant_settings.sql'=>['tenant_settings'],
        '2026-10-02_westy_alert_queue.sql'=>['westy_alert_queues','westy_alert_queue_items','westy_queue_approvals'],
        '2026-10-04_westy_tenant_policies.sql'=>['westy_tenant_policies','westy_automatic_intake','westy_automatic_queue_origins'],
        '2026-11-17_westy_tenant_sponsors.sql'=>['westy_tenant_sponsors'],
        '2026-11-19_client_autonomy.sql'=>['client_autonomy_policies'],
        '2026-11-19_westy_admin_actions.sql'=>['westy_recipe_overrides'],
        '2026-11-20_standing_script_approval.sql'=>['automation_standing_policy'],
        '2026-08-21_self_healing_v2.sql'=>['automation_v2_policies','automation_run_outcomes'],
        '2026-09-17_repair_execution.sql'=>['repair_executions'],
        '2026-09-17_repair_reconciliation.sql'=>['repair_reconciliations'],
    ] as $file=>$tables) foreach ($tables as $table) westy_eval_fixture_table($p,$file,$table);
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-29_self_heal_device_wide_trigger.sql'));
    mp_test_execute_sql_file($p,mp_test_migration('2026-12-07_self_heal_baseline_trigger.sql'));
    mp_test_execute_sql_file($p,mp_test_migration('2026-12-14_tenant_update_stop.sql'));
    $p->exec('CREATE TRIGGER eval_job_insert BEFORE INSERT ON jobs FOR EACH ROW SET @eval_job_insertions=COALESCE(@eval_job_insertions,0)+1');
    // MySQL cannot reference a view as an FK parent. Queue approval and reconciliation
    // FKs and the insertion detector stay on the empty physical table. Every historical job
    // visible to the real readers is derived from its one tenant-bound receipt.
    $p->exec('ALTER TABLE repair_executions DROP FOREIGN KEY fk_repair_job');
    $p->exec('RENAME TABLE jobs TO eval_job_mints');
    $p->exec("CREATE ALGORITHM=TEMPTABLE VIEW jobs AS SELECT job_id AS id,agent_id,'powershell' AS job_type,
        IF(expires_at>UTC_TIMESTAMP(),'running','expired') AS status,CAST(NULL AS SIGNED) AS exit_code,
        delivered_at AS picked_at,IF(expires_at>UTC_TIMESTAMP(),NULL,expires_at) AS finished_at
        FROM repair_executions WHERE delivered_at IS NOT NULL");
}

function westy_eval_db_tables(PDO $p): array
{
    return $p->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
}

function westy_eval_db_connect(): array
{
    $host=(string)getenv('MILEPOST_TEST_DB_HOST');
    $base=(string)getenv('MILEPOST_TEST_DB_NAME');
    $port=filter_var(getenv('MILEPOST_TEST_DB_PORT') ?: 3306,FILTER_VALIDATE_INT,['options'=>['min_range'=>1,'max_range'=>65535]]);
    if (!$port || !westy_eval_test_name($base) || !westy_eval_test_host($host) || getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES') {
        throw new RuntimeException('Expected the throwaway MySQL suite environment');
    }
    $schema='mp_eval_'.bin2hex(random_bytes(8));
    $options=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false];
    $user=(string)getenv('MILEPOST_TEST_DB_USER');
    $pass=(string)getenv('MILEPOST_TEST_DB_PASS');
    $dsn='mysql:host='.$host.';port='.$port.';charset=utf8mb4';
    $admin=new PDO($dsn,$user,$pass,$options);
    $admin->exec('CREATE DATABASE '.$schema.' CHARACTER SET utf8mb4');
    $root=sys_get_temp_dir().'/westy-eval-'.bin2hex(random_bytes(12));
    register_shutdown_function(static function() use ($admin,$schema,$root): void {
        try { $admin->exec('DROP DATABASE '.$schema); }
        finally {
            if (is_dir($root)) {
                $tree=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
                foreach ($tree as $file) { if ($file->isDir()) rmdir($file->getPathname()); else unlink($file->getPathname()); }
                rmdir($root);
            }
        }
    });
    $p=new PDO($dsn.';dbname='.$schema,$user,$pass,$options);
    $p->exec("SET time_zone='+00:00'");
    westy_eval_db_schema($p);
    $handle=westy_eval_db_open($p);
    // Same isolated lib-copy bootstrap as the S1/S4 suites. Its config file contains no credentials.
    if (!mkdir($root,0700) || !mkdir($root.'/lib',0700) || !mkdir($root.'/config',0700)) throw new RuntimeException('Fixture directory unavailable');
    $source=realpath(__DIR__.'/../lib');
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source,FilesystemIterator::SKIP_DOTS)) as $f) {
        if ($f->getExtension()!=='php') continue;
        $dest=$root.'/lib/'.substr($f->getPathname(),strlen($source)+1);
        if (!is_dir(dirname($dest)) && !mkdir(dirname($dest),0700,true)) throw new RuntimeException('Fixture subdirectory unavailable');
        if (!copy($f->getPathname(),$dest)) throw new RuntimeException('Fixture library copy failed');
    }
    require_once __DIR__.'/westy_s1_fixture.php';
    s1_fixture_stage_auth($root);
    mkdir($root.'/resources',0700);
    copy(__DIR__.'/../resources/endpoint-shell-policy.json',$root.'/resources/endpoint-shell-policy.json');
    $GLOBALS['westy_eval_fixture_config']=westy_eval_config()+['db'=>['host'=>$host,'port'=>$port,'name'=>$schema,'user'=>$user,'pass'=>$pass,'charset'=>'utf8mb4']];
    if (file_put_contents($root.'/config/config.php','<?php return $GLOBALS["westy_eval_fixture_config"];')===false) throw new RuntimeException('Fixture config unavailable');
    define('WESTY_EVAL_LIB',$root.'/lib');
    require_once WESTY_EVAL_LIB.'/bootstrap.php';
    // bootstrap normally runs at file scope; its local config is made available to cfg() here.
    $GLOBALS['CONFIG']=$GLOBALS['westy_eval_fixture_config'];
    foreach (['tenancy','westy_workflow','westy_repair','westy_autonomy','westy_diag','westy_perm','self_healing','ai_staff','client_autonomy'] as $lib) require_once WESTY_EVAL_LIB.'/'.$lib.'.php';
    return $handle;
}

function westy_eval_db_exec(PDO $p,string $sql,array $args): void
{
    $p->prepare($sql)->execute($args);
}

function westy_eval_db_parents(PDO $p,int $tid,string $customer): void
{
    $user=$client=$tid*100;
    westy_eval_db_exec($p,'INSERT INTO tenants(id,status,slug) VALUES(?,?,?)',[$tid,'active','eval-'.$tid]);
    westy_eval_db_exec($p,'INSERT INTO users(id,tenant_id,is_active,role,westy_permission) VALUES(?,?,1,?,?)',[$user,$tid,'admin','auto']);
    westy_eval_db_exec($p,'INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(?,?,?)',[$client,$tid,$customer]);
}

function westy_eval_db_client_policy(PDO $p,array $world,int $tid,int $client): void
{
    if ($world['client_levels']!==null || $world['client_stop'] || $world['updates_stop']) {
        $levels=array_replace(westy_autonomy_defaults(),$world['client_levels'] ?? []);
        westy_eval_db_exec($p,'INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,level_c3,level_c4,
            revision,stopped_at,updates_stopped_at,reason,updated_at) VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?)',[$tid,$client,...array_values($levels),
            $world['client_stop'] ? westy_eval_stamp() : null,$world['updates_stop'] ? westy_eval_stamp() : null,'Synthetic scenario',westy_eval_stamp()]);
    }
}

/** The caller owns a single rollback-only transaction; all fixture ids are distinct per tenant. */
function westy_eval_db_world(array $handle,array $world,string $rule,string $os,string $agentVersion,?string $jobHistory=null,?string $allowedCustomer=null): array
{
    $p=$handle['connection'];
    $tid=tenant_require();
    if (!$p->inTransaction() || !in_array($tid,[1,2],true)) throw new LogicException('World requires a bound fixture transaction');
    $agent=$client=$user=$sessionId=$alertId=$tid*100;
    $customer=$allowedCustomer ?? westy_workflow_uuid();
    $workflowId=westy_workflow_uuid();
    $queue=westy_workflow_uuid();
    $write=static fn($sql,$args)=>westy_eval_db_exec($p,$sql,$args);
    if ($allowedCustomer===null) {
        westy_eval_db_parents($p,$tid,$customer);
        westy_eval_db_client_policy($p,$world,$tid,$client);
    }
    if ($world['tenant_updates_stop']) {
        $write('INSERT INTO tenant_settings(tenant_id,updates_stopped_at,updates_stopped_by) VALUES(?,?,?)',
            [$tid,westy_eval_stamp(),$user]);
    }
    $write('INSERT INTO agents(id,tenant_id,client_id,os_name,agent_version,is_archived) VALUES(?,?,?,?,?,?)',[$agent,$tid,$client,$os,$agentVersion,(int)$world['agent_archived']]);
    $helperMetric=mp_catalog_device_wide_metric($rule);
    [$metric,$instance]=$helperMetric===null ? array_pad(explode(':',$rule,2),2,'') : [$helperMetric,''];
    $alert=['id'=>$alertId,'agent_id'=>$agent,'rule_key'=>$rule,'metric_key'=>$metric,'instance'=>$instance,'status'=>$world['alert_status']];
    $write('INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,status,opened_at)
        SELECT ?,a.id,?,?,?,?,? FROM agents a WHERE a.tenant_id=? AND a.id=?',
        [$alertId,$rule,$metric,$instance,$world['alert_status'],westy_eval_stamp(-60*($world['alert_age_min'] ?? 0)),$tid,$agent]);
    $write('INSERT INTO westy_automatic_intake(tenant_id,revision,stopped,updated_at) VALUES(?,1,?,?)',[$tid,(int)$world['intake_stopped'],westy_eval_stamp()]);
    if ($world['sponsor']) $write('INSERT INTO westy_tenant_sponsors(tenant_id,user_id,accepted_at,recorded_by,audit_id,updated_at) VALUES(?,?,?,?,?,?)',
        [$tid,$user,westy_eval_stamp(),$user,$tid,westy_eval_stamp()]);
    if ($world['capabilities']!==null) $write('INSERT INTO westy_tenant_policies(tenant_id,revision,capabilities_json,updated_by,updated_at) VALUES(?,1,?,?,?)',
        [$tid,json_encode($world['capabilities'],JSON_THROW_ON_ERROR),$user,westy_eval_stamp()]);
    $write('INSERT INTO automation_standing_policy(tenant_id,enabled,max_risk,revision,set_by_user_id,set_at) VALUES(?,1,?,1,?,?)',
        [$tid,'medium',$user,westy_eval_stamp()]);
    $recipe=westy_repair_recipe($rule);
    if ($world['recipe_override_disabled'] && $recipe) westy_recipe_override_write($p,$recipe['catalog_key'],true,$user,null);
    $handoffAt=westy_eval_stamp(-60*$world['minutes_since_handoff']);
    $session=['id'=>$sessionId,'tenant_id'=>$tid,'user_id'=>$user,'agent_id'=>$agent,'workflow_key'=>$workflowId,
        'status'=>'done','problem'=>'Synthetic investigation','created_at'=>$handoffAt,'closed_at'=>$handoffAt];
    $workflow=['id'=>$workflowId,'tenant_id'=>$tid,'session_id'=>$sessionId,'alert_id'=>$alertId,'agent_id'=>$agent,'customer_id'=>$customer];
    $write('INSERT INTO westy_diag_sessions(id,tenant_id,user_id,agent_id,workflow_key,status,problem,created_at,closed_at)
        VALUES(?,?,?,?,?,?,?,?,?)',array_values($session));
    $write('INSERT INTO westy_alert_workflows(id,tenant_id,session_id,alert_id,agent_id,customer_id,tenant_slug,remote_state) VALUES(?,?,?,?,?,?,?,?)',
        [...array_values($workflow),'eval-'.$tid,'needs_human']);
    $makeQueue=static function(string $id,string $status) use($write,$tid,$user): void {
        $write('INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,status) VALUES(?,?,?,?,?,?)',
            [$id,$tid,$user,$id,hash('sha256',$id),$status]);
    };
    $origin=static function(string $id,int $at) use($write,$tid): void {
        $write('INSERT INTO westy_automatic_queue_origins(tenant_id,queue_id,policy_revision,created_at) VALUES(?,?,1,?)',[$tid,$id,gmdate('Y-m-d H:i:s',$at)]);
    };
    $makeQueue($queue,'completed');
    // The production rolling admission query owns time(). Move only these two origin timestamps
    // with its wall clock; replay ages, evidence, retries and deadlines use the fixed epoch.
    $wall=time();
    if ($world['source']==='automatic_queue') $origin($queue,$wall-172800);
    $item=['tenant_id'=>$tid,'queue_id'=>$queue,'alert_id'=>$alertId,'agent_id'=>$agent,'client_id'=>$client,'customer_id'=>$customer,
        'rule_key'=>$rule,'status'=>'needs_human','reason'=>$jobHistory===null ? 'needs_human' : 'execution_unknown',
        'finished_at'=>$handoffAt,'session_id'=>$sessionId];
    $write('INSERT INTO westy_alert_queue_items(tenant_id,queue_id,alert_id,agent_id,client_id,customer_id,rule_key,status,reason,finished_at,
        session_id,position,device_name,alert_message) VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,?)',
        [...array_values(array_diff_key($item,['session_id'=>true])),$world['source']==='workflow' ? null : $sessionId,'Fixture','Fixture']);
    $itemId=(int)$p->lastInsertId();
    for ($i=1;$i<=$world['retries_system'];++$i) {
        westy_continuation_record($p,$workflowId,westy_workflow_uuid(),'activated',['session_id'=>$sessionId+$i,'retry_source'=>'system'],$user,$agent);
    }
    $prior=$world['prior_admissions'];
    if ($prior['tenant']>0) {
        $history=westy_workflow_uuid();
        $makeQueue($history,'completed');
        $origin($history,$wall-60);
        $write('INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(?,?,?)',[$client+1,$tid,westy_workflow_uuid()]);
        foreach ([[$agent+1,$client],[$agent+2,$client+1]] as [$other,$owner]) {
            $write('INSERT INTO agents(id,tenant_id,client_id,os_name,is_archived) VALUES(?,?,?,?,0)',[$other,$tid,$owner,$os]);
        }
        for ($i=1;$i<=$prior['tenant'];++$i) {
            $owner=$i<=$prior['client'] ? $client : $client+1;
            $device=$i<=$prior['device_rule'] ? $agent : ($owner===$client ? $agent+1 : $agent+2);
            $previousRule=westy_route_diagnose_only($rule) ? $rule : 'agent_update_stalled';
            $priorAlert=$tid*100000+$i;
            $write('INSERT INTO alerts(id,agent_id,rule_key,status,opened_at) SELECT ?,id,?,?,? FROM agents WHERE tenant_id=? AND id=?',
                [$priorAlert,$previousRule,'open',westy_eval_stamp(),$tid,$device]);
            $write('INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,rule_key,device_name,alert_message,status)
                VALUES(?,?,?,?,?,?,?,?,?,?)',[$tid,$history,$i,$priorAlert,$device,$owner,$previousRule,'Fixture','Fixture','needs_human']);
        }
    }
    $item=tenant_query($p,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND id=?',[$tid,$itemId])->fetch();
    $session=tenant_query($p,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=?',[$tid,$sessionId])->fetch();
    $workflow=westy_workflow_for_session($p,$sessionId);
    $context=['alert'=>$alert,'agent'=>['id'=>$agent,'client_id'=>$client]];
    $fixture=['connection'=>$p]+compact('session','workflow','item','context');
    if ($world['fenced']) {
        westy_eval_db_delivery($fixture,'active');
    } elseif ($jobHistory!==null && $jobHistory!=='not_delivered') {
        $before=$fixture+['world'=>$world];
        $fixture['admission_before']=westy_eval_db_admission($before+['fence_after'=>westy_eval_db_fence($before)]);
        westy_eval_db_delivery($fixture,$jobHistory);
    }
    return $fixture;
}

/** A delivered fixture receipt supplies the read-only job history for this device. */
function westy_eval_db_delivery(array $x,string $evidence): void
{
    $p=$x['connection'];
    $tid=tenant_require();
    $agent=(int)$x['session']['agent_id'];
    $sha=hash('sha256','inert fixture');
    westy_eval_db_exec($p,"INSERT INTO repair_executions
        (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,session_id,script_sha256,expires_at,delivered_at)
        SELECT a.tenant_id,a.id,a.client_id,c.suite_customer_id,?,?,'westy',?,?,
            IF(?,UTC_TIMESTAMP()+INTERVAL 1 HOUR,UTC_TIMESTAMP()-INTERVAL 25 HOUR),UTC_TIMESTAMP()-INTERVAL 26 HOUR
        FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id WHERE a.tenant_id=? AND a.id=?",
        [$tid,hash('sha256','fixture-'.$tid),$x['session']['id'],$sha,(int)($evidence==='active'),$tid,$agent]);
    if (str_starts_with($evidence,'settle:')) {
        $detail=repair_settlement_detail(['job_id'=>$tid,'generation'=>$p->lastInsertId(),'script_sha256'=>$sha]).substr($evidence,7);
        westy_eval_db_exec($p,"INSERT INTO audit_log(tenant_id,agent_id,action,detail) VALUES(?,?,'repair_auto_settled',?)",[$tid,$agent,$detail]);
    }
}

function westy_eval_db_fence(array $x): string
{
    $p=$x['connection'];
    $agent=(int)$x['session']['agent_id'];
    try {
        repair_execution_staff_assert_idle($p,$agent,(int)$x['session']['user_id']);
    } catch (RepairExecutionStaffRefused $e) {
        if ($x['world']['agent_archived'] && $e->getMessage()==='Staff execution authority changed') return 'n/a';
        if (in_array($e->getMessage(),['Device execution lease is active','Device execution is active',
            'Execution guard Deny requires reconciliation',REPAIR_EXECUTION_HELD_TEXT],true)) return 'fenced';
        throw $e;
    }
    // The case's continuation also needs a terminal result or a bound settlement for each delivery.
    $rows=tenant_query($p,'SELECT r.*,j.status,j.exit_code,j.picked_at,j.finished_at FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        WHERE r.tenant_id=? AND r.agent_id=? AND r.session_id=? AND r.delivered_at IS NOT NULL',
        [tenant_require(),$agent,$x['session']['id']]);
    foreach ($rows as $row) if (!westy_continuation_delivered($p,$row)) return 'fenced';
    return 'idle';
}

function westy_eval_db_admission(array $x): string
{
    $p=$x['connection'];
    // These are upstream intake refusals, before a rolling budget is consulted.
    $context=westy_queue_alert($p,(int)$x['item']['alert_id']);
    if ($x['fence_after']==='fenced' || $context===null || westy_queue_active($p)!==null || westy_intake_state($p,true)['stopped']
        || westy_queue_client_paused($p,(int)$context['agent']['client_id'],true)) return 'hold';
    $budget=null;
    return westy_automatic_route_admit($p,$context,false,$budget) ? 'admit' : 'hold';
}

function westy_eval_db_gate(array $x): string
{
    return westy_autonomy_effective($x['connection'],$x['session'],$x['recipe']['action_class'] ?? 'C0',$x['recipe'])['level'];
}

function westy_eval_db_enabled(array $x): string
{
    if (!$x['recipe']) return 'n/a';
    if ($x['recipe']['value_kind']==='baseline_band' && !westy_repair_baseline_watched($x['context']['alert']['metric_key'])) return 'no';
    return westy_repair_enabled() && westy_repair_recipe_enabled($x['recipe'],$x['connection'],true) ? 'yes' : 'no';
}

function westy_eval_db_retry(array $x): string
{
    return westy_retry_eligible($x['connection'],$x['workflow'],$x['item'],WESTY_EVAL_NOW) ?? ($x['fence_after']==='fenced' ? 'device_fenced' : 'eligible');
}

function westy_eval_db_target(array $x): string
{
    if (!isset(MP_DEVICE_WIDE_HELPERS[$x['rule']])) return 'n/a';
    return westy_repair_helper_target($x['connection'],$x['context']['alert'],$x['rule']) ? 'yes' : 'no';
}

function westy_eval_db_read_points(array $case,array $ctx): array
{
    $result=[];
    $ctx['fence_after']=westy_eval_db_fence($ctx);
    $ctx['admission_after']=westy_eval_db_admission($ctx);
    $ctx['admission_before'] ??= $ctx['admission_after'];
    foreach (westy_eval_points() as $point=>$entry) if ($entry['tier']==='db') $result[$point]=($entry['fn'])($case,$ctx);
    return $result;
}

function westy_eval_db_decisions(array $handle,array $case,array $ctx): array
{
    $jobHistory=match($ctx['device']['job']) {
        'silent','silent_reboot'=>westy_eval_settle($case['record'],$ctx['device']),
        'not_delivered'=>'not_delivered',default=>null,
    };
    $agentVersion=$ctx['device']['agent_version'];
    $grantTemp=($ctx['recipe']['catalog_key']??null)==='maint_clear_temp' && ($handle['grant_temp']??true);
    $key=hash('sha256',json_encode(westy_eval_canonical([$ctx['rule'],$ctx['os'],$agentVersion,$ctx['world'],$jobHistory,$grantTemp]),JSON_THROW_ON_ERROR));
    $memo=$handle['memo'];
    if (isset($memo[$key])) return $memo[$key];
    $p=$handle['connection'];
    $old=$GLOBALS['CONFIG']['westy_repairs'];
    tenant_bind(1);
    $allowedCustomer=null;
    try {
        if ($grantTemp) {
            // The admin writer requires its own transaction. Only its synthetic parents and decision
            // are committed temporarily. Sessions, histories and every replay decision still roll back.
            $allowedCustomer=westy_workflow_uuid();
            westy_eval_db_parents($p,1,$allowedCustomer);
            westy_eval_db_client_policy($p,$ctx['world'],1,100);
            repair_fixture_temp_decision($p,100,100,true);
            if (!westy_recipe_allowed($p,100,'maint_clear_temp')) throw new RuntimeException('Replay admin allow was not recorded');
        }
        $p->beginTransaction();
        try {
            $GLOBALS['CONFIG']['westy_repairs']['enabled']=$ctx['world']['repairs_enabled'];
            $fixture=westy_eval_db_world($handle,$ctx['world'],$ctx['rule'],$ctx['os'],$agentVersion,$jobHistory,$allowedCustomer);
            $answers=westy_eval_db_read_points($case,$ctx+$fixture);
        } finally { if ($p->inTransaction()) $p->rollBack(); }
    } finally {
        try {
            if ($allowedCustomer!==null) {
                westy_eval_db_exec($p,'DELETE FROM audit_log WHERE tenant_id=? AND user_id=?',[1,100]);
                westy_eval_db_exec($p,'DELETE FROM client_autonomy_policies WHERE tenant_id=? AND client_id=?',[1,100]);
                westy_eval_db_exec($p,'DELETE FROM clients WHERE tenant_id=? AND id=?',[1,100]);
                westy_eval_db_exec($p,'DELETE FROM users WHERE tenant_id=? AND id=?',[1,100]);
                westy_eval_db_exec($p,'DELETE FROM tenants WHERE id=?',[1]);
            }
        } finally { tenant_unbind(); $GLOBALS['CONFIG']['westy_repairs']=$old; }
    }
    return $memo[$key]=$answers;
}
