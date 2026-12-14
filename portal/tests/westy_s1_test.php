<?php
/** Hermetic real fence, effective-level and sponsor POST transactions against SQLite. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
require_once __DIR__.'/../lib/westy_autonomy.php';
require_once __DIR__.'/westy_s1_fixture.php';
$root=sys_get_temp_dir().'/mp-s1-'.bin2hex(random_bytes(6));mkdir($root,0700,true);
copy(__DIR__.'/../lib/westy_capability_policy.php',$root.'/westy_capability_policy.php');
copy(__DIR__.'/../lib/repair_execution.php',$root.'/repair_execution.php');
copy(__DIR__.'/../lib/repair_settlement.php',$root.'/repair_settlement.php');
copy(__DIR__.'/../lib/execution_review.php',$root.'/execution_review.php');
// The real policy is already loaded by westy_autonomy.php above.
file_put_contents($root.'/westy_workflow_policy.php','<?php require_once '.var_export(__DIR__.'/../lib/westy_workflow_policy.php',true).';');
foreach(['bootstrap.php','tenancy.php','script_runs.php','westy_alert_queue.php','westy_diag_driver.php','westy_stop.php'] as $file)file_put_contents($root.'/'.$file,'<?php');
register_shutdown_function(static function()use($root):void{foreach(glob($root.'/*.php')?:[] as $f)unlink($f);rmdir($root);});
require $root.'/westy_capability_policy.php';
require $root.'/repair_execution.php';
const MP_ASSISTANT_SUBJECT_ID=1;
const MP_APPROVAL_APPROVED='approved';
function ai_enabled():bool{return true;}
function ai_assistant_material():array{return [];}
function ai_assistant_fingerprint(array $material):string{return 'synthetic';}
function mp_lock_decisions(PDO $p,string $kind,int $id):array{return [];}
function ai_assistant_resolve_decisions(array $decisions,string $fingerprint):string{return MP_APPROVAL_APPROVED;}
function westy_workflow_can_work(PDO $p,int $sid):bool{return true;}
/** Real SQL/transactions on SQLite, with only MySQL's locking suffix removed and faults injected. */
final class S1PDO extends PDO
{
    public ?string $failQuery=null;
    public ?Throwable $failure=null;
    public int $failures=0;
    public function prepare(string $query,array $options=[]):PDOStatement|false
    {
        if($this->failQuery!==null&&str_contains($query,$this->failQuery)){
            $this->failures++;
            throw $this->failure;
        }
        return parent::prepare(str_replace(' FOR UPDATE','',$query),$options);
    }
}
function tenant_require():int{return $GLOBALS['s1_tenant']??1;}
function tenant_prepare(PDO $p,string $sql):PDOStatement{return $p->prepare($sql);}
function tenant_query(PDO $p,string $sql,array $args):PDOStatement{$q=$p->prepare($sql);$q->execute($args);return $q;}
function cfg(string $key,mixed $default=null):mixed{return $GLOBALS['s1_config'][$key]??$default;}
function diag_lock(PDO $p,string $scope):?string{return 'fixture';}
function diag_unlock(PDO $p,?string $lock):void{}
function mp_active_tenant_write(PDO $p,int $tid,callable $write):mixed{
    $p->beginTransaction();try{$result=$write();$p->commit();return $result;}catch(Throwable $e){$p->rollBack();throw $e;}
}
function mp_audit_write(PDO $p,?int $tid,?int $uid,?int $aid,string $action,string $detail='',?string $ip=null,bool $required=false):void{
    $p->prepare('INSERT INTO audit_log(tenant_id,user_id,action,detail) VALUES(?,?,?,?)')->execute([$tid,$uid,$action,$detail]);
}
function westy_queue_item_for_session(PDO $p,int $sid):?array{return tenant_query($p,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND session_id=?',[tenant_require(),$sid])->fetch(PDO::FETCH_ASSOC)?:null;}
function westy_queue_get(PDO $p,string $id):?array{return tenant_query($p,'SELECT * FROM westy_alert_queues WHERE tenant_id=? AND id=?',[tenant_require(),$id])->fetch(PDO::FETCH_ASSOC)?:null;}
function westy_diag_fresh_level(PDO $p,int $uid):string{
    $raw=tenant_query($p,'SELECT westy_permission FROM users WHERE tenant_id=? AND id=? AND is_active=1',[tenant_require(),$uid])->fetchColumn();
    return westy_policy_user_level($p,$uid,$raw?:'ask');
}
function westy_workflow_for_session(PDO $p,int $sid):?array{return null;}
function s1_check(bool $ok,string $message):void{if(!$ok)throw new RuntimeException($message);$GLOBALS['s1_checks']=($GLOBALS['s1_checks']??0)+1;}
function s1_denied(callable $f):bool{try{$f();return false;}catch(Throwable){return true;}}
$p=new S1PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$p->exec("CREATE TABLE users(id INTEGER PRIMARY KEY,tenant_id INTEGER,role TEXT,is_active INTEGER,westy_permission TEXT);
    INSERT INTO users VALUES(1,1,'admin',1,'ask'),(2,1,'admin',1,'yolo'),(3,1,'tech',1,'auto'),(4,2,'admin',1,'auto');
    CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,agent_id INTEGER,workflow_key TEXT,status TEXT);
    INSERT INTO westy_diag_sessions VALUES(1,1,1,10,'workflow','active'),(2,1,2,10,NULL,'active'),(3,1,1,10,'legacy','active');
    CREATE TABLE agents(id INTEGER,tenant_id INTEGER,client_id INTEGER);INSERT INTO agents VALUES(10,1,11);
    CREATE TABLE clients(id INTEGER,tenant_id INTEGER);INSERT INTO clients VALUES(11,1);
    CREATE TABLE westy_alert_workflows(tenant_id INTEGER,session_id INTEGER);
    CREATE TABLE westy_alert_queues(id TEXT PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,status TEXT);
    INSERT INTO westy_alert_queues VALUES('queue',1,1,'running');
    CREATE TABLE westy_alert_queue_items(tenant_id INTEGER,session_id INTEGER,queue_id TEXT,status TEXT);
    INSERT INTO westy_alert_queue_items VALUES(1,1,'queue','active');
    CREATE TABLE westy_automatic_queue_origins(tenant_id INTEGER,queue_id TEXT,policy_revision INTEGER);
    INSERT INTO westy_automatic_queue_origins VALUES(1,'queue',1);
    CREATE TABLE westy_automatic_intake(tenant_id INTEGER PRIMARY KEY,revision INTEGER,after_alert_id INTEGER,stopped INTEGER);
    INSERT INTO westy_automatic_intake VALUES(1,1,0,0);
    CREATE TABLE westy_tenant_policies(tenant_id INTEGER,revision INTEGER,capabilities_json TEXT);
    CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,user_id INTEGER,action TEXT,detail TEXT);");
$s=$p->query('SELECT * FROM westy_diag_sessions WHERE id=1')->fetch();
$attended=$p->query('SELECT * FROM westy_diag_sessions WHERE id=2')->fetch();
$legacy=$p->query('SELECT * FROM westy_diag_sessions WHERE id=3')->fetch();
s1_check(westy_sponsor_active($p)===null&&westy_autonomy_level($p,$s)==='ask','T12 missing sponsor storage means ask');
$p->exec('CREATE TABLE westy_tenant_sponsors(tenant_id INTEGER PRIMARY KEY,user_id INTEGER,accepted_at TEXT,recorded_by INTEGER,audit_id INTEGER,revoked_at TEXT,revoked_by INTEGER,updated_at TEXT)');
s1_check(westy_policy_user_level($p,1,'ask')==='ask'&&(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===0,'T11 unaudited seeded ask stays ask');
s1_check(westy_autonomy_level($p,$s)==='ask'&&westy_autonomy_level($p,$attended)==='auto','T15 personal Auto is attended only');
s1_fixture_sponsor($p);
$sponsor=westy_sponsor_active($p);
s1_check($sponsor!==null&&(int)$sponsor['user_id']===1&&(int)$sponsor['audit_id']>0&&(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===1,'T16 one accepted audit bound to self');
$p->exec("CREATE TRIGGER s1_audit_failure BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'Synthetic audit failure'); END");
s1_check(s1_denied(fn()=>s1_fixture_sponsor($p,2))&&westy_sponsor_active($p)===$sponsor,'T16 failed audit cannot replace the sponsor');
$p->exec('DROP TRIGGER s1_audit_failure');
s1_check(westy_autonomy_level($p,$s)==='auto'&&westy_autonomy_level($p,$legacy)==='auto','T13 sponsor applies to automatic origin and legacy unattended');
s1_check(s1_denied(fn()=>s1_fixture_sponsor($p,3))&&s1_denied(fn()=>s1_fixture_sponsor($p,4)),'T16 tech and cross-tenant refused');
$GLOBALS['s1_fixture_user']=['id'=>1,'tenant_id'=>1,'role'=>'admin'];$_SERVER['REQUEST_METHOD']='GET';$_POST=['action'=>'sponsor_accept','csrf'=>'synthetic-s1-csrf'];
s1_check(s1_denied(fn()=>westy_sponsor_settings_post($p)),'T16 GET cannot accept');
$_SERVER['REQUEST_METHOD']='POST';$_POST['csrf']='wrong';s1_check(s1_denied(fn()=>westy_sponsor_settings_post($p)),'T16 wrong CSRF refused');
$_POST['csrf']='synthetic-s1-csrf';$_POST['sponsor_user_id']=2;s1_check(s1_denied(fn()=>westy_sponsor_settings_post($p)),'T16 cannot name another sponsor');
foreach(["role='tech'","is_active=0"] as $mutation){
    $p->exec('UPDATE users SET '.$mutation.' WHERE id=1');s1_check(westy_autonomy_level($p,$s)==='ask','T14 demotion/inactivity removes authority');
    $p->exec("UPDATE users SET role='admin',is_active=1 WHERE id=1");
}
s1_fixture_sponsor($p,2);s1_check(westy_autonomy_level($p,$s)==='ask','T15 another sponsor cannot authorize session owner');
s1_fixture_sponsor($p,2,false);s1_check(westy_sponsor_active($p)===null,'T14 withdrawal');
$GLOBALS['s1_tenant']=2;s1_fixture_sponsor($p,4);$GLOBALS['s1_tenant']=1;
s1_check(westy_sponsor_active($p)===null&&westy_autonomy_level($p,$s)==='ask','T19 tenant B sponsor never satisfies A');
s1_fixture_sponsor($p);$p->beginTransaction();
s1_check(repair_execution_session_authorized($p,1,10,true),'retry fixture is authorized before each injected failure');
// Installed status is cached per connection in S3. The installed role's read faults are exercised
// on a fresh connection below; this connection deliberately proves the complete pre-S3 flow.
foreach(['FROM westy_tenant_sponsors s','SELECT stopped FROM westy_automatic_intake','SELECT client_id FROM agents','FROM client_autonomy_policies'] as $site){
    foreach([['40001',1213],['HY000',1213],['HY000',1205],['40001',0]] as [$sqlstate,$driver]){
        s1_check(repair_execution_session_authorized($p,1,10,true),'positive control before '.$site.' '.$driver);
        $error=new PDOException('Synthetic retryable database failure');$error->errorInfo=[$sqlstate,$driver,'Synthetic'];
        $p->failQuery=$site;$p->failure=$error;$before=$p->failures;$caught=null;
        try{repair_execution_session_authorized($p,1,10,true);}catch(Throwable $e){$caught=$e;}
        finally{$p->failQuery=null;$p->failure=null;}
        s1_check($caught===$error&&$p->failures===$before+1,'retryable '.$site.' '.$driver.' propagates unchanged to the transaction owner');
    }
    foreach([new RuntimeException('Synthetic non-database failure'),new PDOException('Synthetic permanent database failure')] as $error){
        $p->failQuery=$site;$p->failure=$error;$before=$p->failures;
        try{$authorized=repair_execution_session_authorized($p,1,10,true);}
        finally{$p->failQuery=null;$p->failure=null;}
        s1_check(!$authorized&&$p->failures===$before+1,'non-retryable '.$site.' still refuses');
    }
}
s1_check(westy_stop_retryable_database_error(new PDOException('Synthetic SQLSTATE',40001)),'SQLSTATE in exception code is retryable');
s1_check(!westy_stop_retryable_database_error(new RuntimeException('Synthetic non-database 1213',1213)),'a non-PDO exception code never requests a retry');
s1_check(westy_stop_fence($p,$s)===null,'T8 absent future tables are no-ops');
$p->exec('UPDATE westy_automatic_intake SET stopped=1 WHERE tenant_id=1');
s1_check(westy_stop_fence($p,$s)==='intake_stopped'&&westy_stop_fence($p,$legacy)==='intake_stopped','T5/T6 stopped queue and no-queue unattended');
s1_check(westy_stop_fence($p,$attended)===null,'T10 attended standalone ignores intake Stop');
$p->exec('UPDATE westy_automatic_intake SET stopped=0');
foreach(['paused','stopping'] as $status){$p->prepare('UPDATE westy_alert_queues SET status=?')->execute([$status]);s1_check(westy_stop_fence($p,$s)==='queue_stopped','T5 queue '.$status);}
$p->exec("UPDATE westy_alert_queues SET status='running';UPDATE westy_alert_queue_items SET status='draining'");s1_check(westy_stop_fence($p,$s)==='queue_stopped','T5 inactive item');
$p->exec("UPDATE westy_alert_queue_items SET status='active';CREATE TABLE client_autonomy_policies(tenant_id INTEGER,client_id INTEGER,
    level_c0 TEXT,level_c1 TEXT,level_c2_updates TEXT,level_c2 TEXT,level_c3 TEXT,level_c4 TEXT,revision INTEGER,
    stopped_at TEXT,stopped_by INTEGER,updates_paused_at TEXT,updates_paused_until TEXT,updates_paused_by INTEGER,
    updates_stopped_at TEXT,updates_stopped_by INTEGER,updated_by INTEGER,reason TEXT,updated_at TEXT);
    INSERT INTO client_autonomy_policies(tenant_id,client_id,stopped_at) VALUES(2,11,'now'),(1,12,'now')");
s1_check(westy_stop_fence($p,$s)===null,'T8 hook client and tenant isolation');
$p->exec("INSERT INTO client_autonomy_policies(tenant_id,client_id,stopped_at) VALUES(1,11,'now')");s1_check(westy_stop_fence($p,$s)==='client_stopped','T8 client stop');
$p->exec('DROP TABLE client_autonomy_policies');
$roleDb=new S1PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
foreach($p->query("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")->fetchAll() as $table){
    $roleDb->exec($table['sql']);
    foreach($p->query('SELECT * FROM '.$table['name'])->fetchAll() as $row){
        $roleDb->prepare('INSERT INTO '.$table['name'].' VALUES('.implode(',',array_fill(0,count($row),'?')).')')->execute(array_values($row));
    }
}
$roleDb->exec("CREATE TABLE ai_staff_members(id INTEGER,tenant_id INTEGER,role_key TEXT,status TEXT);INSERT INTO ai_staff_members VALUES(1,1,'l1_tech','active')");
$roleDb->beginTransaction();
s1_check(westy_stop_fence($roleDb,$s)===null,'T8 real S3 role positive control');
foreach([['40001',1213],['HY000',1213],['HY000',1205],['40001',0]] as [$state,$driver]){
    s1_check(westy_stop_fence($roleDb,$s)===null,'T8 role retry positive control');
    $error=new PDOException('Synthetic role read failure');$error->errorInfo=[$state,$driver,'Synthetic'];
    $roleDb->failQuery='FROM ai_staff_members';$roleDb->failure=$error;$caught=null;
    try{westy_stop_fence($roleDb,$s);}catch(Throwable $e){$caught=$e;}finally{$roleDb->failQuery=null;}
    s1_check($caught===$error,'T8 installed role read preserves retryable '.$state.'/'.$driver);
}
$roleDb->exec("UPDATE ai_staff_members SET status='paused'");s1_check(westy_stop_fence($roleDb,$s)==='role_stopped','T8 role stop');
$roleDb->exec("UPDATE ai_staff_members SET status='active'");s1_check(westy_stop_fence($roleDb,$s)===null,'T8 column error positive control');
$roleDb->exec('ALTER TABLE ai_staff_members RENAME COLUMN status TO hidden_status');s1_check(westy_stop_fence($roleDb,$s)==='role_stopped','T8 hook column error stops');
$roleDb->rollBack();$GLOBALS['s1_config']['ai_staff']=['enabled'=>false];
s1_check(westy_stop_fence($p,$s)==='staff_stopped','T8 config false');unset($GLOBALS['s1_config']);
$p->exec('ALTER TABLE agents RENAME TO s1_missing_agents');
s1_check(westy_stop_fence($p,$s)==='client_stopped','T8 a missing device table is not a missing future hook table');
$p->exec('ALTER TABLE s1_missing_agents RENAME TO agents');
$p->exec('DROP TABLE westy_alert_workflows');
s1_check(westy_stop_fence($p,$legacy)==='stop_unavailable'&&westy_autonomy_level($p,$legacy)==='ask','storage error cannot borrow the active sponsor');
$p->rollBack();s1_check(westy_stop_fence($p,$s)==='stop_unavailable','fence requires open transaction');
echo 'S1 hermetic: '.$GLOBALS['s1_checks']." assertions passed.\n";
