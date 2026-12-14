<?php
/** Actual policy loader/saver against synthetic SQLite; no application configuration. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
$root=sys_get_temp_dir().'/mp-s0-policy-'.bin2hex(random_bytes(6));mkdir($root,0700,true);
copy(__DIR__.'/../lib/westy_capability_policy.php',$root.'/westy_capability_policy.php');
file_put_contents($root.'/bootstrap.php','<?php');file_put_contents($root.'/tenancy.php','<?php');
register_shutdown_function(static function()use($root):void{foreach(glob($root.'/*.php')?:[] as $f)unlink($f);rmdir($root);});
require $root.'/westy_capability_policy.php';
function tenant_require():int{return 7;}
function tenant_query(PDO $pdo,string $sql,array $params):PDOStatement{$q=$pdo->prepare($sql);$q->execute($params);return $q;}
function mp_active_tenant_write(PDO $pdo,int $tid,callable $write):mixed{$pdo->beginTransaction();try{$v=$write();$pdo->commit();return $v;}catch(Throwable $e){$pdo->rollBack();throw $e;}}
function mp_audit_write(...$args):void{}
$checks=0;
function s0p_check(bool $ok,string $label):void{global $checks;if(!$ok)throw new RuntimeException($label);$checks++;}
$pdo=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
s0p_check(westy_policy_read($pdo)===null&&!westy_policy_allows($pdo,'automatic_updates')&&!westy_policy_allows($pdo,'component_cleanup'),'UP-3 missing storage');
$pdo->exec('CREATE TABLE westy_tenant_policies(tenant_id INTEGER PRIMARY KEY,revision INTEGER,capabilities_json TEXT,updated_by INTEGER,updated_at TEXT);
    CREATE TABLE westy_automatic_intake(tenant_id INTEGER,revision INTEGER,after_alert_id INTEGER,stopped INTEGER);
    CREATE TABLE westy_automatic_queue_origins(tenant_id INTEGER,queue_id TEXT,policy_revision INTEGER);
    CREATE TABLE users(id INTEGER,tenant_id INTEGER,role TEXT,is_active INTEGER);
    INSERT INTO users VALUES(9,7,"admin",1);');
$defaults=westy_policy_defaults();
s0p_check(!$defaults['automatic_updates']&&in_array('automatic_updates',westy_policy_default_off(),true)&&in_array('automatic_updates',westy_policy_later_capabilities(),true),'UP-1 default off');
$fourteen=$defaults;unset($fourteen['component_cleanup']);
$twelve=$fourteen;unset($twelve['computer_restart'],$twelve['automatic_updates']);$eleven=$twelve;unset($eleven['network_topology']);
$eight=$eleven;unset($eight['shell_commands'],$eight['file_access'],$eight['system_tools']);
foreach([$fourteen,$twelve,$eleven,$eight] as $old){
    $pdo->exec('DELETE FROM westy_tenant_policies');
    $pdo->prepare('INSERT INTO westy_tenant_policies(tenant_id,revision,capabilities_json) VALUES(7,1,?)')->execute([json_encode($old)]);
    $read=westy_policy_read($pdo);
    s0p_check(!$read['capabilities']['automatic_updates']&&!$read['capabilities']['computer_restart']&&!$read['capabilities']['component_cleanup']&&$read['dangerous_actions_require_approval']===true,'UP-2/DA-3 stored '.count($old).' keys');
}
// The page builds every current key as false, then sets posted checkboxes. Old forms omit the new box.
$page=file_get_contents(__DIR__.'/../public/westy_settings.php');
s0p_check(str_contains($page,"'Updates'=>['automatic_updates']")&&str_contains($page,"'temporary_cleanup','component_cleanup','print_repair'")&&str_contains($page,'$values=array_fill_keys(array_keys(westy_capability_catalog()),false);'),'UP-4 settings group and old checkbox handling');
$oldForm=array_fill_keys(array_keys(westy_capability_catalog()),false);foreach(array_keys($twelve) as $key)$oldForm[$key]=true;
$saved=westy_policy_save($pdo,9,1,$oldForm);
s0p_check(!$saved['capabilities']['automatic_updates']&&!$saved['capabilities']['computer_restart']&&!$saved['capabilities']['component_cleanup'],'UP-4 old form preserves opt-outs');
$on=$saved['capabilities'];$on['automatic_updates']=true;$on['component_cleanup']=true;$saved=westy_policy_save($pdo,9,2,$on);
s0p_check(westy_policy_allows($pdo,'automatic_updates')&&westy_policy_allows($pdo,'component_cleanup')&&$saved['capabilities']===$on,'UP-4 explicit opt-in round trip');
echo "S0 policy: $checks assertions passed.\n";
