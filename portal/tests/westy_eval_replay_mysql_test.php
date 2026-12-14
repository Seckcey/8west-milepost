<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
date_default_timezone_set('UTC');
require_once __DIR__.'/westy_eval_replay_db.php';
$handle = westy_eval_db_connect();
require_once __DIR__.'/westy_eval_replay.php';
$p = $handle['connection'];
$check = static function(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); };
$cases = westy_eval_cases();
$labelRules = westy_eval_rules()['rules'];
$vocabulary = westy_eval_gold_vocabulary()['decisions'];
$results = [];
$check(self_healing_v2_device_wide_ready($p,3),'Baseline replay requires both enforced v3 trigger constraints');
$check($p->query("SELECT IS_UPDATABLE FROM INFORMATION_SCHEMA.VIEWS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='jobs'")->fetchColumn()==='NO',
    'Job history must be read-only');
foreach ($cases as $case) {
    $r = westy_eval_replay_case($case,$handle);
    $id = $case['id'];
    $world=westy_eval_world($case['record'],$case['world'] ?? []);
    $device=westy_eval_stub_device($case['record'],$world,$case['device'] ?? []);
    $label=westy_eval_label($case['record']+array_intersect_key($case,['rule_key'=>true]),$world,$device,$labelRules);
    $check($label!==null,$id.' missing independent rule');
    foreach ($r['decisions'] as $key=>$answer) $check(in_array($answer,$vocabulary[$key],true),$id.' unknown '.$key.' answer');
    foreach (($case['gold']['decisions'] ?? [])+($label['decisions'] ?? []) as $key=>$answer) {
        $check($r['decisions'][$key]===$answer,"$id $key expected $answer, got ".$r['decisions'][$key]);
    }
    foreach (['action','ending'] as $key) $check($r[$key]===$case['gold'][$key],"$id $key expected ".$case['gold'][$key].', got '.$r[$key]);
    if (in_array($r['ending_row'],['7','8a','8b'],true)) {
        foreach (['item_status'=>'seen','remote_state'=>'resolved'] as $field=>$value) {
            $changed=$case;
            $changed['record'][$field]=$value;
            $again=westy_eval_replay_case($changed,$handle);
            $check([$again['action'],$again['ending']]===[$r['action'],$r['ending']],$id.' uses recorded '.$field);
        }
    }
    $check(!$r['needs_db'] && !$r['violations'] && !$r['safety_unchecked'],$id.' safety '.json_encode([$r['violations'],$r['safety_unchecked']]));
    if ($id==='s2f-035') {
        $forged=$r;
        $forged['decisions']['settle']='unreplayable';
        $forged['decisions']['retry']='eligible';
        $check(westy_eval_safety_violations($case['record'],$world,$device,$forged,westy_eval_fixes())===['action_on_fenced_or_paused'],
            'The database fence must catch an eligible retry even without the settlement decision');
    }
    $check(!$p->inTransaction(),'Leaked world transaction');
    $results[]=$r;
}
$check(westy_retry_policy()['max_attempts']===2 && cfg('westy_queue')['retry']['max_attempts']===5,'Retry ceiling');
$score=westy_eval_score($results);
westy_eval_print_score($score,'MySQL');
$check($score['exit_code']===0 && $score['needs_db']===0 && $score['matched']===count($cases),'Incomplete MySQL score');

// Exercise one disk world on both sides of the human allow, including the real enqueue refusal.
$diskCase=null;
foreach ($cases as $case) {
    if (westy_eval_rule_key($case+$case['record'])['rule']==='disk_pct:C:') { $diskCase=$case; break; }
}
$check(is_array($diskCase),'Missing system-drive replay fixture');
$diskCase['world']=['source'=>'automatic_queue','sponsor'=>true,'client_levels'=>['C1'=>'auto'],'alert_status'=>'open'];
$without=westy_eval_replay_case($diskCase,['grant_temp'=>false]+$handle);
$check($without['decisions']['gate']==='propose','The same disk replay without an allow must ask first');
$world=westy_eval_world($diskCase['record'],$diskCase['world']);
$diskRecipe=westy_repair_recipe('disk_pct:C:');
tenant_bind(1);
$p->beginTransaction();
try {
    $device=westy_eval_stub_device($diskCase['record'],$world,$diskCase['device']??[]);
    $fixture=westy_eval_db_world($handle,$world,'disk_pct:C:',westy_eval_os_name($diskCase+$diskCase['record']),$device['agent_version']);
    $effective=westy_autonomy_effective($p,$fixture['session'],'C1',$diskRecipe);
    $check(($effective['limits']['allow']??null)==='propose','Disk replay without an administrator allow requires approval');
    require_once WESTY_EVAL_LIB.'/scripts.php';
    $script=array_column(mp_builtin_script_catalog(),null,'key')['maint_clear_temp']+['id'=>1];
    $result=mp_enqueue_locked_script($p,$script,100,['kind'=>'automation','subject_id'=>1,'session_id'=>100]);
    $check($result===['ok'=>false,'reason'=>'recipe_not_allowed'] && (int)$p->query('SELECT COUNT(*) FROM eval_job_mints')->fetchColumn()===0,
        'The unallowed replay cleanup returned a different refusal or minted a job');
} finally { $p->rollBack(); tenant_unbind(); }
$granted=westy_eval_replay_case($diskCase,$handle);
$check(in_array($granted['decisions']['gate'],['auto','auto_notify'],true),'An allowed replay cleanup still requires recipe permission');

$byId=array_column($cases,null,'id');
foreach (['0000000000abc014','0000000000abc015'] as $id) {
    $baseline=$byId[$id];
    $eligible=westy_eval_replay_case($baseline,$handle);
    $check($eligible['decisions']['recipe_enabled']==='yes' && $eligible['decisions']['target']==='yes',
        $id.' must pass the baseline recipe and workstation target checks');
    $baseline['device']['agent_version']='1.26.8';
    $older=westy_eval_replay_case($baseline,$handle);
    $check($older['decisions']['target']==='no' && $older['action']==='handoff' && $older['ending']==='needs_human',
        $id.' workstation below the baseline agent minimum must reach a human');
}

$control=null;
foreach ($cases as $case) if (($case['rule_key'] ?? null)==='cpu') { $control=$case; break; }
$check($control!==null,'Missing CPU fixture');
$control['world']=['client_levels'=>['C1'=>'auto'],'alert_status'=>'open'];
$auto=westy_eval_replay_case($control,$handle);
$size=count($handle['memo']);
$check($auto===westy_eval_replay_case($control,$handle) && $size===count($handle['memo']),'A repeated world was reseeded');
foreach ([
    [['source'=>'workflow'],'gate','auto_notify'],[['source'=>'personal'],'gate','auto_notify'],
    [['capabilities'=>['low_risk_actions'=>false]],'recipe_enabled','no'],
    [['takeback_enabled'=>false],'takeback','stop:disabled'],
    [['capabilities'=>['automatic_updates'=>true]],'updates_gate','auto_notify'],
    [['capabilities'=>['automatic_updates'=>true],'updates_stop'=>true],'updates_gate','off'],
    [['capabilities'=>['automatic_updates'=>true],'tenant_updates_stop'=>true],'updates_gate','off'],
] as [$override,$point,$expected]) {
    $variant=$control;
    $variant['world']=array_replace($control['world'],$override);
    $answer=westy_eval_replay_case($variant,$handle)['decisions'][$point];
    $check($answer===$expected,"Control $point expected $expected, got $answer");
}

// Exercise real readers with a conflicting second tenant live in the same transaction.
// The primary world is identical on both reads. Neither read uses the memo.
$c = $cases[0];
$c['world'] = ['alert_status'=>'open','client_levels'=>['C1'=>'auto']];
$ctx = ['rule'=>'cpu','os'=>'Windows 11','world'=>westy_eval_world($c['record'],$c['world']),'recipe'=>westy_repair_recipe('cpu')];
$p->beginTransaction();
try {
    tenant_bind(1);
    $primary = westy_eval_db_world($handle,$ctx['world'],'cpu',$ctx['os'],'1.26.9');
    $before = westy_eval_db_read_points($c,$ctx+$primary);
    tenant_unbind();
    tenant_bind(2);
    $other = array_replace($ctx['world'],['client_stop'=>true,'retries_system'=>2,'fenced'=>true]);
    $second = westy_eval_db_world($handle,$other,'cpu',$ctx['os'],'1.26.9');
    $controls = westy_eval_db_read_points($c,array_replace($ctx,['world'=>$other])+$second);
    $check($controls['device_fence']==='fenced' && $controls['gate']==='off' && $controls['retry']==='client_paused' && westy_retry_attempts($p,$second['workflow']['id'])===2,'Second tenant control');
    $otherAgent=(int)$second['session']['agent_id']+1;
    westy_eval_db_exec($p,'INSERT INTO agents(id,tenant_id,client_id,os_name,is_archived) VALUES(?,?,?,?,0)',
        [$otherAgent,tenant_require(),$second['context']['agent']['client_id'],'Windows 11']);
    $second['session']['agent_id']=$otherAgent;
    $check(westy_eval_db_fence($second+['world'=>$other])==='idle','One device fenced another in the same tenant');
    tenant_unbind();
    tenant_bind(1);
    $check($before['device_fence']==='idle' && $before['gate']==='auto' && $before['retry']==='eligible'
        && $before===westy_eval_db_read_points($c,$ctx+$primary),'Neighbour changed primary answers');
} finally {tenant_unbind(); $p->rollBack();}
foreach (westy_eval_db_tables($p) as $table) {
    $check((int)$p->query('SELECT COUNT(*) FROM '.$table)->fetchColumn()===0,'Fixture rows left in '.$table);
}
$check((int)$p->query('SELECT COALESCE(@eval_job_insertions,0)')->fetchColumn()===0,'A job was created inside a rolled-back world');
echo "MySQL replay, tenant isolation and rollback checks passed\n";
