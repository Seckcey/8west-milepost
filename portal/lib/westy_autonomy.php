<?php
/** S4: only current stored client policy can widen the S0 execution defaults. */
declare(strict_types=1);
require_once __DIR__.'/westy_workflow_policy.php';
require_once __DIR__.'/westy_probe_policy.php';
require_once __DIR__.'/westy_adaptive.php';
require_once __DIR__.'/westy_sponsor.php';
require_once __DIR__.'/westy_recipe_allow.php';

function westy_autonomy_classes():array { return ['C0','C1','C2-updates','C2','C3','C4']; }
function westy_autonomy_levels():array { return ['off','propose','auto_notify','auto']; }
function westy_autonomy_defaults():array
{
    return ['C0'=>'auto_notify','C1'=>'auto_notify','C2-updates'=>'auto_notify','C2'=>'propose','C3'=>'propose','C4'=>'propose'];
}
function westy_autonomy_columns():array
{
    return ['C0'=>'level_c0','C1'=>'level_c1','C2-updates'=>'level_c2_updates','C2'=>'level_c2','C3'=>'level_c3','C4'=>'level_c4'];
}
/** Unknown values can only narrow. A readable Stop wins even over malformed inputs. */
function westy_autonomy_min(array $levels):string
{
    $rank=3;
    foreach($levels as $level){$n=array_search($level,westy_autonomy_levels(),true);$rank=min($rank,$n===false?1:$n);}
    return westy_autonomy_levels()[$rank];
}
function westy_autonomy_class(string $script,?array $stage=null):string
{
    $identity=westy_autonomy_identity($script,$stage);
    return $identity===null?'C4':match($identity['class']){'C2-updates'=>'C2-updates','person_only'=>'C3',default=>'C0'};
}
/** Only server catalog entries may be passed as recipes. Never accept a payload's class. */
function westy_autonomy_client_limits(?array $row,string $class,?array $recipe=null,?int $now=null):array
{
    $column=westy_autonomy_columns()[$class]??null;
    $limits=['client'=>$column===null?'propose':($row===null?westy_autonomy_defaults()[$class]:($row[$column]??'propose'))];
    if($row!==null){
        if(!isset($row['revision'])||!ctype_digit((string)$row['revision'])||(int)$row['revision']<1)$limits['storage']='propose';
        foreach(westy_autonomy_columns() as $field)if(!in_array($row[$field]??null,westy_autonomy_levels(),true))$limits['storage']='propose';
    }
    if($recipe!==null)$limits['recipe']=$recipe['max_level']??'propose';
    $limits['stop']=($row['stopped_at']??null)!==null?'off':'auto';
    if($class==='C2-updates'){
        $paused=($row['updates_paused_at']??null)!==null;
        $until=$row['updates_paused_until']??null;
        // An unreadable pause end cannot expire a Stop.
        $end=$until===null?false:strtotime($until.' UTC');
        if(($row['updates_stopped_at']??null)!==null||($paused&&($until===null||$end===false||$end>($now??time()))))$limits['stop']='off';
    }
    return $limits;
}

/** The MSP-wide inputs: the sponsor and the MSP's own Westy setting for this kind of work. The
 * Autonomy page calls this too, so what it shows is what the gate decides.
 *
 * With no active sponsor a kind of work is held at its built-in default, never above it. That is
 * what an MSP without a sponsor has today, so storing a row (a Stop, a Pause, a lowered level)
 * never takes away what it already had, and nothing raised is in force until someone is responsible.
 */
function westy_autonomy_tenant_limits(PDO $pdo,string $class):array
{
    if ($class==='C2-updates') {
        require_once __DIR__.'/patch_stop.php';
        try {
            if (patch_tenant_stop($pdo)['stopped_at']!==null) return ['update_stop'=>'off'];
        } catch (Throwable $e) {
            if (westy_stop_retryable_database_error($e)) throw $e;
            return ['unavailable'=>'off'];
        }
    }
    $lock=$pdo->inTransaction();
    $limits=['sponsor'=>westy_sponsor_active($pdo,$lock)!==null?'auto':(westy_autonomy_defaults()[$class]??'propose')];
    // client_autonomy.php loads nothing else that defines it (the 2026-11-29 release removed the indirect load).
    if(!function_exists('westy_policy_read'))require_once __DIR__.'/westy_capability_policy.php';
    $policy=westy_policy_read($pdo,$lock);
    $capability=match($class){'C0'=>'automatic_diagnostics','C2-updates'=>'automatic_updates',default=>null};
    // Before policy storage existed, only automatic diagnostics were on (see westy_policy_allows).
    $limits['capability']=$capability===null
        ||($policy===null?$capability==='automatic_diagnostics':($policy['capabilities'][$capability]??false)===true)?'auto':'propose';
    return $limits;
}

/** Re-read on every call. No cache, request level, review verdict or ledger row grants permission.
 * The lowest input wins. Anything unreadable or unrecognised gives Ask first; a readable Stop
 * gives Off even then. A client with no row keeps the built-in defaults, which are what ran
 * before this table existed.
 */
function westy_autonomy_effective(PDO $pdo,array $session,string $class,?array $recipe=null,?string $script=null):array
{
    $result=['level'=>'propose','limits'=>[],'client_id'=>null,'client_revision'=>null];
    try{
        $read=westy_client_policy_read($pdo,$session,true);$row=$read['row'];
        $result['client_id']=$read['client_id'];
        $result['client_revision']=$row===null?null:(isset($row['revision'])?(int)$row['revision']:null);
        $result['limits']=westy_autonomy_client_limits($row,$class,$recipe);
        if (in_array($recipe['catalog_key'] ?? null, WESTY_ALLOW_RECIPES, true)
            && !westy_recipe_allowed($pdo, (int)$read['client_id'], $recipe['catalog_key'])) $result['limits']['allow']='propose';
        // Read Stop first so a failed policy or sponsor read cannot erase a readable Stop.
        if(westy_stop_config())$result['limits']['stop']='off';
        if(!in_array($class,westy_autonomy_classes(),true))$result['limits']['class']='propose';
        if($read['source']===null||$read['source']==='unavailable')throw new RuntimeException('Session source unavailable');
        // S11: a diagnose-only rule lets Westy look, never change. Read-only work (C0) is not
        // limited, so its sessions are not even looked up. Any other class is held at Ask first.
        // An alert link that cannot be read counts as diagnose-only; the limits below are still
        // read and recorded. No other rule gains or loses a limit.
        if($class!=='C0'){
            try{$diagnoseOnly=westy_autonomy_session_diagnose_only($pdo,$session);}
            catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;$diagnoseOnly=true;}
            if($diagnoseOnly)$result['limits']['route']='propose';
        }
        $result['limits']['base']='propose';
        if(westy_autonomy_level_for_source($pdo,$session,$read['source'])==='auto'){
            $result['limits']['base']=$read['source']==='automatic_queue'?'auto':'auto_notify';
        }
        $result['limits']+=westy_autonomy_tenant_limits($pdo,$class);
    }catch(Throwable $e){
        if(westy_stop_retryable_database_error($e))throw $e;
        $result['limits']['unavailable']='propose';
    }
    // A Bitdefender threat may have been written by an attacker, so its investigation may only look, with the checks
    // Milepost wrote for it (no other diagnostic: its answer could quote a command, and so a password), and only while it is open and on the computer it was started for. Off, not Ask first: a
    // person can't approve anything else either. Read apart from the limits above, so no failure there hides it, and
    // when it can't be told whether this is such a session, it is Off.
    if((int)($session['id']??0)>0){
        require_once __DIR__.'/westy_threat.php';
        try{
            $threat=westy_threat_for_session($pdo,(int)$session['id']);
            $off=$threat!==null&&($class!=='C0'||!westy_threat_running($pdo,$threat));
            if($threat!==null&&!$off&&$script!==null){
                require_once __DIR__.'/westy_threat_checks.php';
                require_once __DIR__.'/westy_diag.php';
                $off=westy_threat_check_identity($script)===null||westy_threat_check_blocked($script,westy_diag_probes_for($pdo,(int)$session['id']));
            }
        }
        catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;$off=true;}
        if($off)$result['limits']['threat']='off';
    }
    $result['level']=westy_autonomy_min($result['limits']);
    return $result;
}

/** True when the server's own records tie this session to an alert whose rule is diagnose-only.
 * Two records can do that: the session's queue item, which froze the rule when the alert was
 * queued, and the workflow bound to the session. One diagnose-only rule between them is enough.
 * A session with neither record has no alert. Nothing the model, the request or a payload says
 * is read: the caller's array supplies the session id only.
 *
 * Throws when a record exists but cannot be read: a queue item with no rule, a workflow whose
 * alert is not on its own computer, or a workflow link the existing reader refuses (for example
 * a session a continuation has replaced). westy_autonomy_effective() holds all of those to
 * diagnosis.
 */
function westy_autonomy_session_diagnose_only(PDO $pdo,array $session):bool
{
    $sid=(int)($session['id']??0);
    if($sid<1)return false;
    if(!function_exists('westy_workflow_for_session'))require_once __DIR__.'/westy_workflow.php';
    $tenant=tenant_require();
    $rules=[];
    // Read with a lock inside a transaction, so this is the item as it stands now. rule_key
    // here and alert_id below are NOT NULL columns: a row without one is a reduced test row.
    $item=westy_queue_item_for_session($pdo,$sid);
    if($item!==null&&array_key_exists('rule_key',$item))$rules[]=$item['rule_key'];
    $workflow=westy_workflow_for_session($pdo,$sid);
    if($workflow===null&&$item===null&&$pdo->inTransaction()&&($lock=westy_stop_lock($pdo))!==''){
        // Only its workflow ties an unqueued session to an alert, and that reader does not lock.
        // A workflow attached after this transaction took its snapshot must still count, so read
        // the row as it stands now. westy_autonomy_unattended() already locked it.
        $workflow=tenant_query($pdo,'SELECT agent_id,alert_id FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?'.$lock,
            [$tenant,$sid])->fetch(PDO::FETCH_ASSOC)?:null;
    }
    if($workflow!==null&&array_key_exists('alert_id',$workflow)){
        // The alert must be on the workflow's own computer in this tenant. alerts.rule_key is
        // never rewritten, so it needs no lock. (alerts and agents take their tenant from the
        // computer, so they are read outside the tenancy seam.)
        $alert=$pdo->prepare('SELECT al.rule_key FROM alerts al JOIN agents a ON a.id=al.agent_id
            WHERE a.tenant_id=? AND a.id=? AND al.id=?');
        $alert->execute([$tenant,$workflow['agent_id']??0,$workflow['alert_id']??0]);
        $rules[]=$alert->fetchColumn();
    }
    if($rules===[])return false;
    require_once __DIR__.'/westy_routes.php';
    $diagnoseOnly=false;
    $nativePlatform=null;
    foreach($rules as $rule){
        if(!is_string($rule)||$rule==='')throw new RuntimeException('Linked alert rule unavailable');
        if ($rule==='native_failed_services' && $nativePlatform===null) {
            if (($item['rule_key']??null)===$rule && westy_queue_is_automatic($pdo,$item['queue_id'])) {
                $nativePlatform='macos'; // A later platform change cannot lift an admitted case's ceiling.
            } else {
                require_once __DIR__.'/capabilities.php';
                $agent=tenant_query($pdo,'SELECT a.* FROM westy_diag_sessions s JOIN agents a ON a.id=s.agent_id AND a.tenant_id=s.tenant_id
                    WHERE s.tenant_id=? AND s.id=?',[$tenant,$sid])->fetch(PDO::FETCH_ASSOC);
                if (!$agent) throw new RuntimeException('Linked computer unavailable');
                $nativePlatform=mp_agent_platform($agent);
            }
        }
        $diagnoseOnly=$diagnoseOnly||westy_route_diagnose_only($rule,$nativePlatform??'windows');
    }
    return $diagnoseOnly;
}

/** One effective level for decisions AND policy hashes. A supplied queue is the current
 * server-read queue, including the interval before its first session is created.
 */
function westy_autonomy_level(PDO $pdo,array $session,?array $queue=null):string
{
    try{
        if(isset($session['tenant_id'])&&(int)$session['tenant_id']!==tenant_require())return 'ask';
        $source=westy_session_queue_source($pdo,$session,$queue)??westy_autonomy_unqueued_source($pdo,$session);
        return westy_autonomy_level_for_source($pdo,$session,$source);
    }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return 'ask';}
}

/** A standalone workflow can use its sponsor's existing permission, including before session creation. */
function westy_autonomy_unqueued_source(PDO $pdo,array $session):string
{
    $sid=(int)($session['id']??0);
    $workflow=$sid>0?westy_autonomy_unattended($pdo,$sid,true):!empty($session['workflow_key']);
    return $workflow?'workflow':'personal';
}

/** Both public level readers resolve the same current sponsor or personal setting. */
function westy_autonomy_level_for_source(PDO $pdo,array $session,string $source):string
{
    if($source==='personal'){
        $level=westy_diag_fresh_level($pdo,(int)$session['user_id']);
        return in_array($level,['auto','yolo'],true)?'auto':'ask';
    }
    if($source!=='automatic_queue'&&$source!=='workflow')return 'ask';
    $sponsor=westy_sponsor_active($pdo,$pdo->inTransaction());
    return $sponsor&&(int)$sponsor['user_id']===(int)$session['user_id']?'auto':'ask';
}

/** Stop, legacy session permission and the planner also need workflow attendance. */
function westy_autonomy_unattended(PDO $pdo,int $sid,bool $strict=false):bool
{
    try{
        // Authorization callers must see errors, not confuse uncertainty with proved
        // unattended work. Lock the subqueries too: outer FOR UPDATE does not lock them.
        $lock=$strict&&$pdo->inTransaction()&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':'';
        $q=tenant_prepare($pdo,'SELECT s.workflow_key,
            EXISTS(SELECT 1 FROM westy_alert_workflows w WHERE w.tenant_id=s.tenant_id AND w.session_id=s.id'.$lock.') AS has_workflow,
            EXISTS(SELECT 1 FROM westy_alert_queue_items i WHERE i.tenant_id=s.tenant_id AND i.session_id=s.id'.$lock.') AS has_queue
            FROM westy_diag_sessions s WHERE s.tenant_id=? AND s.id=?'.$lock);
        $q->execute([tenant_require(),$sid]);$row=$q->fetch(PDO::FETCH_ASSOC);
        if($strict&&!$row)throw new RuntimeException('Session attendance is unavailable');
        return !$row||!empty($row['workflow_key'])||(int)$row['has_workflow']!==0||(int)$row['has_queue']!==0;
    }catch(Throwable $e){if($strict)throw $e;return true;}
}

/** Rebuild exact server bytes. Stage names, model prose and classifier labels are not identities.
 * Recipes retain their separate existing dispatcher/approval rules; matching their text here
 * would bypass those rules. The adaptive preparation entries are the existing server catalog.
 */
function westy_autonomy_identity(string $script,?array $stage=null):?array
{
    if($stage!==null&&in_array($stage['name']??null,['assess','recheck_updates','install_updates'],true)){
        if(!endpoint_terminal_staff_stage($stage))return null;
        $name=$stage['name'];
        if($name==='install_updates'){
            if(!$stage['updates']||$stage['timeout_seconds']!==3600)return null;
            // A saved stage comes back from MySQL JSON with its object keys reordered. Rebuild from
            // the planner's fixed key order, or the same updates would produce different bytes.
            $built=westy_adaptive_install_script(array_map(
                static fn(array $u):array=>['id'=>$u['id'],'revision'=>$u['revision'],'type'=>$u['type']],$stage['updates']));
            $class='C2-updates';
        }else{
            if($stage['updates']!==[]||$stage['timeout_seconds']!==300)return null;
            $built=westy_adaptive_assessment_script($name);$class='read_only';
        }
        return hash_equals($built,$script)?['key'=>'adaptive:'.$name,'script'=>$built,'class'=>$class]:null;
    }
    if (str_contains($script,'MP-CHECK-V1 ')) {
        require_once __DIR__.'/script_catalog.php';
        foreach (mp_catalog_case_check_bodies() as $key=>$built)
            if (hash_equals($built,$script)) return ['key'=>'check:'.$key,'script'=>$built,'class'=>'read_only'];
    }
    foreach(westy_workflow_checks() as $key=>$built)
        if(hash_equals($built,$script))return ['key'=>'check:'.$key,'script'=>$built,'class'=>'read_only'];
    $plan=endpoint_shell_script_plan($script);
    if($plan!==null){
        $built=endpoint_shell_compile($plan);
        if(hash_equals($built,$script))return ['key'=>'plan:'.hash('sha256',$built),'script'=>$built,'class'=>'read_only'];
    }
    require_once __DIR__.'/westy_threat_checks.php';
    $threat=westy_threat_check_identity($script);
    if($threat!==null)return ['key'=>$threat,'script'=>$script,'class'=>'read_only'];
    require_once __DIR__.'/westy_crash_checks.php';
    $crash=westy_crash_check_identity($script);
    if($crash!==null)return ['key'=>$crash,'script'=>$script,'class'=>'read_only'];
    // It changes how the computer starts next, so a person decides every time (westy_autonomy_decision). Milepost sends the other two
    // memory test scripts itself, and never through here.
    if(westy_memory_identity($script)==='schedule')return ['key'=>'memory:schedule','script'=>$script,'class'=>'person_only'];
    return null;
}

/** Meet of two decisions. Missing/malformed/unavailable reviews never grant permission. */
function westy_autonomy_review_gate(string $base,?array $review):string
{
    if(!in_array($base,['run','prompt','refuse'],true))return 'refuse';
    if($base==='refuse'||($review['decision']??null)==='refuse')return 'refuse';
    if($review===null)return $base; // Existing legacy route has no reviewer.
    return $base==='run'&&($review['decision']??null)==='ordinary'&&($review['review_available']??false)===true?'run':'prompt';
}

function westy_autonomy_bound_power(?array $review,string $script):?array
{
    $power=$review['power']??null;
    if(($review['rules']??null)!=='auto'||($review['review_available']??null)!==true
        ||!endpoint_terminal_power_shape($power)||!hash_equals(hash('sha256',$script),$power['script_sha256']))return null;
    return $power;
}

function westy_autonomy_power_clear(?array $review,string $script):bool
{
    return (westy_autonomy_bound_power($review,$script)['answer']??null)==='no';
}

function westy_autonomy_hold_reason(?array $review,string $script):?string
{
    if(($review['rules']??null)!=='auto')return null;
    if(westy_memory_by_hand($script))return WESTY_MEMORY_BY_HAND;
    $backstop=westy_probe_power_backstop($script);
    if($backstop===['power'])return 'This command names a restart, shutdown, sleep or sign-out command. A person must decide.';
    if($backstop!==[])return 'This command contains text that cannot be checked safely. A person must read it.';
    $power=westy_autonomy_bound_power($review,$script);
    return match($power['answer']??null){
        'no'=>null,
        'yes'=>'The reviewer found this could restart, shut down, sleep or sign out the computer: '.$power['reason'],
        'unsure'=>'The reviewer could not rule out a restart or sign-out: '.$power['reason'],
        default=>'The reviewer did not give a usable answer, so this was not run automatically.',
    };
}

/** Pure decision for a server-resolved effective level. The classifier can only refuse more.
 * A free-form script needs a positive, available review under the unattended automatic rules.
 */
function westy_autonomy_decision(string $level,string $script,?array $policy,
    bool $automaticDiagnostics,?array $review=null,?array $stage=null,bool $legacyClassifierRequired=false):string
{
    $identity=westy_autonomy_identity($script,$stage);
    $verdict=$review['decision']??null;
    if($verdict==='refuse'||$level==='off')return 'refuse';
    // Before any level or review is looked at: nothing below can turn this into a run.
    if(($identity['class']??null)==='person_only'||($identity===null&&westy_memory_by_hand($script)))return 'prompt';
    $base='prompt';
    $allowed=$level==='auto_notify'&&$identity!==null;
    if($level==='auto'){
        $autoRules=($review['rules']??null)==='auto';
        $available=$review['review_available']??null;
        if($identity===null){
            $allowed=$autoRules&&$available===true&&in_array($verdict,['ordinary','approval'],true);
        }elseif($review===null||$identity['class']==='C2-updates'){
            // Legacy checks have no reviewer. The exact non-restarting install honors refusal above.
            $allowed=true;
        }elseif($available===true){
            $allowed=$autoRules?in_array($verdict,['ordinary','approval'],true)
                :!array_key_exists('rules',$review)&&$verdict==='ordinary';
        }
    }
    if($allowed&&$automaticDiagnostics
        &&(($identity['class']??null)!=='C2-updates'||($policy['capabilities']['automatic_updates']??false)===true))$base='run';
    // Before policy storage, standalone legacy sessions also required the classifier.
    // A newly recognized catalog identity must not turn that former prompt into run.
    // Compiled plans already carried a read_only override in the original driver.
    if($legacyClassifierRequired&&!str_starts_with($identity['key']??'','plan:')
        &&(westy_probe_classify($script)['class']??'unknown')!=='read_only')$base='prompt';
    if($level==='auto_notify')$base=westy_autonomy_review_gate($base,$review);
    if($base==='run'&&$identity===null&&(!westy_autonomy_power_clear($review,$script)||westy_probe_power_backstop($script)!==[]))return 'prompt';
    return $base;
}

/** Fresh policy and level at every decision, reservation, claim and start. */
function westy_autonomy_gate(PDO $pdo,array $session,string $script,?array $saved,bool $terminal,?array &$refusal=null,?string &$effectiveLevel=null,?string &$cardReason=null):string
{
    try{
        $effectiveLevel=null;$cardReason=null;
        $refusal=null;$class=westy_autonomy_class($script,$saved['stage']??null);
        $effective=westy_autonomy_effective($pdo,$session,$class,null,$script);
        $effectiveLevel=$effective['level'];
        if($effective['level']==='off'){
            $stopped=($effective['limits']['stop']??null)==='off' || ($effective['limits']['update_stop']??null)==='off';
            $refusal=['class'=>$class,'level'=>'off','reason'=>$stopped?'stopped':'autonomy_off'];
            return 'refuse';
        }
        $policy=westy_policy_read($pdo,$pdo->inTransaction());
        $decision=westy_autonomy_decision($effective['level'],$script,
            $policy,westy_policy_allows($pdo,'automatic_diagnostics'),
            $saved['review']??($terminal?['decision'=>'approval','review_available'=>false]:null),$saved['stage']??null,
            !$terminal&&$policy===null&&westy_workflow_for_session($pdo,(int)$session['id'])===null);
        if($decision==='run'&&$class==='C4'&&!westy_probe_plain_text($script)){
            $decision='prompt';
            $cardReason='This command contains characters that a person must check.';
        }
        if($decision==='refuse')$refusal=['class'=>$class,'level'=>$effective['level'],'reason'=>'gate_refused'];
        return $decision;
    }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return 'prompt';}
}

/** Applies to auto AND approved probes. The existing exact-approval checks remain the authority
 * for a proposed action; an approval cannot override Off or an update hold.
 */
function westy_autonomy_probe_enabled(PDO $pdo,array $session,array $probe):bool
{
    try{
        $saved=($probe['terminal_review_json']??null)===null?null:json_decode($probe['terminal_review_json'],true,16,JSON_THROW_ON_ERROR);
        $class=westy_autonomy_class((string)$probe['script'],$saved['stage']??null);
        if (($saved['stage']['name']??null)==='install_updates'
            && ($class!=='C2-updates' || !westy_adaptive_install_allowed($pdo,$session,(int)$probe['id'],$saved['stage']))) return false;
        return westy_autonomy_effective($pdo,$session,$class,null,(string)$probe['script'])['level']!=='off';
    }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}
}
