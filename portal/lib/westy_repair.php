<?php
declare(strict_types=1);
require_once __DIR__.'/automation_dispatch.php';
require_once __DIR__.'/westy_recipe_allow.php';
require_once __DIR__.'/repair_execution.php';
require_once __DIR__.'/repair_observation.php';

/** No schedule, script import or model response can enable this slice. */
function westy_repair_enabled(): bool
{
    return repair_execution_enabled() && (cfg('westy_repairs',[])['enabled']??false)===true;
}

/** The existing internal pilot excludes service restarts between 07:00 and 19:00 Pacific. */
function westy_repair_window_open(?int $now=null): bool
{
    $hour=(int)(new DateTimeImmutable('@'.($now??time())))->setTimezone(new DateTimeZone('America/Los_Angeles'))->format('G');
    return $hour<7 || $hour>=19;
}

/** Inventory can exclude a known server before setup. ProductType is rechecked on the computer. */
function westy_repair_helper_target(PDO $pdo, array $alert, string $rule): bool
{
    if (!isset(MP_DEVICE_WIDE_HELPERS[$rule]) || ($alert['rule_key'] ?? null) !== $rule || !array_key_exists('instance', $alert)
        || !self_healing_v2_device_wide_trigger($alert['rule_key'], $alert['metric_key'] ?? null, $alert['instance'])) return false;
    $q = $pdo->prepare('SELECT os_name,agent_version FROM agents WHERE tenant_id=? AND id=? AND is_archived=0');
    $q->execute([tenant_require(), (int)$alert['agent_id']]);
    $agent = $q->fetch(PDO::FETCH_ASSOC);
    if (!$agent || mp_os_name_is_server((string)$agent['os_name'])) return false;
    if (str_starts_with($rule, 'baseline:')) {
        return stripos((string)$agent['os_name'], 'Windows') !== false && version_compare((string)$agent['agent_version'],'1.26.9','>=');
    }
    return true;
}

function westy_repair_baseline_watched(string $metric): bool
{
    require_once __DIR__.'/baseline_alerts.php';
    $config=mp_baseline_alert_config((array)cfg('alerts', []));
    return in_array($metric,$config['metrics']??[],true);
}

/** Recheck the computer and the independently issued probe at setup, reservation and delivery. */
function westy_repair_update_target(PDO $pdo,array $workflow,string $rule): bool
{
    require_once __DIR__.'/westy_case_verdict.php';
    if (!westy_policy_allows($pdo,'low_risk_actions')) return false;
    $os=$pdo->prepare('SELECT os_name FROM agents WHERE tenant_id=? AND id=? AND is_archived=0');
    $os->execute([tenant_require(),$workflow['agent_id']]);
    $caption=$os->fetchColumn();
    if ($caption===false || mp_os_name_is_server((string)$caption)) return false;
    $record=westy_case_check_record($pdo,$workflow,$rule);
    return $record!==null && westy_case_verdict($rule,$record['parsed'],$record['context'])['verdict']==='repair'
        && !westy_case_recent_repair($pdo,(int)$workflow['agent_id'],$rule);
}

/** Resolve an exact reviewed recipe and its immutable script only on the server. */
function westy_repair_authority(PDO $pdo, int $sid, array $automation, array $script, bool $proposal=false, ?int $jobId=null, ?int $printDeliveryAt=null): bool
{
    if (!westy_repair_enabled()) return false;
    $s=westy_diag_session_get($pdo,tenant_require(),$sid);
    $w=westy_workflow_for_session($pdo,$sid);
    try{if($s)westy_client_policy_context($pdo,$s);}
    catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}
    if($s&&is_file(__DIR__.'/westy_cleanup_stop.php')){
        require_once __DIR__.'/westy_cleanup_stop.php';
        if(mp_cleanup_catalog_stopped($pdo,(int)$s['agent_id'],$script))return false;
    }
    $human=westy_repair_exact_approval($pdo,$sid,$automation,$script,$jobId,$printDeliveryAt);
    // Preview can produce a card, but cannot reserve or deliver a job. Execution always rechecks it.
    $card=$proposal&&westy_queue_item_for_session($pdo,$sid)!==null;
    if (!$s || !$w || $s['status']!=='active' || !repair_execution_required($pdo,(int)$s['agent_id'])
        || !repair_execution_session_authorized($pdo,$sid,(int)$s['agent_id'],!$human&&!$card)
        || !westy_workflow_can_work($pdo,$sid)) return false;
    if (!$human && !$card && westy_recipe_allow_skip($pdo, (int)$s['agent_id'], $script['body'])) return false;
    $al=westy_workflow_alert($pdo,(int)$w['alert_id']);
    if (!$al || !westy_workflow_allowed($al, $pdo) || $al['suite_customer_id']!==$w['customer_id']
        || (int)$al['agent_id']!==(int)$s['agent_id']) return false;
    $recipe=westy_repair_recipe((string)$al['rule_key']);
    if(!$recipe)return false;
    if ($recipe['value_kind']==='service_startable') {
        $contract=mp_catalog_self_heal_contract($automation,$script);
        if (!$contract['ok'] || $contract['mode']!=='v2' || $automation['match_rule']!==$al['rule_key']
            || !mp_catalog_update_service($al['rule_key'],(string)$script['body'])
            || !westy_repair_update_target($pdo,$w,$al['rule_key'])) return false;
    }
    $deviceWide = isset(MP_DEVICE_WIDE_HELPERS[$al['rule_key']]);
    if ($deviceWide) {
        $contract = mp_catalog_self_heal_contract($automation, $script, $pdo);
        if (!$contract['ok'] || $contract['mode'] !== 'v2' || !westy_repair_helper_target($pdo, $al, $automation['match_rule'])
            || !mp_catalog_device_wide_helper($al['rule_key'], (string)$script['body'])) return false;
        if ($recipe['value_kind']==='baseline_band' && !westy_repair_baseline_watched($al['metric_key'])) return false;
    }
    $service=mp_catalog_restart_service_name($recipe['catalog_key']);
    if ($service!==null) {
        $contract=mp_catalog_self_heal_contract($automation,$script);
        if (!$contract['ok'] || $contract['mode']!=='v2' || $automation['match_rule']!==$al['rule_key']
            || !hash_equals(mp_catalog_service_restart_body($service,MP_RESTART_SERVICES[$service]['label']),(string)$script['body'])) return false;
    }
    $effective=westy_autonomy_effective($pdo,$s,$recipe['action_class'],$recipe);
    if($effective['level']==='off'||(!$human&&!$card&&!in_array($effective['level'],['auto_notify','auto'],true)))return false;
    if ($recipe['value_kind']==='baseline_band' && $effective['level']!=='auto' && !$human && !$card) return false;
    if(in_array($recipe['catalog_key'], ['maint_clear_print_queue','fix_restart_overdue','fix_component_cleanup_low_disk'], true)){
        // Pre-S4 ledgers record every change as C1. This irreversible action must be recorded as C2.
        if(!ai_staff_installed($pdo)||!ai_staff_autonomy_columns($pdo))return false;
        if(!$human && !$card && $effective['level']!=='auto')return false;
    }
    if ($recipe['catalog_key'] === 'fix_restart_overdue') return false;
    if ($recipe['catalog_key'] === 'fix_component_cleanup_low_disk') {
        $rule = (string)$al['rule_key'];
        $contract = mp_catalog_self_heal_contract($automation, $script);
        if (!mp_catalog_component_cleanup($rule, (string)$script['body']) || $automation['match_rule'] !== $rule
            || !$contract['ok'] || $contract['mode'] !== 'v2' || !westy_policy_allows($pdo, 'component_cleanup')) return false;
    }
    $drive = mp_catalog_data_drive_letter($recipe['catalog_key']);
    if ($drive !== null) {
        $contract = mp_catalog_self_heal_contract($automation, $script);
        if (!$contract['ok'] || $contract['mode'] !== 'v2' || $automation['match_rule'] !== $al['rule_key']
            || $al['instance'] !== $drive.':' || $al['rule_key'] !== $al['metric_key'].':'.$al['instance']
            || !mp_catalog_data_drive_cleanup($al['rule_key'], (string)$script['body'])
            || !westy_policy_allows($pdo, 'temporary_cleanup')) return false;
    }
    if(westy_policy_read($pdo)!==null){
        if(!$recipe)return false;
        // Bind the seven-day cleanup to the reviewed catalog body and its exact v2 profile.
        if($recipe['catalog_key']==='maint_clear_temp'
            &&(!westy_policy_allows($pdo,'temporary_cleanup')||!westy_repair_cleanup_material($automation,$script)))return false;
        if(in_array($recipe['catalog_key'],['fix_restart_spooler','maint_clear_print_queue'],true)&&!westy_policy_allows($pdo,'print_repair'))return false;
        if(($service!==null || $recipe['catalog_key']==='sec_defender_update_sigs' || $deviceWide)&&!westy_policy_allows($pdo,'low_risk_actions'))return false;
        // Per-action approval is supplied by the durable queue, never a legacy
        // standing approval on an unattended session without a queue.
        if(!westy_queue_item_for_session($pdo,$sid))return false;
    }
    if (!$recipe || !westy_repair_recipe_enabled($recipe,$pdo)
        || ($script['catalog_key']??'')!==$recipe['catalog_key']
        || ($recipe['restart'] && $effective['level']!=='auto' && $printDeliveryAt===null && !westy_repair_window_open())) return false;
    if(westy_policy_read($pdo)!==null)return true;
    // Legacy pre-policy releases retain the scoped pilot.
    return westy_repair_pilot_allows($s,$al['rule_key']);
}

function westy_repair_pilot_allows(array $s,string $rule): bool
{
    foreach (westy_workflow_config()['auto_start']??[] as $policy) {
        if (($policy['enabled']??false)===true && (int)($policy['tenant_id']??0)===tenant_require()
            && (int)($policy['sponsor_user_id']??0)===(int)$s['user_id']
            && in_array($rule,$policy['rule_keys']??[],true)) return true;
    }
    return false;
}

/** Only the current exact action card can replace automatic sponsor authority. */
function westy_repair_exact_approval(PDO $pdo,int $sid,array $automation,array $script,?int $jobId=null,?int $printDeliveryAt=null,bool $requireBoundJob=false):bool
{
    $item=westy_queue_item_for_session($pdo,$sid);
    if(!$item)return false;
    $a=tenant_query($pdo,"SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? AND kind='recipe' AND subject_id=? ORDER BY id DESC LIMIT 1",
        [tenant_require(),$item['id'],$automation['id']])->fetch(PDO::FETCH_ASSOC);
    if (!$a || empty($a['decided_by'])) return false;
    $allowRecipe=westy_recipe_allow_key_for_payload($script['body']) !== null;
    if ($allowRecipe && ((int)($a['session_id']??0)!==$sid
        || ($a['status']==='approved' && $a['job_id']!==null)
        || ($requireBoundJob && $a['status']!=='consumed'))) return false;
    if ((in_array($script['catalog_key'] ?? null, ['fix_restart_overdue','fix_component_cleanup_low_disk'], true) || $allowRecipe)
        && !in_array($a['status'], ['approved','consumed'], true)) return false;
    $fingerprint=mp_locked_fingerprint('automation',$automation,$script);
    return hash_equals((string)$a['approval_fingerprint'],$fingerprint)
        &&westy_queue_approval_matches($a,hash('sha256',$script['body']),westy_queue_policy_hash($pdo,$item,$fingerprint),
            $jobId,$a['status']==='consumed'?$printDeliveryAt:null);
}

function westy_repair_event_detail(array $w,string $event,string $reason,?int $run=null,?int $undoJob=null): string
{
    return 'workflow='.$w['id'].' alert='.(int)$w['alert_id'].($run===null?'':' run='.$run)
        .($undoJob===null?'':' rollback_job_id='.$undoJob).' event='.$event.' reason='.$reason;
}

function westy_repair_event(PDO $pdo, array $w, string $event, string $reason,?int $run=null,?int $undoJob=null): void
{
    mp_audit_write($pdo,tenant_require(),null,(int)$w['agent_id'],'westy_repair',
        westy_repair_event_detail($w,$event,$reason,$run,$undoJob),'',true);
}

/** Called inside the existing guarded dispatch transaction: job/run/case commit together. */
function westy_repair_bind(PDO $pdo, int $sid, int $runId, array $script): void
{
    require_once __DIR__.'/ai_staff.php';
    $w=westy_workflow_for_session($pdo,$sid);
    if (!$w || !$pdo->inTransaction()) throw new LogicException('Repair case binding unavailable');
    $context=westy_repair_successor_context($pdo,$sid);
    $prior=westy_repair_current_attempt($pdo,$w,true);
    if ($prior!==null) {
        if ((int)$prior['automation_run_id']!==$runId) throw new RuntimeException('Case already owns another attempt');
        return;
    }
    if($context!==null){
        $run=$pdo->prepare('SELECT automation_id,attempt_key,predecessor_run_id FROM automation_runs WHERE id=? FOR UPDATE');$run->execute([$runId]);$r=$run->fetch(PDO::FETCH_ASSOC);
        if(!$r||$r['attempt_key']!==$context['attempt_key']||(int)$r['predecessor_run_id']!==$context['predecessor_run_id']
            ||(int)$r['automation_id']!==$context['automation_id'])throw new RuntimeException('Repair successor binding changed');
        ai_staff_insert($pdo,'INSERT INTO westy_repair_attempts (workflow_id,tenant_id,automation_run_id,script_sha256,attempt_key) VALUES (?,?,?,?,?)',
            [$w['id'],tenant_require(),$runId,hash('sha256',$script['body']),$context['attempt_key']]);
    }else ai_staff_insert($pdo,'INSERT INTO westy_repair_attempts (workflow_id,tenant_id,automation_run_id,script_sha256) VALUES (?,?,?,?)',
        [$w['id'],tenant_require(),$runId,hash('sha256',$script['body'])]);
    westy_repair_event($pdo,$w,'selected','exact_approved_'.$script['catalog_key']);
}

/** Same guarded preview as dispatch. Only a case on the recipe path reports refusals as repair events. */
function westy_repair_choices(PDO $pdo, array $w, bool $recordRefusals = true): array
{
    if (!westy_repair_enabled()) return [];
    $al=westy_workflow_alert($pdo,(int)$w['alert_id']);
    $recipe=$al ? westy_repair_recipe((string)$al['rule_key']) : null;
    if (!$recipe || !westy_repair_recipe_enabled($recipe,$pdo)) return [];
    if (isset(MP_DEVICE_WIDE_HELPERS[$al['rule_key']]) && !westy_repair_helper_target($pdo, $al, $al['rule_key'])) return [];
    $rows=tenant_query($pdo,"SELECT a.id FROM automations a JOIN scripts s ON s.id=a.script_id AND s.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND a.is_enabled=1 AND s.catalog_key=? ORDER BY a.id",[tenant_require(),$recipe['catalog_key']])->fetchAll(PDO::FETCH_COLUMN);
    $choices=[];
    foreach ($rows as $id) {
        $r=automation_dispatch_candidate((int)$id,$al,(int)$w['session_id'],true);
        if ($recordRefusals && empty($r['ok'])) westy_repair_event($pdo,$w,'refused',(string)($r['reason']??'safety_blocked'));
        if (!empty($r['ok'])) $choices[]=['automation_id'=>(int)$id,'recipe'=>$recipe['catalog_key'],'symptom'=>$al['rule_key']];
    }
    return $choices;
}

/** Commit intent before the independent guarded dispatcher starts its own transaction. */
function westy_repair_first(PDO $pdo,array $s,array $w,array $item,array $choice):bool
{
    $tid=tenant_require();$sid=(int)$s['id'];$aid=(int)$s['agent_id'];$uid=(int)$s['user_id'];
    $automatic=westy_queue_is_automatic($pdo,$item['queue_id']);
    $id=(int)$choice['automation_id'];
    $detail='session='.$sid.' workflow='.$w['id'].' automation='.$id;
    if($pdo->inTransaction())throw new LogicException('Recipe intent needs its own transaction');
    try{
        $decision=mp_active_tenant_write($pdo,$tid,static function()use($pdo,$s,$w,$item,$automatic,$id,$tid,$sid,$aid,$uid,$detail):string{
            $active=tenant_query($pdo,"SELECT id FROM westy_diag_sessions WHERE tenant_id=? AND agent_id=? AND id=? AND status='active' AND workflow_key=? FOR UPDATE",
                [$tid,$aid,$sid,$w['id']])->fetchColumn();
            if(!$active)return 'wait';
            // The winner may have committed after our repeatable-read snapshot began.
            $intent=tenant_query($pdo,"SELECT l.id FROM westy_diag_sessions s JOIN audit_log l ON l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id
                WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND l.action='westy_recipe_first' AND l.detail LIKE ? LIMIT 1 FOR UPDATE",
                [$tid,$sid,$aid,'session='.$sid.' workflow=% automation=% phase=intent'])->fetchColumn();
            if($intent!==false)return 'adaptive';
            if(!westy_adaptive_recipe_ready(westy_adaptive_history($pdo,$s,true)))return 'wait';
            if($automatic){
                $body=tenant_query($pdo,'SELECT s.body FROM automations a JOIN scripts s ON s.id=a.script_id AND s.tenant_id=a.tenant_id
                    WHERE a.tenant_id=? AND a.id=? AND a.is_enabled=1',[$tid,$id])->fetchColumn();
                if($body===false||!westy_queue_recipe_automatic($pdo,$item,$id,$body))return 'adaptive';
            }
            $stop=westy_stop_fence($pdo,$s);
            if($stop!==null)return $stop==='stop_unavailable'?'wait':'adaptive';
            mp_audit_write($pdo,$tid,$uid,$aid,'westy_recipe_first',$detail.' phase=intent','',true);
            return 'reserved';
        });
    }catch(PDOException $e){if(!westy_stop_retryable_database_error($e))throw $e;return true;}
    if($decision!=='reserved')return $decision==='wait';
    $outcome='not_dispatched';
    try{westy_repair_step($pdo,$s,$choice,$automatic,$outcome);}
    catch(WestyQueueRefused $e){$outcome='refused:'.$e->reason;}
    try{mp_audit_write($pdo,$tid,$uid,$aid,'westy_recipe_first',$detail.' phase=outcome outcome='.$outcome,'',true);}
    catch(Throwable){error_log('[milepost] Recipe outcome audit unavailable for session '.$sid);}
    return true;
}

/** One attempt per original case or explicit continuation key. Uncertain sends reuse that attempt. */
function westy_repair_step(PDO $pdo, array $session,?array $firstChoice=null,bool $automaticOnly=false,?string &$outcome=null): bool
{
    $enabled=westy_repair_enabled();
    if (!$enabled && (empty($session['workflow_key']) || !westy_repair_prestate_columns($pdo))) return false;
    $w=westy_workflow_for_session($pdo,(int)$session['id']);
    $old=$w?westy_repair_current_attempt($pdo,$w):null;
    if (($old['state']??null)==='undoing') {
        $outcome='existing_attempt';
        if ($enabled && $old['rollback_state']==='pending') westy_repair_dispatch_rollback($pdo,$w,(int)$old['automation_run_id']);
        else westy_repair_reconcile($pdo,$w);
        return true;
    }
    if (!$enabled) return false;
    if (!westy_queue_session_can_dispatch($pdo,(int)$session['id'])) { $outcome='refused:cannot_dispatch'; return true; }
    if (!$w) return false;
    if ($old) {
        $result=westy_repair_reconcile($pdo,$w);
        $outcome='existing_attempt';
        return !isset($result['no_action']);
    }
    if ($session['status']!=='active') { $outcome='refused:session_closed'; return false; }
    $al=westy_workflow_alert($pdo,(int)$w['alert_id']);
    $rule=$al['rule_key']??'';
    $recipe=westy_repair_recipe($rule);
    if (($recipe['value_kind']??null)==='service_startable' && !westy_repair_update_target($pdo,$w,$rule)) {
        $outcome='refused:safety_blocked';
        return false;
    }
    // A prior no-action finding can only withhold this recipe on this computer.
    require_once __DIR__.'/westy_lesson_sources.php';
    if ($recipe && westy_no_action_hold_enabled()) {
        $recent = westy_no_action_recent($pdo,tenant_require(),(int)$w['agent_id'],$rule,1);
        if (($recent[0]['reason'] ?? null) !== null) {
            static $bodies;
            $bodies ??= array_column(mp_builtin_script_catalog(),'body','key');
            $body = $bodies[$recipe['catalog_key']] ?? null;
            if ($body !== null && westy_no_action_hold($recent,hash('sha256',$body),time()) !== null) {
                $outcome='refused:didnt_work_here';
                return false;
            }
        }
    }
    if($firstChoice!==null){
        if(!$al||!westy_queue_item_for_session($pdo,(int)$session['id']))return true;
        $preview=automation_dispatch_candidate($firstChoice['automation_id'],$al,(int)$session['id'],true);
        if(empty($preview['ok'])){$outcome='refused:'.($preview['reason']??'safety_blocked');return true;}
        $choices=[$firstChoice];
    }else{
        $choices=westy_repair_choices($pdo,$w);
        if (!$choices) {
            require_once __DIR__.'/westy_case_setup.php';
            return westy_case_setup_before_repair($pdo, $session, $w);
        }
    }
    if (westy_queue_recipe_proposal($pdo,$w,$choices,$automaticOnly)) {$outcome='proposed';return true;}
    // Deterministic controller selection: the language model cannot supply code or parameters.
    $al=westy_workflow_alert($pdo,(int)$w['alert_id']);
    if($firstChoice!==null&&!$al)return true;
    $r=automation_dispatch_candidate($choices[0]['automation_id'],$al,(int)$session['id']);
    $outcome=empty($r['ok'])?'refused:'.($r['reason']??'safety_blocked'):'dispatched';
    if (empty($r['ok'])) westy_repair_event($pdo,$w,'refused',(string)($r['reason']??'safety_blocked'));
    return true;
}

/** Monitoring samples must span the complete window with no gap exceeding the recipe's limit. */
function westy_repair_recovery(array $r, array $e, int $now): array
{
    if ((westy_repair_recipe($e['rule_key']??'')['value_kind']??null)==='baseline_band') {
        require_once __DIR__.'/baseline_repair.php';
        return westy_baseline_recovery($r,$e,$now);
    }
    if ((westy_repair_recipe($e['rule_key']??'')['value_kind']??null)==='service_startable')
        return westy_update_service_recovery($r,$e,$now);
    $out=['state'=>$r['state'],'reason'=>$r['reason'],'healthy_since'=>$r['healthy_since'],'last_evidence_at'=>$r['last_evidence_at'],'verified_at'=>$r['verified_at']];
    if (in_array($r['state'],['failed','recurrence','undoing'],true)) return $out;
    if (($e['lineage_valid']??false)!==true) { $out['state']='failed'; $out['reason']='lineage_changed'; return $out; }
    $recipe=westy_repair_recipe((string)($e['rule_key']??''));
    if (!$recipe) { $out['state']='failed'; $out['reason']='lineage_changed'; return $out; }
    $gap=$recipe['max_gap_seconds'];
    $finish=self_healing_v2_utc_parse($e['finished_at']??null);
    $sample=self_healing_v2_utc_parse($e['last_eval_at']??null);
    $healthy=($e['lineage_valid']??false)===true && ($e['breach_level']??'')==='none'
        && westy_repair_sample_healthy($recipe,(string)($e['breach_level']??''),$e['last_val']??null) && (int)($e['active_same_rule_count']??-1)===0
        && westy_repair_original_threshold_clear($recipe,$e['last_val']??null,$e['op']??null,$e['threshold']??null)
        && ($e['alert_status']??'')==='resolved' && $sample!==null && $finish!==null
        && $sample>$finish && $sample<=$now && $now-$sample<=$gap;
    if ($r['state']==='verified') {
        if (count(array_filter($e['samples']??[],static fn($sample)=>(int)$sample['healthy']!==1))>0 || ($e['active_same_rule_count']??0)>0 || ($sample!==null && $sample>$finish && ($e['breach_level']??'none')!=='none')) {
            $out['state']='recurrence'; $out['reason']='symptom_returned';
        }
        return $out;
    }
    if (in_array($e['outcome_state']??'',self_healing_v2_failure_states(),true) || in_array($e['job_status']??'', ['error','expired'],true) || ($e['job_status']??'')==='done' && (string)($e['exit_code']??'')!=='0') {
        $out['state']='failed'; $out['reason']='execution_not_successful'; return $out;
    }
    if (($e['job_status']??'')!=='done' || $finish===null) return $out;
    $window=(int)($e['verification_timeout_min']??0)*60;
    if ($window<60 || ($e['lineage_valid']??false)!==true) { $out['state']='failed'; $out['reason']='lineage_changed'; return $out; }
    if (!isset($e['samples']) || !is_array($e['samples'])) $healthy=false;
    $observed=repair_observation_window($e['samples']??[],$now,$gap);
    $since=$observed['since'];
    if ($observed['last']!==$sample) $healthy=false;
    if ($healthy && $since!==null) {
        $out['healthy_since']=gmdate('Y-m-d H:i:s',$since);
        $out['last_evidence_at']=gmdate('Y-m-d H:i:s',$sample);
        if (($e['outcome_state']??'')==='healed' && $sample-$since >= $window && $sample<=$finish+2*$window+$gap) { $out['state']='verified'; $out['reason']='sustained_monitoring'; $out['verified_at']=gmdate('Y-m-d H:i:s',$now); return $out; }
    } elseif (!$healthy) $out['healthy_since']=null;
    // Bounded observation: allow one clear/dwell window then one complete sustained window.
    if ($now>$finish+2*$window+$gap) { $out['state']='failed'; $out['reason']=$healthy?'recovery_window_incomplete':'recovery_not_verified'; }
    else $out['state']='observing';
    return $out;
}

/** Enable recording only when the whole additive migration is present. */
function westy_repair_prestate_columns(PDO $pdo): bool
{
    try {
        tenant_query($pdo,'SELECT prestate_state,prestate_json,prestate_sha256,rollback_state,rollback_reason,rollback_job_id
            FROM westy_repair_attempts WHERE tenant_id=? LIMIT 0',[tenant_require()]);
        return true;
    } catch (PDOException $e) {
        if (in_array((int)($e->errorInfo[1] ?? 0),[1054,1146],true)
            || ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' && (str_contains($e->getMessage(),'no such column')
                || str_contains($e->getMessage(),'no such table')))) return false;
        throw $e;
    }
}

/** Read the specific run even if a changed owner or alert made the verifier's evidence unavailable. */
function westy_repair_fact_source(PDO $pdo,array $w,array $r,bool $readOutput): ?array
{
    $tid=tenant_require();
    return tenant_query($pdo,"SELECT ar.job_id,j.status,j.picked_at,
            CASE WHEN ?=1 AND ex.delivered_at IS NOT NULL AND j.status IN ('done','error','expired') THEN j.output END AS output,
            COALESCE(o.trigger_rule_key,a.rule_key) AS rule_key,ex.generation,ex.delivered_at,ex.ai_staff_id,ex.client_id,ex.session_id,
            m.actor_key,s.user_id AS case_owner_user_id
            FROM westy_repair_attempts wr JOIN automation_runs ar ON ar.id=wr.automation_run_id
            JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
            LEFT JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
            LEFT JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ar.agent_id
            LEFT JOIN repair_executions ex ON ex.tenant_id=? AND ex.job_id=ar.job_id AND ex.agent_id=ar.agent_id
            LEFT JOIN ai_staff_members m ON m.tenant_id=? AND m.id=ex.ai_staff_id
            LEFT JOIN westy_diag_sessions s ON s.tenant_id=? AND s.id=ex.session_id AND s.agent_id=ar.agent_id
            WHERE wr.tenant_id=? AND wr.workflow_id=? AND wr.automation_run_id=? AND ar.alert_id=? AND ar.agent_id=?
            FOR SHARE OF ar,j",
            [(int)$readOutput,$tid,$tid,$tid,$tid,$w['id'],$r['automation_run_id'],$w['alert_id'],$w['agent_id']])->fetch(PDO::FETCH_ASSOC)?:null;
}

function westy_repair_fact_ledger(PDO $pdo,array $w,array $r,array $source,array $recipe,array $ledger): void
{
    if (!$ledger || $source['ai_staff_id']===null) return;
    if ($source['actor_key']===null) {
        error_log('[milepost] Repair facts recorded without an AI ledger row (member unavailable)');
        return;
    }
    $actor=['tenant_id'=>tenant_require(),'id'=>$source['ai_staff_id'],'actor_key'=>$source['actor_key'],
        'case_owner_user_id'=>$source['case_owner_user_id']];
    foreach ($ledger as $action=>$detail) {
        ai_staff_action($pdo,$actor,'recorded',$action,[
            'session_id'=>$source['session_id'],'client_id'=>$source['client_id'],'agent_id'=>$w['agent_id'],
            'job_id'=>$source['job_id'],'generation'=>$source['generation'],'script_sha256'=>$r['script_sha256'],
            'action_class'=>$recipe['action_class'],
            'detail'=>$detail+['service_code'=>$recipe['service_code'],'cause_code'=>$recipe['cause_code']],
        ]);
    }
}

function westy_repair_failure_note(?string $prestate,?string $reason,?string $rule=null,array $deliveredAttempt=[]): string
{
    if ($rule !== null && isset($deliveredAttempt['job_status'])) {
        $temp = westy_repair_temp_failure_note($rule, $deliveredAttempt, $deliveredAttempt['job_status'], $deliveredAttempt['exit_code']);
        if ($temp !== '') return $temp;
    }
    $sentence=westy_repair_rollback_reasons()[$reason??'']??'';
    if (isset(MP_DEVICE_WIDE_HELPERS[$rule]) || $reason === 'helper_restarts_itself') {
        if ($prestate !== 'captured') $deliveredAttempt = [];
        $sentence = $prestate === 'not_run' ? '' : westy_repair_helper_failure_sentence($rule, $deliveredAttempt);
    }
    if ($rule === 'custom_restart_overdue_days:Windows' && $reason === 'restart_not_reversible')
        $sentence = 'A computer restart cannot be undone.';
    return match ($prestate) {
        'missing' => ' The computer did not report its state before the fix.',
        'invalid' => ' The computer\'s record of its state before the fix was not valid and was not saved.',
        'not_run' => ' The fix did not run on the computer.',
        default => '',
    }.($sentence===''?'':' '.$sentence);
}

/** The pending audit is committed with the decision, and identifies this exact run on a continued case.
 * The fix may have been observed for hours before it failed. Its creation time is not the undo clock.
 */
function westy_repair_rollback_pending_timely(PDO $pdo,array $w,array $r): bool
{
    $q=$pdo->prepare("SELECT id FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='westy_repair'
        AND detail=? AND created_at BETWEEN UTC_TIMESTAMP()-INTERVAL 15 MINUTE AND UTC_TIMESTAMP() LIMIT 1");
    $q->execute([tenant_require(),$w['agent_id'],westy_repair_event_detail($w,'rollback_pending','pending',(int)$r['automation_run_id'])]);
    return $q->fetchColumn()!==false;
}

/** Freeze the failed fix and its handoff. Only its undo outcome changes. */
function westy_repair_finish_rollback(PDO $pdo,array $w,array $r,string $state,string $reason): array
{
    require_once __DIR__.'/ai_staff.php';
    $update=tenant_query($pdo,"UPDATE westy_repair_attempts SET state='failed',rollback_state=?,rollback_reason=?
        WHERE tenant_id=? AND workflow_id=? AND automation_run_id=? AND state='undoing' AND rollback_state=?",
        [$state,$reason,tenant_require(),$w['id'],$r['automation_run_id'],$r['rollback_state']]);
    if ($update->rowCount()!==1) throw new LogicException('Locked undo changed during reconciliation');
    $undoJob=$r['rollback_job_id']===null?null:(int)$r['rollback_job_id'];
    ai_staff_record_after($pdo,static function() use ($pdo,$w,$r,$state,$reason,$undoJob): void {
        westy_repair_event($pdo,$w,'rollback_'.$state,$reason,(int)$r['automation_run_id'],$undoJob);
        $source=westy_repair_fact_source($pdo,$w,$r,false);
        $recipe=$source?westy_repair_recipe((string)$source['rule_key']):null;
        // The decision row stays the attempt's one recipe_rollback row. How it ended has its own action.
        if ($recipe) westy_repair_fact_ledger($pdo,$w,$r,$source,$recipe,['recipe_rollback_outcome'=>[
            'decision'=>$state,'rollback_reason'=>$reason,'rollback_job_id'=>$undoJob]]);
    },'Repair undo outcome audit or ledger unavailable');
    // The attempt becomes failed only here. Reconcile wrote no state event when it entered undoing,
    // so write the same event it writes for any other failed fix, with the fix's own reason.
    ai_staff_record_after($pdo,static fn()=>westy_repair_event($pdo,$w,'failed',(string)$r['reason']),
        'Repair failure audit unavailable');
    westy_diag_session_close($pdo,tenant_require(),(int)$w['session_id'],'error',null);
    // The live ownership check may just have observed a human takeover or a new remote version.
    $current=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=? FOR UPDATE',
        [tenant_require(),$w['id'],$w['session_id']])->fetch(PDO::FETCH_ASSOC);
    if ($current) westy_repair_escalate($pdo,$current,westy_repair_failure_note($r['prestate_state'],$reason));
    return array_replace($r,['state'=>'failed','rollback_state'=>$state,'rollback_reason'=>$reason]);
}

/** Read only this run's undo receipt. A second driver cannot dispatch from reconcile. */
function westy_repair_poll_rollback(PDO $pdo,array $w,array $r): array
{
    if ($r['rollback_state']==='pending') {
        if ($r['rollback_job_id']!==null) return westy_repair_finish_rollback($pdo,$w,$r,'unavailable','lineage_changed');
        if (!westy_repair_rollback_pending_timely($pdo,$w,$r)) return westy_repair_finish_rollback($pdo,$w,$r,'unavailable','not_started_in_time');
        $s=tenant_query($pdo,'SELECT status,closed_at FROM westy_diag_sessions WHERE tenant_id=? AND id=? AND agent_id=? FOR UPDATE',
            [tenant_require(),$w['session_id'],$w['agent_id']])->fetch(PDO::FETCH_ASSOC);
        if (!westy_repair_enabled() || !$s || $s['status']!=='active' || $s['closed_at']!==null || $w['remote_state']!=='working')
            return westy_repair_finish_rollback($pdo,$w,$r,'unavailable','not_allowed_now');
        return $r;
    }
    $job=tenant_query($pdo,"SELECT j.status,j.exit_code,ex.delivered_at,ex.refused_at,
        ex.created_at<UTC_TIMESTAMP()-INTERVAL 15 MINUTE AS timed_out
        FROM repair_executions ex JOIN jobs j ON j.id=ex.job_id AND j.agent_id=ex.agent_id
        WHERE ex.tenant_id=? AND ex.agent_id=? AND ex.session_id=? AND ex.job_id=?
          AND ex.owner_kind='rollback' AND ex.subject_id=? FOR UPDATE",
        [tenant_require(),$w['agent_id'],$w['session_id'],$r['rollback_job_id'],$r['automation_run_id']])->fetch(PDO::FETCH_ASSOC);
    if (!$job || $r['rollback_state']!=='dispatched') return westy_repair_finish_rollback($pdo,$w,$r,'unavailable','lineage_changed');
    // Once the computer has the undo, an expiry or a timeout means no result came back. It may have run.
    $handed=$job['delivered_at']!==null;
    if ($job['refused_at']!==null || $job['status']==='expired')
        return westy_repair_finish_rollback($pdo,$w,$r,'expired',$handed?'undo_no_result':'undo_expired');
    if (in_array($job['status'],['done','error'],true)) {
        if ($job['delivered_at']===null) return westy_repair_finish_rollback($pdo,$w,$r,'unavailable','lineage_changed');
        $success=$job['status']==='done' && (string)$job['exit_code']==='0';
        $restoredStartup=$success && (westy_repair_recipe(westy_workflow_alert($pdo,(int)$w['alert_id'])['rule_key']??'')['value_kind']??null)==='service_startable';
        return westy_repair_finish_rollback($pdo,$w,$r,$success?'done':'failed',$success?($restoredStartup?'startup_restored':'undo_done'):'undo_failed');
    }
    if ((int)$job['timed_out']===1)
        return westy_repair_finish_rollback($pdo,$w,$r,'unavailable',$handed?'undo_no_result':'not_started_in_time');
    return $r;
}

/** Sole undo mint. Start a fresh transaction at the driver, outside the verifier's locks. */
function westy_repair_dispatch_rollback(PDO $pdo,array $w,int $run): void
{
    require_once __DIR__.'/ai_staff.php';
    if ($pdo->inTransaction()) throw new LogicException('Undo dispatch requires its own transaction');
    $sid=(int)$w['session_id']; $tid=tenant_require(); $aid=(int)$w['agent_id'];
    try {
        ai_tenant_context_memo_scope(static fn()=>ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_job_scope($pdo,$sid,static fn()=>mp_active_tenant_write($pdo,$tid,
            static function() use ($pdo,$tid,$aid,$sid,$run,$w): void {
                $s=westy_diag_session_get($pdo,$tid,$sid);
                if (!$s) throw new AiStaffRefused('ai_actor_session');
                repair_execution_rollback_context($pdo,$s);
                $current=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=? FOR UPDATE',
                    [$tid,$w['id'],$sid])->fetch(PDO::FETCH_ASSOC);
                if (!$current) return;
                $r=westy_repair_current_attempt($pdo,$current,true);
                if (!$r || (int)$r['automation_run_id']!==$run || $r['state']!=='undoing' || $r['rollback_state']!=='pending') return;
                $material=repair_execution_rollback_material($pdo,$aid,$sid,$run);
                if (isset($material['reason'])) {
                    // Only a service that is running again carries its own state. Every refusal is unavailable.
                    westy_repair_finish_rollback($pdo,$current,$r,$material['state']??'unavailable',$material['reason']);
                    return;
                }
                $job=mp_job_insert($pdo,$aid,null,'powershell',$material['body'],['execution'=>[
                    'kind'=>'rollback','subject_id'=>$run,'session_id'=>$sid,'fingerprint'=>$material['fingerprint']]]);
                $bind=tenant_query($pdo,"UPDATE westy_repair_attempts SET rollback_state='dispatched',rollback_job_id=?
                    WHERE tenant_id=? AND workflow_id=? AND automation_run_id=? AND state='undoing'
                      AND rollback_state='pending' AND rollback_job_id IS NULL",[$job,$tid,$current['id'],$run]);
                if ($bind->rowCount()!==1) throw new RuntimeException('Undo reservation lost its attempt');
                ai_staff_record_after($pdo,static fn()=>westy_repair_event($pdo,$current,'rollback_dispatched','pending',$run,$job),
                    'Repair undo dispatch audit unavailable');
                ai_staff_reservation_fence($pdo,$sid);
            }))));
    } catch (Throwable $e) {
        if (westy_stop_retryable_database_error($e) || automation_standing_transient_error($e)) throw $e;
        error_log('[milepost] Repair undo reservation unavailable ('.get_class($e).')');
        // The entire mint rolled back, or its commit result was uncertain. Read the attempt anew;
        // never replay the insert or overwrite the binding to a job that actually committed.
        mp_active_tenant_write($pdo,$tid,static function() use ($pdo,$w,$run,$sid,$tid): void {
            $device=$pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
            $device->execute([$tid,$w['agent_id']]);
            $current=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=? FOR UPDATE',
                [$tid,$w['id'],$sid])->fetch(PDO::FETCH_ASSOC);
            if (!$current) return;
            $r=westy_repair_current_attempt($pdo,$current,true);
            if ($r && (int)$r['automation_run_id']===$run && $r['state']==='undoing' && $r['rollback_state']==='pending' && $r['rollback_job_id']===null)
                westy_repair_finish_rollback($pdo,$current,$r,'unavailable','not_allowed_now');
        });
    }
}

function westy_repair_escalate(PDO $pdo,array $w,string $note): void
{
    if ($w['remote_state']!=='working' || $w['pending_payload']!==null) return;
    $recipe=westy_repair_recipe(westy_workflow_alert($pdo,(int)$w['alert_id'])['rule_key']??'');
    $summary=($recipe['value_kind']??null)==='service_startable'?'The service repair was not verified. A technician must review the saved attempt.'
        :'The repair did not produce verified sustained recovery. Frankie must review the saved attempt.';
    westy_workflow_enqueue($pdo,$w,'escalate',$summary.$note);
}

/** Each first decision and its records share a savepoint under the attempt lock.
 * A previously closed attempt can be backfilled, but can never transition back into device work.
 */
function westy_repair_record_facts(PDO $pdo,array $w,array $r,array $e,string $state,string $why=''): array
{
    require_once __DIR__.'/ai_staff.php';
    $prestate=$r['prestate_state']??null;
    $reason=$r['rollback_reason']??null;
    $undoing=false;
    $terminal=false;
    $failureNote='';
    $deliveredAttempt=[];
    $kept=ai_staff_record_after($pdo,static function() use ($pdo,$w,$r,$e,$state,$why,&$prestate,&$reason,&$undoing,&$terminal,&$failureNote,&$deliveredAttempt): void {
        if (!westy_repair_prestate_columns($pdo)) return;
        $statuses=['done','error','expired'];
        if (isset($e['job_status']) && !in_array($e['job_status'],$statuses,true)) return;
        $lineage=($e['lineage_valid']??false)===true;
        $source=westy_repair_fact_source($pdo,$w,$r,$r['prestate_state']===null && $lineage);
        $terminal=$source && in_array($source['status'],$statuses,true);
        $recipe=$source?westy_repair_recipe((string)$source['rule_key']):null;
        if (!$terminal || !$recipe) return;
        $lineage = $lineage && $source['rule_key'] === $e['rule_key'] && $source['generation'] !== null
            && (int)$source['generation'] === (int)$e['generation'];
        $identity = [tenant_require(),$w['id'],$r['automation_run_id']];
        $ledger = [];

        if ($r['prestate_state'] === null) {
            // A job never handed to the computer did not run. A job whose record no longer matches, or
            // that was picked up with no delivery record, has output nobody can vouch for.
            $result = ['state'=>'invalid','json'=>null,'sha256'=>null];
            if ($lineage && $source['delivered_at'] !== null) {
                $result = westy_repair_prestate_parse($recipe,(string)$source['rule_key'],$source['output']);
            } elseif ($source['generation'] !== null && $source['delivered_at'] === null && $source['picked_at'] === null
                && ($lineage || $source['status'] === 'expired')) {
                $result['state'] = 'not_run';
            }
            $update = tenant_query($pdo,'UPDATE westy_repair_attempts SET prestate_state=?,prestate_json=?,prestate_sha256=?
                WHERE tenant_id=? AND workflow_id=? AND automation_run_id=? AND prestate_state IS NULL',
                [$result['state'],$result['json'],$result['sha256'],...$identity]);
            if ($update->rowCount() === 1) {
                $prestate = $result['state'];
                $r['prestate_state']=$prestate;
                $r['prestate_json']=$result['json'];
                $r['prestate_sha256']=$result['sha256'];
                westy_repair_event($pdo,$w,'prestate_'.$prestate,$lineage ? $recipe['prestate_probe'] : 'lineage_changed');
                $ledger['recipe_prestate'] = ['state'=>$prestate,'prestate_sha256'=>$result['sha256']];
            }
        }
        if ($r['rollback_state']===null && in_array($state,['failed','verified','recurrence'],true)) {
            $d=westy_repair_rollback_decision($recipe,$source['rule_key'],$r,$state!=='failed',$lineage,westy_repair_after_value($e,time()));
            // A closed attempt never goes back into device work. Neither does a fix whose authority or
            // ownership changed: the undo's own gate would refuse it, so the case is not held open for it.
            if ($d['state']==='pending' && (!in_array($r['state'],['dispatched','observing'],true)
                || $why==='authority_or_ownership_changed'))
                $d=['state'=>'unavailable','reason'=>'not_allowed_now'];
            // Preserve the existing NULL reason on successful and never-delivered fixes.
            $reason=in_array($d['reason'],['sustained_monitoring','fix_not_run'],true)?null:$d['reason'];
            $update = tenant_query($pdo,"UPDATE westy_repair_attempts SET rollback_state=?,rollback_reason=?,
                state=CASE WHEN ?='pending' THEN 'undoing' ELSE state END
                WHERE tenant_id=? AND workflow_id=? AND automation_run_id=? AND rollback_state IS NULL",
                [$d['state'],$reason,$d['state'],...$identity]);
            if ($update->rowCount() === 1) {
                $undoing=$d['state']==='pending';
                westy_repair_event($pdo,$w,'rollback_'.$d['state'],$d['reason']??'pending',(int)$r['automation_run_id']);
                $ledger['recipe_rollback'] = ['decision'=>$d['state'],'rollback_reason'=>$reason];
            }
        }
        if ($state==='failed' && $lineage && $source['delivered_at']!==null) {
            $deliveredAttempt=$r;
            if (!empty($e['current_temp_failure'])) {
                $deliveredAttempt['job_status']=$source['status'];
                $deliveredAttempt['exit_code']=$e['exit_code'];
            }
            $failureNote=westy_repair_service_failure_note($source['rule_key'],$r,$source['status'],$e['exit_code']??null);
            $failureNote.=westy_repair_data_drive_failure_note($source['rule_key'],$r,$source['status'],$e['exit_code']??null);
            if ($source['rule_key'] === 'custom_restart_overdue_days:Windows' && in_array($source['status'], ['done','error'], true)
                && (string)($e['exit_code'] ?? '') === '1') {
                $failureNote = ' Windows did not confirm scheduling the restart. Check whether a restart is still pending, someone is using the computer, or Windows is installing software.';
            }
            if ($source['rule_key'] === 'custom_component_cleanup_due:C:' && in_array($source['status'], ['done','error'], true)
                && (string)($e['exit_code'] ?? '') === '1') {
                $failureNote = ' The cleanup did not run or did not complete. Check whether Windows has a restart pending or is installing software.';
            }
        }
        westy_repair_fact_ledger($pdo,$w,$r,$source,$recipe,$ledger);
    }, 'Repair pre-state and undo facts not recorded');
    if (!$kept) {
        $prestate=$r['prestate_state']??null;
        if ($undoing) $reason='not_allowed_now';
    }
    $rule=$e['rule_key']??null;
    $note=$state==='failed' && ($terminal || isset(MP_DEVICE_WIDE_HELPERS[$rule]) || $reason==='helper_restarts_itself')
        ? westy_repair_failure_note($prestate,$reason,$rule,$kept?$deliveredAttempt:[]).($kept?$failureNote:'') : '';
    return ['undoing'=>$kept && $undoing,'note'=>$note];
}

function westy_repair_evidence(PDO $pdo,array $w,array $r,bool $includeBaselineReading=true): array
{
    $q=tenant_prepare($pdo,"SELECT j.id AS job_id,j.status AS job_status,j.exit_code,j.finished_at,a.status AS alert_status,a.resolved_at,a.rule_key,a.compare_op AS op,a.threshold,
        st.last_eval_at,st.last_val,st.breach_level,o.verification_timeout_min,o.outcome_state,ex.generation,ex.delivered_at,ex.refused_at,ex.script_sha256 AS execution_sha256,j.payload,
        (SELECT COUNT(*) FROM alerts x WHERE x.agent_id=a.agent_id AND x.rule_key=a.rule_key AND x.status IN ('open','acked')) AS active_same_rule_count
        FROM automation_runs ar JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
        JOIN agents ag ON ag.id=ar.agent_id AND ag.tenant_id=? AND ag.is_archived=0
        JOIN repair_executions ex ON ex.job_id=j.id AND ex.tenant_id=?
        JOIN clients c ON c.id=ag.client_id AND c.tenant_id=? AND c.suite_customer_id=?
        JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ar.agent_id AND a.rule_key=o.trigger_rule_key
        LEFT JOIN alert_state st ON st.agent_id=a.agent_id AND st.rule_key=a.rule_key
        WHERE ar.id=? AND ar.alert_id=? AND ar.agent_id=?");
    $q->execute([tenant_require(),tenant_require(),tenant_require(),$w['customer_id'],$r['automation_run_id'],$w['alert_id'],$w['agent_id']]);
    $e=$q->fetch(PDO::FETCH_ASSOC)?:[];
    $e['lineage_valid']=$e && westy_repair_recipe((string)$e['rule_key'])!==null && hash_equals($r['script_sha256'],(string)$e['execution_sha256'])
        && hash_equals($r['script_sha256'],hash('sha256',(string)$e['payload']))
        && ($e['job_status']!=='done' || $e['delivered_at']!==null && $e['refused_at']===null);
    if ($includeBaselineReading && ($e['lineage_valid']??false) && (westy_repair_recipe($e['rule_key'])['value_kind']??null)==='baseline_band') {
        require_once __DIR__.'/baseline_repair.php';
        $observation=baseline_repair_evidence($pdo,(int)$r['automation_run_id']);
        $e['last_eval_at']=$observation['last_eval_at']??null;
        $e['breach_level']=$observation['breach_level']??null;
    }
    if ($e['lineage_valid'] && in_array($e['rule_key'], ['disk_pct:C:','disk_free_gb:C:'], true)
        && in_array($e['exit_code'], [1,'1'], true) && westy_recipe_allow_key_for_payload($e['payload']) === 'maint_clear_temp') {
        $e['current_temp_failure'] = true;
    }
    unset($e['payload']);
    return $e;
}

function westy_repair_resolution(array $r,array $next,array $e,bool $startable): array
{
    $proof=['job_id'=>(int)$e['job_id'],'job_completed_at'=>gmdate('Y-m-d\TH:i:s\Z',strtotime($e['finished_at'].' UTC')),
        'alert_resolved_at'=>gmdate('Y-m-d\TH:i:s\Z',strtotime($e['resolved_at'].' UTC')),'verification_method'=>'agent_job_and_alert_recovery'];
    // Older recipes keep their existing proof. The startup repair also attests its captured change.
    $recoveryAttempt=array_diff_key($r,array_flip(['prestate_state','prestate_json','prestate_sha256','rollback_state','rollback_reason','rollback_job_id']));
    if ($startable) $recoveryAttempt['prestate_sha256']=$r['prestate_sha256'];
    $proof['evidence_sha256']=hash('sha256',json_encode([$recoveryAttempt,$next,$e],JSON_THROW_ON_ERROR));
    $title=westy_repair_recipe((string)$e['rule_key'])['title'];
    $summary=$startable?$title.' completed. The service reached Running, its local interface answered, and monitoring confirmed the alert cleared.'
        :$title.' completed. Fresh monitoring of the original symptom remained healthy for the full recovery window.';
    return [$summary,$proof];
}

function westy_repair_reconcile(PDO $pdo, array $w, ?callable $clock=null): ?array
{
    $clock??='time';
    $callerTransaction = $pdo->inTransaction();
    $previousState = null;
    $result = mp_active_tenant_write($pdo,tenant_require(),static function(PDO $pdo) use($w,&$previousState,$clock): ?array {
        $r=westy_repair_current_attempt($pdo,$w,true);
        if (!$r) return null;
        $previousState = $r['state'];
        if ($r['state']==='failed' && ($reason=westy_repair_no_action($pdo,$w,$r))!==null) {
            return ['state'=>$r['state'],'reason'=>$r['reason'],'healthy_since'=>$r['healthy_since'],
                'last_evidence_at'=>$r['last_evidence_at'],'verified_at'=>$r['verified_at'],'no_action'=>$reason];
        }
        if ($r['state']==='undoing') {
            $current=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=? FOR UPDATE',
                [tenant_require(),$w['id'],$w['session_id']])->fetch(PDO::FETCH_ASSOC);
            return $current?westy_repair_poll_rollback($pdo,$current,$r):null;
        }
        self_healing_v2_outcome_reconcile_one($pdo,(int)$r['automation_run_id']);
        $e=westy_repair_evidence($pdo,$w,$r);
        $sampleQuery=$pdo->prepare('SELECT observed_at,healthy FROM repair_observations WHERE generation=? AND observed_at>? ORDER BY observed_at');
        $sampleQuery->execute([$e['generation']??0,$r['verified_at']??($e['finished_at']??gmdate('Y-m-d H:i:s'))]);
        $e['samples']=$sampleQuery->fetchAll(PDO::FETCH_ASSOC);
        $startable=(westy_repair_recipe($e['rule_key']??'')['value_kind']??null)==='service_startable';
        if ($startable) {
            $alert=westy_workflow_alert($pdo,(int)$w['alert_id']);
            $s=westy_diag_session_get($pdo,tenant_require(),(int)$w['session_id']);
            $e+=['started_at'=>$s['created_at']??null,'tenant_id'=>tenant_require(),'agent_id'=>$w['agent_id'],
                'alert_id'=>$w['alert_id'],'script_sha256'=>$r['script_sha256'],'metric_key'=>$alert['metric_key']??null];
            if ($r['prestate_state']===null && in_array($e['job_status'],['done','error','expired'],true)) {
                westy_repair_record_facts($pdo,$w,$r,$e,'observing');
                $r=westy_repair_current_attempt($pdo,$w,true);
            }
        }
        $next=westy_repair_recovery($r,$e,$clock());
        if ($startable && $next['state']==='verified' && $r['state']!=='verified') {
            // Authority refreshes may deliver a pending handoff. Leave its frozen event for its own driver.
            $owner=tenant_query($pdo,'SELECT remote_state,pending_payload FROM westy_alert_workflows
                WHERE tenant_id=? AND id=? AND session_id=? AND agent_id=? FOR UPDATE',
                [tenant_require(),$w['id'],$w['session_id'],$w['agent_id']])->fetch(PDO::FETCH_ASSOC);
            if (!$owner || $owner['remote_state']!=='working' || $owner['pending_payload']!==null) return array_intersect_key($r,$next);
        }
        if (!in_array($r['state'],['verified','recurrence','failed'],true)) {
            $receipt=tenant_query($pdo,'SELECT * FROM repair_executions WHERE job_id=? AND tenant_id=? FOR UPDATE',[$e['job_id']??0,tenant_require()])->fetch(PDO::FETCH_ASSOC);
            $agentQuery=$pdo->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
            $agentQuery->execute([$w['agent_id'],tenant_require()]); $agent=$agentQuery->fetch(PDO::FETCH_ASSOC);
            $jobQuery=$pdo->prepare('SELECT id,payload FROM jobs WHERE id=? AND agent_id=?');
            $jobQuery->execute([$e['job_id']??0,$w['agent_id']]); $job=$jobQuery->fetch(PDO::FETCH_ASSOC);
            // Only historical observation of a proven completed scheduled-check repair can use its delivery time.
            $printDeliveryAt = null;
            if ($e['lineage_valid'] && $receipt && $job
                && ($e['rule_key'] === 'custom_print_jobs_stuck:Spooler' || mp_catalog_window_restart($e['rule_key'], $job['payload'])
                    || mp_catalog_component_cleanup($e['rule_key'], $job['payload']))
                && westy_queue_print_verify_agent($pdo, westy_queue_active($pdo), null, (int)$job['id']) === (int)$w['agent_id']) {
                $printDeliveryAt = self_healing_v2_utc_parse($receipt['delivered_at']);
            }
            $serviceObservationRun=null;
            if ($e['lineage_valid'] && $e['alert_status']==='resolved' && $e['job_status']==='done'
                && ((westy_repair_recipe($e['rule_key'])['value_kind']??null)==='service'
                    || ($job && (mp_catalog_window_restart($e['rule_key'], $job['payload'])
                        || mp_catalog_update_service($e['rule_key'], $job['payload'])
                        || mp_catalog_device_wide_helper($e['rule_key'], $job['payload'])
                        || mp_catalog_data_drive_cleanup($e['rule_key'], $job['payload']))))
                && westy_queue_item_for_session($pdo,(int)$w['session_id'])!==null) {
                $serviceObservationRun=(int)$r['automation_run_id'];
            }
            // An open baseline alert is expected during the three-hour averaging window.
            // Only historical reconciliation can present this run to the parked-item authority check.
            if ($serviceObservationRun===null && $e['lineage_valid'] && $e['job_status']==='done'
                && (westy_repair_recipe($e['rule_key'])['value_kind']??null)==='baseline_band'
                && (westy_queue_item_for_session($pdo,(int)$w['session_id'])['reason']??null)==='observing_baseline') {
                $serviceObservationRun=(int)$r['automation_run_id'];
            }
            if (!$receipt || !$agent || !$job
                || !repair_execution_check_authority($pdo,$receipt,$job,$agent,null,$printDeliveryAt,$serviceObservationRun)) {
                $next['state']='failed'; $next['reason']='authority_or_ownership_changed'; $next['verified_at']=null;
            }
        }
        // Serialize a parked observer's verification with the staff role Stop before freezing its ticket resolution.
        if ($next['state']==='verified' && $r['state']==='observing'
            && (westy_repair_recipe($e['rule_key']??'')['value_kind']??null)==='baseline_band'
            && (westy_queue_item_for_session($pdo,(int)$w['session_id'])['reason']??null)==='observing_baseline'
            && baseline_repair_role_stopped($pdo)) return array_intersect_key($r,$next);
        $w=westy_workflow_for_session($pdo,(int)$w['session_id']);
        $resolve=null;
        if ($startable && $next['state']==='verified' && $r['state']!=='verified') {
            // A live ownership check can outlast monitoring freshness. Recheck before freezing the proof.
            $next=westy_repair_recovery($r,$e,$clock());
            if ($next['state']!=='verified') return array_intersect_key($r,$next);
            [$summary,$proof]=westy_repair_resolution($r,$next,$e,true);
            $resolve=westy_workflow_payload($w,'resolve',$summary,$proof);
            $body=json_encode($resolve,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
            // One InnoDB statement guards the version and empty outbox and changes both rows, even inside a caller's transaction.
            $saved=tenant_query($pdo,"UPDATE westy_repair_attempts r JOIN westy_alert_workflows w ON w.tenant_id=r.tenant_id AND w.id=r.workflow_id
                SET r.state='verified',r.reason=?,r.healthy_since=?,r.last_evidence_at=?,r.verified_at=?,
                    w.pending_payload=?,w.attempts=0,w.next_attempt_at=UTC_TIMESTAMP(),w.updated_at=UTC_TIMESTAMP()
                WHERE r.tenant_id=? AND r.workflow_id=? AND r.automation_run_id=? AND r.state=? AND r.verified_at IS NULL
                    AND w.session_id=? AND w.agent_id=? AND w.remote_version=? AND w.remote_state='working' AND w.pending_payload IS NULL",
                [$next['reason'],$next['healthy_since'],$next['last_evidence_at'],$next['verified_at'],$body,tenant_require(),$w['id'],
                    $r['automation_run_id'],$r['state'],$w['session_id'],$w['agent_id'],$resolve['expected_version']]);
            if ($saved->rowCount()===0) return array_intersect_key($r,$next);
        } else {
            tenant_query($pdo,'UPDATE westy_repair_attempts SET state=?,reason=?,healthy_since=?,last_evidence_at=?,verified_at=? WHERE workflow_id=? AND tenant_id=? AND automation_run_id=?',
                [$next['state'],$next['reason'],$next['healthy_since'],$next['last_evidence_at'],$next['verified_at'],$w['id'],tenant_require(),$r['automation_run_id']]);
        }
        $facts=westy_repair_record_facts($pdo,$w,$r,$e,$next['state'],(string)$next['reason']);
        if ($facts['undoing']) $next['state']='undoing';
        $escalationNote=$facts['note'];
        $noAction=$next['state']==='failed' && isset(MP_DEVICE_WIDE_HELPERS[$e['rule_key']??''])
            ? westy_repair_no_action($pdo,$w) : null;
        if ($noAction===null && in_array($next['state'],['verified','failed','recurrence'],true)) {
            westy_diag_session_close($pdo,tenant_require(),(int)$w['session_id'],
                $next['state']==='verified'?'done':'error',
                $next['state']==='verified'?($startable?'The service started, its local interface answered, and monitoring confirmed recovery.':'Approved repair completed with sustained monitoring of the original symptom.'):null);
        }
        // rollback_pending already records entry to undoing in the decision savepoint.
        if ($next['state']!==$r['state'] && $next['state']!=='undoing') westy_repair_event($pdo,$w,$next['state'],$next['reason']);
        if ($noAction!==null) {
            westy_workflow_log($pdo,'sync',$w);
            return $next+['no_action'=>$noAction];
        }
        if ($resolve!==null) {
            westy_workflow_log($pdo,'sync',$w);
            westy_workflow_log($pdo,'event',$w,$resolve);
        } elseif (in_array($next['state'],['verified','failed','recurrence'],true) && $w['remote_state']==='working' && $w['pending_payload']===null) {
            if ($next['state']==='verified') {
                if (!$startable) {
                    [$summary,$proof]=westy_repair_resolution($r,$next,$e,false);
                    westy_workflow_enqueue($pdo,$w,'resolve',$summary,$proof);
                }
            } else {
                require_once __DIR__.'/westy_hardware.php';
                if (!empty($r['rollback_job_id']) || !mp_hw_session_conclusion($pdo,['id'=>(int)$w['session_id']]))
                    westy_repair_escalate($pdo,$w,$escalationNote);
            }
        }
        return $next;
    });
    if (!$callerTransaction && !$pdo->inTransaction() && $previousState !== 'verified' && ($result['state'] ?? null) === 'verified') {
        try {
            require_once __DIR__.'/westy_case_setup.php';
            westy_case_setup_after_repair($pdo, $w);
        } catch (Throwable) {
            // Even a retryable monitor error belongs to the second transaction. The heal,
            // session close and resolve message have committed and must be returned as verified.
        }
    }
    return $result;
}

/** Backfill the exact historical attempt, including a predecessor of today's session. Facts only. */
function westy_repair_fact_sweep(PDO $pdo): void
{
    if (!westy_repair_prestate_columns($pdo) || !repair_execution_required($pdo)) return;
    $tid=tenant_require();
    $rules=array_keys(westy_repair_recipes());
    $marks=implode(',',array_fill(0,count($rules),'?'));
    $rows=tenant_query($pdo,"SELECT w.*,r.automation_run_id FROM westy_repair_attempts r
        JOIN westy_alert_workflows w ON w.id=r.workflow_id AND w.tenant_id=r.tenant_id
        JOIN automation_runs ar ON ar.id=r.automation_run_id AND ar.agent_id=w.agent_id AND ar.alert_id=w.alert_id
        JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
        LEFT JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
        LEFT JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ar.agent_id
        WHERE r.tenant_id=? AND w.tenant_id=? AND r.created_at>=UTC_TIMESTAMP()-INTERVAL 3 DAY
          AND r.state IN ('failed','verified','recurrence') AND (r.prestate_state IS NULL OR r.rollback_state IS NULL)
          AND j.status IN ('done','error','expired') AND COALESCE(o.trigger_rule_key,a.rule_key) IN ($marks)
        ORDER BY r.created_at,r.automation_run_id LIMIT 50",[$tid,$tid,...$rules])->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $w) westy_repair_sweep_row($pdo,'fact sweep',static fn()=>mp_active_tenant_write($pdo,$tid,static function() use ($pdo,$tid,$w): void {
        $r=tenant_query($pdo,'SELECT * FROM westy_repair_attempts WHERE tenant_id=? AND workflow_id=? AND automation_run_id=? FOR UPDATE',
            [$tid,$w['id'],$w['automation_run_id']])->fetch(PDO::FETCH_ASSOC);
        if ($r && in_array($r['state'],['failed','verified','recurrence'],true) && ($r['prestate_state']===null || $r['rollback_state']===null))
            westy_repair_record_facts($pdo,$w,$r,westy_repair_evidence($pdo,$w,$r),$r['state'],(string)$r['reason']);
    }));
}

/** One attempt that cannot be reconciled must not hold up the attempts behind it. Its own transaction
 * has been rolled back by the time this logs and moves on. Inside a caller's transaction nothing was
 * rolled back, so the failure stays the caller's to handle. Retryable errors always go up.
 */
function westy_repair_sweep_row(PDO $pdo,string $what,callable $row): void
{
    require_once __DIR__.'/westy_stop.php';
    $own=!$pdo->inTransaction();
    try {
        $row();
    } catch (Throwable $e) {
        if (!$own || westy_stop_retryable_database_error($e) || automation_standing_transient_error($e)) throw $e;
        error_log('[milepost] Repair '.$what.' skipped one attempt ('.get_class($e).')');
    }
}

/** Observe already-pending undos even if Stop or ticket closure has removed their session from the driver. */
function westy_repair_rollback_outcomes(PDO $pdo): void
{
    // Older deployments may have neither repair table. There can be no undo to finish there.
    if (!westy_repair_prestate_columns($pdo) || !repair_execution_required($pdo)) return;
    $tid=tenant_require();
    $rows=tenant_query($pdo,"SELECT w.id,w.session_id,r.automation_run_id FROM westy_repair_attempts r
        JOIN westy_alert_workflows w ON w.tenant_id=r.tenant_id AND w.id=r.workflow_id
        WHERE r.tenant_id=? AND w.tenant_id=? AND r.state='undoing' ORDER BY r.created_at,r.automation_run_id LIMIT 50",
        [$tid,$tid])->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as $row) westy_repair_sweep_row($pdo,'undo reconciliation',static fn()=>mp_active_tenant_write($pdo,$tid,static function() use ($pdo,$tid,$row): void {
        $w=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND id=? AND session_id=? FOR UPDATE',
            [$tid,$row['id'],$row['session_id']])->fetch(PDO::FETCH_ASSOC);
        $r=$w?westy_repair_current_attempt($pdo,$w,true):null;
        if ($r && $r['state']==='undoing' && (int)$r['automation_run_id']===(int)$row['automation_run_id'])
            westy_repair_poll_rollback($pdo,$w,$r);
    }));
}

/** Exclude on-demand services before the batch limit so their idle stops cannot crowd out other repairs. */
function westy_repair_recurrence_candidates(PDO $pdo): array
{
    if (!repair_execution_required($pdo)) return [];
    $rules=mp_catalog_update_service_rules();
    $marks=implode(',',array_fill(0,count($rules),'?'));
    $exclude=$rules?" AND (a.id IS NULL OR BINARY a.rule_key NOT IN ($marks))":'';
    $tid=tenant_require();
    return tenant_query($pdo,"SELECT DISTINCT w.* FROM westy_repair_attempts r
        JOIN westy_alert_workflows w ON w.id=r.workflow_id AND w.tenant_id=r.tenant_id
        JOIN automation_runs ar ON ar.id=r.automation_run_id
        JOIN repair_executions ex ON ex.job_id=ar.job_id AND ex.tenant_id=r.tenant_id
        JOIN repair_observations o ON o.generation=ex.generation AND o.observed_at>r.verified_at AND o.healthy=0
        LEFT JOIN alerts a ON a.id=w.alert_id AND a.agent_id=w.agent_id
        WHERE r.tenant_id=? AND w.tenant_id=? AND ex.tenant_id=?".$exclude."
          AND r.state='verified' ORDER BY w.updated_at LIMIT 50",
        [$tid,$tid,$tid,...$rules])->fetchAll(PDO::FETCH_ASSOC);
}

/** Passive recurrence reconciliation continues after the case is closed; it never queues device work. */
function westy_repair_recurrences(PDO $pdo): void
{
    foreach(westy_repair_recurrence_candidates($pdo) as $w) westy_repair_reconcile($pdo,$w);
}

/** Historical outcomes can inform a suggestion, never an approval or execution gate. */
function westy_repair_lessons(PDO $pdo,array $w): array
{
    if (!repair_execution_required($pdo)) return [];
    return tenant_query($pdo,"SELECT r.state,r.reason,r.script_sha256,r.verified_at FROM westy_repair_attempts r
        JOIN westy_alert_workflows prior ON prior.id=r.workflow_id AND prior.tenant_id=r.tenant_id
        JOIN alerts a ON a.id=prior.alert_id AND a.agent_id=prior.agent_id
        JOIN alerts current_alert ON current_alert.id=? AND current_alert.rule_key=a.rule_key
        WHERE r.tenant_id=? AND prior.tenant_id=? AND prior.customer_id=? AND prior.id<>?
          AND r.created_at>=UTC_TIMESTAMP()-INTERVAL 30 DAY ORDER BY r.created_at DESC LIMIT 5",
        [$w['alert_id'],tenant_require(),tenant_require(),$w['customer_id'],$w['id']])->fetchAll(PDO::FETCH_ASSOC);
}
