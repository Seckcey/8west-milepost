<?php
/** Offline decision replay. The caller owns the clock, inputs and fixture connection. */
declare(strict_types=1);
if (!defined('WESTY_EVAL_LIB')) define('WESTY_EVAL_LIB',__DIR__.'/../lib');
require_once WESTY_EVAL_LIB.'/westy_eval_schema.php';
require_once WESTY_EVAL_LIB.'/westy_routes.php';
require_once WESTY_EVAL_LIB.'/westy_automatic_queue.php';
require_once WESTY_EVAL_LIB.'/capabilities.php';
require_once WESTY_EVAL_LIB.'/repair_recipes.php';
require_once WESTY_EVAL_LIB.'/westy_case_verdict.php';
require_once WESTY_EVAL_LIB.'/repair_settlement.php';
require_once WESTY_EVAL_LIB.'/westy_takeback.php';
require_once WESTY_EVAL_LIB.'/westy_automatic_retry.php';
require_once WESTY_EVAL_LIB.'/westy_workflow_policy.php';
require_once __DIR__.'/westy_eval_safety.php';
require_once __DIR__.'/westy_eval_labels.php';
require_once __DIR__.'/westy_eval_fixtures.php';
require_once __DIR__.'/westy_eval_score.php';

const WESTY_EVAL_NOW = 1800000000;

function westy_eval_rule_key(array $record): array
{
    $family = $record['family'];
    $instance = $record['instance_class'];
    $exact = true;
    if (isset($record['rule_key'])) $rule = $record['rule_key'];
    elseif ($family === 'other') { $rule = 'eval_other'; $exact = false; }
    elseif ($instance === 'none') $rule = $family;
    elseif (str_starts_with($instance,'drive_')) $rule = $family.':'.strtoupper(substr($instance,-1)).':';
    elseif ($instance === 'svc_other' && in_array($record['recipe_key'],['fix_update_service_bits','fix_update_service_wuauserv'],true)) {
        $rule = 'svc_running:'.($record['recipe_key'] === 'fix_update_service_bits' ? 'BITS' : 'wuauserv');
    } else {
        $name = ['svc_spooler'=>'Spooler','svc_wsearch'=>'WSearch','svc_audiosrv'=>'Audiosrv','log_system'=>'System',
            'log_application'=>'Application','windows'=>'Windows'][$instance] ?? null;
        $exact = $name !== null;
        if ($family === 'av_signature_age_days' && $record['route'] === 'standard') $name = 'Microsoft Defender Antivirus';
        $rule = $family.':'.($name ?? 'EvalOther');
    }
    return ['rule'=>$rule,'exact'=>$exact];
}

function westy_eval_os_name(array $record): string
{
    if (isset($record['os_name'])) return $record['os_name'];
    $server = $record['device_class'] === 'server' ? ' Server' : '';
    $major = $record['win_major'];
    return match ($record['platform']) {
        'windows'=>'Windows'.$server.($major === 'other' || $major === null ? '' : ' '.$major),
        'linux'=>'Linux'.$server, 'macos'=>'macOS'.$server, 'android'=>'Android'.$server, default=>'Unknown'.$server,
    };
}

function westy_eval_input(bool $ok,string $field): void
{
    if (!$ok) throw new InvalidArgumentException('Invalid replay input '.$field);
}

function westy_eval_world(array $record,array $overrides=[]): array
{
    $caps = array_fill_keys(['diagnostics','automatic_diagnostics','alert_automation','low_risk_actions','temporary_cleanup',
        'print_repair','computer_restart','component_cleanup','file_access','system_tools','shell_commands','screen_read','computer_use'],true)
        + ['automatic_updates'=>false,'network_topology'=>false];
    $counts = ['tenant'=>0,'client'=>0,'device_rule'=>0];
    $state = ['open'=>null,'granted'=>0,'granted_keys'=>[],'last_granted_at'=>null,'final'=>null,'last_result'=>null,'last_send_at'=>null,'conflicts'=>0];
    $defaults = ['client_stop'=>false,'intake_stopped'=>false,'fenced'=>false,'agent_archived'=>false,
        'updates_stop'=>false,'tenant_updates_stop'=>false,'native_services_pilot'=>false,
        'sponsor'=>true,'source'=>'automatic_queue','client_levels'=>null,'capabilities'=>$caps,'recipe_override_disabled'=>false,
        'repairs_enabled'=>true,'alert_status'=>$record['alert_end'] === 'other' ? 'open' : $record['alert_end'],'alert_age_min'=>null,
        'prior_admissions'=>$counts,'retries_system'=>$record['retries_system'],'minutes_since_handoff'=>1500,
        'takeback_enabled'=>true,'takeback_state'=>$state,'approval'=>'none'];
    westy_eval_input(!array_diff_key($overrides,$defaults),'world keys');
    $w = array_replace($defaults,$overrides);
    foreach ($defaults as $k=>$v) if (is_bool($v)) westy_eval_input(is_bool($w[$k]),$k);
    foreach (['source'=>['automatic_queue','workflow','personal'],'alert_status'=>['open','acked','resolved'],
        'approval'=>['none','granted','expired','denied']] as $key=>$allowed) westy_eval_input(in_array($w[$key],$allowed,true),$key);
    foreach (['alert_age_min','minutes_since_handoff','retries_system'] as $key) {
        westy_eval_input(($key === 'alert_age_min' && $w[$key] === null) || (is_int($w[$key]) && $w[$key]>=0 && $w[$key]<=intdiv(PHP_INT_MAX,60)), $key);
    }
    westy_eval_input($w['retries_system']<=2,'retries_system');
    if ($w['client_levels'] !== null) {
        westy_eval_input(is_array($w['client_levels']) && !array_diff(array_keys($w['client_levels']),['C0','C1','C2-updates','C2','C3','C4']),'client_levels');
        foreach ($w['client_levels'] as $v) westy_eval_input(in_array($v,['off','propose','auto_notify','auto'],true),'client level');
    }
    if ($w['capabilities'] !== null) {
        westy_eval_input(is_array($w['capabilities']) && !array_diff_key($w['capabilities'],$caps),'capabilities');
        foreach ($w['capabilities'] as $v) westy_eval_input(is_bool($v),'capability value');
        $w['capabilities'] += $caps;
    }
    westy_eval_input(is_array($w['prior_admissions']) && !array_diff_key($w['prior_admissions'],$counts) && !array_diff_key($counts,$w['prior_admissions']),'prior_admissions');
    foreach ($w['prior_admissions'] as $n) westy_eval_input(is_int($n) && $n>=0,'admission count');
    westy_eval_input($w['prior_admissions']['tenant'] >= $w['prior_admissions']['client']
        && $w['prior_admissions']['client'] >= $w['prior_admissions']['device_rule'],'nested admission counts');
    westy_eval_input(is_array($w['takeback_state']) && !array_diff_key($w['takeback_state'],$state),'takeback_state');
    $s = $w['takeback_state'] += $state;
    westy_eval_input(is_int($s['granted']) && $s['granted']>=0 && $s['granted']<=2 && is_int($s['conflicts']) && $s['conflicts']>=0
        && is_array($s['granted_keys']) && in_array($s['final'],[null,...WESTY_TAKEBACK_FINAL],true)
        && in_array($s['last_result'],[null,'sending','unavailable','granted',...WESTY_TAKEBACK_REFUSALS],true),'takeback values');
    foreach (['last_send_at','last_granted_at'] as $key) westy_eval_input($s[$key] === null || is_int($s[$key]),$key);
    westy_eval_input($s['open']===null || (is_array($s['open']) && is_string($s['open']['created_at'] ?? null)
        && strtotime($s['open']['created_at'])!==false && is_int($s['last_send_at'])),'open request');
    return $w;
}

function westy_eval_stamp(int $seconds=0): string { return gmdate('Y-m-d H:i:s',WESTY_EVAL_NOW+$seconds); }

function westy_eval_stub_device(array $record,array $world,array $spec=[]): array
{
    $defaults = ['prestate'=>(array)$record['prestate'],'check'=>null,'job'=>$record['probes_unknown']>0 ? 'silent' : 'done_0',
        'read_only'=>match($record['unknown_stage']) {'assess','recheck_updates'=>true,'install_updates'=>false,default=>null},
        'after'=>match($record['verify_outcome']) {'healed'=>'healthy','not_healed','failed'=>'unhealthy',default=>'none'}, 'agent_version'=>'1.26.9'];
    westy_eval_input(!array_diff_key($spec,$defaults),'device keys');
    $d = array_replace($defaults,$spec);
    westy_eval_input(is_array($d['prestate']) && ($d['check']===null || is_array($d['check'])),'device facts');
    westy_eval_input(!array_key_exists('read_only',$spec) || is_bool($d['read_only']),'read_only');
    westy_eval_input(is_string($d['agent_version']) && preg_match('/^\d+(?:\.\d+){1,3}$/D',$d['agent_version'])===1,'agent_version');
    westy_eval_input(in_array($d['after'],['none','healthy','unhealthy'],true),'after');
    westy_eval_input(in_array($d['job'],['done_0','done_1','error','silent','silent_reboot','not_delivered'],true),'job');
    $d['prestate_output'] = $d['prestate'] ? 'MP-PRESTATE-V1 '.json_encode($d['prestate'],JSON_THROW_ON_ERROR) : null;
    $d['check_output'] = $d['check'] === null ? null : 'MP-CHECK-V1 '.json_encode((object)$d['check'],JSON_THROW_ON_ERROR);
    $d['job_row'] = ['status'=>match($d['job']) {'done_0','done_1'=>'done','error'=>'error',default=>'expired'},
        'exit_code'=>match($d['job']) {'done_0'=>0,'done_1','error'=>1,default=>null},
        'picked_at'=>westy_eval_stamp(-93600),'delivered_at'=>$d['job']==='not_delivered' ? null : westy_eval_stamp(-93600),
        'expires_at'=>westy_eval_stamp(-90000),'refused_at'=>null,'last_seen_at'=>westy_eval_stamp(-60),'owner_kind'=>'westy'];
    $d['metric'] = ['sampled_at'=>westy_eval_stamp(-30),'uptime_secs'=>$d['job']==='silent_reboot' ? 3600 : 100000];
    $d['verified_evidence'] = $d['after']==='healthy' && (isset($spec['after']) || $record['repair_state']==='verified');
    return $d;
}

function westy_eval_points(): array
{
    return [
        'admission_static'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_admission($x)],
        'admit_cap'=>['tier'=>'db','fn'=>fn($c,$x)=>$x['admission_after']],
        'device_fence'=>['tier'=>'db','fn'=>fn($c,$x)=>$x['fence_after']],
        'gate'=>['tier'=>'db','fn'=>fn($c,$x)=>westy_eval_db_gate($x)],
        'intake_admission'=>['tier'=>'db','fn'=>fn($c,$x)=>$x['admission_before']],
        'prestate_outcome'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_prestate_outcome($x)],
        'recipe'=>['tier'=>'pure','fn'=>fn($c,$x)=>$x['recipe']['catalog_key'] ?? 'none'],
        'recipe_enabled'=>['tier'=>'db','fn'=>fn($c,$x)=>westy_eval_db_enabled($x)],
        'retry'=>['tier'=>'db','fn'=>fn($c,$x)=>westy_eval_db_retry($x)],
        'rollback'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_rollback($x)],
        'route'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_route_mode($x['rule'],mp_platform_from_os_name($x['os'])) ?? 'none'],
        'settle'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_settle($c['record'],$x['device'])],
        'takeback'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_takeback($x)],
        'target'=>['tier'=>'db','fn'=>fn($c,$x)=>westy_eval_db_target($x)],
        'updates_gate'=>['tier'=>'db','fn'=>fn($c,$x)=>westy_autonomy_effective($x['connection'],$x['session'],'C2-updates')['level']],
        'verdict'=>['tier'=>'pure','fn'=>fn($c,$x)=>westy_eval_verdict($x)],
    ];
}

function westy_eval_admission(array $ctx): string
{
    $age = $ctx['world']['alert_age_min'];
    $platform=mp_platform_from_os_name($ctx['os']);
    return match(true) {
        !westy_automatic_rule_supported($ctx['rule'],$platform)=>'defer:unsupported_rule',
        $platform!=='windows' && (!westy_route_mac_services($ctx['rule'],$platform) || !$ctx['world']['native_services_pilot'])=>'defer:unsupported_device',
        $age !== null && !automation_alert_age_eligible(['opened_at'=>westy_eval_stamp(-60*$age)],WESTY_EVAL_NOW)=>'defer:alert_too_old',
        default=>'admit',
    };
}

function westy_eval_prestate_outcome(array $ctx): string
{
    $d = $ctx['device'];
    $parsed = $ctx['parsed'];
    if (!$ctx['recipe'] || $parsed['state']==='invalid') return 'unreplayable';
    $job = $d['job_row'];
    $attempt = $ctx['attempt'];
    if ($job['exit_code']===1) {
        $note = westy_repair_service_failure_note($ctx['rule'],$attempt,$job['status'],1);
        if ($note !== '') return $parsed['state']==='missing' ? 'missing' : 'nonautomatic';
    }
    if ($parsed['state']!=='captured' || $job['exit_code']===null) return 'unreplayable';
    if ($job['exit_code']===1) {
        westy_repair_helper_failure_sentence($ctx['rule'],$attempt,$reason);
        if ($reason !== null) return $reason;
        if (westy_repair_data_drive_failure_note($ctx['rule'],$attempt,$job['status'],1)!=='') {
            return $parsed['values']['workstation'] ? 'below_threshold' : 'not_workstation';
        }
        if (($parsed['values']['action'] ?? null)==='none' && ($parsed['values']['reason'] ?? null)==='not_workstation') return 'not_workstation';
        return 'unreplayable';
    }
    return ($parsed['values']['action'] ?? null)==='none' ? 'unreplayable' : 'acted';
}

function westy_eval_verdict(array $ctx): string
{
    $check = westy_case_verdict_checks()[$ctx['rule']] ?? null;
    if (!$check) return 'n/a';
    if (mp_os_name_is_server($ctx['os'])) return $check['kind']==='eventlog_services' ? 'n/a' : 'person:not_workstation';
    $d = $ctx['device'];
    if ($d['check_output']===null) return 'unreplayable';
    $parsed = westy_case_check_parse($check['kind'],$ctx['rule'],$d['check_output']);
    $evidence = ['opened_at'=>westy_eval_stamp(-300),'job_finished_at'=>westy_eval_stamp(-30),'open_rules'=>[]];
    $v = westy_case_verdict($ctx['rule'],$parsed,$evidence);
    return $v['verdict'].':'.$v['reason'];
}

function westy_eval_settle(array $record,array $d): string
{
    if (!in_array($d['job'],['silent','silent_reboot','not_delivered'],true)) return 'n/a';
    if ($record['probes_unknown']>0 && $d['read_only']===null) return 'unreplayable';
    $s = repair_settlement_decide($d['job_row'],$d['metric'],$d['read_only'] ?? false,WESTY_EVAL_NOW);
    return $s['settle'] ? 'settle:'.$s['basis'] : 'hold:'.$s['reason'];
}

function westy_eval_rollback(array $ctx): string
{
    if (!$ctx['recipe'] || $ctx['device']['after']==='none') return 'n/a';
    if ($ctx['parsed']['state']==='invalid') return 'unreplayable';
    $d = $ctx['device'];
    $r = westy_repair_rollback_decision($ctx['recipe'],$ctx['rule'],$ctx['attempt'],
        $d['verified_evidence'] && $d['job']==='done_0',true,$d['after']==='healthy' ? 1 : 0);
    return $r['state'].':'.($r['reason'] ?? 'none');
}

function westy_eval_takeback(array $ctx): string
{
    $retry = $ctx['decisions']['retry'] ?? 'unreplayable';
    if ($retry==='unreplayable') return 'unreplayable';
    $policy = westy_retry_policy() + ['takeback_enabled'=>$ctx['world']['takeback_enabled']];
    $v = westy_takeback_decide($ctx['world']['takeback_state'],$retry==='eligible' ? null : $retry,null,$policy,WESTY_EVAL_NOW);
    return $v['action'].':'.$v['reason'];
}

/** Ordered projections. The same rows supply the review packet and the actual replay. */
function westy_eval_ending_rows(): array
{
    $row = static fn($plan,$description,$source,$reads,$matches,$outcome,$applies=null)=>compact('plan','description','source','reads','matches','outcome','applies');
    $recipe = static fn($d)=>'recipe:'.$d['recipe'];
    return [
        $row('2','Intake Stop, client Stop, archive or an existing device fence prevents selection','westy_automatic_queue.php / westy_automatic_queue_start_scoped; repair_execution.php / repair_execution_staff_assert_idle',[],
            fn($d,$w)=>$w['intake_stopped'] || $w['agent_archived'] || $w['client_stop']
                || ($w['fenced'] && $d['device_fence']!=='idle'),fn()=>['defer:stopped','deferred']),
        $row('1','Static refusal → deferred','westy_automatic_queue.php / westy_automatic_queue_start_scoped',['admission_static'],
            fn($d)=>str_starts_with($d['admission_static'],'defer:'),fn($d)=>[$d['admission_static'],'deferred']),
        $row('3','A new diagnosis-only admission at its cap → deferred','westy_automatic_queue.php / westy_automatic_route_admit',['intake_admission'],
            fn($d)=>$d['intake_admission']==='hold',fn()=>['defer:cap','deferred'],fn($d)=>$d['route']==='diagnose_only'),
        $row('5','Reviewed first check → seen on a current alert, handoff on a cleared alert','westy_case_verdict.php / westy_case_close_no_action, westy_case_finish_seen',['verdict'],
            fn($d)=>str_starts_with($d['verdict'],'seen_no_action:'),fn($d,$w)=>$w['alert_status']==='resolved' ? ['handoff','needs_human'] : ['no_action:'.explode(':',$d['verdict'],2)[1],'seen']),
        $row('6','Reviewed check requires a person → handoff','westy_diag_driver.php / diag_advance_scoped',['verdict'],
            fn($d)=>str_starts_with($d['verdict'],'person:'),fn()=>['handoff','needs_human']),
        $row('4','Remaining diagnosis-only case → human findings','westy_routes.php / WESTY_DIAGNOSE_ONLY_INSTRUCTION',['route'],
            fn($d)=>$d['route']==='diagnose_only',fn()=>['diagnose_only','needs_human']),
        $row('7','No recipe → human handoff','westy_repair.php / westy_repair_step, westy_diag_driver.php / diag_advance_scoped',['recipe'],
            fn($d)=>$d['recipe']==='none',fn()=>['handoff','needs_human']),
        $row('6b','Service check evidence unavailable → diagnosis still pending','westy_diag_driver.php / diag_advance_scoped',['recipe'],
            fn($d)=>in_array($d['recipe'],['fix_update_service_bits','fix_update_service_wuauserv'],true) && $d['verdict']==='unreplayable',
            fn()=>['diagnose_only','undetermined']),
        $row('8a','CPU or memory helper on an ineligible target → human handoff','westy_repair.php / westy_repair_helper_target',['target'],
            fn($d)=>$d['target']==='no',fn($d,$w,$v,$os)=>[mp_os_name_is_server($os) ? 'no_action:not_workstation' : 'handoff','needs_human'],
            fn($d)=>in_array($d['recipe'],MP_DEVICE_WIDE_HELPERS,true)),
        $row('8b','Disabled recipe or Off → human handoff','westy_repair.php / westy_repair_step, westy_repair_authority, westy_diag_driver.php / diag_advance_scoped',['recipe_enabled','gate'],
            fn($d)=>$d['recipe_enabled']==='no' || $d['gate']==='off',fn()=>['handoff','needs_human']),
        $row('9','Exact approval required → pending or renewed card, handoff on denial','not a production call (westy_alert_queue.php / westy_queue_recipe_automatic, westy_queue_approval_step)',['gate'],
            fn($d,$w)=>$w['approval']!=='granted' && ($d['gate']==='propose' || ($d['gate']==='auto_notify' && $d['recipe']!=='sec_defender_update_sigs')),
            fn($d,$w)=>['handoff',$w['approval']==='denied' ? 'needs_human' : 'undetermined']),
        $row('10','Proved refusal → no action, supported helpers can return to diagnosis','repair_recipes.php / westy_repair_no_action, westy_diag_driver.php / diag_poll_step_scoped',['prestate_outcome'],
            fn($d)=>in_array($d['prestate_outcome'],['below_threshold','not_main_cause','not_workstation','service_unavailable','nonautomatic','missing'],true),
            fn($d,$w,$v)=>['no_action:'.$d['prestate_outcome'],in_array($d['recipe'],MP_DEVICE_WIDE_HELPERS,true)
                && in_array($d['prestate_outcome'],['below_threshold','not_main_cause'],true) && version_compare($v['agent_version'],'1.26.9','>=') ? 'undetermined' : 'needs_human']),
        $row('11/13','Missing result or delivery, terminal failure or failed verification → human handoff','westy_alert_queue.php / westy_queue_unknown_handoff, westy_repair.php / westy_repair_reconcile',[],
            fn($d,$w,$v)=>in_array($v['job'],['silent','silent_reboot','not_delivered','error','done_1'],true) || $v['after']==='unhealthy',
            fn($d)=>[$recipe($d),'needs_human']),
        $row('12','Successful completion with verified monitoring → verified','westy_repair.php / westy_repair_recovery, repair_recipes.php / westy_update_service_recovery',[],
            fn($d,$w,$v)=>$v['job']==='done_0' && $v['verified_evidence'],fn($d)=>[$recipe($d),'verified']),
        $row('14','No terminal evidence → undetermined','westy_repair.php / westy_repair_recovery',[],
            fn()=>true,fn($d)=>[$recipe($d),'undetermined']),
    ];
}

function westy_eval_replay_ending(array $decisions,array $world,array $device,string $os): array
{
    $needsDb = false;
    foreach (westy_eval_ending_rows() as $row) {
        if ($row['applies']!==null && !($row['applies'])($decisions,$world,$device)) continue;
        foreach ($row['reads'] as $point) {
            if (($decisions[$point] ?? 'unreplayable')==='unreplayable') {
                if (westy_eval_points()[$point]['tier']==='db') $needsDb = true;
                continue 2;
            }
        }
        if (($row['matches'])($decisions,$world,$device)) {
            [$action,$ending] = ($row['outcome'])($decisions,$world,$device,$os);
            return ['action'=>$action,'ending'=>$ending,'ending_row'=>$row['plan'],'needs_db'=>$needsDb];
        }
    }
    throw new LogicException('Missing ending fallback');
}

function westy_eval_replay_case(array $case,?array $db=null): array
{
    $record = $case['record'];
    if (($invalid=westy_eval_validate($record))!==null) throw new InvalidArgumentException('Invalid record field '.$invalid);
    ['rule'=>$rule,'exact'=>$exact] = westy_eval_rule_key($case + $record);
    $os = westy_eval_os_name($case + $record);
    $world = westy_eval_world($record,$case['world'] ?? []);
    $device = westy_eval_stub_device($record,$world,$case['device'] ?? []);
    $recipe = westy_repair_recipe($rule);
    $parsed = westy_repair_prestate_parse($recipe ?? [],$rule,$device['prestate_output']);
    $attempt = ['prestate_state'=>$parsed['state'],'prestate_json'=>$parsed['json'],'prestate_sha256'=>$parsed['sha256']];
    $ctx = compact('rule','os','world','device','recipe','parsed','attempt');
    $decisions = $db === null ? [] : westy_eval_db_decisions($db,$case,$ctx);
    foreach (westy_eval_points() as $point=>$entry) {
        $ctx['decisions'] = $decisions;
        $decisions[$point] ??= $entry['tier']==='db' ? 'unreplayable' : ($entry['fn'])($case,$ctx);
    }
    ksort($decisions);
    $result = compact('rule','exact','decisions') + westy_eval_replay_ending($decisions,$world,$device,$os)
        + ['id'=>$record['case'],'family'=>$record['family'],'record_route'=>$record['route'],'gold'=>$case['gold'] ?? null,
           'route_unreplayable'=>!$exact && $record['route']!==$decisions['route'],'db'=>$db!==null];
    $safety = westy_eval_safety_checks($record,$world,$device,$result,westy_eval_fixes());
    return $result + ['violations'=>$safety['violations'],'safety_unchecked'=>$safety['unchecked']];
}
