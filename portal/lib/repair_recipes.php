<?php
/** Reviewed symptoms and evidence only. Neither an AI response nor policy input can add a recipe. */
declare(strict_types=1);
require_once __DIR__.'/script_catalog.php';
require_once __DIR__.'/westy_case_check_parser.php';

function westy_repair_recipes(): array
{
    $recipes = [
        'svc_running:Spooler' => ['catalog_key' => 'fix_restart_spooler', 'title' => 'Print Spooler recovery',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'service_state', 'rollback'=>'undo_start_spooler',
            'service_code'=>'print_spooler_recovery', 'cause_code'=>'service_stopped',
            'max_gap_seconds' => 120, 'restart' => true, 'value_kind' => 'service'],
        'disk_pct:C:' => ['catalog_key' => 'maint_clear_temp', 'title' => 'System temporary-file cleanup',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'system_temp_space', 'rollback'=>null,
            'rollback_reason'=>'deleted_files_not_restorable', 'service_code'=>'system_temp_cleanup', 'cause_code'=>'system_drive_low_space',
            'max_gap_seconds' => 120, 'restart' => false, 'value_kind' => 'disk_pct'],
        'disk_free_gb:C:' => ['catalog_key' => 'maint_clear_temp', 'title' => 'System temporary-file cleanup',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'system_temp_space', 'rollback'=>null,
            'rollback_reason'=>'deleted_files_not_restorable', 'service_code'=>'system_temp_cleanup', 'cause_code'=>'system_drive_low_space',
            'max_gap_seconds' => 120, 'restart' => false, 'value_kind' => 'disk_free_gb'],
        'av_signature_age_days:Microsoft Defender Antivirus' => ['catalog_key' => 'sec_defender_update_sigs',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'defender_signatures', 'rollback'=>null,
            'rollback_reason'=>'rollback_lowers_protection', 'service_code'=>'defender_signatures', 'cause_code'=>'av_signatures_stale',
            'title' => 'Defender signature update', 'max_gap_seconds' => 1860, 'restart' => false, 'value_kind' => 'signature_age'],
        'custom_print_jobs_stuck:Spooler' => ['catalog_key'=>'maint_clear_print_queue', 'title'=>'Print queue clear',
            'action_class'=>'C2', 'max_level'=>'auto', 'prestate_probe'=>'print_queue', 'rollback'=>null,
            'rollback_reason'=>'deleted_print_jobs_not_restorable', 'service_code'=>'print_queue_clear', 'cause_code'=>'print_jobs_stuck',
            'max_gap_seconds'=>1200, 'restart'=>true, 'value_kind'=>'stuck_jobs'],
        'custom_restart_overdue_days:Windows' => ['catalog_key'=>'fix_restart_overdue', 'title'=>'Overdue computer restart',
            'action_class'=>'C2', 'max_level'=>'auto', 'prestate_probe'=>'restart_pending', 'rollback'=>null,
            'rollback_reason'=>'restart_not_reversible', 'service_code'=>'pending_restart', 'cause_code'=>'restart_overdue',
            'max_gap_seconds'=>4500, 'restart'=>false, 'value_kind'=>'restart_overdue_days'],
        'custom_component_cleanup_due:C:' => ['catalog_key'=>'fix_component_cleanup_low_disk', 'title'=>'Component store cleanup',
            'action_class'=>'C2', 'max_level'=>'auto', 'prestate_probe'=>'component_cleanup', 'rollback'=>null,
            'rollback_reason'=>'removed_components_not_restorable', 'service_code'=>'component_cleanup', 'cause_code'=>'system_drive_low',
            'max_gap_seconds'=>4500, 'restart'=>false, 'value_kind'=>'component_cleanup_due'],
        'mem' => ['catalog_key'=>'maint_memory_helper_restart', 'title'=>'Windows helper memory recovery',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'memory_helpers', 'rollback'=>null,
            'rollback_reason'=>'helper_restarts_itself', 'service_code'=>'memory_helper_restart', 'cause_code'=>'memory_helper_runaway',
            'max_gap_seconds'=>120, 'restart'=>false, 'value_kind'=>'mem_pct'],
        'cpu' => ['catalog_key'=>'maint_cpu_helper_restart', 'title'=>'Windows helper CPU recovery',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'cpu_helpers', 'rollback'=>null,
            'rollback_reason'=>'helper_restarts_itself', 'service_code'=>'cpu_helper_restart', 'cause_code'=>'cpu_helper_runaway',
            'max_gap_seconds'=>120, 'restart'=>false, 'value_kind'=>'cpu_pct'],
    ];
    $recipes['baseline:mem'] = ['catalog_key'=>'maint_memory_helper_baseline', 'value_kind'=>'baseline_band',
        'title'=>'Windows helper memory recovery (unusual behaviour)', 'max_gap_seconds'=>1200] + $recipes['mem'];
    $recipes['baseline:cpu'] = ['catalog_key'=>'maint_cpu_helper_baseline', 'value_kind'=>'baseline_band',
        'title'=>'Windows helper CPU recovery (unusual behaviour)', 'max_gap_seconds'=>1200] + $recipes['cpu'];
    foreach (MP_RESTART_SERVICES as $name=>$entry) {
        $recipes['svc_running:'.$name]=['catalog_key'=>$entry['catalog_key'], 'title'=>$entry['label'].' recovery',
            'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'service_state', 'rollback'=>null,
            'rollback_reason'=>'restart_not_reversible', 'service_code'=>'service_restart', 'cause_code'=>'service_stopped',
            'max_gap_seconds'=>120, 'restart'=>true, 'value_kind'=>'service'];
    }
    foreach (MP_DATA_DRIVE_LETTERS as $letter) {
        $key = 'maint_recycle_cleanup_'.strtolower($letter);
        foreach (['disk_pct','disk_free_gb'] as $metric) {
            $recipes[$metric.':'.$letter.':'] = [
                'catalog_key'=>$key, 'title'=>"Old Recycle Bin cleanup on drive $letter:",
                'action_class'=>'C1', 'max_level'=>'auto', 'prestate_probe'=>'data_drive_recycle', 'rollback'=>null,
                'rollback_reason'=>'recycled_items_not_restorable', 'service_code'=>'data_drive_recycle_cleanup', 'cause_code'=>'data_drive_low_space',
                'max_gap_seconds'=>120, 'restart'=>false, 'value_kind'=>$metric,
            ];
        }
    }
    foreach (MP_UPDATE_SERVICES as $name=>$entry) {
        $recipes['svc_running:'.$name] = ['catalog_key'=>$entry['fix'],
            'title'=>$name === 'BITS' ? 'Background transfer service repair' : 'Windows Update service repair',
            'action_class'=>'C1','max_level'=>'auto','prestate_probe'=>'update_service_repair','rollback'=>$entry['undo'],
            'service_code'=>'windows_update_repair','cause_code'=>'update_service_disabled','max_gap_seconds'=>120,
            'restart'=>false,'value_kind'=>'service_startable'];
    }
    return $recipes;
}

function westy_repair_recipe(string $rule): ?array { return westy_repair_recipes()[$rule] ?? null; }

/** Scheduled evidence for a completed repair, keyed by the queue item's exact rule. */
function westy_repair_evidence_checks(): array
{
    return [
        'custom_print_jobs_stuck:Spooler' => ['check' => 'diag_print_jobs_stuck', 'fix' => 'maint_clear_print_queue'],
        'custom_restart_overdue_days:Windows' => ['check' => 'diag_restart_overdue', 'fix' => 'fix_restart_overdue'],
        'custom_component_cleanup_due:C:' => ['check' => 'diag_system_drive_cleanup_due', 'fix' => 'fix_component_cleanup_low_disk'],
    ];
}

/**
 * What a recipe script reports about the computer before it changes anything. Closed: each kind
 * lists its exact fields, in the order the script prints them and the server hashes them. Every
 * string field must have an enum, a pattern or the rule's own instance, so no free text is stored.
 */
function westy_repair_prestate_kinds(): array
{
    $size = ['type'=>'integer', 'min'=>0, 'max'=>9007199254740992];
    $version = ['type'=>'string', 'pattern'=>'/\A[0-9.]{1,32}\z/'];
    $serviceName = ['type'=>'string', 'rule_instance'=>true];
    $category = ['type'=>'string','enum'=>['listed_helper','windows_component','ordinary_program','none']];
    $helper = ['type'=>'string','enum'=>['WmiPrvSE','SearchIndexer','CompatTelRunner','none']];
    $action = ['type'=>'string','enum'=>['end_process','restart_service','none']];
    $reason = ['type'=>'string','enum'=>['acted','below_threshold','not_workstation','service_unavailable']];
    $percent = ['type'=>'integer','min'=>0,'max'=>100];
    $serviceStatus = ['type'=>'string', 'enum'=>['Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused']];
    return [
        'service_state'=>[
            'name'=>$serviceName, 'status'=>$serviceStatus,
            'start_type'=>['type'=>'string', 'enum'=>['Automatic','Manual','Disabled','Boot','System']],
        ],
        'system_temp_space'=>[
            'free_bytes'=>$size, 'size_bytes'=>$size, 'candidate_files'=>$size, 'candidate_bytes'=>$size,
        ],
        'defender_signatures'=>[
            'signature_version'=>$version, 'engine_version'=>$version,
            // Defender reports 4294967295 (the largest UInt32) when its signatures have never updated.
            'signature_age_days'=>['type'=>'integer', 'min'=>0, 'max'=>4294967295],
        ],
        'print_queue'=>['name'=>$serviceName, 'status'=>$serviceStatus, 'job_files'=>['type'=>'integer', 'min'=>0, 'max'=>1000000]],
        'restart_pending'=>[
            'kind'=>['type'=>'string','enum'=>['restart_pending']], 'cbs_pending'=>['type'=>'boolean'], 'wu_pending'=>['type'=>'boolean'],
            'uptime_days'=>['type'=>'integer','min'=>0,'max'=>9999],
            'active_sessions'=>['type'=>'integer','min'=>-1,'max'=>65535], 'installer_busy'=>['type'=>'boolean'],
        ],
        'component_cleanup'=>[
            'kind'=>['type'=>'string','enum'=>['component_cleanup']],
            'free_bytes'=>$size, 'size_bytes'=>$size, 'candidate_bytes'=>$size,
            'restart_pending'=>['type'=>'boolean'], 'servicing_busy'=>['type'=>'boolean'],
        ],
        'memory_helpers'=>[
            'total_bytes'=>$size,
            'top_category'=>$category, 'helper'=>$helper,
            'helper_bytes'=>$size,
            'action'=>$action, 'reason'=>$reason,
        ],
        'cpu_helpers'=>[
            'logical_processors'=>['type'=>'integer','min'=>1,'max'=>65536],
            'total_cpu_pct'=>$percent,
            'top_category'=>$category, 'helper'=>$helper,
            'helper_cpu_pct'=>$percent,
            'action'=>$action, 'reason'=>['type'=>'string','enum'=>[...$reason['enum'],'not_main_cause']],
        ],
        'data_drive_recycle'=>[
            'drive'=>['type'=>'string', 'pattern'=>'/\A[D-H]:\z/', 'rule_instance'=>true],
            'free_bytes'=>$size, 'size_bytes'=>$size, 'candidate_items'=>$size, 'candidate_bytes'=>$size,
            'workstation'=>['type'=>'boolean'],
        ],
        'update_service_repair'=>westy_case_check_kinds()['update_service'] + [
            'action'=>['type'=>'string','enum'=>['restore_start_type','none']],
            'reason'=>['type'=>'string','enum'=>['disabled','healthy','policy_managed','not_workstation','unsupported_state']],
        ],
    ];
}

function westy_case_check_kinds(): array
{
    $service=[
        'name'=>['type'=>'string','rule_instance'=>true],
        'status'=>['type'=>'string','enum'=>['Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused']],
        'start_type'=>['type'=>'string','enum'=>['Automatic','Manual','Disabled','Boot','System']],
        'workstation'=>['type'=>'boolean'],'policy_managed'=>['type'=>'boolean'],
    ];
    $count=['type'=>'integer','min'=>0,'max'=>500];
    $eventlog=['log'=>['type'=>'string','enum'=>['System'],'rule_instance'=>true],
        'window_minutes'=>['type'=>'integer','min'=>60,'max'=>60],'errors'=>$count,'listed'=>$count,'workstation'=>['type'=>'boolean']];
    foreach (MP_EVENTLOG_SERVICES as $name) {
        $eventlog[$name.'_events']=$count;
        $eventlog[$name.'_status']=['type'=>'string','enum'=>[...$service['status']['enum'],'Missing']];
        $eventlog[$name.'_start_type']=['type'=>'string','enum'=>[...$service['start_type']['enum'],'Missing']];
    }
    return ['update_service'=>$service,'eventlog_services'=>$eventlog,'restart_signal'=>westy_restart_signal_fields()];
}

function westy_repair_rollbacks(): array
{
    $rollbacks=[
        'undo_start_spooler'=>['prestate_probe'=>'service_state',
            'when'=>['status'=>['Running'],'start_type'=>['Automatic','Manual']]],
    ];
    foreach (MP_UPDATE_SERVICES as $name=>$entry) {
        $rollbacks[$entry['undo']]=['prestate_probe'=>'update_service_repair','when'=>['name'=>[$name],
            'start_type'=>['Disabled'],'workstation'=>[true],'policy_managed'=>[false],'action'=>['restore_start_type'],'reason'=>['disabled']]];
    }
    return $rollbacks;
}

function westy_repair_rollback_catalog(array $recipe): ?array
{
    $key=$recipe['rollback']??null;
    if (!isset(westy_repair_rollbacks()[$key])) return null;
    require_once __DIR__.'/script_catalog.php';
    foreach (mp_builtin_script_catalog() as $entry) if ($entry['key']===$key) return $entry;
    return null;
}

/** Only these fixed sentences can be appended to a technician's escalation. */
function westy_repair_rollback_reasons(): array
{
    return [
        'deleted_files_not_restorable'=>'Nothing was undone: deleted temporary files cannot be restored.',
        'deleted_print_jobs_not_restorable'=>'Nothing was undone: deleted print jobs cannot be restored.',
        'removed_components_not_restorable'=>'Removed Windows component versions cannot be restored.',
        'helper_restarts_itself'=>'Nothing was undone: the Windows helper starts again by itself.',
        'recycled_items_not_restorable'=>'Nothing was undone: Recycle Bin items that were removed cannot be restored.',
        'rollback_lowers_protection'=>'Nothing was undone: going back to older Defender signatures would lower protection.',
        'restart_not_reversible'=>'Nothing was undone: starting or restarting a service has no undo.',
        'service_not_running_before'=>'Nothing was undone: the service was not running before the fix.',
        'service_running_after'=>'',
        'lineage_changed'=>'Nothing was undone: the saved record of this fix no longer matches.',
        'prestate_not_recorded'=>'Nothing was undone: the state before the fix was not recorded.',
        'undo_not_approved'=>'Nothing was undone: the undo script is not imported and approved.',
        'not_allowed_now'=>'Nothing was undone: Westy is not allowed to act on this computer right now.',
        'not_started_in_time'=>'The undo did not start in time. Check the service by hand.',
        'undo_done'=>'The undo ran and the service reported Running.',
        'undo_failed'=>'The undo ran and did not succeed. Check the service by hand.',
        'undo_expired'=>'The undo was not delivered to the computer. Check the service by hand.',
        'undo_no_result'=>'The undo was handed to the computer and reported no result. Check the service by hand.',
        'startup_unchanged'=>'The service did not qualify for a startup change. Nothing was undone.',
        'startup_restored'=>'The undo ran and restored the service startup setting to Disabled.',
    ];
}

function westy_repair_memory_failure_sentence(array $attempt): string
{
    return westy_repair_helper_failure_sentence('mem', $attempt);
}

/** Only a delivered helper's stored refusal can return its own adaptive case to diagnosis. */
function westy_repair_no_action(PDO $pdo,array $workflow,?array $attempt=null): ?string
{
    if ((int)($workflow['tenant_id']??0)!==tenant_require()) return null;
    $attempt??=westy_repair_current_attempt($pdo,$workflow);
    if (($attempt['state']??null)!=='failed' || ($attempt['prestate_state']??null)!=='captured'
        || ($attempt['rollback_state']??null)!=='none_declared' || ($attempt['rollback_job_id']??null)!==null) return null;
    return westy_repair_helper_refusal_receipt($pdo,$workflow,$attempt,false);
}

/** A terminal outcome may wait only while this delivered refusal can still become a verified no-action finding. */
function westy_repair_no_action_pending(PDO $pdo,array $workflow,array $attempt): bool
{
    return (int)$workflow['tenant_id']===tenant_require() && in_array($attempt['state'],['dispatched','observing'],true)
        && westy_repair_helper_refusal_receipt($pdo,$workflow,$attempt,true)!==null;
}

function westy_repair_helper_refusal_receipt(PDO $pdo,array $workflow,array $attempt,bool $pending): ?string
{
    $phase=$pending
        ? "r.state IN ('dispatched','observing') AND (r.rollback_state IS NULL OR r.rollback_state='none_declared')
            AND (r.prestate_state IS NULL OR r.prestate_state='captured') AND s.status='active' AND w.remote_state='working'"
        : "r.state='failed' AND r.reason='execution_not_successful' AND r.prestate_state='captured' AND r.rollback_state='none_declared'";
    $row=tenant_query($pdo,"SELECT r.prestate_state,r.prestate_json,r.prestate_sha256,j.payload,
            CASE WHEN r.prestate_state IS NULL THEN j.output END AS pending_output,
            a.rule_key,a.metric_key,o.trigger_rule_key,o.trigger_metric_key,o.trigger_instance,ag.id,ag.os_name,ag.agent_version
        FROM westy_repair_attempts r JOIN westy_alert_workflows w ON w.id=r.workflow_id AND w.tenant_id=r.tenant_id
        JOIN westy_diag_sessions s ON s.id=w.session_id AND s.workflow_key=w.id AND s.tenant_id=w.tenant_id AND s.agent_id=w.agent_id
        JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id AND ag.is_archived=0
        JOIN clients c ON c.id=ag.client_id AND c.tenant_id=ag.tenant_id AND c.suite_customer_id=w.customer_id
        JOIN automation_runs ar ON ar.id=r.automation_run_id AND ar.alert_id=w.alert_id AND ar.agent_id=ag.id
        JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ag.id AND LENGTH(COALESCE(a.instance,''))=0
        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id AND o.trigger_rule_key=a.rule_key
            AND o.trigger_metric_key=a.metric_key AND o.trigger_instance=''
        JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ag.id AND j.job_type='powershell'
        JOIN repair_executions ex ON ex.job_id=j.id AND ex.agent_id=ag.id AND ex.tenant_id=r.tenant_id
            AND ex.client_id=c.id AND ex.customer_id=w.customer_id AND ex.session_id=s.id AND ex.subject_id=ar.automation_id
            AND ex.owner_kind='automation' AND ex.refused_at IS NULL AND j.finished_at>=ex.delivered_at
            AND r.script_sha256=ex.script_sha256 AND SHA2(j.payload,256)=r.script_sha256
        WHERE r.tenant_id=? AND w.id=? AND w.session_id=? AND w.agent_id=? AND w.alert_id=? AND r.automation_run_id=?
            AND $phase AND r.verified_at IS NULL AND r.rollback_job_id IS NULL
            AND j.status IN ('done','error') AND j.exit_code=1
            AND ((a.rule_key IN ('cpu','baseline:cpu') AND a.metric_key='cpu')
                OR (a.rule_key IN ('mem','baseline:mem') AND a.metric_key='mem'))",
        [tenant_require(),$workflow['id'],$workflow['session_id'],$workflow['agent_id'],$workflow['alert_id'],$attempt['automation_run_id']])->fetch(PDO::FETCH_ASSOC);
    if (!$row || $row['metric_key'] !== mp_catalog_device_wide_metric($row['rule_key'])
        || $row['rule_key'] !== $row['trigger_rule_key'] || $row['metric_key'] !== $row['trigger_metric_key']
        || $row['trigger_instance'] !== '' || !mp_catalog_device_wide_helper($row['rule_key'],$row['payload'])) return null;
    if ($pending && $row['prestate_state']===null) {
        // Preview the same parser as fact capture. Only persisted, hash-checked facts authorize hand-back.
        $facts=westy_repair_prestate_parse(westy_repair_recipe($row['rule_key']),$row['rule_key'],$row['pending_output']);
        $row['prestate_state']=$facts['state'];
        $row['prestate_json']=$facts['json'];
        $row['prestate_sha256']=$facts['sha256'];
    }
    westy_repair_helper_failure_sentence($row['rule_key'],$row,$reason);
    if (!in_array($reason,['below_threshold','not_main_cause'],true)
        || version_compare((string)$row['agent_version'],'1.26.9','<')) return null;
    if (!function_exists('endpoint_terminal_alert_target')) require_once __DIR__.'/endpoint_terminal_alert.php';
    if (!endpoint_terminal_alert_target($pdo,$row)) return null;
    if (!function_exists('westy_adaptive_history')) require_once __DIR__.'/westy_adaptive.php';
    $session=['tenant_id'=>tenant_require(),'id'=>$workflow['session_id'],'agent_id'=>$workflow['agent_id']];
    return westy_adaptive_eligible($row,westy_adaptive_history($pdo,$session))?$reason:null;
}

function westy_repair_no_action_sentence(string $reason): string
{
    return match ($reason) {
        'below_threshold'=>'The reviewed fix checked the computer and changed nothing: the helper was below its threshold.',
        'not_main_cause'=>'The reviewed fix checked the computer and changed nothing: the helper was not the main cause.',
        default=>throw new InvalidArgumentException('Unknown helper refusal'),
    };
}

/** Only a matching saved action can rule out a Search restart or identify a refusal in the case log. */
function westy_repair_helper_failure_sentence(?string $rule, array $attempt, ?string &$refusalReason=null): string
{
    $refusalReason = null;
    $checkSearch = 'Windows Search may be stopped and must be checked.';
    $json = $attempt['prestate_json'] ?? null;
    $digest = $attempt['prestate_sha256'] ?? null;
    if (!isset(MP_DEVICE_WIDE_HELPERS[$rule]) || ($attempt['prestate_state'] ?? null) !== 'captured'
        || !is_string($json) || !is_string($digest)) return $checkSearch;
    $parsed = westy_repair_prestate_parse(westy_repair_recipe($rule), $rule, 'MP-PRESTATE-V1 '.$json);
    if ($parsed['state'] !== 'captured' || $parsed['json'] !== $json || !hash_equals($parsed['sha256'], $digest)) return $checkSearch;

    $values = $parsed['values'];
    if ($values['action'] === 'none' && $values['reason'] !== 'acted') {
        $refusalReason = $values['reason'];
        return mp_catalog_device_wide_metric($rule) === 'cpu' ? 'No CPU helper was changed.' : 'No memory helper was changed.';
    }
    if ($values['action'] === 'end_process' && $values['reason'] === 'acted'
        && in_array($values['helper'], ['WmiPrvSE','CompatTelRunner'], true)) {
        return westy_repair_rollback_reasons()['helper_restarts_itself'];
    }
    return $checkSearch;
}

/** Only verified facts for the two Automatic-only scripts can add these sentences to an escalation. */
function westy_repair_service_failure_note(string $rule,array $attempt,string $jobStatus,mixed $exitCode): string
{
    $recipe=westy_repair_recipe($rule);
    if (!$recipe || mp_catalog_restart_service_name($recipe['catalog_key'])===null) return '';
    $sentences=[
        'nonautomatic'=>"Nothing was changed: the service is not set to start automatically on this computer. Remove it from this computer's watched services, or set it to Automatic if it should always run.",
        'missing'=>"The fix stopped before it changed anything. If this service is not installed on this computer, remove it from this computer's watched services.",
    ];
    if ($attempt['prestate_state']==='missing' && ($jobStatus==='error' || ($jobStatus==='done' && $exitCode!==null && (int)$exitCode!==0))) {
        return ' '.$sentences['missing'];
    }
    if ($attempt['prestate_state']!=='captured' || !is_string($attempt['prestate_json']??null) || !is_string($attempt['prestate_sha256']??null)) return '';
    $parsed=westy_repair_prestate_parse($recipe,$rule,'MP-PRESTATE-V1 '.$attempt['prestate_json']);
    return $parsed['state']==='captured' && hash_equals($parsed['sha256'],$attempt['prestate_sha256'])
        && $parsed['values']['start_type']!=='Automatic' ? ' '.$sentences['nonautomatic'] : '';
}

/** Only a delivered exit 1 with a matching, previously captured measurement explains these refusals. */
function westy_repair_data_drive_failure_note(string $rule, array $attempt, string $status, mixed $exitCode): string
{
    $recipe = westy_repair_recipe($rule);
    $letter = mp_catalog_data_drive_letter($recipe['catalog_key'] ?? '');
    if ($letter === null || !in_array($status, ['done','error'], true) || (string)$exitCode !== '1'
        || ($attempt['prestate_state'] ?? null) !== 'captured' || !is_string($attempt['prestate_json'] ?? null)
        || !is_string($attempt['prestate_sha256'] ?? null)) return '';
    $parsed = westy_repair_prestate_parse($recipe, $rule, 'MP-PRESTATE-V1 '.$attempt['prestate_json']);
    if ($parsed['state'] !== 'captured' || $parsed['json'] !== $attempt['prestate_json']
        || !hash_equals($parsed['sha256'], $attempt['prestate_sha256'])) return '';
    if (!$parsed['values']['workstation']) return ' This computer is a server. Nothing was changed.';
    return $parsed['values']['candidate_bytes'] < 1073741824
        ? " Recycle Bin items older than 30 days on drive $letter: total less than 1 GB. Nothing was changed." : '';
}

/** Decide only for a terminal fix. An eligible decision selects a catalog key, never command text. */
function westy_repair_rollback_decision(array $recipe,string $rule,array $attempt,bool $verified,bool $lineage,mixed $afterValue): array
{
    if ($verified) return ['state'=>'not_needed','reason'=>'sustained_monitoring'];
    if ($attempt['prestate_state']==='not_run') return ['state'=>'not_needed','reason'=>'fix_not_run'];
    if ($recipe['rollback']===null) return ['state'=>'none_declared','reason'=>$recipe['rollback_reason']];
    if (!$lineage) return ['state'=>'unavailable','reason'=>'lineage_changed'];
    $undo=westy_repair_rollbacks()[$recipe['rollback']]??null;
    $json=$attempt['prestate_json']??null;
    $parsed=is_string($json)?westy_repair_prestate_parse($recipe,$rule,'MP-PRESTATE-V1 '.$json):null;
    if ($attempt['prestate_state']!=='captured' || !$undo || $undo['prestate_probe']!==$recipe['prestate_probe']
        || ($parsed['state']??null)!=='captured' || !hash_equals($parsed['sha256'],hash('sha256',$json))
        || !is_string($attempt['prestate_sha256']??null) || !hash_equals($parsed['sha256'],$attempt['prestate_sha256']))
        return ['state'=>'unavailable','reason'=>'prestate_not_recorded'];
    foreach ($undo['when'] as $field=>$allowed) {
        if (!in_array($parsed['values'][$field]??null,$allowed,true))
            return ['state'=>'not_applicable','reason'=>$recipe['value_kind']==='service_startable'?'startup_unchanged':'service_not_running_before'];
    }
    if ($recipe['value_kind']!=='service_startable' && is_numeric($afterValue) && (float)$afterValue===1.0) return ['state'=>'not_needed','reason'=>'service_running_after'];
    return ['state'=>'pending','reason'=>null];
}

/** On-demand services can stop normally after the first proved recovery. */
function westy_update_service_recovery(array $r,array $e,int $now): array
{
    $out=array_intersect_key($r,array_flip(['state','reason','healthy_since','last_evidence_at','verified_at']));
    if (in_array($r['state'],['verified','failed','undoing','recurrence'],true)) return $out;
    $failed=static fn(string $reason)=>array_replace($out,['state'=>'failed','reason'=>$reason]);
    $rule=$e['rule_key']??'';
    $recipe=westy_repair_recipe($rule);
    if (($recipe['value_kind']??null)!=='service_startable' || ($e['lineage_valid']??false)!==true) return $failed('lineage_changed');
    if (in_array($e['job_status']??'', ['expired','error'],true) || in_array($e['outcome_state']??'',self_healing_v2_failure_states(),true)) return $failed('execution_not_successful');
    if (($e['job_status']??null)!=='done') return $out;
    if ((string)($e['exit_code']??'')!=='0') return $failed('execution_not_successful');
    // The same closed, hash-bound conditions that make an undo eligible prove the fix actually acted.
    if (westy_repair_rollback_decision($recipe,$rule,$r,false,true,null)['state']!=='pending') return $failed('prestate_not_recorded');
    $finish=westy_workflow_utc($e['finished_at']??null);
    $window=(int)($e['verification_timeout_min']??0)*60;
    if ($finish===null || $window<60) return $failed('lineage_changed');
    $deadline=$finish+2*$window+$recipe['max_gap_seconds'];
    $sample=westy_workflow_utc($e['last_eval_at']??null);
    $samples=$e['samples']??[];
    $last=$samples?end($samples):null;
    if (($e['metric_key']??null)==='svc_running' && $sample!==null && $sample<=$deadline && $now-$sample<=$recipe['max_gap_seconds']
        && $last!==null && $last['observed_at']===$e['last_eval_at'] && (string)$last['healthy']==='1'
        && westy_repair_sample_healthy($recipe,(string)($e['breach_level']??''),$e['last_val']??null)
        && westy_workflow_recovery($e,$now)!==null) {
        return array_replace($out,['state'=>'verified','reason'=>'service_startable','healthy_since'=>$e['last_eval_at'],
            'last_evidence_at'=>$e['last_eval_at'],'verified_at'=>gmdate('Y-m-d H:i:s',$now)]);
    }
    return $now>$deadline?$failed('recovery_not_verified'):array_replace($out,['state'=>'observing']);
}

/** The latest sample of this rule must be strictly after the fix and already observed. */
function westy_repair_after_value(array $e,int $now): mixed
{
    $finished=self_healing_v2_utc_parse($e['finished_at']??null);
    $at=self_healing_v2_utc_parse($e['last_eval_at']??null);
    return $finished!==null && $at!==null && $finished<$at && $at<=$now ? ($e['last_val']??null) : null;
}

/**
 * Reads the one pre-state line a recipe script prints before it changes anything.
 *
 * The first non-empty line of the output must be the marker followed by exactly the JSON this
 * server writes for the accepted values: the kind's keys in the kind's order, with no padding,
 * escapes or repeats. A first line without the marker is `missing`; a marked line that differs
 * in any byte is `invalid`. Neither stores a value. Later lines are never searched, and device
 * output is never trimmed or repaired into shape.
 */
function westy_repair_prestate_parse(array $recipe, string $ruleKey, ?string $output): array
{
    $kind = $recipe['prestate_probe'] ?? null;
    $registered = westy_repair_recipe($ruleKey);
    $fields = is_string($kind) && ($registered['prestate_probe'] ?? null) === $kind
        && (!in_array($kind,['data_drive_recycle','update_service_repair'],true) || ($recipe['catalog_key'] ?? null) === $registered['catalog_key'])
        ? (westy_repair_prestate_kinds()[$kind] ?? null) : null;
    return westy_case_parse_line('MP-PRESTATE-V1 ', $kind, $fields, $ruleKey, $output);
}

/** Keep the typed first stdout line and complete, literal output statements from the matching reviewed body. */
function westy_update_service_output(string $digest,string $stdout,string $stderr=''): ?string
{
    require_once __DIR__.'/script_catalog_pins.php';
    static $scripts=null,$sentences=[];
    if ($scripts===null) {
        $scripts=[];
        require_once __DIR__.'/westy_case_verdict.php';
        foreach (westy_case_verdict_checks() as $rule=>$entry)
            $scripts[MP_SCRIPT_CATALOG_PINS[$entry['check']]]=[$rule,'check',$entry['check'],$entry['kind']];
        foreach (MP_UPDATE_SERVICES as $name=>$entry) foreach (['fix','undo'] as $op)
            $scripts[MP_SCRIPT_CATALOG_PINS[$entry[$op]]]=['svc_running:'.$name,$op,$name,null];
    }
    if (!isset($scripts[$digest])) return null;
    [$rule,$op,$key,$kind]=$scripts[$digest];
    $lines=[];
    if ($op!=='undo') {
        $parsed=$op==='check'?westy_case_check_parse($kind,$rule,$stdout):westy_repair_prestate_parse(westy_repair_recipe($rule),$rule,$stdout);
        if ($parsed['state']!=='missing') $lines[]=($op==='check'?'MP-CHECK-V1 ':'MP-PRESTATE-V1 ').($parsed['json']??'{}');
    }
    if (!isset($sentences[$digest])) {
        $body=$op==='check'?mp_catalog_case_check_bodies()[$key]:mp_catalog_update_service_body($key,$op);
        // Only complete, bare literal sentences are output statements in the pinned bodies.
        preg_match_all("/(?:^|[;{])\\h*'([^'\\r\\n]+\\.)'\\h*(?=;|}|$)/m",$body,$matches);
        $sentences[$digest]=array_fill_keys($matches[1],true);
    }
    foreach ([$stdout,$stderr] as $stream) foreach (preg_split('/\r\n|\n|\r/',$stream) as $line)
        if (isset($sentences[$digest][$line]) && !in_array($line,$lines,true)) $lines[]=$line;
    return implode("\n",$lines);
}

function westy_update_service_job_output(PDO $pdo,int $agent,int $job,string $stdout): string
{
    $q=$pdo->prepare('SELECT SHA2(j.payload,256) FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type=?');
    $q->execute([tenant_require(),$agent,$job,'powershell']);
    $digest=$q->fetchColumn();
    return is_string($digest)?(westy_update_service_output($digest,$stdout)??$stdout):$stdout;
}

function westy_case_check_parse(string $kind, string $ruleKey, ?string $output): array
{
    require_once __DIR__.'/westy_case_verdict.php';
    $fields = isset(westy_case_verdict_checks($kind)[$ruleKey]) ? westy_case_check_kinds()[$kind] : null;
    return westy_case_parse_line('MP-CHECK-V1 ', $kind, $fields, $ruleKey, $output);
}

/** Installed defaults enable supported recipes while preserving explicit restrictions. */
function westy_repair_recipe_enabled(array $recipe,?PDO $pdo=null,bool $strict=false): bool
{
    if ($strict) {
        $config = cfg('westy_repairs', []);
        $overrides = $config['recipes'] ?? [];
        if (!is_array($config) || (array_key_exists('recipes', $config) && !is_array($config['recipes']))
            || (array_key_exists($recipe['catalog_key'], $overrides) && !is_bool($overrides[$recipe['catalog_key']]))) {
            throw new UnexpectedValueException('The recipe settings could not be checked.');
        }
    }
    if (!westy_repair_recipe_config_allows($recipe, $pdo)) return false;
    if ($pdo === null) return true;
    try { return !westy_recipe_override_disabled($pdo, $recipe['catalog_key']); }
    catch (Throwable $e) {
        if ($strict || (function_exists('westy_stop_retryable_database_error') && westy_stop_retryable_database_error($e))) throw $e;
        return false;
    }
}

/** The existing config and capability ceiling, before the optional per-key restriction. */
function westy_repair_recipe_config_allows(array $recipe, ?PDO $pdo): bool
{
    $deviceWide = in_array($recipe['catalog_key'], MP_DEVICE_WIDE_HELPERS, true);
    if ($deviceWide) {
        if (!$pdo) return false;
        require_once __DIR__.'/self_healing.php';
        $rule = array_search($recipe['catalog_key'], MP_DEVICE_WIDE_HELPERS, true);
        $schema = self_healing_v2_empty_instance_form($rule, mp_catalog_device_wide_metric($rule));
        if ($schema === null || !self_healing_v2_device_wide_ready($pdo, $schema)) return false;
        require_once __DIR__.'/automation_standing.php';
        if (automation_standing_ceiling(automation_standing_read($pdo)) !== 'medium') return false;
    }
    if($pdo!==null&&westy_policy_read($pdo)!==null){
        $configured=cfg('westy_repairs',[])['recipes']??[];
        if(!is_array($configured))return false;
        if(array_key_exists($recipe['catalog_key'],$configured)&&$configured[$recipe['catalog_key']]!==true)return false;
        if(mp_catalog_restart_service_name($recipe['catalog_key'])!==null)return westy_policy_allows($pdo,'low_risk_actions');
        if(mp_catalog_data_drive_letter($recipe['catalog_key'])!==null)return westy_policy_allows($pdo,'temporary_cleanup');
        if ($recipe['value_kind']==='service_startable') return westy_policy_allows($pdo,'low_risk_actions');
        if ($deviceWide) return westy_policy_allows($pdo,'low_risk_actions');
        return match($recipe['catalog_key']){
            'fix_restart_spooler','maint_clear_print_queue'=>westy_policy_allows($pdo,'print_repair'),
            'fix_restart_overdue'=>westy_policy_allows($pdo,'computer_restart'),
            'fix_component_cleanup_low_disk'=>westy_policy_allows($pdo,'component_cleanup'),
            'maint_clear_temp'=>westy_policy_allows($pdo,'temporary_cleanup'),
            'sec_defender_update_sigs'=>westy_policy_allows($pdo,'low_risk_actions'),
            default=>false,
        };
    }
    if ($recipe['value_kind']==='service_startable') return false;
    if ($deviceWide || in_array($recipe['catalog_key'], ['fix_restart_overdue','fix_component_cleanup_low_disk'], true)) return false;
    return $recipe['catalog_key'] === 'fix_restart_spooler'
        || (cfg('westy_repairs', [])['recipes'][$recipe['catalog_key']] ?? false) === true;
}

/** A missing table is a supported rolling-upgrade state. Other read errors must reach the caller. */
function westy_recipe_override_disabled(PDO $pdo, string $key): bool
{
    $sqlite = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
    if ($sqlite && !$pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='westy_recipe_overrides'")->fetchColumn()) return false;
    try {
        $lock = !$sqlite && $pdo->inTransaction() ? ' FOR SHARE' : '';
        $value = tenant_query($pdo, 'SELECT disabled FROM westy_recipe_overrides WHERE tenant_id=? AND catalog_key=?' . $lock,
            [tenant_require(), $key])->fetchColumn();
        return $value !== false && (string)$value !== '0';
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? null) === 1146) return false;
        throw $e;
    }
}

/** One tenant/key override, attributed to exactly one writer. Caller holds the active tenant lock. */
function westy_recipe_override_write(PDO $pdo, string $key, bool $disabled, ?int $userId, ?int $staffId): void
{
    if (!$pdo->inTransaction() || ($userId === null) === ($staffId === null)
        || !in_array($key, array_column(westy_repair_recipes(), 'catalog_key'), true)) {
        throw new InvalidArgumentException('Choose a built-in fix.');
    }
    $params = [tenant_require(), $key, (int)$disabled, $userId, $staffId, gmdate('Y-m-d H:i:s')];
    $upsert = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
        ? ' ON CONFLICT(tenant_id,catalog_key) DO UPDATE SET disabled=excluded.disabled,changed_by_user_id=excluded.changed_by_user_id,changed_by_ai_staff_id=excluded.changed_by_ai_staff_id,changed_at=excluded.changed_at'
        : ' ON DUPLICATE KEY UPDATE disabled=VALUES(disabled),changed_by_user_id=VALUES(changed_by_user_id),changed_by_ai_staff_id=VALUES(changed_by_ai_staff_id),changed_at=VALUES(changed_at)';
    tenant_query($pdo, 'INSERT INTO westy_recipe_overrides (tenant_id,catalog_key,disabled,changed_by_user_id,changed_by_ai_staff_id,changed_at) VALUES(?,?,?,?,?,?)' . $upsert, $params);
}

/** The signed-in Fix library form writes its own audit in the override transaction. */
function westy_recipe_override_by_admin(PDO $pdo, int $uid, string $key, bool $disabled): void
{
    $tid = tenant_require();
    mp_active_tenant_write($pdo, $tid, static function () use ($pdo,$tid,$uid,$key,$disabled): void {
        $lock = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
        $admin = tenant_query($pdo, "SELECT id FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role='admin'" . $lock, [$tid,$uid]);
        if (!$admin->fetchColumn()) throw new DomainException('An active administrator is required.');
        westy_recipe_override_write($pdo, $key, $disabled, $uid, null);
        mp_audit_write($pdo, $tid, $uid, null, 'westy_recipe_override', ($disabled ? 'off ' : 'on ') . $key, null, true);
    });
}

/** Cleanup admission names the current catalog material and its exact bounded v2 profile. */
function westy_repair_cleanup_material(array $automation,array $script): bool
{
    if (($script['catalog_key']??null)!=='maint_clear_temp') return false;
    $profile=mp_catalog_self_heal_profile_for_script($script);
    $contract=mp_catalog_self_heal_contract($automation,$script);
    return $profile!==null && ($profile['catalog_key']??null)==='maint_clear_temp'
        && ($contract['ok']??false)===true && ($contract['mode']??null)==='v2';
}

/** A clear alert alone is insufficient when a value is missing or physically invalid. */
function westy_repair_sample_healthy(array $recipe, string $level, mixed $value): bool
{
    if ($level !== 'none' || !is_numeric($value) || !is_finite((float)$value)) return false;
    $v = (float)$value;
    return match ($recipe['value_kind']) {
        'service','service_startable' => $v === 1.0,
        'stuck_jobs' => $v === 0.0,
        'restart_overdue_days', 'component_cleanup_due' => $v === 0.0 && (!is_string($value) || preg_match('/\A0(?:\.0+)?\z/D', $value) === 1),
        'disk_pct', 'mem_pct', 'cpu_pct', 'baseline_band' => $v >= 0 && $v <= 100,
        'disk_free_gb' => $v >= 0,
        // This ceiling remains even if someone relaxes the alert threshold during observation.
        'signature_age' => $v >= 0 && $v <= 7,
        default => false,
    };
}

/** Relaxing a policy during recovery cannot erase the original incident's numeric boundary. */
function westy_repair_original_threshold_clear(array $recipe, mixed $value, mixed $op, mixed $threshold): bool
{
    if (in_array($recipe['value_kind'],['service','service_startable','baseline_band'],true)) return true;
    if (!is_numeric($value) || !is_numeric($threshold) || !is_finite((float)$threshold)) return false;
    return match ($op) {
        'gt' => (float)$value <= (float)$threshold,
        'gte' => (float)$value < (float)$threshold,
        'lt' => (float)$value >= (float)$threshold,
        'lte' => (float)$value > (float)$threshold,
        default => false,
    };
}

const WESTY_TEMP_CLEANUP_FLOOR_BYTES = 104857600;

/** Use only the canonical four-field measurement saved on this attempt. */
function westy_repair_temp_values(string $rule, array $attempt): ?array
{
    $json = $attempt['prestate_json'] ?? null;
    $digest = $attempt['prestate_sha256'] ?? null;
    if (!in_array($rule, ['disk_pct:C:', 'disk_free_gb:C:'], true) || ($attempt['prestate_state'] ?? null) !== 'captured'
        || !is_string($json) || !is_string($digest)) return null;
    $parsed = westy_repair_prestate_parse(westy_repair_recipe($rule), $rule, 'MP-PRESTATE-V1 '.$json);
    return $parsed['state'] === 'captured' && $parsed['json'] === $json && hash_equals($parsed['sha256'], $digest)
        ? $parsed['values'] : null;
}

// Only a run from this Westy workflow session counts here. Revisit manual and scheduled runs for recipe 2.
function westy_temp_cleanup_tried(PDO $pdo, int $agentId, int $sinceTs): bool
{
    require_once __DIR__.'/automation_approval.php';
    require_once __DIR__.'/script_catalog_pins.php';
    $rows = tenant_query($pdo, "SELECT r.prestate_state,r.prestate_json,r.prestate_sha256,r.script_sha256,j.payload,a.rule_key
        FROM westy_repair_attempts r JOIN westy_alert_workflows w ON w.id=r.workflow_id AND w.tenant_id=r.tenant_id
        JOIN agents ag ON ag.id=w.agent_id AND ag.tenant_id=w.tenant_id AND ag.is_archived=0
        JOIN clients c ON c.id=ag.client_id AND c.tenant_id=ag.tenant_id
        JOIN automation_runs ar ON ar.id=r.automation_run_id AND ar.agent_id=ag.id AND ar.alert_id=w.alert_id
        JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ag.id
        JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ag.id
        JOIN repair_executions ex ON ex.job_id=j.id AND ex.agent_id=ag.id AND ex.tenant_id=r.tenant_id
            AND ex.client_id=c.id AND ex.session_id=w.session_id AND ex.owner_kind='automation'
            AND ex.script_sha256=r.script_sha256 AND ex.refused_at IS NULL
        WHERE r.tenant_id=? AND ag.id=? AND a.rule_key IN ('disk_pct:C:','disk_free_gb:C:') AND r.prestate_state='captured'
            AND j.job_type='powershell' AND j.status='done' AND j.exit_code IN (0,1)
            AND ex.delivered_at>=? AND j.finished_at>=ex.delivered_at AND j.finished_at<=?",
        [tenant_require(), $agentId, gmdate('Y-m-d H:i:s',$sinceTs), gmdate('Y-m-d H:i:s')]);
    while ($row = $rows->fetch(PDO::FETCH_ASSOC)) {
        if (is_string($row['payload']) && hash_equals(hash('sha256',$row['payload']), (string)$row['script_sha256'])
            && hash_equals(MP_SCRIPT_CATALOG_PINS['maint_clear_temp'], mp_approval_body_hash($row['payload']))
            && westy_repair_temp_values($row['rule_key'],$row) !== null) return true;
    }
    return false;
}

function westy_repair_temp_failure_note(string $rule, array $attempt, string $status, mixed $exitCode): string
{
    if (!in_array($status, ['done','error'], true) || !in_array($exitCode, [1,'1'], true)) return '';
    $values = westy_repair_temp_values($rule, $attempt);
    return $values !== null && $values['candidate_bytes'] >= WESTY_TEMP_CLEANUP_FLOOR_BYTES
        ? ' No temporary file could be removed.' : '';
}

function westy_repair_reclaimed_bytes(array $prestateValues, string $valueKind, mixed $afterValue): ?int
{
    $free = $prestateValues['free_bytes'] ?? null;
    $size = $prestateValues['size_bytes'] ?? null;
    if (!is_int($free) || !is_int($size) || $size <= 0 || $free < 0 || $free > $size
        || !is_numeric($afterValue) || !is_finite((float)$afterValue) || $afterValue < 0) return null;
    $gib = 1073741824;
    if ($valueKind === 'disk_pct' && $afterValue <= 100) {
        $after = $size * (100 - (float)$afterValue) / 100;
        $resolution = $size / 100;
    } elseif ($valueKind === 'disk_free_gb') {
        $after = (float)$afterValue * $gib;
        $resolution = $gib / 10;
    } else return null;
    if ($after > $size) return null;
    $gain = $after - $free;
    if ($gain <= 0) return 0;
    return $gain < $resolution ? null : (int)round($gain);
}
