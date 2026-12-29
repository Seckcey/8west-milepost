<?php
/** Standalone public vocabulary for the scrubbed evaluation corpus. */
declare(strict_types=1);

function westy_eval_schema(): array
{
    $count = ['int',0,4294967295];
    return [
        'v'=>['int',1,1], 'tenant'=>['int',1,4294967295], 'case'=>'hex16', 'device'=>'hex16',
        'family'=>['cpu','mem','baseline:cpu','baseline:mem','disk_pct','disk_free_gb','svc_running','proc_running',
            'av_signature_age_days','custom_restart_overdue_days','custom_component_cleanup_due','custom_print_jobs_stuck',
            'agent_update_stalled','win_patch_install_failed','eventlog_error_count','script_signal','native_failed_services','offline','other'],
        'instance_class'=>['drive_a','drive_b','drive_c','drive_d','drive_e','drive_f','drive_g','drive_h','drive_i','drive_j',
            'drive_k','drive_l','drive_m','drive_n','drive_o','drive_p','drive_q','drive_r','drive_s','drive_t','drive_u','drive_v',
            'drive_w','drive_x','drive_y','drive_z','svc_audiosrv','svc_wsearch','svc_spooler','svc_other','log_system','log_application',
            'log_other','windows','none','other'],
        'signal_class'=>['none','reboot_pending','eventlog','disk','other'], 'severity'=>['info','warning','critical','other'],
        'compare_op'=>['gt','lt','gte','lte','eq','other',null], 'threshold'=>'?num', 'trigger_value'=>'?num',
        'alert_end'=>['open','acked','resolved','other'], 'open_minutes'=>$count, 'opened_day'=>['int',0,365],
        'platform'=>['windows','macos','linux','android','unknown'], 'device_class'=>['workstation','server','unknown'],
        'win_major'=>['7','8','8.1','10','11','2008','2012','2016','2019','2022','2025','other',null],
        'route'=>['standard','diagnose_only','none'],
        'item_status'=>['pending','active','draining','deferred','needs_human','skipped','seen','verified','other',null],
        'item_reason'=>['none','policy_restricted','queue_disabled','storage_unavailable','workflow_disabled','managed_access_unavailable',
            'tenant_not_enabled','identity_missing','client_not_enabled','client_stopped','device_not_enabled','device_unavailable',
            'device_offline','terminal_offline','unsupported_device','alert_changed','alert_resolved','existing_session','device_busy','schedule_wait',
            'queue_reserved','permission_changed','approved','working','awaiting_approval','approval_expired','memory_test_open','approval_denied','paused',
            'observing_baseline','skipping_baseline','stopping','skipping','stopped','skipped','seen','self_recovered','self_recovered_handoff','verified','needs_human','mac_services','mac_no_answer','mac_services_error','execution_unknown','time_limit','handoff_pending','complete','other',null],
        'queue_origin'=>['automatic','staff',null], 'item_minutes'=>['int',0,4294967295,null],
        'remote_state'=>['unclaimed','working','needs_human','human_owned','resolved','closed_no_action','closed_self_recovered','other',null],
        'qa_state'=>['pending','passed','fault_zero','void','other',null], 'sessions'=>$count, 'retries_system'=>['int',0,2],
        'cause_code'=>['service_stopped','system_drive_low_space','av_signatures_stale','print_jobs_stuck','restart_overdue',
            'system_drive_low','memory_helper_runaway','cpu_helper_runaway','data_drive_low_space','update_service_disabled','escalation:mac_services','escalation:mac_no_answer','escalation:mac_services_error','other',null],
        'recipe_key'=>['fix_restart_spooler','maint_clear_temp','sec_defender_update_sigs','maint_clear_print_queue','fix_restart_overdue',
            'fix_component_cleanup_low_disk','maint_memory_helper_restart','maint_cpu_helper_restart','maint_memory_helper_baseline','maint_cpu_helper_baseline','fix_restart_audiosrv','fix_restart_wsearch',
            'maint_recycle_cleanup_d','maint_recycle_cleanup_e','maint_recycle_cleanup_f','maint_recycle_cleanup_g','maint_recycle_cleanup_h',
            'fix_update_service_wuauserv','fix_update_service_bits','other',null],
        'repair_state'=>['dispatched','observing','verified','failed','recurrence','undoing','other',null],
        'repair_reason'=>['none','lineage_changed','symptom_returned','execution_not_successful','sustained_monitoring',
            'recovery_window_incomplete','recovery_not_verified','authority_or_ownership_changed','other',null],
        'rollback_state'=>['pending','dispatched','done','failed','expired','unavailable','not_needed','not_available','other',null],
        'prestate'=>'prestate', 'prestate_dropped'=>$count,
        'verify_outcome'=>['dispatched','job_done','verification_pending','healed','not_healed','no_fresh_evidence','failed','other',null],
        'probes'=>$count, 'probes_unknown'=>$count,
        'unknown_stage'=>['assess','install_updates','recheck_updates','diagnose','repair','verify','unstaged','other',null],
        'settled'=>$count, 'tick_errors'=>$count,
    ];
}

function westy_eval_value_valid(mixed $value, string|array $spec): bool
{
    if ($spec === '?num') return $value === null || is_int($value) || (is_float($value) && is_finite($value));
    if ($spec === 'bool') return is_bool($value);
    if ($spec === 'hex16') return is_string($value) && preg_match('/\A[a-f0-9]{16}\z/', $value) === 1;
    if (!is_array($spec)) return false;
    if ($value === null || $spec[0] !== 'int') return in_array($value,$spec,true);
    return is_int($value) && $value >= $spec[1] && $value <= $spec[2];
}

function westy_eval_validate(array $record): ?string
{
    $schema = westy_eval_schema();
    if (array_diff_key($record,$schema)) return 'unknown_field';
    foreach ($schema as $field=>$spec) {
        if (!array_key_exists($field,$record)) return $field;
        if ($field === 'prestate') {
            $prestate=$record[$field];
            if ($prestate instanceof stdClass) $prestate=get_object_vars($prestate);
            if (!is_array($prestate) || westy_eval_prestate($record['recipe_key'] ?? '', $prestate)['prestate_dropped'] !== 0) return $field;
        } elseif (!westy_eval_value_valid($record[$field],$spec)) return $field;
    }
    return null;
}

function westy_eval_validate_line(string $line): ?string
{
    if (strlen($line)>8192) return 'length';
    try { $r=json_decode($line,false,16,JSON_THROW_ON_ERROR); } catch (JsonException) { return 'json'; }
    if (!$r instanceof stdClass || json_encode($r) !== $line) return 'json';
    if (!(($r->prestate ?? null) instanceof stdClass)) return 'prestate';
    return westy_eval_validate(get_object_vars($r));
}

function westy_eval_id(string $key, int $tenantId, string $kind, int|string $id): string
{
    return substr(hash_hmac('sha256',json_encode([$tenantId,$kind,(string)$id],JSON_THROW_ON_ERROR),$key),0,16);
}

function westy_eval_ordinals(array $tenantIds, string $key): array
{
    $order=[];
    foreach ($tenantIds as $id) $order[$id]=hash_hmac('sha256','tenant:'.(int)$id,$key);
    asort($order,SORT_STRING);
    $ordinal=0;
    foreach ($order as $id=>$_) $order[$id]=++$ordinal;
    return $order;
}

function westy_eval_family(string $rule): string
{
    $family=in_array($rule,['baseline:cpu','baseline:mem'],true) ? $rule : explode(':',$rule,2)[0];
    return in_array($family,westy_eval_schema()['family'],true) ? $family : 'other';
}

function westy_eval_instance_class(string $rule): string
{
    [$family,$instance]=array_pad(explode(':',$rule,2),2,'');
    if ($instance==='') return 'none';
    if (in_array($family,['disk_pct','disk_free_gb','custom_component_cleanup_due'],true) && preg_match('/^([A-Z]):$/iD',$instance,$m))
        return 'drive_'.strtolower($m[1]);
    if (in_array($family,['svc_running','custom_print_jobs_stuck'],true)) return match(strtolower($instance)) {
        'audiosrv'=>'svc_audiosrv','wsearch'=>'svc_wsearch','spooler'=>'svc_spooler',default=>'svc_other',
    };
    if ($family==='eventlog_error_count') return match(strtolower($instance)) {
        'system'=>'log_system','application'=>'log_application',default=>'log_other',
    };
    if ($rule==='custom_restart_overdue_days:Windows') return 'windows';
    return in_array($rule,['baseline:cpu','baseline:mem'],true) ? 'none' : 'other';
}

function westy_eval_signal_class(string $rule, string $message): string
{
    if ($rule!=='script_signal') return 'none';
    if (preg_match('/\b(?:(?:reboot|restart)[ _-]+pending|pending[ _-]+(?:reboot|restart))\b/i',$message)) return 'reboot_pending';
    if (preg_match('/\bevent[ _-]?logs?\b/i',$message)) return 'eventlog';
    if (preg_match('/\b(?:disk|drive|storage)\b/i',$message)) return 'disk';
    return 'other';
}

function westy_eval_win_major(string $os): ?string
{
    if (stripos($os,'windows')===false) return null;
    return preg_match('/\bWindows\s+(?:Server\s+)?(2025|2022|2019|2016|2012|2008|11|10|8\.1|8|7)\b/i',$os,$m) ? $m[1] : 'other';
}

function westy_eval_device_class(string $os): string
{
    if (preg_match('/\bserver\b/i',$os)) return 'server';
    return in_array(westy_eval_win_major($os),['7','8','8.1','10','11'],true) ? 'workstation' : 'unknown';
}

/** Each recipe admits only its own typed measurements. Version strings and arbitrary names are discarded. */
function westy_eval_prestate(string $catalogKey, array $parsed): array
{
    $size=['int',0,9007199254740992];
    $services=['fix_restart_spooler'=>'Spooler','fix_restart_audiosrv'=>'Audiosrv','fix_restart_wsearch'=>'WSearch',
        'maint_clear_print_queue'=>'Spooler','fix_update_service_wuauserv'=>'wuauserv','fix_update_service_bits'=>'BITS'];
    $service=['name'=>[$services[$catalogKey]??''],'status'=>['Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused']];
    $start=['start_type'=>['Automatic','Manual','Disabled','Boot','System']];
    $helper=['top_category'=>['listed_helper','windows_component','ordinary_program','none'],
        'helper'=>['WmiPrvSE','SearchIndexer','CompatTelRunner','none'],'action'=>['end_process','restart_service','none']];
    $reasons=['acted','below_threshold','not_workstation','service_unavailable'];
    $fields=match ($catalogKey) {
        'fix_restart_spooler','fix_restart_audiosrv','fix_restart_wsearch'=>$service+$start,
        'fix_update_service_wuauserv','fix_update_service_bits'=>$service+$start+['workstation'=>'bool','policy_managed'=>'bool',
            'action'=>['restore_start_type','none'],'reason'=>['disabled','healthy','policy_managed','not_workstation','unsupported_state']],
        'maint_clear_print_queue'=>$service+['job_files'=>['int',0,1000000]],
        'maint_clear_temp'=>['free_bytes'=>$size,'size_bytes'=>$size,'candidate_files'=>$size,'candidate_bytes'=>$size],
        'sec_defender_update_sigs'=>['signature_age_days'=>['int',0,4294967295]],
        'fix_restart_overdue'=>['kind'=>['restart_pending'],'cbs_pending'=>'bool','wu_pending'=>'bool','uptime_days'=>['int',0,9999],
            'active_sessions'=>['int',-1,65535],'installer_busy'=>'bool'],
        'fix_component_cleanup_low_disk'=>['kind'=>['component_cleanup'],'free_bytes'=>$size,'size_bytes'=>$size,'candidate_bytes'=>$size,
            'restart_pending'=>'bool','servicing_busy'=>'bool'],
        'maint_memory_helper_restart','maint_memory_helper_baseline'=>$helper+['total_bytes'=>$size,'helper_bytes'=>$size,'reason'=>$reasons],
        'maint_cpu_helper_restart','maint_cpu_helper_baseline'=>$helper+['logical_processors'=>['int',1,65536],'total_cpu_pct'=>['int',0,100],
            'helper_cpu_pct'=>['int',0,100],'reason'=>[...$reasons,'not_main_cause']],
        'maint_recycle_cleanup_d','maint_recycle_cleanup_e','maint_recycle_cleanup_f','maint_recycle_cleanup_g','maint_recycle_cleanup_h'=>
            ['drive'=>[strtoupper(substr($catalogKey,-1)).':'],'free_bytes'=>$size,'size_bytes'=>$size,'candidate_items'=>$size,
            'candidate_bytes'=>$size,'workstation'=>'bool'],
        default=>[],
    };
    $kept=[];
    foreach ($parsed as $name=>$value) {
        if (isset($fields[$name]) && westy_eval_value_valid($value,$fields[$name])) $kept[$name]=$value;
    }
    return ['prestate'=>(object)$kept,'prestate_dropped'=>count($parsed)-count($kept)];
}
