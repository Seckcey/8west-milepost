<?php
declare(strict_types=1);
require_once __DIR__.'/automation.php';
require_once __DIR__.'/automation_approval.php';
require_once __DIR__.'/tenancy.php';
require_once __DIR__.'/capabilities.php';
require_once __DIR__.'/alerts.php';
require_once __DIR__.'/repair_execution.php';
require_once __DIR__.'/westy_recipe_allow.php';
require_once __DIR__.'/westy_repair_continuation.php';

function automation_westy_case_catalog(string $key):bool
{
    return mp_catalog_restart_service_name($key)!==null || mp_catalog_data_drive_letter($key)!==null
        || in_array($key,MP_DEVICE_WIDE_HELPERS,true)
        || in_array($key,['fix_restart_overdue','maint_clear_print_queue','fix_component_cleanup_low_disk'],true);
}

/** Exact rule, approved recipe bytes and v2 profile are required even with a case. */
function automation_westy_session_only(array $script,array $alert,bool $isV2=true):bool
{
    $key=$script['catalog_key']??'';
    if (!$isV2 || !automation_westy_case_catalog($key)) return false;
    require_once __DIR__.'/repair_recipes.php';
    $recipe=westy_repair_recipe((string)($alert['rule_key']??''));
    if (($recipe['catalog_key']??null)!==$key) return false;
    static $bodies;
    $bodies??=array_column(mp_builtin_script_catalog(),'body','key');
    return isset($bodies[$key],$script['body']) && hash_equals($bodies[$key],$script['body']);
}

/** Shared exact-approved reservation; preview uses identical guards but mints nothing. */
function automation_dispatch_candidate(int $aid, array $al, ?int $sessionId = null, bool $preview = false): array
{
    require_once __DIR__.'/ai_staff.php';
    $pdo=db();
    $reserve=static fn()=>ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_job_scope($pdo,$sessionId,
        static fn()=>automation_dispatch_candidate_scoped($aid,$al,$sessionId,$preview)));
    return $sessionId!==null&&ai_tenant_context_memo_scope()===null?ai_tenant_context_memo_scope($reserve):$reserve();
}

function automation_dispatch_candidate_scoped(int $aid, array $al, ?int $sessionId = null, bool $preview = false): array
{
    return automation_approval_guarded('automation', $aid, static function (array $ctx) use ($al, $sessionId, $preview): array {
                $pdo = $ctx['pdo'];
                $a   = $ctx['subject'];                                       // locked current automation row
                $id  = (int)$a['id'];
                $contract = automation_v2_contract($a, $ctx['script']);
                if (empty($contract['ok'])) return ['ok'=>false,'reason'=>'malformed'];
                if (!mp_catalog_update_service_owner_allowed(hash('sha256',$ctx['script']['body']),'automation',$sessionId))
                    return ['ok'=>false,'reason'=>'safety_blocked'];
                if (empty($a['is_enabled']))       return ['ok' => false, 'reason' => 'skipped'];             // no longer enabled
                if (!automation_enabled())         return ['ok' => false, 'reason' => 'safety_blocked'];      // master gate flipped off
                $isV2 = ($contract['mode'] ?? '') === 'v2';
                // Phase 4A.4 candidate hardening — re-read the candidate alert from CURRENT state before any
                // reservation or job, so a stale list entry cannot fire: require it to still exist, still be
                // open, and its agent still non-archived, then target the CURRENT row. The final v2 outcome
                // reservation performs the authoritative locking/open-lineage check immediately before commit.
                // Slice B: the re-read also re-asserts the device owner, so a device reassigned to another
                // tenant between list and fire can no longer be targeted.
                $alSt = $pdo->prepare("SELECT a.id, a.agent_id, a.rule_key, a.metric_key, a.instance, a.severity FROM alerts a JOIN agents ag ON ag.id = a.agent_id WHERE a.id=? AND a.status='open' AND ag.is_archived=0 AND ag.tenant_id=?");
                $alSt->execute([(int)$al['id'], tenant_require()]);
                $al = $alSt->fetch();
                if (!$al)                          return ['ok' => false, 'reason' => 'skipped'];             // closed/gone alert or archived agent
                if ((!$preview || $sessionId === null) && westy_recipe_allow_skip($pdo, (int)$al['agent_id'], $ctx['script']['body'])
                    && ($sessionId === null || !repair_execution_recipe_card($pdo, (int)$al['agent_id'], $ctx['script']['body'],
                        ['kind'=>'automation', 'session_id'=>$sessionId, 'subject_id'=>$id]))) {
                    return ['ok'=>false, 'reason'=>'recipe_not_allowed'];
                }
                if ($sessionId !== null && !westy_repair_authority($pdo,$sessionId,$a,$ctx['script'],$preview,null)) return ['ok'=>false,'reason'=>'safety_blocked'];
                // A standalone cron tick has no client's C2 decision or per-action card. An old
                // substring automation must not pick up this newly built-in alert either.
                $restart = mp_catalog_window_restart((string)$al['rule_key'], (string)$ctx['script']['body']);
                $caseRequired=automation_westy_case_catalog($ctx['script']['catalog_key']??'')
                    || in_array($al['rule_key'],['custom_restart_overdue_days:Windows','custom_print_jobs_stuck:Spooler','custom_component_cleanup_due:C:'],true);
                if ($sessionId===null && $caseRequired && !automation_westy_session_only($ctx['script'],$al,$isV2)) return ['ok'=>false,'reason'=>'safety_blocked'];
                if ($sessionId===null && $caseRequired) {
                    require_once __DIR__.'/westy_repair.php';
                    if (!westy_repair_enabled() || westy_stop_config()) return ['ok'=>false,'reason'=>'safety_blocked'];
                }
                if (($al['rule_key'] === 'custom_restart_overdue_days:Windows' || ($ctx['script']['catalog_key'] ?? '') === 'fix_restart_overdue')
                    && (!$restart || !$isV2 || ($ctx['script']['catalog_key'] ?? '') !== 'fix_restart_overdue')) {
                    return ['ok'=>false, 'reason'=>'safety_blocked'];
                }
                if ($al['rule_key'] === 'custom_print_jobs_stuck:Spooler'
                    && (!$isV2 || ($ctx['script']['catalog_key'] ?? '') !== 'maint_clear_print_queue')) {
                    return ['ok' => false, 'reason' => 'safety_blocked'];
                }
                $componentCleanup = mp_catalog_component_cleanup((string)$al['rule_key'], (string)$ctx['script']['body']);
                if (($al['rule_key'] === 'custom_component_cleanup_due:C:' || ($ctx['script']['catalog_key'] ?? '') === 'fix_component_cleanup_low_disk')
                    && (!$componentCleanup || !$isV2 || ($ctx['script']['catalog_key'] ?? '') !== 'fix_component_cleanup_low_disk')) {
                    return ['ok'=>false, 'reason'=>'safety_blocked'];
                }
                if(is_file(__DIR__.'/westy_cleanup_stop.php')){
                    require_once __DIR__.'/westy_cleanup_stop.php';
                    if(mp_cleanup_catalog_stopped($pdo,(int)$al['agent_id'],$ctx['script']))return ['ok'=>false,'reason'=>'safety_blocked'];
                }

                $agent = null;
                if ($isV2) {
                    // The approval guard already holds the active tenant row. Lock the current device next.
                    $agentSt = tenant_prepare($pdo,
                        'SELECT ag.id, ag.client_id, ag.site_id, ag.group_id, ag.os_name,
                                ag.capabilities_json, ag.last_seen_at, ag.presence, ag.is_archived, ag.isolated
                           FROM automations a
                           JOIN agents ag ON ag.tenant_id = a.tenant_id
                          WHERE a.id=? AND a.tenant_id=? AND ag.id=? FOR UPDATE'
                    );
                    $agentSt->execute([$id, tenant_require(), (int)$al['agent_id']]);
                    $agent = $agentSt->fetch();
                    if (!is_array($agent)) return ['ok' => false, 'reason' => 'safety_blocked'];
                }

                if($sessionId!==null){
                    // Legacy recipes need the same device lock too. Recheck after it, before mint.
                    $locked=$pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
                    $locked->execute([tenant_require(),(int)$al['agent_id']]);
                    $session=westy_diag_session_get($pdo,tenant_require(),$sessionId);
                    $recipe=westy_repair_recipe((string)$al['rule_key']);
                    if(!$locked->fetchColumn()||!$session||!$recipe
                        ||westy_autonomy_effective($pdo,$session,$recipe['action_class'],$recipe)['level']==='off'
                        ||!westy_repair_authority($pdo,$sessionId,$a,$ctx['script'],$preview,null))return ['ok'=>false,'reason'=>'safety_blocked'];
                }

                // One decision clock, sampled inside the protected callback after the v2 ownership locks.
                $decisionTs = time();
                $matches = $isV2
                    ? self_healing_v2_trigger_matches(
                        $a,
                        $al,
                        static fn(array $automation, array $alert): bool =>
                            automation_matches_agent_snapshot($automation, $alert, $agent)
                    )
                    : automation_matches($a, $al);
                if (!$matches)                     return ['ok' => false, 'reason' => 'skipped'];             // no longer matches (edited/moved)
                $successor=$sessionId===null?null:westy_repair_successor_context($pdo,$sessionId);
                if($successor!==null&&$successor['automation_id']!==$id)return ['ok'=>false,'reason'=>'safety_blocked'];
                $key=$successor['attempt_key']??'';
                if(in_array('automation_runs.attempt_key',westy_repair_continuation_columns($pdo),true)){
                    $ex=$pdo->prepare('SELECT id,job_id FROM automation_runs WHERE automation_id=? AND alert_id=? AND attempt_key=? FOR UPDATE');
                    $ex->execute([$id,(int)$al['id'],$key]);
                }else{
                    $ex=$pdo->prepare('SELECT id,job_id FROM automation_runs WHERE automation_id=? AND alert_id=? FOR UPDATE');
                    $ex->execute([$id,(int)$al['id']]);
                }
                $prior=$ex->fetch(PDO::FETCH_ASSOC);
                if ($prior) {
                    if ($sessionId===null) return ['ok'=>false,'reason'=>'skipped'];
                    $receipt=tenant_query($pdo,'SELECT * FROM repair_executions WHERE job_id=? AND tenant_id=? FOR UPDATE',[$prior['job_id'],tenant_require()])->fetch(PDO::FETCH_ASSOC);
                    if (!$receipt || !hash_equals((string)$receipt['approval_fingerprint'],mp_locked_fingerprint('automation',$a,$ctx['script']))
                        || (int)$receipt['agent_id']!==(int)$al['agent_id'] || ($receipt['session_id']!==null && (int)$receipt['session_id']!==$sessionId)) return ['ok'=>false,'reason'=>'safety_blocked'];
                    if (!$preview) {
                        if($successor===null)tenant_query($pdo,'UPDATE repair_executions SET session_id=? WHERE job_id=? AND tenant_id=?',[$sessionId,$prior['job_id'],tenant_require()]);
                        westy_repair_bind($pdo,$sessionId,(int)$prior['id'],$ctx['script']);
                    }
                    return ['ok'=>true,'reason'=>'reconciled','run_id'=>(int)$prior['id'],'job_id'=>(int)$prior['job_id']];
                }
                $cap = (int)$a['max_per_day'];                               // authoritative cap, under lock
                if ($restart || $componentCleanup || $al['rule_key'] === 'custom_print_jobs_stuck:Spooler') {
                    // All reservations count across automations, including a refused or failed delivery.
                    // The v2 device lock serializes this read with the next reservation.
                    $since = $decisionTs - ($componentCleanup ? 30 : 1) * 86400;
                    $previousRun = tenant_query($pdo,'SELECT ar.id FROM automation_runs ar
                        JOIN automations a ON a.id=ar.automation_id
                        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
                        WHERE a.tenant_id=? AND ar.agent_id=? AND o.trigger_rule_key=? AND ar.created_at>? LIMIT 1 FOR UPDATE',
                        [tenant_require(),$al['agent_id'],$al['rule_key'],gmdate('Y-m-d H:i:s',$since)]);
                    if ($previousRun->fetchColumn() !== false) return ['ok'=>false,'reason'=>'skipped'];
                }
                $helperMetric = mp_catalog_device_wide_metric($al['rule_key']);
                if ($isV2 && $helperMetric !== null) {
                    $baseline = 'baseline:'.$helperMetric;
                    // The device lock covers both automations. A second baseline automation also
                    // shares this computer's twelve-hour limit for that baseline rule.
                    $recent = tenant_query($pdo,'SELECT ar.id FROM automation_runs ar
                        JOIN automations au ON au.id=ar.automation_id
                        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
                        WHERE au.tenant_id=? AND ar.agent_id=? AND BINARY o.trigger_rule_key IN (?,?)
                          AND (ar.created_at>? OR (BINARY o.trigger_rule_key=? AND ar.created_at>?)) LIMIT 1 FOR UPDATE',
                        [tenant_require(),$al['agent_id'],$helperMetric,$baseline,gmdate('Y-m-d H:i:s',$decisionTs-3600),
                         $al['rule_key']===$baseline ? $baseline : '',gmdate('Y-m-d H:i:s',$decisionTs-43200)]);
                    if ($recent->fetchColumn() !== false) return ['ok'=>false,'reason'=>'skipped'];
                }
                if ($cap > 0) {
                    $c = $pdo->prepare('SELECT COUNT(*) FROM automation_runs WHERE automation_id=? AND created_at >= ?');
                    $c->execute([$id, gmdate('Y-m-d 00:00:00', $decisionTs)]);
                    if ((int)$c->fetchColumn() >= $cap) return ['ok' => false, 'reason' => 'skipped'];        // daily cap reached
                }
                if ((int)$a['cooldown_min'] > 0) {
                    $lr = $pdo->prepare('SELECT MAX(created_at) FROM automation_runs WHERE automation_id=? AND agent_id=?');
                    $lr->execute([$id, (int)$al['agent_id']]);
                    $last = $lr->fetchColumn();
                    if ($last && ($decisionTs - strtotime($last . ' UTC')) < (int)$a['cooldown_min'] * 60) return ['ok' => false, 'reason' => 'skipped'];  // within cooldown
                }

                if ($isV2) {
                    $policy = $contract['policy'];
                    if (!is_array($policy)
                        || !function_exists('mp_agent_job_decision')
                        || !function_exists('policy_load_assignments')
                        || !function_exists('alert_lookup_rule')) {
                        return ['ok' => false, 'reason' => 'storage_unavailable'];
                    }

                    $maintenance = self_healing_v2_maintenance_active($pdo, $id, (int)$al['agent_id'], $decisionTs);
                    $eligible = self_healing_v2_endpoint_eligibility(
                        $agent,
                        $policy,
                        mp_agent_job_decision($agent, 'powershell'),
                        $maintenance && !$restart,
                        $decisionTs
                    );
                    if (empty($eligible['ok'])) {
                        if ($sessionId === null && in_array($eligible['reason_code'], ['endpoint_offline', 'endpoint_stale'], true)) {
                            return ['ok' => false, 'reason' => 'offline'];
                        }
                        return ['ok' => false, 'reason' => 'safety_blocked'];
                    }

                    // The verifier must outlive the CURRENT alert clear window. Policy storage failures are
                    // not allowed to degrade to defaults for an autonomous repair.
                    if ($helperMetric !== null && $al['rule_key'] === 'baseline:'.$helperMetric) {
                        require_once __DIR__.'/baseline_alerts.php';
                        require_once __DIR__.'/westy_repair.php';
                        if (!westy_repair_baseline_watched($helperMetric)
                            || (int)$policy['verification_timeout_min'] < MP_BASELINE_RECENT_WINDOW_MIN + 15)
                            return ['ok'=>false,'reason'=>'safety_blocked'];
                    } else {
                        $assignments = policy_load_assignments(true);
                        if (!is_array($assignments)) return ['ok' => false, 'reason' => 'storage_unavailable'];
                        $effective = policy_resolve(policy_scope_chain($agent), $assignments);
                        $thresholds = is_array($effective['thresholds'] ?? null) ? $effective['thresholds'] : [];
                        $alertRule = alert_lookup_rule($thresholds, (string)$al['metric_key'], (string)$al['instance']);
                        if (!is_array($alertRule)
                            || (function_exists('alert_human_resolve_only') && alert_human_resolve_only((string)$al['metric_key']))
                            || (int)$policy['verification_timeout_min'] <= (int)$alertRule['clear_min']) {
                            return ['ok' => false, 'reason' => 'safety_blocked'];
                        }
                    }

                    $hourly = self_healing_v2_tenant_hourly_decision(
                        self_healing_v2_tenant_hourly_count($pdo, gmdate('Y-m-d H:00:00', $decisionTs)),
                        $policy
                    );
                    if (empty($hourly['ok'])) return ['ok' => false, 'reason' => 'safety_blocked'];
                    $circuit = self_healing_v2_circuit_status($pdo, $id, $policy, $decisionTs);
                    if (!empty($circuit['open'])) return ['ok' => false, 'reason' => 'safety_blocked'];
                }

                $requiresExecution=repair_execution_required($pdo,(int)$al['agent_id']);
                if ($requiresExecution) {
                    if ($isV2 && repair_execution_circuit_open($pdo,$id,$policy,$decisionTs)) return ['ok'=>false,'reason'=>'safety_blocked'];
                    try {
                        if($sessionId!==null)repair_execution_staff_session_idle($pdo,(int)$al['agent_id'],$sessionId);
                        else repair_execution_assert_idle($pdo,(int)$al['agent_id']);
                    }
                    catch (Throwable $e) { if(westy_stop_retryable_database_error($e))throw $e;return ['ok'=>false,'reason'=>'safety_blocked']; }
                } elseif ($sessionId === null || westy_autonomy_unattended($pdo, $sessionId)) {
                    if (repair_execution_expired_hold($pdo, (int)$al['agent_id'], $sessionId) !== null) {
                        return ['ok'=>false,'reason'=>'safety_blocked'];
                    }
                }
                if ($sessionId===null && $caseRequired) {
                    require_once __DIR__.'/westy_autonomy.php';
                    $recipe=westy_repair_recipe($al['rule_key']);
                    $client=westy_client_policy_row($pdo,$agent['client_id']===null?null:(int)$agent['client_id']);
                    $limits=westy_autonomy_client_limits($client['row'],$recipe['action_class'],$recipe);
                    if (!$requiresExecution || !westy_repair_recipe_enabled($recipe,$pdo) || westy_autonomy_min($limits)==='off'
                        || ($recipe['action_class']==='C2' && (!ai_staff_installed($pdo) || !ai_staff_autonomy_columns($pdo)))
                        || (isset(MP_DEVICE_WIDE_HELPERS[$al['rule_key']]) && !westy_repair_helper_target($pdo,$al,$a['match_rule'])))
                        return ['ok'=>false,'reason'=>'safety_blocked'];
                    if ($restart) return ['ok'=>false,'reason'=>'safety_blocked'];
                    return ['ok'=>false,'reason'=>'westy_only'];
                }
                if ($preview) return ['ok'=>true, 'reason'=>'eligible'];
                // Reserve (uq_autorun) INSIDE the txn — rolled back with everything on any later failure.
                try {
                    require_once __DIR__.'/ai_staff.php';
                    if($successor!==null)ai_staff_insert($pdo,'INSERT INTO automation_runs (automation_id,alert_id,agent_id,attempt_key,predecessor_run_id) VALUES (?,?,?,?,?)',
                        [$id,(int)$al['id'],(int)$al['agent_id'],$key,$successor['predecessor_run_id']]);
                    else ai_staff_insert($pdo,'INSERT INTO automation_runs (automation_id, alert_id, agent_id) VALUES (?,?,?)',[$id, (int)$al['id'], (int)$al['agent_id']]);
                }
                catch (Throwable $e) { if(westy_stop_retryable_database_error($e)||$e instanceof AiStaffRefused)throw $e;return ['ok' => false, 'reason' => 'skipped']; }   // uq_autorun: another tick claimed it
                $runId = (int)$pdo->lastInsertId();
                // Enqueue using the LOCKED script snapshot (no refetch), inside the same transaction. A failed
                // enqueue (non-runnable snapshot, no positive job id, or run-count miss) returns a failed
                // protected result, so the WHOLE transaction rolls back — the automation_runs reservation, the
                // job insert, and the run_count update. "fired" is never reported when no job exists.
                $enq = mp_enqueue_locked_script($ctx['pdo'], $ctx['script'], (int)$al['agent_id'], ['kind'=>'automation','subject_id'=>$id,'session_id'=>$sessionId,'automation_run_id'=>$runId,'fingerprint'=>mp_locked_fingerprint('automation',$a,$ctx['script'])]);
                if (empty($enq['ok'])) return ['ok' => false, 'reason' => (in_array($enq['reason'] ?? '', ['malformed','recipe_not_allowed'], true) ? $enq['reason'] : 'internal_error')];
                // Bind the confirmed positive job id to the reservation, and CONFIRM the update landed before
                // reporting fired (only for a confirmed positive job id).
                $bind = $pdo->prepare('UPDATE automation_runs SET job_id=? WHERE id=?');
                $bind->execute([(int)$enq['job_id'], $runId]);
                if ($bind->rowCount() !== 1) return ['ok' => false, 'reason' => 'internal_error'];
                if (!$requiresExecution && $sessionId === null) {
                    // Deleting the automation cascades to its runs. Keep the queued job identifiable.
                    mp_audit_write($pdo, tenant_require(), null, (int)$al['agent_id'], 'unattended_script_queued', 'job='.(int)$enq['job_id'].' automation='.$id, '', true);
                }
                if ($isV2) {
                    $scriptFp = automation_approval_script_fingerprint($ctx['script']);
                    $approvalFp = automation_approval_automation_fingerprint($a, $scriptFp);
                    if (!preg_match('/^[0-9a-f]{64}$/D', $approvalFp)
                        || !self_healing_v2_outcome_reserve($pdo, $runId, ['approval_fingerprint' => $approvalFp])) {
                        return ['ok' => false, 'reason' => 'internal_error'];
                    }
                }
                if ($sessionId !== null) westy_repair_bind($pdo,$sessionId,$runId,$ctx['script']);
                ai_staff_reservation_fence($pdo,$sessionId);
                return ['ok' => true, 'reason' => 'fired', 'run_id'=>$runId, 'job_id'=>(int)$enq['job_id']];
            }, true);
}
