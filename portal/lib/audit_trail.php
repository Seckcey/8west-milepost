<?php
/**
 * Milepost — Phase 6.3 slice: audit-trail review (READ-ONLY, PURE).
 *
 * Pure helpers for the fleet-wide audit-trail page/export: strict filter sanitation and row
 * normalization (label joins). PURE on purpose — no db(), no cfg(), no bootstrap — so the hermetic
 * suite proves the whitelisting and the labeling without a database.
 *
 * FAIL-CLOSED FILTERS: a filter value that does not match its strict shape is DROPPED (null), never
 * passed through — a crafted `action` can never reach SQL text (values are bound anyway; this keeps
 * even the bound value shape-sane) and an out-of-whitelist window falls back to the default.
 *
 * HONESTY: an unknown user/agent id is labeled `user #N` / `agent #N` — never blanked (the event
 * happened; the actor row may be gone) and never guessed. A NULL user is the system itself.
 * This slice REVIEWS the existing audit_log and changes nothing: it must never gain a write,
 * a retention action, or a redaction surface without its own reviewed slice.
 */
declare(strict_types=1);

const MP_AUDIT_DAYS_ALLOWED = [1, 7, 30, 90];
const MP_AUDIT_PAGE_LIMIT   = 500;
const MP_AUDIT_EXPORT_LIMIT = 10000;

/**
 * Sanitize the GET filters. Returns ['days'=>int, 'action'=>?string, 'user_id'=>?int, 'agent_id'=>?int].
 */
function mp_audit_filters(array $q): array
{
    $days = 7;
    if (isset($q['days']) && in_array((int)$q['days'], MP_AUDIT_DAYS_ALLOWED, true)) {
        $days = (int)$q['days'];
    }

    $action = null;
    if (isset($q['action']) && is_string($q['action'])) {
        $a = trim($q['action']);
        if ($a !== '' && preg_match('/^[A-Za-z0-9_.\-]{1,64}$/', $a) === 1) $action = $a;
    }

    $userId = null;
    if (isset($q['user_id']) && (string)(int)$q['user_id'] === (string)$q['user_id'] && (int)$q['user_id'] > 0) {
        $userId = (int)$q['user_id'];
    }

    $agentId = null;
    if (isset($q['agent_id']) && (string)(int)$q['agent_id'] === (string)$q['agent_id'] && (int)$q['agent_id'] > 0) {
        $agentId = (int)$q['agent_id'];
    }

    return ['days' => $days, 'action' => $action, 'user_id' => $userId, 'agent_id' => $agentId];
}

/** Additive actor filters shared by the page and its export. Values are always bound. */
function mp_audit_actor_filters(array $q):array
{
    $actor=$q['actor_type']??null;
    if(!is_string($actor)||!in_array($actor,['user','ai_staff','system'],true))$actor=null;
    $sponsor=filter_var($q['on_behalf_of_user_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1,'max_range'=>4294967295]]);
    return ['actor_type'=>$actor,'on_behalf_of_user_id'=>$sponsor===false?null:$sponsor];
}

/** True once audit_log carries the AI staff columns; false while the code is ahead of its migration. */
function mp_audit_actor_columns(PDO $pdo): bool
{
    try { $pdo->query('SELECT actor_type, ai_staff_id, on_behalf_of_user_id FROM audit_log LIMIT 0'); return true; }
    catch (Throwable $e) { return false; }
}

function mp_audit_actor_where(array $filters,bool $installed):array
{
    $where='';$params=[];
    if($filters['actor_type']!==null){
        // Rows written before the registry have no actor_type: a person when user_id is set, Milepost when not.
        if($installed&&$filters['actor_type']==='ai_staff'){$where.=' AND actor_type = ?';$params[]='ai_staff';}
        elseif($installed)$where.=$filters['actor_type']==='user'
            ?" AND (actor_type = 'user' OR (actor_type IS NULL AND user_id IS NOT NULL))"
            :" AND (actor_type = 'system' OR (actor_type IS NULL AND user_id IS NULL))";
        else $where.=match($filters['actor_type']){'user'=>' AND user_id IS NOT NULL','system'=>' AND user_id IS NULL',default=>' AND 1=0'};
    }
    if($filters['on_behalf_of_user_id']!==null){
        if($installed){$where.=' AND on_behalf_of_user_id = ?';$params[]=$filters['on_behalf_of_user_id'];}
        else $where.=' AND 1=0';
    }
    return [$where,$params];
}

/**
 * Normalize audit rows for rendering/CSV: join labels, keep order, tolerate malformed rows.
 *
 * @param array $rows       audit_log rows: id, user_id, agent_id, action, detail, ip, created_at
 * @param array $usersById  user_id => username (string)
 * @param array $agentsById agent_id => label (display_name or hostname)
 * @return array rows of ['ts','user','agent','action','detail','ip']
 */
function mp_audit_normalize(array $rows, array $usersById, array $agentsById, array $staffById = []): array
{
    $out = [];
    foreach ($rows as $r) {
        if (!is_array($r)) continue;

        $uid = isset($r['user_id']) && $r['user_id'] !== null ? (int)$r['user_id'] : null;
        if ($uid === null || $uid === 0) {
            $user = 'system';
        } elseif (isset($usersById[$uid]) && trim((string)$usersById[$uid]) !== '') {
            $user = (string)$usersById[$uid];
        } else {
            $user = 'user #' . $uid;   // actor row gone — the event still happened; never blank it
        }

        if(($r['actor_type']??null)==='ai_staff'){
            $staff=$staffById[(int)($r['ai_staff_id']??0)]??('AI staff #'.(int)($r['ai_staff_id']??0));
            $sponsor=isset($r['on_behalf_of_user_id'])?($usersById[(int)$r['on_behalf_of_user_id']]??('user #'.(int)$r['on_behalf_of_user_id'])):'no sponsor';
            $user=$staff.' — on behalf of '.$sponsor;
        }
        $aid = isset($r['agent_id']) && $r['agent_id'] !== null ? (int)$r['agent_id'] : null;
        if ($aid === null || $aid === 0) {
            $agent = '';
        } elseif (isset($agentsById[$aid]) && trim((string)$agentsById[$aid]) !== '') {
            $agent = (string)$agentsById[$aid];
        } else {
            $agent = 'agent #' . $aid;
        }

        $out[] = [
            'ts'     => (string)($r['created_at'] ?? ''),
            'user'   => $user,
            'agent'  => $agent,
            'action' => (string)($r['action'] ?? ''),
            'detail' => (string)($r['detail'] ?? ''),
            'ip'     => (string)($r['ip'] ?? ''),
            // the row's own numbers, so the page can link a computer; null when the row has none
            'user_id'  => $uid !== null && $uid > 0 ? $uid : null,
            'agent_id' => $aid !== null && $aid > 0 ? $aid : null,
        ]+(($r['actor_type']??null)==='ai_staff'?['ai_staff_name'=>$staff,'on_behalf_name'=>$sponsor]:[]);
    }
    return $out;
}

/**
 * Which page of the trail is asked for. 1 is the newest. Anything that is not a plain positive
 * whole number is page 1, so a crafted value never reaches the query (the offset is worked out
 * from this number and the page limit, never taken from the address).
 */
function mp_audit_page(array $q): int
{
    $p = $q['page'] ?? null;
    if (!is_string($p) && !is_int($p)) return 1;
    $p = (string)$p;
    return preg_match('/^[1-9][0-9]{0,5}$/D', $p) === 1 ? (int)$p : 1;
}

/**
 * Where a page sits in a total. A page past the end becomes the last page, so "Older" can never
 * lead to an empty list that reads as "nothing happened".
 *
 * @return array{page:int,pages:int,offset:int,first:int,last:int,newer:?int,older:?int}
 */
function mp_audit_page_window(int $page, int $total, int $perPage = MP_AUDIT_PAGE_LIMIT): array
{
    $total   = max(0, $total);
    $perPage = max(1, $perPage);
    $pages   = max(1, (int)ceil($total / $perPage));
    $page    = min(max(1, $page), $pages);
    $offset  = ($page - 1) * $perPage;
    $shown   = max(0, min($perPage, $total - $offset));
    return [
        'page'   => $page,
        'pages'  => $pages,
        'offset' => $offset,
        'first'  => $shown > 0 ? $offset + 1 : 0,
        'last'   => $offset + $shown,
        'newer'  => $page > 1 ? $page - 1 : null,
        'older'  => $page < $pages ? $page + 1 : null,
    ];
}

/**
 * Plain words for what an entry records, by its action code. Only the wording lives here: the code
 * itself is still what is stored, filtered on and exported, and the page shows it in each row's
 * details. A code that is not listed is shown as the code, so nothing is ever hidden or guessed.
 */
const MP_AUDIT_ACTION_LABELS = [
    'ai_staff_setup' => 'Set up AI staff',
    'ai_staff_stop' => 'Stopped an AI staff role',
    'ai_staff_resume' => 'Resumed an AI staff role',
    'ai_staff_caps' => 'Changed AI staff caps',
    'ai_staff_hold' => 'Held an AI case for a technician',
    'ai_staff_supervisor_qa' => 'Queued a case review for Safeharbor',
    'ai_staff_supervisor_hold' => 'Flagged a case review for a technician',
    'ai_staff_supervisor_sample' => 'Requested a technician review after a second AI check',
    'ai_staff_supervisor_demote' => 'Lowered a client’s automation level',
    'ai_staff_supervisor_stop' => 'Stopped automated work for a client',
    // signing in and people
    'login'                 => 'Signed in',
    'sso_deny'              => 'Refused a sign-in',
    'sso_claim_ambiguous'   => 'Refused a sign-in that matched more than one account',
    'password_change'       => 'Changed their own password',
    'password_reset'        => 'Reset a backup password',
    'pw_reset_request'      => 'Asked for a password reset',
    'pw_reset_complete'     => 'Finished a password reset',
    'user_add'              => 'Added a person',
    'user_delete'           => 'Removed a person',
    'user_restore'          => 'Restored a person',
    'user_set_email'        => 'Changed a person\'s email address',
    'security_action_denied' => 'Refused a security action',
    'customer_auto_access_used' => 'Used automatic staff access to a client',
    'customer_staff_pairing_scope' => 'Connected Westy for a client as staff',
    'managed_customer_requeue_dead_letter' => 'Queued a failed client directory update for another delivery attempt',
    'tenants_page_denied'   => 'Refused access to Platform operations',
    'sso_mfa_report'        => 'Recorded a sign-in without two-step verification (report only)',
    // adding computers
    'deploy_create'         => 'Created a setup link',
    'enroll'                => 'Set up a computer',
    'enroll_reattach'       => 'Reconnected a computer that was already set up',
    'token_rotation_refused' => 'A computer could not renew its sign-in key',
    'token_rotation_revoked' => 'Marked a computer to renew its sign-in key',
    'data_folder_lock_failed' => 'A computer could not lock its Milepost data folder',
    'enrollment_receipt'    => 'Recorded which setup link a computer used',
    'enroll_credential_offered' => 'Offered a computer a refreshed setup code',
    'agent_download'        => 'Downloaded the Windows installer',
    'agent_download_immutable' => 'Downloaded the Windows installer',
    'installer_manifest' => 'Recorded a request for setup instructions',
    'installer_artifact' => 'Recorded a request for a Windows setup file',
    'installer_enrollment_check' => 'Checked the computer’s setup status',
    'installer_stage' => 'Recorded the computer’s setup progress',
    'agent_download_patched' => 'Downloaded the Windows installer',
    'mac_agent_download'    => 'Downloaded the Mac installer',
    'linux_agent_download'  => 'Downloaded the Linux installer',
    'archive'               => 'Archived a computer',
    'token_reset'           => 'Reset a computer\'s connection',
    'agent_tenant_deny'     => 'Refused a computer because its workspace is not active',
    'svc_tenant_deny'       => 'Refused a report from a computer whose MSP is not active',
    // remote access
    'remote_open'           => 'Opened a remote session',
    'remote_test_launch'    => 'Tested remote access',
    'remote_credential_recorded' => 'Saved a remote access password',
    'remote_credential_replaced' => 'Replaced a remote access password',
    'remote_credential_reset'    => 'Reset a remote access password',
    'remote_credential_rotated'  => 'Changed a remote access password automatically',
    'remote_verification_receipt' => 'Recorded the result of a remote access test',
    'rustdesk_repair'       => 'Repaired remote access',
    'rustdesk_update'       => 'Updated the remote access app',
    'rustdesk_id_change'    => 'Reported a new remote access ID',
    'frontera_tunnel_host_registered' => 'Registered the computer for attended Frontera support',
    'frontera_tunnel_connect_pending' => 'Requested an attended Frontera connection',
    'frontera_tunnel_viewer_issued' => 'Issued access to the attended Frontera viewer',
    'frontera_tunnel_stopped' => 'Cancelled an attended Frontera request before connection',
    'frontera_tunnel_stop_confirmed' => 'Received confirmation that the computer ended attended Frontera support',
    'frontera_tunnel_stop_unconfirmed' => 'Could not confirm that the computer ended attended Frontera support',
    'frontera_connect_requested'      => 'Requested a Frontera remote support connection',
    'frontera_viewer_issued'          => 'Issued access to the Frontera remote support viewer',
    'frontera_stop_requested'         => 'Asked to stop Frontera remote support',
    'frontera_request_cancelled'      => 'Cancelled a Frontera remote support connection request',
    'frontera_stop_confirmed'         => 'Received confirmation from the computer that the Frontera remote support session ended',
    'frontera_stop_unconfirmed'       => 'Could not confirm that the Frontera remote support session ended on the computer',
    'frontera_disabled'               => 'Turned off Frontera access',
    'frontera_enabled'                => 'Turned on Frontera access',
    'frontera_revoke_sent'            => 'The relay acknowledged withdrawal of Frontera access',
    'frontera_revoke_unconfirmed'     => 'The relay did not confirm withdrawal of Frontera access',
    'frontera_fleet_launch'           => 'Requested a Frontera session',
    'frontera_rapid_access'           => 'Requested Frontera access to at least five computers in five minutes',
    'frontera_offers_stopped'         => 'Paused offers of a Frontera update',
    'frontera_offers_resumed'         => 'Resumed offers of a Frontera update',
    'frontera_device_verified'        => 'Verified a computer for Frontera remote support',
    'frontera_wfh_connect_requested'  => 'Requested a Frontera connection to an assigned computer',
    'frontera_wfh_viewer_issued'       => 'Issued access to the Frontera viewer for an assigned computer',
    'frontera_wfh_stop_requested'      => 'Asked to stop Frontera access to an assigned computer',
    'frontera_wfh_request_cancelled'   => 'Cancelled a Frontera connection request for an assigned computer',
    'frontera_wfh_stop_confirmed'      => 'Received confirmation from the assigned computer that the Frontera session ended',
    'frontera_wfh_stop_unconfirmed'    => 'Could not confirm that the Frontera session ended on the assigned computer',
    'frontera_wfh_device_verified'     => 'Verified an assigned computer for Frontera access',
    'frontera_wfh_scope_lost'          => 'Could no longer verify Frontera access to the assigned computer',
    'terminal_open'         => 'Opened a terminal',
    'terminal_opened'       => 'Terminal started on the computer',
    'terminal_close_unconfirmed' => 'Terminal close not confirmed by the live channel',
    'terminal_close'        => 'Closed a terminal',
    'terminal_run'          => 'Ran a terminal command',
    // commands, scripts and tools
    'queue_job'             => 'Sent a command to a computer',
    'run_script'            => 'Ran a script',
    'script_run_created'    => 'Created a script run',
    'script_run_dispatched' => 'Sent a script to a computer',
    'script_run_released'   => 'Let a script run continue after its first computer',
    'script_run_paused'     => 'Paused sending a script to more computers',
    'script_run_resumed'    => 'Resumed sending a script to more computers',
    'script_run_withdrawn'  => 'Stopped waiting to send a withdrawn script',
    'script_run_superseded' => 'Replaced the waiting part of a script run with a newer version',
    'script_run_cancelled'  => 'Cancelled the remaining work in a script run',
    'script_run_target_closed' => 'Closed a computer\'s waiting work in a script run',
    'script_run_result'     => 'Recorded a computer\'s script result',
    'script_run_result_conflict' => 'Preserved the first script result after a conflicting receipt',
    'script_run_retried'    => 'Created a new script run for failed computers',
    'script_run_exported'   => 'Exported script run results',
    'script_run_settled'    => 'Finished a script run',
    'script_run_late_result' => 'Recorded a late script result from a computer',
    'job_result'            => 'Reported a command\'s result',
    'job_result_rt'         => 'Reported a command\'s result',
    'native_operation_requested' => 'Sent a management command to a computer',
    'native_operation_result'    => 'Reported a management command\'s result',
    'job_requeue'           => 'Sent a command again',
    'job_contract_refuse'   => 'Refused to hand a command to a computer',
    'self_healing_claim_refuse' => 'Refused to hand an automatic fix to a computer',
    'repair_reconcile_refused' => 'Refused a historical task closeout',
    'repair_refused'        => 'Refused a repair because its approval expired or changed',
    'schedule_jobs_expired' => 'Scheduled runs expired (computer did not pick them up)',
    'queue_jobs_expired' => 'Commands that waited 7 days without being picked up were expired',
    'execution_unsent_refused' => 'Expired commands that never reached this computer were marked as not run',
    'repair_reconciled'     => 'Closed out a historical task whose result was never reported',
    'repair_auto_settled'   => 'Confirmed a task ended with its result still unknown',
    'execution_closed_unknown' => 'Recorded that a command ended with its result still unknown',
    'execution_cancelled_unsent' => 'Cancelled a command before it was sent',
    'execution_review_refused' => 'Could not close or cancel an old command',
    'execution_held'        => 'Held: an earlier command expired with no result',
    'execution_hold_lapsed' => 'Hold ended: an earlier command had no result within the hold period',
    'wol_send'              => 'Sent a wake-up signal',
    'computer_rename'       => 'Requested a computer rename',
    'computer_hostname_changed' => 'Computer name changed',
    'tool_action'           => 'Ran a tool',
    'tool_action_denied'    => 'Refused a tool',
    'tool_action_toggle'    => 'Turned a tool on or off',
    'tool_action_toggle_failed' => 'Could not turn a quick action on or off',
    // updates
    'patch_scan'            => 'Checked for Windows updates',
    'patch_install'         => 'Installed Windows updates',
    'patch_stop_all'        => 'Stopped automatic updates for all computers',
    'patch_stop_cancellations' => 'Cancelled queued installs after stopping automatic updates',
    'patch_resume_all'      => 'Resumed automatic updates for all computers',
    'patch_kb_block'        => 'Blocked a Windows update',
    'patch_kb_cancellations' => 'Checked queued work after blocking a Windows update',
    'patch_kb_unblock'      => 'Unblocked a Windows update',
    'patch_rollback'        => 'Rolled back a Windows update',
    'winget_scan'           => 'Checked for app updates',
    'winget_install'        => 'Updated apps',
    'patch_rollout_create'  => 'Created an update rollout',
    'patch_plan_skip'       => 'Skipped a monthly update plan',
    'patch_rollout_delete'  => 'Deleted an update rollout',
    'patch_rollout_rollback' => 'Rolled back an update rollout',
    'patch_rollout_status'  => 'Changed an update rollout\'s status',
    'patch_rollout_superseded' => 'Replaced an unfinished update run with the next scheduled run',
    'patch_rule_save'       => 'Saved an update rule',
    'patch_rule_delete'     => 'Deleted an update rule',
    'patch_schedule_create' => 'Created an update schedule',
    'patch_schedule_default_create' => 'Created the standard weekly update schedule for a client',
    'patch_schedule_delete' => 'Deleted an update schedule',
    'patch_schedule_toggle' => 'Turned an update schedule on or off',
    'patch_schedule_run'    => 'Ran an update schedule',
    'patch_schedule_skip'   => 'Skipped a scheduled update run',
    'agent_update'          => 'Asked for its Milepost update',
    'agent_module_fetch'    => 'Started downloading Westy tools',
    'agent_update_automatic' => 'Started an automatic Milepost update',
    'update_agent_version'  => 'Sent a Milepost update to a computer',
    'agent_update_pin'      => 'Held back a Milepost update file that did not match its approved copy',
    'agent_update_retarget' => 'Moved a waiting Milepost update to a newer version',
    'agent_update_hold'     => 'Held back Milepost updates for a computer',
    'agent_update_resume'   => 'Let Milepost updates continue for a computer',
    'patch_rollout_health_gate' => 'Checked an update rollout\'s health before it went on',
    'patch_rollout_target_hold' => 'Recorded why a computer is waiting for updates',
    // alerts and monitoring
    'alert_ack'             => 'Acknowledged an alert',
    'alert_assign'          => 'Assigned an alert',
    'alert_resolve'         => 'Resolved an alert',
    'alert_mute'            => 'Muted an alert',
    'alert_unmute'          => 'Unmuted an alert',
    'alert_ignore_ignore'   => 'Ignored an alert',
    'alert_ignore_denied'   => 'Refused to ignore an alert for an entire client',
    'alert_ignore_restore'  => 'Stopped ignoring an alert',
    'alert_rule_save'       => 'Saved a monitoring rule',
    'alert_rule_delete'     => 'Deleted a monitoring rule',
    'maint_window_save'     => 'Saved a maintenance window',
    'maint_window_delete'   => 'Deleted a maintenance window',
    'network_alert_ack'     => 'Acknowledged a network alert',
    'network_rule_alert_ack' => 'Acknowledged a network alert',
    'customer_monitoring_save' => 'Changed a client\'s monitoring settings',
    'msp_alert_recipients_changed' => 'Changed who gets alert emails',
    'email_test'            => 'Sent a test email',
    // automation and policies
    'automation_save'       => 'Saved an automation',
    'automation_delete'     => 'Deleted an automation',
    'automation_toggle'     => 'Turned an automation on or off',
    'automation_approval'   => 'Decided an automation approval',
    'schedule_save'         => 'Saved a scheduled script',
    'schedule_delete'       => 'Deleted a scheduled script',
    'schedule_toggle'       => 'Turned a scheduled script on or off',
    'unattended_script_queued' => 'Queued an unattended script',
    'script_save'           => 'Saved a script',
    'script_delete'         => 'Deleted a script',
    'ai_script_save'        => 'Saved a script that Westy drafted',
    'westy_recipe_override' => 'Changed a built-in fix setting',
    'standing_approval_set' => 'Changed the built-in scripts approval policy',
    'standing_approval_used' => 'Used the built-in scripts approval policy',
    'catalog_import'        => 'Added scripts from the catalog',
    'playbook_add'          => 'Added a ready-made fix to the script library',
    'community_script_publish'  => 'Shared a script in the shared script library',
    'community_script_withdraw' => 'Withdrew a script from the shared script library',
    'community_script_import'   => 'Copied a script from the shared script library',
    'community_script_upgrade'  => 'Replaced a copied script with its newer shared version',
    'policy_save'           => 'Saved a policy',
    'policy_delete'         => 'Deleted a policy',
    'policy_assign_add'     => 'Assigned a policy',
    'policy_assign_delete'  => 'Removed a policy assignment',
    'policy_assign_toggle'  => 'Turned a policy assignment on or off',
    'policy_group_add'      => 'Added a computer group',
    'policy_group_delete'   => 'Deleted a computer group',
    'policy_group_rename'   => 'Renamed a computer group',
    'policy_member_set'     => 'Changed a computer\'s group',
    // network
    'lan_scan'              => 'Scanned a network',
    'lan_deploy'            => 'Started an install over the network',
    'lan_install'           => 'Requested an install over the network',
    'lan_cred_add'          => 'Saved a network sign-in',
    'lan_cred_delete'       => 'Deleted a network sign-in',
    'lan_deploy_cred_fail'  => 'A network install could not use its saved sign-in',
    'lan_install_claim_fail' => 'The install over the network could not start on the sending computer',
    'lan_install_cred_use'  => 'Used a saved sign-in for an install over the network',
    'file_transfer_request' => 'Requested a file transfer for a computer',
    'file_transfer_result' => 'Recorded the outcome of a file transfer',
    'file_transfer_download' => 'Opened a transferred file for download',
    'file_transfer_refused' => 'Refused delivery of a file transfer',
    'network_map.edit'      => 'Changed the network map',
    'snmp_pilot_provisioned' => 'Set up network health monitoring',
    'snmp_collectors_moved' => 'Moved network monitoring to a replacement computer',
    'snmp_collector_site_assigned' => 'Assigned the replacement monitoring computer to a site',
    'snmp_interfaces_enabled'  => 'Turned on port monitoring for network equipment',
    'snmp_alerts_enabled'      => 'Turned on availability alerts for network equipment',
    'snmp_alerts_disabled'     => 'Turned off availability alerts for network equipment',
    'snmp_rules_enabled'       => 'Turned on interface alert rules for network equipment',
    'snmp_rules_disabled'      => 'Turned off interface alert rules for network equipment',
    'snmp_interfaces_disabled' => 'Turned off port monitoring for network equipment',
    'snmp_lldp_enabled'        => 'Turned on network map discovery for network equipment',
    'snmp_lldp_disabled'       => 'Turned off network map discovery for network equipment',
    'snmp_discovery_enabled'          => 'Turned on network scanning beside network health checks',
    'snmp_discovery_disabled'         => 'Turned off network scanning',
    'snmp_scanning_enabled'           => 'Turned on network scanning for every client',
    'snmp_scanning_disabled'          => 'Turned off network scanning for every client',
    'snmp_device_scan_turned_on'      => 'Turned on network scanning for a client',
    'snmp_device_scan_turned_off'     => 'Turned off network scanning for a client',
    'snmp_device_scan_range_added'    => 'Added a network to scanning for a client',
    'snmp_device_scan_range_removed'  => 'Removed a network from scanning for a client',
    'snmp_discovery_consent_recorded' => 'Allowed network scanning for a client',
    'snmp_discovery_consent_revoked'  => 'Stopped network scanning for a client',
    'snmp_discovery_consent_lapsed'   => 'Network scanning permission for a client ran out',
    'snmp_discovery_run_started'      => 'Started a network scan',
    'snmp_discovery_run_finished'     => 'Finished a network scan',
    'snmp_client_create_credential'  => 'Saved an SNMP login',
    'snmp_client_rotate_credential'  => 'Changed an SNMP login\'s password',
    'snmp_client_disable_credential' => 'Turned off an SNMP login',
    'snmp_client_create_profile'     => 'Saved network equipment to monitor',
    'snmp_client_bind_profile'       => 'Saved a network monitoring setup',
    'snmp_client_test_credential'    => 'Started a network connection test',
    'snmp_client_cancel_test'        => 'Cancelled a network connection test',
    'snmp_client_retire_device'      => 'Retired network equipment',
    'snmp_client_save_network_rule'  => 'Saved a network alert rule',
    'unifi_create'          => 'Saved a client\'s UniFi key',
    'unifi_rotate'          => 'Replaced a client\'s UniFi key',
    'unifi_enable'          => 'Turned on UniFi monitoring for a client',
    'unifi_disable'         => 'Paused UniFi monitoring for a client',
    'unifi_remove'          => 'Removed a client\'s UniFi connection',
    'unifi_refresh'         => 'Asked UniFi for a fresh inventory',
    'unifi_account_save'    => 'Saved the UniFi account key',
    'unifi_account_refresh' => 'Refreshed the UniFi account\'s sites',
    'unifi_account_map'     => 'Matched a UniFi site to a client',
    'unifi_account_unmap'   => 'Removed a UniFi site\'s client match',
    // phones and tablets (Android Enterprise)
    'android_enterprise_signup_started'           => 'Started connecting Android Enterprise',
    'android_enterprise_signup_failed'            => 'Could not start connecting Android Enterprise',
    'android_enterprise_signup_completed'         => 'Finished connecting Android Enterprise',
    'android_enterprise_signup_completion_failed' => 'Could not finish connecting Android Enterprise',
    'android_enterprise_mapping_created'          => 'Linked a client to Android Enterprise',
    'android_policy_published'          => 'Published an Android policy',
    'android_policy_publish_failed'     => 'Could not publish an Android policy',
    'android_policy_reconciled'         => 'Checked an Android policy with Google',
    'android_enrollment_created'        => 'Created a setup code for an Android phone or tablet',
    'android_enrollment_create_failed'  => 'Could not create a setup code for an Android phone or tablet',
    'android_enrollment_reconciled'     => 'Recovered a setup code for an Android phone or tablet',
    'android_device_operation_requested'        => 'Sent a command to a phone or tablet',
    'android_device_operation_provider_failure' => 'Could not send a command to a phone or tablet',
    'android_device_operation_reconciled'       => 'Checked a phone or tablet command with Google',
    'android_inventory_sync'            => 'Refreshed the list of Android phones and tablets',
    'android_inventory_sync_failed'     => 'Could not refresh the list of Android phones and tablets',
    // software
    'license_save'          => 'Saved a software license',
    'license_delete'        => 'Deleted a software license',
    // Westy
    'assistant_approval_notice' => 'Recorded the outcome of an Assistant approval notice',
    'assistant_approval_carried' => 'Carried an administrator’s Assistant approval to a changed configuration',
    'assistant_chat'        => 'Asked Westy',
    'assistant_diag_start'  => 'Started a Westy diagnosis',
    'assistant_diag_abort'  => 'Stopped a Westy diagnosis',
    'assistant_diag'        => 'Recorded a problem in a Westy diagnosis',
    'assistant_diag_note'   => 'Recorded a step of a Westy diagnosis',
    'assistant_diag_exec'   => 'Ran a Westy check on a computer',
    'assistant_diag_recall' => 'Looked up similar past Westy diagnoses',
    'assistant_diag_guides' => 'Included staff guides in a Westy diagnosis',
    'ai_generate'           => 'Asked Westy to draft a script',
    'ai_analyze'            => 'Asked Westy to explain a script',
    'client_recipe_allow' => 'Changed permission for a fix to run automatically',
    'client_autonomy_levels' => 'Changed a client autonomy level',
    'client_westy_switch' => 'Changed whether Westy fixes alerts automatically for a client',
    'client_autonomy_stop' => 'Stopped Westy for a client',
    'client_autonomy_resume' => 'Resumed Westy for a client',
    'client_updates_pause' => 'Paused updates for a client',
    'client_updates_stop' => 'Stopped updates for a client',
    'client_updates_resume' => 'Resumed updates for a client',
    'client_update_time_zone' => 'Changed a client’s update time zone',
    'client_autonomy_consent' => 'Recorded client consent evidence',
    'client_autonomy_consent_revoke' => 'Revoked client consent evidence',
    'westy_threat_started'  => 'Asked Westy to investigate a Bitdefender threat',
    'westy_threat_stopped'  => 'Stopped Westy\'s investigation of a Bitdefender threat',
    'westy_threat_finished' => 'Ended the investigation of a Bitdefender threat',
    'westy_threat_mail'     => 'Recorded the email about its investigation of a Bitdefender threat',
    'westy_policy_updated'  => 'Changed what Westy may do',
    'westy_queue'           => 'Updated its alert queue',
    'westy_queue_continued' => 'Moved on to the next alert in its queue',
    'westy_install_deferred' => 'Deferred an update installation because the maintenance window was closed',
    'westy_queue_tick_error'=> 'Encountered an error while processing an alert in its queue',
    'westy_repair'          => 'Recorded a step of a repair',
    'westy_permission_set'  => 'Changed how much Westy may do for a person',
    'westy_intake_resume'   => 'Resumed automatic alert investigation',
    'westy_sponsor_accepted'  => 'Accepted responsibility as Westy\'s sponsor',
    'westy_sponsor_withdrawn' => 'Withdrew Westy\'s sponsor',
    'westy_memory_test'     => 'Recorded how a memory test ended',
    'westy_memory_test_cancel' => 'Canceled a memory test',
    'westy_stop_cancelled'  => 'Cancelled Westy\'s unfinished work after a Stop',
    'westy_queue_unknown'   => 'Could not confirm what happened to a step in its alert queue',
    'westy_intake_refused'  => 'Could not start an automatic alert queue',
    'westy_intake_blocked'  => 'Reported that an earlier case was holding up new alert cases',
    'westy_claim_refused'   => 'Received a ticket claim refusal from Safeharbor',
    'westy_claim_alarm'     => 'Reported ticket claims that Safeharbor did not accept',
    'westy_gate_refused'    => 'Refused a proposed command under the current autonomy policy',
    'westy_session_closed'  => 'Recorded why an AI troubleshooting session closed',
    'westy_self_recovery'   => 'Recorded a ticket decision for an alert that cleared on its own',
    'westy_handoff_recovery' => 'Recorded a decision to close a handed-off ticket after its alert cleared',
    'westy_case_check'      => 'Selected the reviewed service check for an alert',
    'westy_mac_services_check' => 'Queued the read-only Mac service list for an alert',
    'westy_start_retry'     => 'Requested a retry after the computer did not start a command',
    'westy_recipe_first'    => 'Recorded a reviewed repair decision after assessment',
    'westy_infra_retry'     => 'Scheduled a retry after a diagnostic provider failure',
    'westy_answer_correction' => 'Asked Westy to correct an answer that could not be used',
    'westy_runbook_action'  => 'Changed a runbook’s availability',
    'westy_workflow_start'  => 'Started a repair from an approved policy',
    'westy_workflow_retire' => 'Retired a repair',
    'westy_ticket_reset'    => 'Reset a repair\'s ticket',
    'westy_ticket_reset_data' => 'Saved part of a reset ticket\'s record',
    'westy_continue_record' => 'Continued a repair',
    'westy_continue_data'   => 'Saved part of a continued repair\'s record',
    'westy_takeback'        => 'Recorded an automatic request to take a ticket back',
    'westy_takeback_unbound' => 'Held a grant with no matching take-back request',
    // clients and the workspace
    'client_company_changed'    => 'Changed a client\'s company details',
    'customer_metadata_changed' => 'Changed a client\'s details',
    'tenant_brand_replace'  => 'Replaced the company logo',
    'tenant_brand_reset'    => 'Removed the company logo',
    'tenant_rename'         => 'Renamed an MSP',
    'tenant_create'         => 'Created an MSP',
    'tenant_recipients_set' => 'Changed an MSP\'s alert emails',
    'tenant_suspend'        => 'Suspended an MSP',
    'tenant_reactivate'     => 'Reactivated an MSP',
    'tenant_close'          => 'Closed an MSP',
    'logbook_export'        => 'Sent records to Logbook',
    'tenant_brand_read'     => 'Gave the company logo to another 8 West app',
    'coastmark_billing_snapshot' => 'Sent a computer count to Coastmark for billing',
    'onboarding_tutorial_state' => 'Saved their place in the setup tour',
    // security software
    'bitdefender_deploy_request' => 'Asked to install Bitdefender',
    'bitdefender_deploy_refused' => 'Was refused a Bitdefender install',
    'bitdefender_match_confirm'  => 'Confirmed a Bitdefender match',
    'bitdefender_match_answer'   => 'Said whether a Bitdefender record is this computer',
    'bitdefender_not_installed'  => 'Confirmed Bitdefender is not installed',
    'bitdefender_company_create' => 'Asked Bitdefender to create a company for a client',
    'bitdefender_package_create' => 'Asked Bitdefender to create an install package for a client',
    'bitdefender_auto_setup'     => 'Started automatic Bitdefender setup for a client',
    'bitdefender_auto_retry'     => 'Retried automatic Bitdefender setup for a client',
    'bitdefender_edr_choice'     => 'Changed the EDR choice for a client',
    'bitdefender_threat_viewed'  => 'Opened the details of a Bitdefender threat',
    'bitdefender_change_asked'   => 'Asked Bitdefender for a change',
    'bitdefender_change_result'  => 'Recorded what came of a change at Bitdefender',
    'bitdefender_logs_asked'     => 'Asked for Bitdefender\'s logs from a computer',
    'bitdefender_auto_backfill'  => 'Queued Bitdefender backfill setup for a client',
    'bitdefender_auto_submit'    => 'Submitted automatic Bitdefender creation for a client',
    'bitdefender_auto_result'    => 'Recorded an automatic Bitdefender setup result for a client',
    'bitdefender_benefit_request'              => 'Asked to install Bitdefender as part of a client\'s protection',
    'bitdefender_benefit_replacement_proposal' => 'Proposed replacing another antivirus with Bitdefender',
    'bitdefender_benefit_replacement_install'  => 'Started replacing another antivirus with Bitdefender',
    'bitdefender_benefit_replacement_finish'   => 'Finished replacing another antivirus with Bitdefender',
    'security_action_request'  => 'Asked Bitdefender for a quick scan',
    'security_action_accepted' => 'Had a quick scan accepted by Bitdefender',
    'host_isolation_self_lift'     => 'Lifted its own network isolation',
    'host_isolation_lift_external' => 'Reported that its network isolation was removed outside Milepost',
    // what a client does in Safeharbor or in Westy on its own computers (lib/customer_portal.php mp_cp_audit)
    'customer_portal_enrollment_created'  => 'Created a setup link',
    'customer_portal_enrollment_revoked'  => 'Turned off a setup link',
    'customer_portal_enrollment_download' => 'Downloaded the installer from a setup link',
    'customer_portal_device_access_link_created' => 'Made a link that gives someone access to a computer',
    'customer_portal_device_access_accepted'     => 'Accepted access to a computer',
    'customer_portal_device_access_revoked'      => 'Took away someone\'s access to a computer',
    'customer_portal_operation_requested'        => 'Asked for a check or fix on a computer',
    'customer_portal_operation_cancel_requested' => 'Asked to stop a check or fix',
    'customer_portal_protection_requested'          => 'Asked for protection on a computer',
    'customer_portal_employee_protection_requested' => 'Asked for protection on an employee\'s computer',
    'customer_portal_security_order_approved' => 'Accepted a Secure Plus order for a computer',
    'customer_portal_security_setup_approved' => 'Approved setting up Secure Plus again',
    'customer_portal_diagnostic_preference'   => 'Changed whether Westy looks into problems without asking first',
    'customer_portal_tool_restrictions'       => 'Changed what Westy may run on their computer',
    // ... and what Milepost then does with it
    'customer_portal_operation_queued'           => 'Sent a client\'s check or fix to the computer',
    'customer_portal_operation_cancelled'        => 'Stopped a client\'s check or fix',
    'customer_portal_operation_completed'        => 'Finished a client\'s check or fix',
    'customer_portal_operation_needs_help'       => 'Could not finish a client\'s check or fix, so it needs a technician',
    'customer_portal_operation_cleanup_verified' => 'Confirmed that a client\'s temporary-file clean-up worked',
    'customer_portal_operation_service_verified' => 'Confirmed that a client\'s fix worked',
    'customer_portal_security_installation_queued' => 'Sent a client\'s Secure Plus install to the computer',
];

/** What a computer's own software reports about itself, with no person signed in. */
const MP_AUDIT_COMPUTER_REPORTED = [
    'job_result', 'job_result_rt', 'native_operation_result', 'agent_update', 'agent_module_fetch',
    'rustdesk_id_change', 'remote_credential_rotated',
    'host_isolation_self_lift', 'host_isolation_lift_external',   // lib/isolation.php, from the computer's own report
];

/**
 * What a person at a client does, in Safeharbor or in Westy on the client's own computers. No Milepost
 * account is behind it (customer sign-ins never enter Milepost's people), so the entry has no person;
 * the client's own 8 West ID subject is in its detail. Milepost's own steps on such a request (sending
 * a check to the computer, finishing it) stay Milepost's.
 */
const MP_AUDIT_CLIENT_DONE = [
    'customer_portal_enrollment_created', 'customer_portal_enrollment_revoked', 'customer_portal_enrollment_download',
    'customer_portal_device_access_link_created', 'customer_portal_device_access_accepted', 'customer_portal_device_access_revoked',
    'customer_portal_operation_requested', 'customer_portal_operation_cancel_requested',
    'customer_portal_protection_requested', 'customer_portal_employee_protection_requested',
    'customer_portal_security_order_approved', 'customer_portal_security_setup_approved',
    'customer_portal_diagnostic_preference', 'customer_portal_tool_restrictions',
];

/**
 * Who an entry is by. A person's name when a person did it. With no person: "Westy" for Westy's own
 * records (codes that start westy_), "The computer" for what a computer reported about itself, "A client"
 * for what a person at a client did in Safeharbor or in Westy on their computer, and "Milepost" for
 * everything else. The log does not record who started a command that a computer later reports on, so a
 * reported result is the computer's and is never credited to Westy by guess.
 *
 * @param ?int   $userId the row's person, or null when no person was signed in
 * @param string $user   the row's person as mp_audit_normalize() labels them
 * @param string $action the stored action code
 */
function mp_audit_actor_label(?int $userId, string $user, string $action): string
{
    if ($userId !== null) return $user;
    if (str_starts_with($action, 'westy_')) return 'Westy';
    if (in_array($action, MP_AUDIT_COMPUTER_REPORTED, true)) return 'The computer';
    if (in_array($action, MP_AUDIT_CLIENT_DONE, true)) return 'A client';
    return 'Milepost';
}

/**
 * The plain words for one entry. The detail is read for one thing only: the setup code `enroll` is
 * written both when a computer is set up and when a setup attempt is refused, and those must not
 * read the same.
 */
function mp_audit_action_label(string $code, string $detail = ''): string
{
    if ($code === 'enroll' && str_starts_with($detail, 'rejected')) return 'Refused a computer setup';
    $label = MP_AUDIT_ACTION_LABELS[$code] ?? '';
    return $label !== '' ? $label : $code;
}

/**
 * The entries whose stored detail Milepost writes itself with a client's or a person's number at the
 * very start, and which key it is: action => key. Each was read where it is written, and the number
 * there is an integer the code produced (deploy.php, users.php, policies.php, network_integrations.php,
 * unifi_network.php, network_map_edit.php, lib/customer_monitoring.php, the network sign-in form). Text
 * a person typed (a name, a label, a site) only ever comes after it. An action that is not listed is
 * never read: some write a client's NAME after "client=" (the installer downloads) or put typed text
 * first.
 */
const MP_AUDIT_SUBJECT_KEYS = [
    'bitdefender_threat_viewed' => 'client=', 'bitdefender_change_asked' => 'client=', 'bitdefender_change_result' => 'client=',
    'bitdefender_logs_asked' => 'client=',
    'deploy_create' => 'client=', 'lan_cred_add' => 'client=', 'policy_group_add' => 'client=',
    'user_set_email' => 'user_id=', 'user_delete' => 'user_id=', 'user_restore' => 'user_id=',
    'customer_monitoring_save' => 'client#', 'network_map.edit' => 'client#',
    'unifi_create' => 'client#', 'unifi_rotate' => 'client#', 'unifi_enable' => 'client#', 'unifi_disable' => 'client#',
    'unifi_remove' => 'client#', 'unifi_refresh' => 'client#',
    'snmp_client_create_credential' => 'client#', 'snmp_client_rotate_credential' => 'client#',
    'snmp_client_disable_credential' => 'client#', 'snmp_client_create_profile' => 'client#',
    'snmp_client_bind_profile' => 'client#', 'snmp_client_test_credential' => 'client#', 'snmp_client_cancel_test' => 'client#',
    'snmp_client_retire_device' => 'client#', 'snmp_client_save_network_rule' => 'client#',
    'bitdefender_auto_setup' => 'client=', 'bitdefender_auto_retry' => 'client=',
    'bitdefender_edr_choice' => 'client=',
    'bitdefender_auto_backfill' => 'client=', 'bitdefender_auto_submit' => 'client=',
    'bitdefender_auto_result' => 'client=',
];

/**
 * PURE. Who or what an entry was about, by name: the client or the teammate whose number starts the
 * stored detail of an action in MP_AUDIT_SUBJECT_KEYS ("client=12 site=…" is "Harbor Dental",
 * "user_id=7 removed" is "Jordan Silva"). '' for every other action, for a detail that does not start
 * with that key and a whole number followed by a space or the end, and for a number that is not one
 * of this MSP's (the two lists hold this MSP's own clients and people). Nothing after the number is
 * read, so text a person typed into the detail can never choose the name. The stored detail is still in
 * the row's details and the CSV either way.
 *
 * @param string            $action      the stored action code
 * @param array<int,string> $clientsById this MSP's clients
 * @param array<int,string> $usersById   this MSP's people
 */
function mp_audit_subject(string $action, string $detail, array $clientsById, array $usersById): string
{
    $key = MP_AUDIT_SUBJECT_KEYS[$action] ?? null;
    if ($key === null || preg_match('/^' . preg_quote($key, '/') . '([1-9][0-9]{0,9})(?=\s|$)/D', $detail, $m) !== 1) return '';
    $list = $key === 'user_id=' ? $usersById : $clientsById;
    return trim((string)($list[(int)$m[1]] ?? ''));
}

/**
 * The choices for the "What" filter: the action codes that occur in the window, and the one that is
 * selected even when it does not, each with its words, sorted by those words. Two codes that share
 * their words are told apart by the code. Codes that are not the stored shape are left out.
 *
 * @param array $codes    action codes seen in the window
 * @param ?string $selected the code the filter is set to, if any
 * @return array<string,string> code => words
 */
function mp_audit_action_options(array $codes, ?string $selected): array
{
    if ($selected !== null) $codes[] = $selected;
    $labels = [];
    foreach ($codes as $code) {
        if (!is_string($code) || preg_match('/^[A-Za-z0-9_.\-]{1,64}$/D', $code) !== 1) continue;
        $labels[$code] = mp_audit_action_label($code);
    }
    $uses = array_count_values($labels);
    foreach ($labels as $code => $label) {
        if ($uses[$label] > 1) $labels[$code] = $label . ' (' . $code . ')';
    }
    uasort($labels, static fn(string $a, string $b): int => strcasecmp($a, $b) ?: strcmp($a, $b));
    return $labels;
}

/** A time zone name the page can use: the person's own when it is a real one, otherwise UTC. */
function mp_audit_zone(mixed $zone): string
{
    if (!is_string($zone) || preg_match('/^[A-Za-z0-9_+\/-]{1,64}$/D', $zone) !== 1) return 'UTC';
    try { new DateTimeZone($zone); } catch (Throwable $e) { return 'UTC'; }
    return $zone;
}

/**
 * When an entry happened, in the reader's time zone: "Today, 2:14 pm", "Yesterday, 4:40 pm",
 * "Nov 3, 4:40 pm", and the year when it is not this one. The stored UTC value is returned beside it
 * and is never changed. A time that is not a strict UTC value is shown as stored and marked UTC
 * instead of being guessed at.
 *
 * @return array{label:string,utc:string,iso:string}
 */
function mp_audit_when(string $utc, string $zone, int $now, bool $clock24 = false): array
{
    $date = preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $utc) === 1
        ? DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $utc, new DateTimeZone('UTC')) : false;
    if ($date === false || $date->format('Y-m-d H:i:s') !== $utc) {
        return ['label' => $utc !== '' ? $utc . ' UTC' : 'Time not recorded', 'utc' => $utc, 'iso' => ''];
    }
    $tz    = new DateTimeZone(mp_audit_zone($zone));
    $local = $date->setTimezone($tz);
    $today = (new DateTimeImmutable('@' . $now))->setTimezone($tz);
    $time  = $clock24 ? $local->format('H:i') : $local->format('g:i a');
    $day   = $local->format('Y-m-d');
    if ($day === $today->format('Y-m-d')) {
        $label = 'Today, ' . $time;
    } elseif ($day === $today->modify('-1 day')->format('Y-m-d')) {
        $label = 'Yesterday, ' . $time;
    } elseif ($local->format('Y') === $today->format('Y')) {
        $label = $local->format('M j') . ', ' . $time;
    } else {
        $label = $local->format('M j, Y') . ', ' . $time;
    }
    return ['label' => $label, 'utc' => $utc, 'iso' => $date->format('Y-m-d\TH:i:s\Z')];
}

/**
 * Computer names for the audit pages: the viewer's own workspace only (Frankie, 2026-11-11).
 *
 * The audit rows are already limited to the viewer's workspace, but a row can point at a computer
 * that belongs to another one (a computer that moved, or a stale id). Reading every computer's name
 * to label those rows put another workspace's computer names on this page. With this read such a row
 * shows as "agent #N": the event is still listed, the other workspace's name never is. Archived
 * computers of this workspace are still named, because audit history refers to them.
 *
 * `agents` carries its own tenant_id and is not one of the seam's scoped tables, so the predicate is
 * written here and bound.
 *
 * @return array<int, string> agent id => display name or host name
 */
function mp_audit_agent_labels(PDO $pdo, int $tenantId): array
{
    if ($tenantId <= 0) return [];
    $st = $pdo->prepare('SELECT id, hostname, display_name FROM agents WHERE tenant_id = ?');
    $st->execute([$tenantId]);
    $labels = [];
    foreach ($st->fetchAll() as $r) {
        $labels[(int)$r['id']] = (string)($r['display_name'] ?: $r['hostname']);
    }
    return $labels;
}

/**
 * Which of the viewer's own computers have a page to open: the ones that are not archived. The
 * trail still names an archived computer, but its page no longer opens, so its name is not a link.
 * Same boundary as the names above: one workspace, bound.
 *
 * @return array<int, true> agent id => true
 */
function mp_audit_agent_pages(PDO $pdo, int $tenantId): array
{
    if ($tenantId <= 0) return [];
    $st = $pdo->prepare('SELECT id FROM agents WHERE tenant_id = ? AND is_archived = 0');
    $st->execute([$tenantId]);
    $open = [];
    foreach ($st->fetchAll() as $r) $open[(int)$r['id']] = true;
    return $open;
}
