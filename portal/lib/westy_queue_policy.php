<?php
/** Closed queue vocabulary. Model output is evidence, never an authorization decision. */
declare(strict_types=1);

const WESTY_QUEUE_LIMIT = 50;
const WESTY_QUEUE_APPROVAL_SECONDS = 900;
const WESTY_QUEUE_ITEM_SECONDS = 7200;
const WESTY_QUEUE_SCHEDULE_WAIT_SECONDS = 5 * 60;
const WESTY_MAC_SERVICES_FAILED_PREFIX='macOS reports ';
const WESTY_MAC_SERVICES_CLEAR_PREFIX='The check found no failed service at this moment.';
const WESTY_QUEUE_STUCK_ALARM_SECONDS = 15 * 60;
const WESTY_QUEUE_LIVE_ALARM_SECONDS = 180 * 60;

function westy_queue_reason(string $code): string
{
    return [
        'none' => 'Ready for Westy.',
        'policy_restricted' => 'This action is disabled in your Westy settings.',
        'queue_disabled' => 'Your administrator has not enabled alert queues yet.',
        'storage_unavailable' => 'Queue storage is not ready. Ask your administrator to finish setup.',
        'workflow_disabled' => 'The Safeharbor ticket integration is not enabled.',
        'managed_access_unavailable' => 'Workspace or client access needs attention. Check the MSP account and client setup before retrying.',
        'tenant_not_enabled' => 'Westy is not enabled for this support team.',
        'identity_missing' => 'This client needs a verified permanent identity.',
        'client_not_enabled' => 'This client is not in the approved Westy scope.',
        'client_stopped' => "Westy is paused for this client. An administrator can resume it on the client's Autonomy page.",
        'device_not_enabled' => 'This computer is not in the approved Westy scope.',
        'device_unavailable' => 'This computer is no longer available to this support team.',
        'device_offline' => 'This computer is offline or live command connectivity is unavailable. Retry when it reconnects.',
        'skipping_baseline' => 'Finishing the handoff for the skipped baseline case.',
        'observing_baseline' => 'Waiting for baseline monitoring to confirm recovery. Other computers can continue.',
        'terminal_offline' => 'The Windows SYSTEM runtime is unavailable. This computer is held while other computers continue; Westy will check again when it reconnects.',
        'unsupported_device' => 'This computer cannot run the reviewed Windows diagnostics.',
        'alert_changed' => 'The original alert or its client, computer, or monitoring rule changed. A technician must review it.',
        'alert_resolved' => 'This alert was already resolved before Westy started. No repair is claimed.',
        'existing_session' => 'An earlier Westy session still needs attention. Finish or stop it before starting a queue.',
        'device_busy' => 'An earlier command needs a confirmed result or technician reconciliation.',
        'schedule_wait' => 'Waiting for a scheduled script to finish.',
        'queue_reserved' => 'A Westy queue already reserves this team. Open it to resume or stop it.',
        'permission_changed' => 'The staff account, automatic-check permission, or assistant approval needs review.',
        'approved' => 'Approved. Westy will recheck the current conditions before sending this action.',
        'working' => 'Westy is working on the current alert and checking for verified recovery.',
        'awaiting_approval' => 'This computer is waiting for approval. Westy can continue on other computers.',
        'memory_test_open' => 'This computer already has a memory test that has not ended. Decline this one, or cancel the other one in its case first.',
        'approval_expired' => 'This approval expired or its conditions changed. Review a fresh proposal before continuing.',
        'approval_denied' => 'You declined this action. A technician can review the saved evidence and take over the ticket.',
        'paused' => 'Paused. No new commands will start; already delivered work remains tracked.',
        'stopping' => 'Stopping. Unsent work is cancelled and native commands are told to stop. Already delivered work stays tracked for human review.',
        'skipping' => 'Skipping after already delivered work finishes.',
        'stopped' => 'Stopped. No further alerts will start.',
        'skipped' => 'Skipped by a support technician.',
        'seen' => 'The read-only check finished. No repair was needed.',
        'self_recovered' => 'The alert cleared on its own. Westy changed nothing.',
        'self_recovered_handoff' => 'The alert cleared after the handoff. Nobody had worked the ticket, so Westy closed it.',
        'verified' => 'Fresh monitoring verified recovery of the original alert.',
        'needs_human' => 'A technician needs to continue this item. The saved evidence is available.',
        'mac_services' => 'Westy read the Mac service list. A technician should review the findings.',
        'mac_no_answer' => 'The Mac did not answer the services read. A technician should check the computer.',
        'mac_services_error' => 'Westy encountered an internal error during the Mac services read. A technician should review the case.',
        'execution_unknown' => 'A command outcome was unknown. A technician needs to review this case and the saved command history.',
        'time_limit' => 'The time limit was reached. A technician needs to review the saved evidence.',
        'handoff_pending' => 'Waiting for Safeharbor to confirm ticket ownership or the final handoff.',
        'complete' => 'Queue finished. Review any deferred items or technician handoffs below.',
    ][$code] ?? 'Westy stopped safely. A technician needs to review this item.';
}

function westy_queue_client_paused(PDO $pdo,int $clientId,bool $lock=false):bool
{
    require_once __DIR__.'/westy_stop.php';
    return (westy_client_policy_row($pdo,$clientId,$lock)['row']['stopped_at']??null)!==null;
}

/** Individual reasons replace the old combined missing-identity banner. */
function westy_workflow_readiness(array $alert, array $config, bool $storage = true, bool $managedAdmitted = false): array
{
    $reasons = [];
    if (!$storage) $reasons[] = 'storage_unavailable';
    if (($config['enabled'] ?? false) !== true) $reasons[] = 'workflow_disabled';
    if (($config['managed_providers_enabled'] ?? false) === true
        && !in_array($alert['tenant_slug'] ?? '', ['8west', 'internal'], true)) {
        if (!$managedAdmitted) $reasons[] = 'managed_access_unavailable';
        return $reasons;
    }
    if (!in_array($alert['tenant_slug'] ?? null, $config['tenant_slugs'] ?? [], true)) $reasons[] = 'tenant_not_enabled';
    if (!westy_workflow_uuid_valid($alert['suite_customer_id'] ?? null)) $reasons[] = 'identity_missing';
    elseif (!in_array($alert['suite_customer_id'], $config['customer_ids'] ?? [], true)) $reasons[] = 'client_not_enabled';
    $ids = $config['agent_ids'] ?? [];
    if (!is_array($ids) || !array_is_list($ids) || !$ids || count($ids) > 1000
        || count(array_filter($ids, static fn($id) => is_int($id) && $id > 0)) !== count($ids)
        || !in_array((int)($alert['agent_id'] ?? 0), $ids, true)) $reasons[] = 'device_not_enabled';
    return $reasons;
}

/** No queue setting or YOLO mode can add an automatically executable command. */
function westy_queue_script_automatic(string $script): bool
{
    return in_array($script, westy_workflow_checks(), true)||endpoint_shell_script_plan($script)!==null;
}

/** A v2 action needs its bound independent review; it cannot fall through to a v1 allowlist. */
function westy_queue_probe_automatic(PDO $pdo,int $sid,int $probeId,string $script):bool
{
    require_once __DIR__.'/endpoint_terminal_alert.php';
    return endpoint_terminal_alert_automatic($pdo,$sid,$probeId,$script);
}

/** Reviewed copy is tied to the existing recipe, never supplied by the model. */
function westy_queue_impact(string $kind, string $rule, string $script = ''): string
{
    if ($kind === 'probe' && str_contains($script, "check='memory_test_schedule'")) {
        require_once __DIR__.'/westy_memory_test.php';
        if (westy_memory_identity($script) === 'schedule') return WESTY_MEMORY_CARD;
    }
    if ($kind === 'recipe') {
        require_once __DIR__.'/script_catalog.php';
        foreach (MP_DATA_DRIVE_LETTERS as $letter) {
            if ($rule === "disk_pct:$letter:" || $rule === "disk_free_gb:$letter:") {
                return 'Permanently removes Recycle Bin items that were deleted more than 30 days ago on this drive. They cannot be restored.';
            }
        }
        foreach (MP_UPDATE_SERVICES as $name=>$entry) {
            if ($rule==='svc_running:'.$name) return 'Sets the disabled '.$entry['label'].' service to Manual, starts it, and checks its local interface. If recovery cannot be verified, the reviewed undo restores Disabled.';
        }
        foreach (MP_RESTART_SERVICES as $name=>$entry) {
            if ($rule === 'svc_running:'.$name) {
                return 'Starts the '.$entry['label'].' service if it has stopped and is set to start automatically, and restarts it only if it does not come up. It never changes how the service starts and never stops another service. There is no automatic rollback. If '.$entry['symptom'].' does not recover, a technician must inspect the service.';
            }
        }
    }
    if ($kind === 'recipe') return match (mp_catalog_device_wide_metric($rule) ?? $rule) {
        'mem' => 'If a listed Windows helper uses at least 500 MB and 15% of installed memory, Westy ends that one helper or restarts Windows Search. Search or management queries may pause briefly. The WMI and compatibility helpers start again by themselves. If the Windows Search restart fails, check the service.',
        'cpu' => 'Westy acts only if measured processes together use at least 75% of total CPU over 10 seconds. One listed Windows helper must use at least 25% and more than every other process after each share is rounded down to a whole percent. If that helper still uses at least 25% on a five-second recheck, Westy ends it or restarts Windows Search. Search or management queries may pause briefly. The WMI and compatibility helpers start again by themselves. If the Windows Search restart fails, check the service.',
        'custom_component_cleanup_due:C:' => 'Runs Windows component store cleanup (DISM) on this computer. It can take 30 minutes or more and slow the computer while it runs. Older versions of updated Windows components are removed, so some installed updates can no longer be uninstalled. This cannot be undone.',
        'custom_restart_overdue_days:Windows' => 'A person must restart this computer. Updates finish the next time it is restarted.',
        'custom_print_jobs_stuck:Spooler' => 'Stops and restarts the Print Spooler. Every pending print job on this computer is discarded for every user. This cannot be undone. People must print again.',
        'svc_running:Spooler' => 'Restarts the Windows Print Spooler. Printing pauses during the restart. There is no automatic rollback; if printing does not recover, a technician must inspect the service and pending print jobs.',
        'disk_pct:C:', 'disk_free_gb:C:' => 'Deletes files older than seven days from Windows Temp and signed-out workstation users\' Temp folders. A recent entry or a file in use keeps the whole folder. On servers, only files directly in Windows Temp are eligible. Deleted files cannot be restored. To let this run by itself for this client, an administrator can allow it on the client\'s Autonomy tab.',
        'av_signature_age_days:Microsoft Defender Antivirus' => 'Updates Microsoft Defender antivirus signatures and uses network bandwidth. This action does not provide a rollback. A technician must investigate if the update fails or protection remains unhealthy.',
        default => 'The impact and reversal of this operation have not been independently verified. Decline and request technician review if either is unclear.',
    };
    return 'Review the exact command and the reason below. This action needs human approval because of its effects or because independent review could not establish them. Decline if the target, impact or reversal is unclear.';
}

function westy_queue_selection(array $ids): array
{
    if (!$ids || count($ids) > WESTY_QUEUE_LIMIT) throw new InvalidArgumentException('Choose between 1 and 50 alerts.');
    foreach ($ids as $id) if (!is_int($id) || $id < 1) throw new InvalidArgumentException('Choose valid alerts.');
    if (count(array_unique($ids)) !== count($ids)) throw new InvalidArgumentException('An alert can appear only once in a queue.');
    return array_values($ids);
}

function westy_queue_approval_matches(array $approval, string $hash, string $policy, ?int $jobId = null, ?int $now = null): bool
{
    $now ??= time();
    return in_array($approval['status'] ?? '', $jobId === null ? ['pending','approved'] : ['approved','consumed'], true)
        && strtotime(($approval['expires_at'] ?? '') . ' UTC') > $now
        && hash_equals((string)$approval['script_sha256'], hash('sha256', (string)$approval['script']))
        && hash_equals((string)$approval['script_sha256'], $hash)
        && hash_equals((string)$approval['policy_sha256'], $policy)
        && (($approval['status'] ?? '') !== 'consumed' || (int)($approval['job_id'] ?? 0) === $jobId);
}
