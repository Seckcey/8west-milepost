<?php
/** Tenant-scoped read models and plain-language projections; output is loaded separately. */
declare(strict_types=1);
require_once __DIR__ . '/script_run_create.php';

final class ScriptRunNotFound extends RuntimeException {}

function script_run_filter(mixed $filter): string
{
    if (!is_string($filter) || !in_array($filter, ['all','failed','unknown','waiting','succeeded','skipped','not_started'], true)) {
        throw new InvalidArgumentException('Choose a result filter from the list.');
    }
    return $filter;
}

function script_run_reason(string $reason): string
{
    return match ($reason) {
        'offline' => 'Offline when the run was created',
        'platform_not_allowed' => 'This saved script requires Windows',
        'unknown_platform' => 'The computer has not reported its operating system',
        'capability_missing', 'capability_changed' => 'The computer cannot currently run this script',
        'agent_version_unsupported' => 'Update the computer’s agent before running this script',
        'computer_busy' => 'Another job is queued or running on this computer',
        'execution_guard_deny' => 'Execution guard is set to Deny because earlier work has an unknown result. The person who started the run and the person who resumed or released it each have their own settings.',
        'script_review_required' => 'The current script needs approval. Review it in Approvals.',
        'script_version_changed' => 'The script changed. Review and use the latest approved version.',
        'script_approval_unavailable' => 'Script approval is currently unavailable',
        'script_withdrawn' => 'Script withdrawn',
        'admission_access_changed' => 'The person who resumed or released the run no longer has access. An administrator can resume it.',
        'access_changed', 'tenant_access_changed' => 'Account or computer access changed',
        'credential_changed' => 'Computer re-registered. Its registration or connection key changed; select it again in a new run.',
        'assignment_changed' => 'Computer moved to another client',
        'stopped' => 'Stop is active for this computer',
        'cancelled' => 'Cancelled before starting',
        'deadline' => 'Expired before starting',
        'superseded' => 'Continued in a new run with the latest version',
        'result_timeout' => 'The script may still start or finish later',
        'missing_exit_code' => 'The computer finished without reporting an exit code',
        'output_unavailable' => 'Output no longer available',
        'delivery_inconsistent' => 'Delivery details are unavailable. No automatic repeat will be attempted.',
        '' => '',
        default => 'Waiting for the computer to become available',
    };
}

function script_run_target_view(array $run, array $target): array
{
    $state = $target['state'];
    $category = match ($state) {
        'pending', 'sent' => 'waiting',
        'unavailable' => empty($target['sent_at']) ? 'not_started' : 'unknown',
        default => $state,
    };
    $label = match ($state) {
        'succeeded' => 'Succeeded', 'failed' => 'Failed', 'skipped' => 'Skipped',
        'sent' => 'Sent, waiting for result', 'not_started' => 'Not started',
        'unavailable' => 'Result unavailable',
        'unknown' => $target['result_received_at'] !== null ? 'Finished without an exit code; outcome unknown' : 'Result unknown',
        default => 'Waiting for check-in',
    };
    $reason = script_run_reason((string)$target['reason_code']);
    if ($state === 'pending') {
        if ($reason !== '') $label = 'Waiting';
        elseif ($run['paused_at'] !== null) { $label = 'Waiting: run paused'; $reason = 'Review the results before resuming remaining work.'; }
        elseif ($run['phase'] === 'awaiting_release' || ($run['phase'] === 'pilot' && (int)$run['pilot_agent_id'] !== (int)$target['agent_id'])) {
            $label = 'Waiting for you to run it on the rest';
        }
    }
    if ($state === 'not_started' && in_array($target['reason_code'], ['cancelled','deadline'], true)) $label = $reason;
    return ['agent_id'=>(int)$target['agent_id'], 'name'=>$target['computer_name'], 'client'=>$target['client_name'],
        'category'=>$category, 'label'=>$label, 'reason'=>$reason,
        'exit'=>$target['exit_code'] === null ? null : (int)$target['exit_code'],
        'sent_at'=>$target['sent_at'], 'finished_at'=>$target['finished_at'],
        'output_available'=>!empty($target['output_available'])];
}

/** Caller owns a read transaction so run, target summaries, history and export agree. */
function script_run_read(PDO $pdo, int $id): array
{
    if (!script_runs_storage_available($pdo)) throw new ScriptRunUnavailable('Script run history is currently unavailable.');
    $run = tenant_query($pdo, 'SELECT * FROM script_runs WHERE tenant_id=? AND id=?',
        [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC);
    if (!$run) throw new ScriptRunNotFound('Run not found.');
    $targets = tenant_query($pdo, 'SELECT st.*, CASE WHEN j.id IS NULL THEN 0 ELSE 1 END AS output_available
        FROM script_run_targets st JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id
        LEFT JOIN jobs j ON j.id=st.job_id AND j.agent_id=st.agent_id AND j.script_run_id=st.run_id
        WHERE st.tenant_id=? AND r.tenant_id=? AND st.run_id=? ORDER BY st.agent_id',
        [tenant_require(), tenant_require(), $id])->fetchAll(PDO::FETCH_ASSOC);
    $counts = script_run_outcomes($run, $targets);
    $views = array_map(static fn(array $t): array => script_run_target_view($run, $t), $targets);
    $pilot = null;
    foreach ($views as $row) if ($row['agent_id'] === (int)$run['pilot_agent_id']) $pilot = $row;
    $status = $counts['totals']['pending'] === 0 && $counts['totals']['sent'] === 0
        ? ($counts['totals']['unknown'] > 0 ? 'Finished with unknown results' : ($counts['totals']['failed'] > 0 ? 'Finished with mixed results' : 'Finished'))
        : ($run['paused_at'] !== null ? 'Paused' : ($run['phase'] === 'awaiting_release' ? 'Review the first computer' : 'Sending and waiting for results'));
    $pending = $counts['totals']['pending'] > 0 && $run['closed_at'] === null;
    $history = tenant_query($pdo, 'SELECT id,created_at FROM script_runs WHERE tenant_id=? AND retry_of_run_id=? ORDER BY id',
        [tenant_require(), $id])->fetchAll(PDO::FETCH_ASSOC);
    $current = $pending && $run['script_id'] ? tenant_query($pdo,
        'SELECT * FROM scripts WHERE id=? AND (tenant_id=? OR tenant_id IS NULL)',
        [(int)$run['script_id'], tenant_require()])->fetch(PDO::FETCH_ASSOC) : false;
    $changed = $current && (!hash_equals($run['script_sha256'], hash('sha256', $current['body']))
        || !hash_equals($run['approval_fingerprint'], automation_approval_script_fingerprint($current)));
    return ['run'=>$run,'targets'=>$targets,'rows'=>$views,'pilot'=>$pilot,'totals'=>$counts['totals'],'epoch'=>$counts['epoch'],
        'status'=>$status,'history'=>$history,'active'=>$counts['totals']['pending']+$counts['totals']['sent']>0,
        'can_cancel'=>$pending,'can_pause'=>$pending && $run['paused_at'] === null,
        'can_resume'=>$pending && ($run['paused_at'] !== null || in_array('admission_access_changed',array_column($targets,'reason_code'),true)) && $run['phase'] !== 'awaiting_release',
        'can_release'=>$pending && $run['phase'] === 'awaiting_release','can_latest'=>$pending && $changed];
}

function script_run_snapshot(PDO $pdo, int $id): array
{
    return script_run_retry_transaction($pdo, static fn(): array => script_run_read($pdo, $id));
}

/** The caller has verified the job and target with script_runs_history_filter. Read only its frozen command. */
function script_run_job_command(PDO $pdo, int $id, int $maxChars): ?array
{
    return tenant_query($pdo, 'SELECT script_name, script_risk, SUBSTR(script_body, 1, ?) AS script_body
        FROM script_runs WHERE tenant_id = ? AND id = ?', [$maxChars + 1, tenant_require(), $id])->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** The names of the scripts of these runs, by run. Null stands for no run. @return array<int,string> */
function script_run_names(PDO $pdo, array $runs): array
{
    $runs = array_values(array_unique(array_filter($runs, static fn(mixed $id): bool => $id !== null)));
    return $runs === [] ? [] : tenant_query($pdo, 'SELECT id, script_name FROM script_runs WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($runs), '?')) . ')',
        [tenant_require(), ...$runs])->fetchAll(PDO::FETCH_KEY_PAIR);
}

function script_run_output(PDO $pdo, int $id, int $agentId): array
{
    if (!script_runs_storage_available($pdo)) throw new ScriptRunUnavailable('Output is currently unavailable.');
    $row = tenant_query($pdo, 'SELECT st.computer_name,st.sent_at,st.finished_at,st.exit_code,j.output,j.id AS output_job_id,
        '.(script_runs_launch_column($pdo)?'j.launch':'NULL').' AS launch,
        r.script_name FROM script_run_targets st JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id
        LEFT JOIN jobs j ON j.id=st.job_id AND j.agent_id=st.agent_id AND j.script_run_id=st.run_id
        WHERE st.tenant_id=? AND r.tenant_id=? AND st.run_id=? AND st.agent_id=?',
        [tenant_require(),tenant_require(),$id,$agentId])->fetch(PDO::FETCH_ASSOC);
    if (!$row) throw new ScriptRunNotFound('Output not found.');
    return $row;
}

function script_run_pause(PDO $pdo, int $id, int $actorId, int $revision): array
{
    return script_run_transaction($pdo,$id,static function(array $run,array $targets,array $tenant,string $now) use($pdo,$actorId,$revision): array {
        $actor=tenant_query($pdo,'SELECT * FROM users WHERE tenant_id=? AND id=? FOR UPDATE',[tenant_require(),$actorId])->fetch(PDO::FETCH_ASSOC) ?: [];
        if (!script_run_can_execute($actor,tenant_require())) throw new ScriptRunRefused('Administrator access is required.');
        if ($run['paused_at'] !== null) return ['ok'=>true,'changed'=>false];
        if ((int)$run['revision'] !== $revision || $run['closed_at'] !== null) throw new ScriptRunRefused('The run changed. Refresh its results.');
        $run['paused_at']=$now; $run['pause_reason']='operator';
        script_run_finish($pdo,$run,$targets,$now,true);
        script_run_audit($pdo,$actorId,null,'paused',['run_id'=>(int)$run['id'],'actor_id'=>$actorId,'revision'=>$revision]);
        return ['ok'=>true,'changed'=>true];
    });
}

function script_run_computers(int $count): string
{
    return $count.($count === 1 ? ' computer' : ' computers');
}

function script_run_control_confirmations(array $run, array $targets): array
{
    $pending = array_filter($targets, static fn(array $target): bool => $target['state'] === 'pending');
    $remaining = count($pending);
    // Resuming before the first result still sends only to the first computer.
    $resuming = $run['phase'] === 'pilot'
        ? count(array_filter($pending, static fn(array $target): bool => (int)$target['agent_id'] === (int)$run['pilot_agent_id']))
        : $remaining;
    return ['resume'=>'Resume sending to '.script_run_computers($resuming).'?',
        'release'=>'Run on the remaining '.script_run_computers($remaining).'?'];
}

function script_run_public_snapshot(array $data): array
{
    $admission = json_decode($data['run']['admission_actor_json'],true) ?: [];
    return array_intersect_key($data,array_flip(['rows','pilot','totals','epoch','status','active','can_cancel','can_pause','can_resume','can_release','can_latest']))
        + ['revision'=>(int)$data['run']['revision'],'floor'=>(int)$data['run']['resume_sample_floor'],
            'paused'=>$data['run']['paused_at'] !== null,'admission_name'=>($admission['display_name'] ?? '') ?: 'Administrator',
            'pilot_waiting'=>in_array($data['run']['phase'],['pilot','awaiting_release'],true) && $data['totals']['pending']>0,
            'confirmations'=>script_run_control_confirmations($data['run'], $data['targets'])];
}

function script_run_csv_text(string $text): string
{
    return preg_match('/^[=+\-@\t\r\n＝＋－＠]/u',$text) ? "'" . $text : $text;
}

function script_run_control_error(string $message): string
{
    return match ($message) {
        'script_version_changed','script_review_required','script_approval_unavailable','script_withdrawn' => script_run_reason($message),
        'Run access changed','Run creator changed' => 'Administrator access changed. Refresh this page.',
        'Run cannot continue' => 'There is no remaining work to resume before the deadline.',
        'Acknowledge the pilot outcome before release' => 'Review the first computer’s result and acknowledge it before sending to the rest.',
        'Run is not paused or awaiting an authorized admission actor','Pilot is not awaiting release' => 'The run changed. Refresh this page before continuing.',
        default => $message,
    };
}
