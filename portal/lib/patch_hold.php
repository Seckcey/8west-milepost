<?php
/** Display evidence from rollout decisions. All stored times are UTC. */
declare(strict_types=1);

const PATCH_HOLD_ACTION = 'patch_rollout_target_hold';
const PATCH_HOLD_JSON = JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
const PATCH_HOLD_TARGET_REASONS = [
    'client_stopped', 'updates_stopped', 'updates_paused', 'offline', 'install_open', 'earlier_command',
    'apps_window', 'scan_wait', 'restart_grace', 'restart_window', 'restart_boot_check', 'restart_person',
    'restart_busy', 'restart_policy', 'app_restart_scan', 'restart_warning', 'restart_queued',
    'updates_stopped_all', 'kb_blocked', 'restart_plan',
];

function patch_hold_make(string $reason, ?int $untilTs = null): array
{
    return ['reason'=>$reason, 'until'=>$untilTs === null ? null : gmdate('Y-m-d H:i:s', $untilTs)];
}

function patch_hold_timestamp(mixed $value): bool
{
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $value)) return false;
    $ts = strtotime($value . ' UTC');
    return $ts !== false && gmdate('Y-m-d H:i:s', $ts) === $value && !str_starts_with($value, '0000');
}

function patch_hold_event_decode(int $rolloutId, string $detail): ?array
{
    $prefix = "rollout#$rolloutId ";
    if ($rolloutId < 1 || $rolloutId > 4294967295 || !str_starts_with($detail, $prefix) || mb_strlen($detail) > 512) return null;
    $e = json_decode(substr($detail, strlen($prefix)), true);
    if (!is_array($e) || count($e) !== 7 || !is_int($e['target'] ?? null) || $e['target'] <= 0 || $e['target'] > 4294967295
        || !in_array($e['state'] ?? null, ['held','resumed'], true)
        || !in_array($e['reason'] ?? null, PATCH_HOLD_TARGET_REASONS, true)
        || !patch_hold_timestamp($e['since'] ?? null) || !patch_hold_timestamp($e['observed_at'] ?? null)
        || $e['since'] > $e['observed_at'] || !array_key_exists('until', $e)
        || ($e['until'] !== null && !patch_hold_timestamp($e['until']))
        || !is_string($e['result'] ?? null) || mb_strlen($e['result']) > 160
        || (($e['state'] === 'held') !== ($e['result'] === ''))) return null;
    return $e;
}

/** An unchanged wait costs no audit row. A revised deadline belongs to the same episode. */
function patch_hold_event_next(?array $previous, int $targetId, ?array $hold, string $observedAt, string $resultIfResumed): ?array
{
    $wasHeld = ($previous['target'] ?? null) === $targetId && $previous['state'] === 'held';
    if (!$wasHeld && $hold === null) return null;
    // MySQL can return fractional UTC seconds. Round a deadline up before comparing episodes.
    if (is_string($hold['until'] ?? null) && preg_match('/^(.{19})\.(\d{1,6})$/D', $hold['until'], $parts)
        && patch_hold_timestamp($parts[1])) {
        $roundUp = (int)$parts[2] > 0 ? 1 : 0;
        $hold['until'] = gmdate('Y-m-d H:i:s', strtotime($parts[1].' UTC') + $roundUp);
    }
    $same = $wasHeld && $hold !== null && $previous['reason'] === $hold['reason'];
    if ($same && $previous['until'] === $hold['until']) return null;
    if (($previous['target'] ?? null) === $targetId) $observedAt = max($observedAt, $previous['observed_at']);
    $source = $hold ?? $previous;
    $event = [
        'state'=>$hold === null ? 'resumed' : 'held', 'target'=>$targetId, 'reason'=>$source['reason'],
        'since'=>$same || $hold === null ? $previous['since'] : $observedAt, 'until'=>$source['until'],
        'observed_at'=>$observedAt, 'result'=>'',
    ];
    if ($hold === null) {
        $result = trim((string)preg_replace('/[\p{C}\s]+/u', ' ', $resultIfResumed));
        $event['result'] = $result === '' ? 'no result recorded' : mb_substr($result, 0, 160);
        // Quotes and backslashes expand in JSON. Leave room for the largest rollout id and
        // shorten the text before encoding so the 512-character audit column never cuts JSON.
        $excess = mb_strlen('rollout#4294967295 ' . json_encode($event, PATCH_HOLD_JSON)) - 512;
        if ($excess > 0) $event['result'] = mb_substr($event['result'], 0, mb_strlen($event['result']) - $excess);
    }
    return $event;
}

function patch_hold_result(string $state, string $lastError, bool $restartQueued): string
{
    return match ($state) {
        'installing' => 'install started',
        'verified' => 'nothing left to install',
        'installed' => $restartQueued ? 'restart queued' : 'installed, waiting for scan',
        'failed' => $lastError === '' ? 'failed' : mb_substr('failed: ' . $lastError, 0, 160),
        default => 'waiting for the next rollout check',
    };
}

function patch_hold_restart_outcome(?array $event, string $state, bool $restartLinked, ?array $expired): ?array
{
    if (($event['state'] ?? null) !== 'resumed' || !in_array($event['result'] ?? null, ['restart queued','restart sent'], true)
        || $state !== 'installed' || $restartLinked || !patch_hold_timestamp($expired['finished_at'] ?? null)
        || !patch_hold_timestamp($event['observed_at'] ?? null) || $expired['finished_at'] < $event['observed_at']) return null;

    return match ($expired['kind'] ?? null) {
        'updates_stopped_all', 'updates_stopped', 'updates_paused', 'client_stopped', 'kb_blocked', 'restart_plan', 'restart_policy' => [
            'waiting'=>true, 'hold'=>patch_hold_make($expired['kind']) + ['since'=>$expired['finished_at']],
            'result'=>'Restart held. ' . patch_hold_text(patch_hold_make($expired['kind']), [])['reason'],
        ],
        'held' => ['waiting'=>true, 'hold'=>patch_hold_make('restart_window') + ['since'=>$expired['finished_at']],
            'result'=>'restart sent, then held: the maintenance window had closed before the computer picked it up'],
        'busy' => ['waiting'=>true, 'hold'=>patch_hold_make('restart_busy') + ['since'=>$expired['finished_at']],
            'result'=>'restart held: another job may still be running'],
        'warning' => ['waiting'=>true, 'hold'=>patch_hold_make('restart_warning') + ['since'=>$expired['finished_at']],
            'result'=>'restart held: the job did not include the required 5-minute warning'],
        'person' => ['waiting'=>true, 'hold'=>patch_hold_make('restart_person') + ['since'=>$expired['finished_at']],
            'result'=>'restart held: a person must restart this computer'],
        'already_done' => ['waiting'=>false, 'hold'=>null,
            'result'=>'restart not needed: this computer was already restarted after the updates'],
        default => null,
    };
}

function patch_hold_plan_reason(array $rollout, array $healthView, ?array $pauseAudit, int $nowTs): ?array
{
    if ($rollout['status'] === 'paused') {
        return patch_hold_make('plan_paused') + ['since'=>$pauseAudit['created_at'] ?? null, 'by'=>$pauseAudit['name'] ?? null];
    }
    if ($rollout['status'] !== 'running') return null;
    if (!empty($healthView['held'])) return patch_hold_make('stage_health') + ['since'=>$healthView['started_at'] ?? null];
    $start = $rollout['ring_started_at'] ?? null;
    if (empty($rollout['current_ring']) || !patch_hold_timestamp($start) || ($rollout['ring_target_count'] ?? null) === 0) return null;
    $until = strtotime($start . ' UTC') + 60 * (int)$rollout['advance_after_min'];
    return $nowTs < $until ? patch_hold_make('stage_soak', $until) + ['since'=>$start] : null;
}

/** One vocabulary for plan, computer and former-hold explanations. */
function patch_hold_text(array $hold, array $ctx): array
{
    $ring = $ctx['current_ring'] ?? '';
    $stage = ['canary'=>'Test computers', 'early'=>'Early group', 'broad'=>'Everyone', 'server'=>'Servers'][$ring] ?? $ring;
    $until = isset($hold['until']) ? $hold['until'] . ' UTC' : null;
    $wait = (int)($ctx['advance_after_min'] ?? 0);
    $grace = isset($ctx['grace_min']) ? (int)$ctx['grace_min'] . ' minutes' : 'a grace period';
    $who = empty($hold['by']) ? '' : ' by ' . $hold['by'];
    $when = empty($hold['since']) ? '' : ' at ' . $hold['since'] . ' UTC';
    [$reason,$release] = match ($hold['reason']) {
        'plan_paused' => ["This plan is paused$who$when.", 'Resumes when an administrator presses Start.'],
        'plan_stopped' => ['This plan is stopped. It does not resume.', 'Create a new plan for the remaining computers.'],
        'stage_soak' => ["Waiting for the $stage stage to finish its $wait-minute wait.",
            $until === null ? 'Resumes when the stage wait ends.' : "Can advance on the next rollout check at or after $until if the stage is ready."],
        'stage_health' => ["Held because computers in the $stage stage have open or acknowledged alerts.",
            'Resumes when those alerts are closed. Checked again every 15 minutes. No end date.'],
        'stage_waiting' => $stage === ''
            ? ['Waiting for this stage to enroll its computers.', 'Starts on the next rollout check.']
            : ["Waiting for the $stage stage to finish first.", 'Starts when that stage is done.'],
        'client_stopped' => ['Westy is stopped for this client.', "Resumes when an administrator presses Resume Westy for this client on the client's page."],
        'updates_stopped' => ['Updates are stopped for this client.', 'Resumes when an administrator presses Resume updates.'],
        'updates_stopped_all' => ['Automatic updates are stopped for all computers.', 'An administrator can resume updates on the Updates page.'],
        'kb_blocked' => [empty($ctx['blocked_kbs']) ? 'An update for this computer is blocked.'
            : 'The following updates are blocked on this computer. ' . implode(', ', $ctx['blocked_kbs']) . '.',
            'An administrator can unblock it on the Updates page.'],
        'restart_plan' => ['The update plan is not running.', 'Only a running plan can schedule another restart.'],
        'updates_paused' => ['Updates are paused for this client.', $until === null
            ? 'Resumes when an administrator presses Resume updates.' : "Expires at $until, or sooner if an administrator presses Resume updates."],
        'offline' => ['This computer is offline.', 'Resumes when it checks in.'],
        'install_open' => ['Another update install is already running on this computer.', 'Resumes when it finishes.'],
        'earlier_command' => ['An earlier command expired with no result.', 'Open the computer to see how to release it.'
            . ($until === null ? '' : " The hold ends by itself by $until at the latest.")],
        'apps_window', 'restart_window' => [
            $hold['reason'] === 'apps_window' ? 'App updates wait for a maintenance window.' : 'Restart waits for a maintenance window.',
            ($ctx['has_window'] ?? true) === false ? (isset($ctx['window_id'])
                ? 'The selected window must be enabled and allow restarts before this can resume.'
                : 'No maintenance window is set for this work. Add or enable one covering this computer to resume.')
                : (empty($ctx['window_name']) ? 'Resumes in the next maintenance window covering this computer.'
                    : 'Resumes in the next maintenance window (' . $ctx['window_name'] . ').'),
        ],
        'scan_wait' => ['Updates installed. Waiting for the computer to report its update scan.', $until === null
            ? 'Resumes when the scan arrives. No install completion time was recorded.' : "Marked failed if no scan arrives by $until."],
        'restart_grace' => ["Restart waits $grace after install so people can save their work.", $until === null
            ? 'Restarts inside a maintenance window after the grace period.' : "Earliest restart at $until, inside a maintenance window."],
        'restart_boot_check' => ["Checking the computer's last restart before restarting it.", 'Checked again within 15 minutes.'],
        'restart_queued' => ['Restart queued. Waiting for the computer to confirm it has not already restarted.',
            'Milepost checks again before sending the restart.'],
        'restart_person' => ['Updates are installed. A person must restart this computer.', 'Finishes after the next restart.'],
        'restart_busy' => ['Another job or restart may still be in progress.', 'Milepost checks again before installing updates or scheduling a restart.'],
        'restart_warning' => ['The queued restart did not include the required 5-minute warning.',
            'Milepost will schedule a replacement with the full warning when the computer is eligible.'],
        'app_restart_scan' => ['Apps are up to date. Waiting for Windows to report whether it needs a restart.',
            $until === null ? 'Waiting for a Windows update scan.' : "Finishes without a restart if no scan arrives by $until."],
        'restart_policy' => ['The restart rule could not be read.', 'Milepost checks the rule again on the next update check.'],
    };
    return ['reason'=>$reason, 'release'=>$release];
}
