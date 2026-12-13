<?php
/** Decisions and wording only. No configuration, clock, or database needed. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/../lib/patch_hold.php';

function hold_check(bool $condition, string $description): void
{
    if (!$condition) throw new RuntimeException($description);
}

$start = '2026-12-07 13:00:00';
$next = '2026-12-07 13:15:00';
$end = '2026-12-07 14:00:00';
$deadline = strtotime($end . ' UTC');
$pause = patch_hold_make('updates_paused', $deadline);
$first = patch_hold_event_next(null, 7, $pause, $start, '');
hold_check($first === ['state'=>'held', 'target'=>7, 'reason'=>'updates_paused', 'since'=>$start,
    'until'=>$end, 'observed_at'=>$start, 'result'=>''], 'first observation records the computer and UTC times');
$detail = static fn(array $e): string => 'rollout#42 ' . json_encode($e, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
hold_check(patch_hold_event_decode(42, $detail($first)) === $first, 'valid event round trip');
foreach (['{}', 'rollout#42 legacy', 'rollout#42 []', 'rollout#42 {'] as $bad) {
    hold_check(patch_hold_event_decode(42, $bad) === null, 'reject incomplete and legacy records');
}
hold_check(patch_hold_event_decode(4, $detail($first)) === null, 'rollout prefix must match exactly');
foreach ([['target'=>'7'], ['target'=>0], ['target'=>4294967296], ['state'=>'stopped'], ['reason'=>'plan_paused'],
          ['since'=>'yesterday'], ['until'=>'2026-02-30 00:00:00'], ['observed_at'=>'2026-12-07T13:00:00Z'],
          ['observed_at'=>'2026-12-01 10:00:00'], ['result'=>'install started']] as $change) {
    hold_check(patch_hold_event_decode(42, $detail(array_replace($first, $change))) === null, 'reject invalid event fields');
}
$missing = $first;
unset($missing['until']);
hold_check(patch_hold_event_decode(42, $detail($missing)) === null, 'an explicit null is different from a missing field');
hold_check(patch_hold_event_next($first, 7, $pause, $next, '') === null, 'no duplicate hold');
$changed = patch_hold_event_next($first, 7, patch_hold_make('updates_paused', $deadline + 60), $next, '');
hold_check($changed['since'] === $start && $changed['until'] === '2026-12-07 14:01:00' && $changed['observed_at'] === $next, 'a new end keeps the original start');
$offline = patch_hold_event_next($changed, 7, patch_hold_make('offline'), $next, '');
hold_check($offline['reason'] === 'offline' && $offline['since'] === $next && $offline['until'] === null, 'a new reason starts a new hold');
$resumed = patch_hold_event_next($offline, 7, null, $end, 'install started');
hold_check($resumed['state'] === 'resumed' && $resumed['since'] === $next && $resumed['reason'] === 'offline'
    && $resumed['observed_at'] === $end && $resumed['result'] === 'install started', 'released hold records its actual result');
hold_check(patch_hold_event_next($resumed, 7, null, $end, '') === null && patch_hold_event_next(null, 7, null, $end, '') === null,
    'a step with no previous hold writes nothing');
hold_check(patch_hold_event_next($offline, 8, null, $end, 'install started') === null, 'another target cannot release this hold');
hold_check(patch_hold_event_next($resumed, 7, patch_hold_make('offline'), $end, '')['since'] === $end, 'a later episode starts afresh');
$unknown = patch_hold_event_next($offline, 7, null, $end, '');
hold_check(patch_hold_event_decode(42, $detail($unknown)) === $unknown && $unknown['result'] === 'no result recorded',
    'an unavailable outcome remains readable without inventing success');

$sent = ['result'=>'restart sent'] + $resumed;
$finished = '2026-12-07 14:00:01';
$expired = ['kind'=>'held', 'finished_at'=>$finished];
hold_check(patch_hold_restart_outcome($sent, 'installed', false, $expired) === [
    'waiting'=>true, 'hold'=>patch_hold_make('restart_window') + ['since'=>$finished],
    'result'=>'restart sent, then held: the maintenance window had closed before the computer picked it up',
], 'a claim after the window closes starts a new wait at expiry');
hold_check(patch_hold_restart_outcome($sent, 'installed', false, ['kind'=>'person', 'finished_at'=>$finished]) === [
    'waiting'=>true, 'hold'=>patch_hold_make('restart_person') + ['since'=>$finished],
    'result'=>'restart held: a person must restart this computer',
], 'a server refused at claim waits for a person even before the next tick');
hold_check(patch_hold_restart_outcome($sent, 'installed', false, ['kind'=>'warning', 'finished_at'=>$finished]) === [
    'waiting'=>true, 'hold'=>patch_hold_make('restart_warning') + ['since'=>$finished],
    'result'=>'restart held: the job did not include the required 5-minute warning',
], 'an old warning is replaced on the next eligible tick');
hold_check(patch_hold_restart_outcome($sent, 'installed', false, ['kind'=>'busy', 'finished_at'=>$finished]) === [
    'waiting'=>true, 'hold'=>patch_hold_make('restart_busy') + ['since'=>$finished],
    'result'=>'restart held: another job may still be running',
], 'a busy claim is a wait even before the next tick');
foreach (['updates_stopped_all','updates_stopped','updates_paused','client_stopped','kb_blocked','restart_plan','restart_policy'] as $code) {
    $outcome = patch_hold_restart_outcome(['result'=>'restart queued'] + $resumed, 'installed', false,
        ['kind'=>$code,'finished_at'=>$finished]);
    hold_check($outcome['waiting'] && $outcome['hold'] === patch_hold_make($code) + ['since'=>$finished]
        && str_contains($outcome['result'], patch_hold_text(patch_hold_make($code), [])['reason']),
        "show the specific $code hold before the next tick");
}
hold_check(patch_hold_restart_outcome($sent, 'installed', false, ['kind'=>'already_done', 'finished_at'=>$end]) === [
    'waiting'=>false, 'hold'=>null, 'result'=>'restart not needed: this computer was already restarted after the updates',
], 'a restart found unnecessary in the same second as the resume stays in history');
foreach ([
    'missing event'=>[null, 'installed', false, $expired],
    'held event'=>[['state'=>'held'] + $sent, 'installed', false, $expired],
    'another result'=>[$resumed, 'installed', false, $expired],
    'invalid resume time'=>[['observed_at'=>'invalid'] + $sent, 'installed', false, $expired],
    'another target state'=>[$sent, 'verified', false, $expired],
    'linked restart'=>[$sent, 'installed', true, $expired],
    'no expiry'=>[$sent, 'installed', false, null],
    'unknown expiry kind'=>[$sent, 'installed', false, ['kind'=>'other'] + $expired],
    'invalid expiry time'=>[$sent, 'installed', false, ['finished_at'=>'2026-02-30 00:00:00'] + $expired],
    'expiry before resume'=>[$sent, 'installed', false, ['finished_at'=>$next] + $expired],
] as $case=>$args) {
    hold_check(patch_hold_restart_outcome(...$args) === null, "$case leaves the recorded result alone");
}

foreach ([['installing','',false,'install started'], ['verified','',false,'nothing left to install'],
          ['installed','',true,'restart queued'], ['installed','',false,'installed, waiting for scan'],
          ['failed','scan timed out',false,'failed: scan timed out']] as [$state,$error,$queued,$expected]) {
    hold_check(patch_hold_result($state, $error, $queued) === $expected, 'result describes the step taken');
}
$long = patch_hold_event_next(null, 4294967295, patch_hold_make('restart_boot_check', $deadline), $start, '');
foreach ([str_repeat('"', 220), str_repeat("\\", 220), str_repeat("é🙂\n", 160)] as $error) {
    $event = patch_hold_event_next($long, 4294967295, null, $next, $error);
    $encoded = str_replace('rollout#42 ', 'rollout#4294967295 ', $detail($event));
    hold_check(mb_strlen($event['result']) <= 160 && mb_strlen($encoded) <= 512
        && patch_hold_event_decode(4294967295, $encoded) === $event, 'bounded audit detail remains valid JSON');
}

$rollout = ['status'=>'running', 'current_ring'=>'canary', 'ring_started_at'=>$start, 'advance_after_min'=>60];
$pausedBy = ['name'=>'Pat', 'created_at'=>$next];
$now = strtotime($next . ' UTC');
$plan = patch_hold_plan_reason(['status'=>'paused'] + $rollout, ['held'=>true], $pausedBy, $now);
hold_check($plan['reason'] === 'plan_paused' && $plan['since'] === $next, 'staff pause wins over health and soak');
$text = patch_hold_text($plan, $rollout);
hold_check(str_contains($text['reason'], 'Pat') && str_contains($text['reason'], $next) && str_contains($text['release'], 'Start'), 'pause names the actor, time, and actual control');
hold_check(patch_hold_plan_reason($rollout, ['held'=>true,'started_at'=>$next], null, $now)['reason'] === 'stage_health', 'health wins over soak');
$soak = patch_hold_plan_reason($rollout, [], null, $now);
hold_check($soak['reason'] === 'stage_soak' && $soak['until'] === $end, 'soak ends at stage start plus the configured wait');
$soakRelease = patch_hold_text($soak, $rollout)['release'];
hold_check(str_contains($soakRelease, $end) && str_contains($soakRelease, 'rollout check'),
    'the deadline makes a stage eligible for its next tick');
hold_check(patch_hold_plan_reason($rollout, [], null, $deadline) === null, 'soak ends at its exact deadline');
hold_check(patch_hold_plan_reason(['status'=>'completed'] + $rollout, ['held'=>true], null, $now) === null, 'finished plans have no active wait');
foreach (['plan_paused','plan_stopped','stage_health','stage_soak','stage_waiting','client_stopped','updates_stopped',
          'updates_paused','offline','install_open','earlier_command','apps_window','scan_wait','restart_grace',
          'restart_window','restart_boot_check','restart_queued','restart_person','restart_busy','restart_policy','app_restart_scan',
          'restart_warning','updates_stopped_all','kb_blocked','restart_plan'] as $code) {
    foreach ([null, $deadline] as $until) {
        $text = patch_hold_text(patch_hold_make($code, $until), $rollout);
        hold_check(trim($text['reason']) !== '' && trim($text['release']) !== '', "explain $code with and without an end");
    }
}
$person = patch_hold_make('restart_person');
hold_check(str_contains(patch_hold_text(patch_hold_make('kb_blocked'), ['blocked_kbs'=>['KB123456']])['reason'],'KB123456'),
    'the blocked computer identifies the number that staff can unblock');
hold_check(patch_hold_text(patch_hold_make('restart_queued'), []) === [
    'reason'=>'Restart queued. Waiting for the computer to confirm it has not already restarted.',
    'release'=>'Milepost checks again before sending the restart.',
], 'the queue is still waiting for evidence');
hold_check(patch_hold_restart_outcome(['result'=>'restart queued'] + $resumed, 'installed', false, $expired)['hold']['reason'] === 'restart_window',
    'a queued restart can still expire before pickup');
foreach (['restart_busy','restart_policy','app_restart_scan','restart_warning','restart_queued',
          'updates_stopped_all','kb_blocked','restart_plan'] as $code) {
    $event = patch_hold_event_next(null, 7, patch_hold_make($code), $start, '');
    hold_check(patch_hold_event_decode(42, $detail($event)) === $event, "$code survives the audit round trip");
}
$waiting = patch_hold_event_next(null, 7, $person, $start, '');
hold_check(patch_hold_event_decode(42, $detail($waiting)) === $waiting, 'a personal restart wait survives the audit round trip');
hold_check(patch_hold_text($person, ['has_window'=>false]) === [
    'reason'=>'Updates are installed. A person must restart this computer.',
    'release'=>'Finishes after the next restart.',
], 'a personal restart never promises a maintenance window');
$window = patch_hold_make('apps_window');
hold_check(str_contains(patch_hold_text($window, ['has_window'=>false])['release'], 'No maintenance window'), 'missing window needs a specific action');
hold_check(str_contains(patch_hold_text($window, ['has_window'=>true,'window_name'=>'Office hours'])['release'], 'Office hours'), 'name the selected window');
hold_check(str_contains(patch_hold_text($window, ['has_window'=>false,'window_id'=>8])['release'], 'selected window'),
    'when a specific window is unavailable an unrelated window cannot release the hold');
echo "Patch hold tests passed\n";
