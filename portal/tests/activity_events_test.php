<?php
/**
 * Phase 1.6 — activity-event normalization: portal unit tests. CLI only. HERMETIC and DB-FREE.
 *
 *   php portal/tests/activity_events_test.php
 *
 * lib/activity_events.php is pure (no DB/bootstrap), so this requires the REAL file and feeds
 * fixture rows (shaped like the timeline's SELECT output) through the mappers — asserting the
 * common event shape, the merge/sort ordering (incl. BIGINT ids + same-second cross-source
 * tie-break), the cursor round-trip, and the LEAK PROOF: a mapper handed a row that also carries
 * payload/output/raw-secret columns NEVER emits them.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require_once dirname(__DIR__) . '/lib/activity_events.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

$SENTINEL = 'SECRET_MUST_NOT_LEAK_9f3a';
/** True if the sentinel appears anywhere in an event's emitted values. */
function leaks(array $ev, string $sentinel): bool
{
    foreach ($ev as $v) { if (is_string($v) && strpos($v, $sentinel) !== false) return true; }
    return false;
}
$SHAPE = ['ts','epoch','source','type','title','detail','severity','status','actor','icon','job_id','alert_id','cursor','_rank','_id'];

/* ── A. Job mapper ──────────────────────────────────────────────────────────────────────── */
$job = mp_event_from_job([
    'id' => 42, 'job_type' => 'patch_scan', 'status' => 'done', 'exit_code' => 0,
    'created_at' => '2026-07-18 10:00:00', 'created_by' => 5, 'tool_action_id' => null,
    'action_name' => null, 'au' => 'jsmith', 'an' => 'Jane Smith',
    // hostile extras the mapper must ignore:
    'payload' => $SENTINEL, 'output' => $SENTINEL,
]);
t('A: job shape complete', array_keys($job) === $SHAPE);
t('A: job title uses the safe label', $job['title'] === 'Windows Update scan');
t('A: job severity from status (done=ok)', $job['severity'] === 'ok');
t('A: job detail shows status + exit', $job['detail'] === 'Done · exit 0');
t('A: job actor prefers full name', $job['actor'] === 'Jane Smith');
t('A: job_id set, alert_id null', $job['job_id'] === 42 && $job['alert_id'] === null);
t('A: job NEVER leaks payload/output', !leaks($job, $SENTINEL));
$qa = mp_event_from_job(['id' => 7, 'job_type' => 'powershell', 'status' => 'error', 'exit_code' => 1,
    'created_at' => '2026-07-18 10:00:00', 'created_by' => null, 'action_name' => 'Clear temp files', 'au' => null, 'an' => null]);
t('A: quick-action title = action name; System actor when created_by null', $qa['title'] === 'Clear temp files' && $qa['actor'] === 'System');
t('A: error status => critical severity, icon action', $qa['severity'] === 'critical' && $qa['icon'] === 'action');

/* ── B. Alert mapper ────────────────────────────────────────────────────────────────────── */
$al = mp_event_from_alert(['id' => '9007199254740993', 'rule_key' => 'cpu_high', 'severity' => 'critical',
    'status' => 'open', 'message' => 'CPU 98% for 10m', 'opened_at' => '2026-07-18 09:59:00']);
t('B: alert shape complete', array_keys($al) === $SHAPE);
t('B: alert title + message', $al['title'] === 'Alert: cpu_high' && $al['detail'] === 'CPU 98% for 10m');
t('B: alert_id kept as STRING (BIGINT-safe)', $al['alert_id'] === '9007199254740993' && $al['job_id'] === null);
t('B: bad severity clamps to warning', mp_event_from_alert(['id' => '1','rule_key'=>'x','severity'=>'bogus','status'=>'open','message'=>'m','opened_at'=>'2026-07-18 09:00:00'])['severity'] === 'warning');

/* ── C. Automation mapper ───────────────────────────────────────────────────────────────── */
$au = mp_event_from_automation_run(['id' => 3, 'alert_id' => '55', 'job_id' => 42, 'created_at' => '2026-07-18 09:58:00', 'aname' => 'Restart print spooler']);
t('C: automation shape complete', array_keys($au) === $SHAPE);
t('C: automation title uses the name; System actor', $au['title'] === 'Self-healing: Restart print spooler' && $au['actor'] === 'System');
t('C: automation links job_id + alert_id', $au['job_id'] === 42 && $au['alert_id'] === '55');
t('C: null automation name falls back', mp_event_from_automation_run(['id'=>4,'alert_id'=>null,'job_id'=>null,'created_at'=>'2026-07-18 09:00:00','aname'=>null])['title'] === 'Self-healing: automation');

/* ── D. Audit mapper: keep-list formatting + NO raw-detail leak ─────────────────────────── */
$ad = mp_event_from_audit(['id' => 8, 'action' => 'update_agent_version',
    'detail' => 'target=1.7.0 ' . $SENTINEL, 'created_at' => '2026-07-18 09:57:00', 'user_id' => 5, 'au' => 'jsmith', 'an' => 'Jane Smith']);
t('D: audit shape complete', array_keys($ad) === $SHAPE);
t('D: audit safe-formats the token only', $ad['title'] === 'Agent update targeted' && $ad['detail'] === 'Target version 1.7.0');
t('D: audit NEVER emits the raw detail (no leak)', !leaks($ad, $SENTINEL));
$denied = mp_event_from_audit(['id' => 9, 'action' => 'tool_action_denied', 'detail' => 'reason=kill_switch ' . $SENTINEL,
    'created_at' => '2026-07-18 09:00:00', 'user_id' => null, 'au' => null, 'an' => null]);
t('D: denied action => warning, reason extracted, no leak', $denied['severity'] === 'warning' && $denied['detail'] === 'Reason: kill_switch' && !leaks($denied, $SENTINEL));
$remoteOk = mp_event_from_audit(['id' => 10, 'action' => 'remote_verification_receipt',
    'detail' => 'provider=rustdesk mode=unattended_user generation=0123456789abcdef0123456789abcdef outcome=success source=operator ' . $SENTINEL,
    'created_at' => '2026-07-18 09:00:00', 'user_id' => 1, 'au' => 'admin', 'an' => 'Admin']);
t('D: successful remote receipt gets fixed safe copy only', $remoteOk['title'] === 'Remote access verified'
    && $remoteOk['detail'] === 'Current endpoint generation passed.' && !leaks($remoteOk, $SENTINEL));
$remoteFailed = mp_event_from_audit(['id' => 11, 'action' => 'remote_verification_receipt',
    'detail' => 'provider=rustdesk mode=unattended_user generation=0123456789abcdef0123456789abcdef outcome=failed source=operator ' . $SENTINEL,
    'created_at' => '2026-07-18 09:00:00', 'user_id' => 1, 'au' => 'admin', 'an' => 'Admin']);
t('D: failed remote receipt is a warning and never emits generation/raw detail',
    $remoteFailed['title'] === 'Remote verification failed' && $remoteFailed['severity'] === 'warning'
    && $remoteFailed['detail'] === 'Remote In remains withheld.' && !leaks($remoteFailed, $SENTINEL));
$remoteReplaced = mp_event_from_audit(['id' => 12, 'action' => 'remote_credential_replaced',
    'detail' => 'provider=rustdesk mode=unattended_user source=operator ' . $SENTINEL,
    'created_at' => '2026-07-18 09:00:00', 'user_id' => 1, 'au' => 'admin', 'an' => 'Admin']);
t('D: credential replacement has fixed safe copy and never emits audit detail',
    $remoteReplaced['title'] === 'Remote credential replaced' && $remoteReplaced['detail'] === ''
    && !leaks($remoteReplaced, $SENTINEL));
foreach (['execution_closed_unknown'=>'Command ended, result unknown','execution_cancelled_unsent'=>'Command cancelled before delivery'] as $action=>$title) {
    $review = mp_event_from_audit(['id'=>511,'action'=>$action,'detail'=>$SENTINEL,'created_at'=>'2026-02-01 12:00:00']);
    t('D: safe command review entry '.$action, in_array($action,MP_EVENT_AUDIT_KEEP,true)
        && $review['title']===$title && !leaks($review,$SENTINEL));
}
$unknown = mp_event_from_audit(['id' => 10, 'action' => 'password_reset', 'detail' => $SENTINEL,
    'created_at' => '2026-07-18 09:00:00', 'user_id' => 1, 'au' => 'x', 'an' => '']);
t('D: a non-keep action maps to generic Activity with empty detail (never the raw string)', $unknown['title'] === 'Activity' && $unknown['detail'] === '' && !leaks($unknown, $SENTINEL));

/* ── E. Merge/sort: epoch DESC, then rank DESC, then id DESC (BIGINT-safe) ───────────────── */
$merged = mp_events_merge([$au, $al, $job, $ad]);   // same day, different times
$order = array_map(static fn($e) => $e['source'], $merged);
t('E: newest-first by epoch', $order === ['jobs', 'alerts', 'automation', 'audit']);
// same-second cross-source tie-break: jobs(40) before alerts(30) before audit(10)
$sameA = mp_event_from_job(['id' => 1, 'job_type' => 'cmd', 'status' => 'done', 'exit_code' => 0, 'created_at' => '2026-07-18 12:00:00', 'created_by' => null, 'action_name' => null, 'au' => null, 'an' => null]);
$sameB = mp_event_from_alert(['id' => '2', 'rule_key' => 'x', 'severity' => 'info', 'status' => 'open', 'message' => 'm', 'opened_at' => '2026-07-18 12:00:00']);
$sameC = mp_event_from_audit(['id' => 3, 'action' => 'archive', 'detail' => '', 'created_at' => '2026-07-18 12:00:00', 'user_id' => 1, 'au' => 'x', 'an' => '']);
$tie = mp_events_merge([$sameC, $sameB, $sameA]);
t('E: same-second tie-break by source rank (jobs>alerts>audit)', array_map(static fn($e)=>$e['source'], $tie) === ['jobs', 'alerts', 'audit']);
// BIGINT id DESC within one source at the same second
$big1 = mp_event_from_alert(['id' => '9007199254740992', 'rule_key' => 'a', 'severity' => 'info', 'status' => 'open', 'message' => 'm', 'opened_at' => '2026-07-18 12:00:00']);
$big2 = mp_event_from_alert(['id' => '9007199254740993', 'rule_key' => 'b', 'severity' => 'info', 'status' => 'open', 'message' => 'm', 'opened_at' => '2026-07-18 12:00:00']);
$bigOrder = mp_events_merge([$big1, $big2]);
t('E: BIGINT ids sort DESC correctly', $bigOrder[0]['alert_id'] === '9007199254740993');

/* ── F. Public projection + cursor round-trip ───────────────────────────────────────────── */
$pub = mp_event_public($job);
t('F: public projection drops the internal sort keys', !array_key_exists('_rank', $pub) && !array_key_exists('_id', $pub));
t('F: public projection keeps the 13 output fields', count($pub) === 13 && $pub['job_id'] === 42);
$parsed = mp_event_cursor_parse($job['cursor']);
t('F: cursor round-trips (ts/rank/id)', $parsed !== null && $parsed['ts'] === '2026-07-18 10:00:00' && $parsed['rank'] === 40 && $parsed['id'] === '42');
t('F: a malformed cursor parses to null', mp_event_cursor_parse('not!a!cursor') === null);
t('F: a cursor with an out-of-set rank is rejected', mp_event_cursor_parse(mp_event_b64url('2026-07-18 10:00:00|99|1')) === null);

/* ── G. R2: shared source vocabulary + sparse-row hardening ───────────────────────────────── */
t('G: shared alert-status taxonomy', MP_EVENT_ALERT_STATUS === ['open', 'acked', 'resolved']);
t('G: shared failed-job vocabulary', MP_EVENT_JOB_FAILED === ['error', 'expired']);
t('G: shared severity whitelist', MP_EVENT_ALERT_SEV === ['info', 'warning', 'critical']);
t('G: mp_event_alert_sev passes valid, clamps garbage', mp_event_alert_sev('critical') === 'critical'
    && mp_event_alert_sev('bogus') === 'warning' && mp_event_alert_sev('') === 'warning' && mp_event_alert_sev(null) === 'warning');
// Sparse rows (missing keys) must map to safe defaults with ZERO PHP warnings — the R2 convergence
// feeds severity+status-only alert rows and status-only job rows through these mappers.
$warned = [];
set_error_handler(static function ($no, $str) use (&$warned) { $warned[] = $str; return true; });
$sparseAl = mp_event_from_alert(['severity' => 'critical', 'status' => 'open']);
$sparseJob = mp_event_from_job(['status' => 'error']);
$sparseAu = mp_event_from_automation_run(['aname' => 'x']);
$sparseAd = mp_event_from_audit(['action' => 'archive']);
restore_error_handler();
t('G: sparse rows map with zero PHP warnings', $warned === []);
t('G: sparse alert row keeps severity+status, degrades the rest safely', $sparseAl['severity'] === 'critical'
    && $sparseAl['status'] === 'open' && $sparseAl['alert_id'] === '' && $sparseAl['detail'] === '');
t('G: sparse job row keeps status, degrades the rest safely', $sparseJob['status'] === 'error'
    && $sparseJob['severity'] === 'critical' && $sparseJob['job_id'] === 0 && $sparseJob['title'] === '');
t('G: sparse events keep the exact event shape', array_keys($sparseAl) === $SHAPE && array_keys($sparseJob) === $SHAPE
    && array_keys($sparseAu) === $SHAPE && array_keys($sparseAd) === $SHAPE);

echo "\n";
if ($FAIL > 0) { echo "PHASE 1.6 ACTIVITY-EVENT TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " failed.\n"; exit(1); }
echo "PHASE 1.6 ACTIVITY-EVENT TESTS PASSED: all $PASS checks passed.\n";
exit(0);
