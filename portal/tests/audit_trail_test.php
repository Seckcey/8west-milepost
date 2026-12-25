<?php
/**
 * Phase 6.3 — audit-trail review: portal unit tests. CLI only. HERMETIC and DB-FREE.
 *
 *   php portal/tests/audit_trail_test.php
 *
 * lib/audit_trail.php is pure, so this requires the REAL file and proves the fail-closed filter
 * sanitation (whitelist window, strict action charset, positive-int ids) and the honest row
 * normalization (system actor, deleted-actor labeling, order preservation, malformed tolerance).
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

require_once dirname(__DIR__) . '/lib/audit_trail.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/* ── A. Filters: whitelist + fail-closed shapes. ────────────────────────────────────────────── */
$f = mp_audit_filters([]);
t('A1: defaults', $f === ['days' => 7, 'action' => null, 'user_id' => null, 'agent_id' => null]);
t('A2: whitelisted day accepted', mp_audit_filters(['days' => '90'])['days'] === 90);
t('A3: off-whitelist day falls back', mp_audit_filters(['days' => '13'])['days'] === 7);
t('A4: negative day falls back', mp_audit_filters(['days' => '-7'])['days'] === 7);
t('A5: valid action passes', mp_audit_filters(['action' => 'rustdesk_repair'])['action'] === 'rustdesk_repair');
t('A6: dotted/hyphenated action passes', mp_audit_filters(['action' => 'job.create-v2'])['action'] === 'job.create-v2');
t('A7: injection-shaped action DROPPED', mp_audit_filters(['action' => "x' OR 1=1 --"])['action'] === null);
t('A8: overlong action DROPPED', mp_audit_filters(['action' => str_repeat('a', 65)])['action'] === null);
t('A9: whitespace action DROPPED', mp_audit_filters(['action' => '   '])['action'] === null);
t('A10: array action DROPPED', mp_audit_filters(['action' => ['x']])['action'] === null);
t('A11: numeric user_id passes', mp_audit_filters(['user_id' => '4'])['user_id'] === 4);
t('A12: zero user_id DROPPED', mp_audit_filters(['user_id' => '0'])['user_id'] === null);
t('A13: decorated int DROPPED (strict shape)', mp_audit_filters(['user_id' => '4abc'])['user_id'] === null);
t('A14: agent_id mirrors the same rules', mp_audit_filters(['agent_id' => '17'])['agent_id'] === 17
    && mp_audit_filters(['agent_id' => '-1'])['agent_id'] === null);

/* ── B. Normalization: labels, honesty, order, tolerance. ───────────────────────────────────── */
$users  = [4 => 'mary', 9 => ''];
$agents = [17 => 'FRONT-DESK', 21 => ''];
$rows = [
    ['id' => 1, 'user_id' => 4,    'agent_id' => 17,   'action' => 'login',   'detail' => 'ok',        'ip' => '10.0.0.5', 'created_at' => '2026-07-19 01:00:00'],
    ['id' => 2, 'user_id' => null, 'agent_id' => null, 'action' => 'prune',   'detail' => '',          'ip' => '',         'created_at' => '2026-07-19 02:00:00'],
    ['id' => 3, 'user_id' => 77,   'agent_id' => 88,   'action' => 'archive', 'detail' => '<b>x</b>',  'ip' => '10.0.0.6', 'created_at' => '2026-07-19 03:00:00'],
    ['id' => 4, 'user_id' => 9,    'agent_id' => 21,   'action' => 'edit',    'detail' => 'd',         'ip' => '',         'created_at' => '2026-07-19 04:00:00'],
];
$n = mp_audit_normalize($rows, $users, $agents);
t('B1: count preserved', count($n) === 4);
t('B2: known labels join', $n[0]['user'] === 'mary' && $n[0]['agent'] === 'FRONT-DESK');
t('B3: NULL actor is system', $n[1]['user'] === 'system' && $n[1]['agent'] === '');
t('B4: deleted actor labeled, never blank', $n[2]['user'] === 'user #77' && $n[2]['agent'] === 'agent #88');
t('B5: EMPTY label falls to the honest form', $n[3]['user'] === 'user #9' && $n[3]['agent'] === 'agent #21');
t('B6: detail passes through UNCHANGED (renderer escapes)', $n[2]['detail'] === '<b>x</b>');
t('B7: order preserved', $n[0]['action'] === 'login' && $n[3]['action'] === 'edit');
t('B8: ts/ip carried', $n[0]['ts'] === '2026-07-19 01:00:00' && $n[0]['ip'] === '10.0.0.5');
$n2 = mp_audit_normalize(['junk', 42, ['action' => 'only']], [], []);
t('B9: malformed rows tolerated', count($n2) === 1 && $n2[0]['action'] === 'only' && $n2[0]['user'] === 'system');
t('B10: empty everything is empty', mp_audit_normalize([], [], []) === []);

/* ── C. Constants are the contract the pages rely on. ───────────────────────────────────────── */
t('C1: page limit sane', MP_AUDIT_PAGE_LIMIT === 500);
t('C2: export limit sane', MP_AUDIT_EXPORT_LIMIT === 10000);
t('C3: whitelist windows', MP_AUDIT_DAYS_ALLOWED === [1, 7, 30, 90]);

/* ── D. The row's own numbers ride along, so the page can link a computer. ──────────────────── */
t('D1: ids carried', $n[0]['user_id'] === 4 && $n[0]['agent_id'] === 17);
t('D2: no actor and no computer are null, never 0', $n[1]['user_id'] === null && $n[1]['agent_id'] === null);
t('D3: an unknown number is still the number', $n[2]['user_id'] === 77 && $n[2]['agent_id'] === 88);
t('D4: the six CSV fields are unchanged', array_slice(array_keys($n[0]), 0, 6) === ['ts', 'user', 'agent', 'action', 'detail', 'ip']);

/* ── E. Which page: a plain positive whole number, or page 1. ───────────────────────────────── */
t('E1: no page is page 1', mp_audit_page([]) === 1);
t('E2: a whole number passes', mp_audit_page(['page' => '3']) === 3 && mp_audit_page(['page' => 12]) === 12);
foreach (['0', '-1', '1.5', '2abc', ' 2', '2 ', '02', '1e3', '0x10', '', "2\n", '9999999', '2;DROP', '2 OR 1=1'] as $i => $bad) {
    t('E3.' . $i . ': ' . json_encode($bad) . ' is page 1', mp_audit_page(['page' => $bad]) === 1);
}
t('E4: an array, a float, null and true are page 1', mp_audit_page(['page' => ['2']]) === 1 && mp_audit_page(['page' => 2.0]) === 1
    && mp_audit_page(['page' => null]) === 1 && mp_audit_page(['page' => true]) === 1);
t('E5: the filters ignore it (the export has no pages)', mp_audit_filters(['page' => '3']) === $f);

$w = mp_audit_page_window(1, 1204);
t('E6: first of three pages', $w === ['page' => 1, 'pages' => 3, 'offset' => 0, 'first' => 1, 'last' => 500, 'newer' => null, 'older' => 2]);
$w = mp_audit_page_window(3, 1204);
t('E7: the last page is short and has no Older', $w === ['page' => 3, 'pages' => 3, 'offset' => 1000, 'first' => 1001, 'last' => 1204, 'newer' => 2, 'older' => null]);
$w = mp_audit_page_window(999999, 1204);
t('E8: a page past the end is the last page, never an empty one', $w['page'] === 3 && $w['offset'] === 1000 && $w['last'] === 1204);
$w = mp_audit_page_window(5, 0);
t('E9: nothing at all is one empty page', $w === ['page' => 1, 'pages' => 1, 'offset' => 0, 'first' => 0, 'last' => 0, 'newer' => null, 'older' => null]);
$w = mp_audit_page_window(-4, 500);
t('E10: exactly one full page has no Older', $w['page'] === 1 && $w['older'] === null && $w['last'] === 500);
t('E11: one more row makes a second page', mp_audit_page_window(1, 501)['older'] === 2 && mp_audit_page_window(2, 501)['first'] === 501);
t('E12: the offset is always a multiple of the page limit', mp_audit_page_window(7, 100000)['offset'] === 6 * MP_AUDIT_PAGE_LIMIT);

/* ── F. Plain words for an action; the code itself when there are none. ─────────────────────── */
t('F1: known codes read as sentences', mp_audit_action_label('login') === 'Signed in'
    && mp_audit_action_label('deploy_create') === 'Created a setup link' && mp_audit_action_label('user_delete') === 'Removed a person');
t('F1: the administrator requested the network install', mp_audit_action_label('lan_install') === 'Requested an install over the network');
t('F2: an unknown code is shown as the code, never hidden or guessed', mp_audit_action_label('some_future_action') === 'some_future_action'
    && mp_audit_action_label('') === '');
t('F3: a refused setup does not read as a computer being set up', mp_audit_action_label('enroll', 'rejected bad key host=FRONT-DESK') === 'Refused a computer setup'
    && mp_audit_action_label('enroll', 'host=FRONT-DESK') === 'Set up a computer' && mp_audit_action_label('enroll') === 'Set up a computer');
t('F4: the detail changes no other code', mp_audit_action_label('login', 'rejected') === 'Signed in');
$emptyOrCode = array_filter(MP_AUDIT_ACTION_LABELS, static fn(string $words, string $code): bool =>
    trim($words) === '' || $words === $code || preg_match('/^[A-Za-z0-9_.\-]{1,64}$/D', $code) !== 1, ARRAY_FILTER_USE_BOTH);
t('F5: every listed code is a storable code with real words', $emptyOrCode === []);
$jargon = array_filter(MP_AUDIT_ACTION_LABELS, static fn(string $words): bool => preg_match('/\b(endpoint|device|agent|tenant|deploy(ment)?|enroll(ed|ment)?)\b/i', $words) === 1);
t('F6: the words are the product\'s: computer, workspace, setup', $jargon === []);
t('F6: a module fetch records the start of a Westy tools download',
    mp_audit_action_label('agent_module_fetch') === 'Started downloading Westy tools');
t('F7: no label can carry markup', array_filter(MP_AUDIT_ACTION_LABELS, static fn(string $words): bool => strpbrk($words, '<>&"') !== false) === []);

$opts = mp_audit_action_options(['login', 'zzz_unknown', 'deploy_create', 'login'], null);
t('F8: options are code => words, sorted by the words, each code once',
    $opts === ['deploy_create' => 'Created a setup link', 'login' => 'Signed in', 'zzz_unknown' => 'zzz_unknown']);
t('F9: the selected code is offered even when it did not occur', array_key_exists('archive', mp_audit_action_options(['login'], 'archive')));
t('F10: codes that share their words are told apart by the code',
    mp_audit_action_options(['job_result', 'job_result_rt'], null) === ['job_result' => 'Reported a command\'s result (job_result)', 'job_result_rt' => 'Reported a command\'s result (job_result_rt)']);
t('F11: a value that is not a storable code is never offered', mp_audit_action_options(["x' OR 1=1 --", '<b>', '', 42, null, ['login'], str_repeat('a', 65)], null) === []);
t('F12: nothing seen and nothing selected is no options', mp_audit_action_options([], null) === []);
t('F13: issuing a Frontera viewer describes access to the viewer',
    mp_audit_action_label('frontera_viewer_issued') === 'Issued access to the Frontera remote support viewer'
    && mp_audit_action_label('frontera_wfh_viewer_issued') === 'Issued access to the Frontera viewer for an assigned computer');
t('F14: cancelling a Frontera request describes the request',
    mp_audit_action_label('frontera_request_cancelled') === 'Cancelled a Frontera remote support connection request'
    && mp_audit_action_label('frontera_wfh_request_cancelled') === 'Cancelled a Frontera connection request for an assigned computer');
t('F15: only a confirmed Frontera Stop describes confirmation from the computer',
    mp_audit_action_label('frontera_stop_confirmed') === 'Received confirmation from the computer that the Frontera remote support session ended'
    && mp_audit_action_label('frontera_stop_unconfirmed') === 'Could not confirm that the Frontera remote support session ended on the computer'
    && mp_audit_action_label('frontera_wfh_stop_confirmed') === 'Received confirmation from the assigned computer that the Frontera session ended'
    && mp_audit_action_label('frontera_wfh_stop_unconfirmed') === 'Could not confirm that the Frontera session ended on the assigned computer');

/* ── H. Who an entry is by, when no person was signed in. ───────────────────────────────────── */
t('H1: a person is the person, whatever the action', mp_audit_actor_label(4, 'Maya Reyes', 'login') === 'Maya Reyes'
    && mp_audit_actor_label(4, 'Maya Reyes', 'westy_repair') === 'Maya Reyes' && mp_audit_actor_label(77, 'user #77', 'job_result') === 'user #77');
t('H2: Westy\'s own records are Westy\'s', mp_audit_actor_label(null, 'system', 'westy_repair') === 'Westy'
    && mp_audit_actor_label(null, 'system', 'westy_queue') === 'Westy' && mp_audit_actor_label(null, 'system', 'westy_some_future_record') === 'Westy');
foreach (MP_AUDIT_COMPUTER_REPORTED as $code) {
    t("H3: $code is the computer reporting about itself", mp_audit_actor_label(null, 'system', $code) === 'The computer');
}
t('H4: a reported result is never credited to Westy by guess', mp_audit_actor_label(null, 'system', 'job_result') !== 'Westy'
    && mp_audit_actor_label(null, 'system', 'tool_action') === 'Milepost');
t('H5: everything else with no person is Milepost', mp_audit_actor_label(null, 'system', 'enroll') === 'Milepost'
    && mp_audit_actor_label(null, 'system', 'sso_deny') === 'Milepost' && mp_audit_actor_label(null, 'system', '') === 'Milepost'
    && mp_audit_actor_label(null, 'system', 'assistant_chat') === 'Milepost' && mp_audit_actor_label(null, 'system', 'xwesty_') === 'Milepost');
t('H5: the computer requested the Westy tools download', mp_audit_actor_label(null, 'system', 'agent_module_fetch') === 'The computer');
t('H6: each who-and-what reads as a sentence', 'The computer ' . lcfirst(mp_audit_action_label('job_result')) === 'The computer reported a command\'s result'
    && 'Westy ' . lcfirst(mp_audit_action_label('westy_repair')) === 'Westy recorded a step of a repair'
    && 'The computer ' . lcfirst(mp_audit_action_label('agent_update')) === 'The computer asked for its Milepost update');
t('H7: every computer-reported code has words', array_filter(MP_AUDIT_COMPUTER_REPORTED, static fn(string $c): bool => !isset(MP_AUDIT_ACTION_LABELS[$c])) === []);
foreach (MP_AUDIT_CLIENT_DONE as $code) {
    t("H3: $code is a client's own doing", mp_audit_actor_label(null, 'system', $code) === 'A client');
}
t('H7: what a client did is a client\'s code with words, and never also the computer\'s',
    array_filter(MP_AUDIT_CLIENT_DONE, static fn(string $c): bool => !str_starts_with($c, 'customer_portal_') || !isset(MP_AUDIT_ACTION_LABELS[$c])
        || in_array($c, MP_AUDIT_COMPUTER_REPORTED, true)) === []);
// Milepost's own steps on a client's request stay Milepost's. Every client code with words is one or the other.
$milepostSteps = ['customer_portal_operation_queued', 'customer_portal_operation_cancelled', 'customer_portal_operation_completed',
    'customer_portal_operation_needs_help', 'customer_portal_operation_cleanup_verified', 'customer_portal_operation_service_verified',
    'customer_portal_security_installation_queued'];
foreach ($milepostSteps as $code) {
    t("H5: $code is Milepost's own step", mp_audit_actor_label(null, 'system', $code) === 'Milepost' && isset(MP_AUDIT_ACTION_LABELS[$code]));
}
$undecided = array_values(array_filter(array_keys(MP_AUDIT_ACTION_LABELS), static fn(string $c): bool => str_starts_with($c, 'customer_portal_')
    && !in_array($c, MP_AUDIT_CLIENT_DONE, true) && !in_array($c, $milepostSteps, true)));
t('H5: every client code says who did it, the client or Milepost (' . implode(', ', $undecided) . ')', $undecided === []);
t('H1: a person is still the person on a client code', mp_audit_actor_label(4, 'Maya Reyes', 'customer_portal_operation_requested') === 'Maya Reyes');
t('H6: the new who-and-what read as sentences',
    'A client ' . lcfirst(mp_audit_action_label('customer_portal_protection_requested')) === 'A client asked for protection on a computer'
    && 'A client ' . lcfirst(mp_audit_action_label('customer_portal_tool_restrictions')) === 'A client changed what Westy may run on their computer'
    && 'Milepost ' . lcfirst(mp_audit_action_label('customer_portal_operation_needs_help')) === 'Milepost could not finish a client\'s check or fix, so it needs a technician'
    && 'The computer ' . lcfirst(mp_audit_action_label('host_isolation_self_lift')) === 'The computer lifted its own network isolation');

/* ── G. The reader's time zone, with the stored UTC value untouched. ────────────────────────── */
t('G1: a real zone is kept', mp_audit_zone('America/New_York') === 'America/New_York' && mp_audit_zone('UTC') === 'UTC');
foreach ([null, '', 'Not/AZone', 'America/New York', '../../etc/passwd', ['UTC'], 7, str_repeat('A', 65), "UTC\n"] as $i => $bad) {
    t('G2.' . $i . ': an unusable zone is UTC', mp_audit_zone($bad) === 'UTC');
}
$now = gmmktime(20, 0, 0, 11, 10, 2026);   // 2026-11-10 20:00 UTC = 3:00 pm in New York
$at = static fn(string $utc, string $zone = 'America/New_York', bool $h24 = false): array => mp_audit_when($utc, $zone, $now, $h24);
t('G3: today, in the reader\'s zone', $at('2026-11-10 19:14:02')['label'] === 'Today, 2:14 pm');
t('G4: the UTC value and an ISO form ride along unchanged', $at('2026-11-10 19:14:02')['utc'] === '2026-11-10 19:14:02'
    && $at('2026-11-10 19:14:02')['iso'] === '2026-11-10T19:14:02Z');
t('G5: yesterday', $at('2026-11-09 21:40:00')['label'] === 'Yesterday, 4:40 pm');
t('G6: the day is the reader\'s day, not the UTC day', $at('2026-11-10 03:30:00')['label'] === 'Yesterday, 10:30 pm'
    && $at('2026-11-10 03:30:00', 'UTC')['label'] === 'Today, 3:30 am');
t('G7: earlier this year', $at('2026-11-03 21:40:00')['label'] === 'Nov 3, 4:40 pm');
t('G8: another year says the year', $at('2025-12-31 23:00:00')['label'] === 'Dec 31, 2025, 6:00 pm');
t('G9: a 24-hour clock when asked', $at('2026-11-10 19:14:02', 'America/New_York', true)['label'] === 'Today, 14:14');
t('G10: midnight and noon', $at('2026-11-10 05:00:00')['label'] === 'Today, 12:00 am' && $at('2026-11-10 17:00:00')['label'] === 'Today, 12:00 pm');
t('G11: an unusable zone falls back to UTC, not to a guess', $at('2026-11-10 19:14:02', 'Not/AZone')['label'] === 'Today, 7:14 pm');
t('G12: a value that is not a strict UTC time is shown as stored and marked UTC',
    $at('2026-13-45 99:99:99') === ['label' => '2026-13-45 99:99:99 UTC', 'utc' => '2026-13-45 99:99:99', 'iso' => '']
    && $at('yesterday')['label'] === 'yesterday UTC' && $at('yesterday')['iso'] === '');
t('G13: no time at all says so', $at('') === ['label' => 'Time not recorded', 'utc' => '', 'iso' => '']);
t('G14: the clocks changing does not move an entry (New York, 1 Nov 2026)',
    mp_audit_when('2026-11-01 05:30:00', 'America/New_York', $now)['label'] === 'Nov 1, 1:30 am'
    && mp_audit_when('2026-11-01 06:30:00', 'America/New_York', $now)['label'] === 'Nov 1, 1:30 am');

/* ── H. Every action Milepost records has plain words. ──────────────────────────────────────────
   The page shows an unlisted code as the code (F2), so a missing label hides nothing; this keeps the
   list complete anyway. PHP's own tokenizer reads every call to an audit writer in lib/, public/ and
   cron/, splitting arguments only at top-level commas, so a comma inside an earlier argument cannot hide
   a call. The writers are audit() (the action is its 3rd argument), mp_audit_write() (its 5th) and the
   helpers in $writers that hand their caller's action on to one of them: a helper's callers are read
   as if they called audit() themselves, with what the helper puts in front of the action, and the
   helper's own call inside its body, which only passes that action on, is not read (H9 reads every
   writer's body to hold it to that).
     - A literal action needs words; so does each side of a choice between two literals (a ? 'x' : 'y').
     - An action built from a prefix ('unifi_' . $action) belongs to a family that must be listed below
       with every action it can record, and each of those needs words.
     - Any other computed action (a variable, a call) must be listed in $computed by its file AND its
       exact expression, with the reason and every action it can record. Those actions are read back
       from the source, so the list cannot fall behind it, and each needs words. A new computed call
       fails until it is listed, even in a file that already has one. */
$writers = [
    // name => [the action's argument (from 0), what the writer puts in front of it, the file that defines it]
    'audit'                    => [2, '', 'lib/bootstrap.php'],
    'mp_audit_write'           => [4, '', 'lib/bootstrap.php'],
    'mp_cp_audit'              => [2, 'customer_portal_', 'lib/customer_portal.php'],
    'mp_co_finish'             => [2, 'customer_portal_operation_', 'lib/customer_device_operations.php'],   // a client's check or fix ending in that state
    'mp_community_store_audit' => [3, '', 'lib/script_community_store.php'],
    'mp_security_page_audit'   => [2, '', 'public/security.php'],
    'mp_frontera_audit_outcome'    => [4, '', 'lib/frontera_access.php'],
    'mp_frontera_wfh_session_audit' => [3, '', 'lib/frontera_wfh_session.php'],
    '$writeAudit'              => [2, '', 'lib/auth.php'],   // login_attempt()'s own writer
];
$families = [
    'alert_ignore_'  => ['alert_ignore_ignore', 'alert_ignore_restore'],
    'bitdefender_'   => ['bitdefender_company_create', 'bitdefender_package_create'],
    'snmp_client_'   => ['snmp_client_create_credential', 'snmp_client_rotate_credential', 'snmp_client_disable_credential',
        'snmp_client_create_profile', 'snmp_client_bind_profile', 'snmp_client_test_credential', 'snmp_client_cancel_test',
        'snmp_client_retire_device', 'snmp_client_save_network_rule'],
    'tenant_'        => ['tenant_suspend', 'tenant_reactivate', 'tenant_close'],
    'unifi_'         => ['unifi_create', 'unifi_rotate', 'unifi_enable', 'unifi_disable', 'unifi_remove', 'unifi_refresh'],
    'unifi_account_' => ['unifi_account_save', 'unifi_account_refresh', 'unifi_account_map', 'unifi_account_unmap'],
    'agent_update_'  => ['agent_update_hold', 'agent_update_resume'],   // lib/update_policy.php ('target' is update_agent_version)
    'script_run_'    => ['script_run_created', 'script_run_dispatched', 'script_run_released', 'script_run_paused',
        'script_run_resumed', 'script_run_withdrawn', 'script_run_superseded', 'script_run_cancelled',
        'script_run_target_closed', 'script_run_result', 'script_run_retried', 'script_run_exported',
        'script_run_settled', 'script_run_late_result'],
];
// Both Stop selectors are closed. Check each state-to-action binding, including the default.
$staffStopCopy = <<<'REGEX'
\s*\d+\s*,\s*'(?:\\.|[^'\\])*'\s*,\s*'(?:\\.|[^'\\])*'\s*,\s*
REGEX;
$staffStopPattern = str_replace('%copy%', $staffStopCopy, <<<'REGEX'
~\[\s*\$status\s*,\s*\$title\s*,\s*\$message\s*,\s*\$audit\s*\]\s*=\s*
match\s*\(\s*\$reply\s*\[\s*'state'\s*\]\s*\)\s*\{\s*
    'stopped'        \s*=>\s*\[ %copy% '(frontera_request_cancelled)' \s*\]\s*,\s*
    'stop_confirmed' \s*=>\s*\[ %copy% '(frontera_stop_confirmed)'    \s*\]\s*,\s*
    default          \s*=>\s*\[ %copy% '(frontera_stop_unconfirmed)'  \s*\]\s*,\s*
\}\s*;\s*mp_frontera_audit_outcome\(\s*\$pdo,\s*\$tenantId,\s*\$uid,\s*\$id,\s*\$audit\s*\);~x
REGEX);
$assignedStopCases = [
    "'stopped'" => 'frontera_wfh_request_cancelled',
    "'stop_confirmed'" => 'frontera_wfh_stop_confirmed',
    'default' => 'frontera_wfh_stop_unconfirmed',
];
$assignedStopExpression = 'match($state){' . implode('', array_map(
    static fn(string $state, string $code): string => "$state=>'$code',",
    array_keys($assignedStopCases), $assignedStopCases
)) . '}';
$assignedStopPattern = <<<'REGEX'
~mp_frontera_wfh_session_audit\(\s*\$pdo,\s*\$device,\s*\$subject,\s*match\s*\(\s*\$state\s*\)\s*\{\s*
    'stopped'        \s*=>\s*'([a-z_]+)'\s*,\s*
    'stop_confirmed' \s*=>\s*'([a-z_]+)'\s*,\s*
    default          \s*=>\s*'([a-z_]+)'\s*,\s*
\}\s*\);~x
REGEX;
$computed = [
    'lib/file_transfer.php' => [
        '$action' => ['only reviewed transfer events enter the audit trail',
            'lib/file_transfer.php', "~(?:const FT_AUDIT_ACTIONS\\s*=\\s*\\[|\\G(?!\\A)\\s*,)\\s*'([^']+)'~",
            ['file_transfer_request','file_transfer_result','file_transfer_download','file_transfer_refused']]],
    // file => [expression => [why, the file it is read back from, a pattern whose captures are every action it can record, those actions]]
    'lib/patch.php' => [
        'PATCH_HOLD_ACTION' => ['a rollout target started or ended a wait',
            'lib/patch_hold.php', "~const PATCH_HOLD_ACTION\\s*=\\s*'([a-z_]+)'\\s*;~", ['patch_rollout_target_hold']],
    ],
    'lib/ai_assistant_notice.php' => [
        'MP_ASSISTANT_NOTICE_ACTION' => ['the delivery result for a stale Assistant approval',
            'lib/ai_assistant_notice.php', "~const MP_ASSISTANT_NOTICE_ACTION\\s*=\\s*'([a-z_]+)'\\s*;~", ['assistant_approval_notice']],
        'MP_ASSISTANT_CARRIED_ACTION' => ['the human decision covering a changed Assistant configuration',
            'lib/ai_assistant_notice.php', "~const MP_ASSISTANT_CARRIED_ACTION\\s*=\\s*'([a-z_]+)'\\s*;~", ['assistant_approval_carried']],
    ],
    'lib/westy_diag_driver.php' => [
        '$step' => ['a step of a diagnosis: beside the call of the AI in an investigation of a threat, else the call itself',
            'lib/westy_diag_driver.php', "~\\\$step\\s*=\\s*\\\$threat\\s*===\\s*null\\s*\\?\\s*'([a-z_]+)'\\s*:\\s*'([a-z_]+)'\\s*;~", ['assistant_diag', 'assistant_diag_note']],
    ],
    'lib/westy_admin_actions.php' => [
        "\$action['audit']" => ['the fixed settings registry supplies the audit action',
            'lib/westy_admin_actions.php', "~'westy_admin_[a-z_]+',\\s*'([a-z_]+)'\\]~",
            ['policy_save','automation_save','schedule_save','automation_toggle','schedule_toggle','catalog_import','westy_recipe_override']],
    ],
    'lib/isolation.php' => [
        "\$spec['audit_action']" => ['what the computer reported about its network isolation (mp_isolation_event_alert())',
            'lib/isolation.php', "~'audit_action'\\s*=>\\s*'([a-z_]+)'~", ['host_isolation_self_lift', 'host_isolation_lift_external']],
    ],
    'lib/installer_funnel.php' => [
        '$action' => ['mp_if_record accepts only the listed setup events',
            'lib/installer_funnel.php', "~(?:const MP_IF_FUNNEL_ACTIONS\\s*=\\s*\\[|\\G(?!\\A)\\s*,)\\s*'([^']+)'~",
            ['installer_manifest', 'installer_artifact', 'installer_enrollment_check', 'installer_stage']],
    ],
    'lib/frontera_wfh_session.php' => [
        $assignedStopExpression => ['the receipt on a Stop for an assigned computer',
            'lib/frontera_wfh_session.php', $assignedStopPattern, array_values($assignedStopCases)],
    ],
    'public/assistant_action.php' => [
        '$act' => ['the script assistant\'s two requests, chosen by the form\'s action',
            'public/assistant_action.php', "~\\\$act\\s*=\\s*\\\$action\\s*===\\s*'generate'\\s*\\?\\s*'([a-z_]+)'\\s*:\\s*'([a-z_]+)'\\s*;~", ['ai_generate', 'ai_analyze']],
    ],
    'public/frontera.php' => [
        '$audit' => ['the staff Stop receipt or cancellation',
            'public/frontera.php', $staffStopPattern, ['frontera_request_cancelled', 'frontera_stop_confirmed', 'frontera_stop_unconfirmed']],
    ],
    'public/remote.php' => [
        '$credentialAction' => ['a remote access password saved for the first time, or replaced',
            'public/remote.php', "~\\\$credentialAction\\s*=\\s*\\\$isReplacement\\s*\\?\\s*'([a-z_]+)'\\s*:\\s*'([a-z_]+)'\\s*;~",
            ['remote_credential_replaced', 'remote_credential_recorded']],
        'mp_remote_receipt_action()' => ['the remote access test\'s result, named once in lib/remote_readiness.php',
            'lib/remote_readiness.php', "~const MP_REMOTE_RECEIPT_ACTION\\s*=\\s*'([a-z_]+)'\\s*;~", ['remote_verification_receipt']],
    ],
    'cron/snmp_health_pilot.php' => [
        "\$extraMode['audit']" => ['the SNMP pilot\'s extra read-only modes (MP_SNMP_HEALTH_EXTRA_MODES)',
            'cron/snmp_health_pilot.php', "~'audit'\\s*=>\\s*'([a-z_]+)'~",
            ['snmp_interfaces_enabled', 'snmp_interfaces_disabled', 'snmp_lldp_enabled', 'snmp_lldp_disabled',
                'snmp_alerts_enabled', 'snmp_alerts_disabled', 'snmp_rules_enabled', 'snmp_rules_disabled']],
    ],
];
$portalDir = dirname(__DIR__);
/**
 * Where each writer in $writers is defined in these tokens: [first token of its body, last, name, its
 * `function` token]. A writer that is a variable ($writeAudit) is one only in the file named for it;
 * another file's variable of the same name is something else.
 */
$writerBodies = static function (array $tokens, ?string $file = null) use ($writers): array {
    $skip = static function (int $i, int $step) use ($tokens): int {
        while (is_array($tokens[$i] ?? null) && in_array($tokens[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) $i += $step;
        return $i;
    };
    $bodies = [];
    foreach ($tokens as $i => $token) {
        if (!is_array($token) || $token[0] !== T_FUNCTION) continue;
        $name = null;
        $next = $skip($i + 1, 1);
        if (is_array($tokens[$next] ?? null) && $tokens[$next][0] === T_STRING) {
            $name = $tokens[$next][1];                                   // function name(
        } else {
            $k = $skip($i - 1, -1);                                      // $name = [static] function (
            if (is_array($tokens[$k] ?? null) && $tokens[$k][0] === T_STATIC) $k = $skip($k - 1, -1);
            if (($tokens[$k] ?? null) === '=') {
                $k = $skip($k - 1, -1);
                if (is_array($tokens[$k] ?? null) && $tokens[$k][0] === T_VARIABLE) $name = $tokens[$k][1];
            }
        }
        if ($name === null || !isset($writers[$name]) || ($name[0] === '$' && $writers[$name][2] !== $file)) continue;
        $p = $i; $paren = 0; $params = false; $n = count($tokens);
        for (; $p < $n; $p++) {
            if ($tokens[$p] === '(') { $paren++; $params = true; }
            elseif ($tokens[$p] === ')') $paren--;
            elseif ($tokens[$p] === '{' && $params && $paren === 0) break;   // after the parameters and any use (...) and return type
        }
        for ($q = $p, $depth = 0; $q < $n; $q++) {
            $x = $tokens[$q];
            if ($x === '{' || (is_array($x) && in_array($x[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) $depth++;
            elseif ($x === '}' && --$depth === 0) break;
        }
        $bodies[] = [$p, $q, $name, $i];
    }
    return $bodies;
};
/**
 * Every call to a writer in these tokens, writers' own bodies included: [the writer's token, its line,
 * the writer, its arguments as tokens without whitespace or comments, split only at top-level commas].
 */
$writerCalls = static function (array $tokens, ?string $file = null) use ($writers): array {
    $found = [];
    foreach ($tokens as $i => $token) {
        if (!is_array($token) || !in_array($token[0], [T_STRING, T_VARIABLE, T_NAME_FULLY_QUALIFIED], true)) continue;
        $name = $token[0] === T_NAME_FULLY_QUALIFIED ? substr($token[1], 1) : $token[1];   // \audit( is audit(
        if (!isset($writers[$name])) continue;
        if ($token[0] === T_VARIABLE && $writers[$name][2] !== $file) continue;
        $j = $i + 1;
        while (is_array($tokens[$j] ?? null) && $tokens[$j][0] === T_WHITESPACE) $j++;
        if (($tokens[$j] ?? null) !== '(') continue;
        $k = $i - 1;
        while (is_array($tokens[$k] ?? null) && $tokens[$k][0] === T_WHITESPACE) $k--;
        if (is_array($tokens[$k] ?? null) && in_array($tokens[$k][0], [T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW], true)) continue;
        $args = [[]]; $depth = 0;
        for ($p = $j + 1, $n = count($tokens); $p < $n; $p++) {
            $t = $tokens[$p];
            $text = is_array($t) ? $t[1] : $t;
            if (in_array($text, ['(', '[', '{'], true) || (is_array($t) && in_array($t[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) $depth++;
            if (in_array($text, [')', ']', '}'], true)) { if ($depth === 0) break; $depth--; }
            if ($text === ',' && $depth === 0) { $args[] = []; continue; }
            if (is_array($t) && in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) continue;
            $args[count($args) - 1][] = $t;
        }
        $found[] = ['at' => $i, 'line' => $token[2], 'writer' => $name, 'args' => $args];
    }
    return $found;
};
/**
 * Each writer call's action argument, as tokens without whitespace or comments, with the writer's name
 * and what it puts in front of the action. A writer's own call inside its body is not a call to read.
 */
$actionArguments = static function (string $source, ?string $file = null) use ($writers, $writerBodies, $writerCalls): array {
    $tokens = token_get_all($source);
    $bodies = $writerBodies($tokens, $file);
    $found = [];
    foreach ($writerCalls($tokens, $file) as $call) {
        foreach ($bodies as [$from, $to]) { if ($call['at'] > $from && $call['at'] < $to) continue 2; }
        [$at, $prefix] = $writers[$call['writer']];
        $found[] = ['line' => $call['line'], 'tokens' => $call['args'][$at] ?? [], 'prefix' => $prefix, 'writer' => $call['writer']];
    }
    return $found;
};
$literal = []; $built = []; $other = []; $calls = 0; $defined = [];
foreach (['lib', 'public', 'cron'] as $dir) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($portalDir . '/' . $dir, FilesystemIterator::SKIP_DOTS));
    foreach ($files as $file) {
        $path = str_replace('\\', '/', $file->getPathname());
        if ($file->getExtension() !== 'php' || str_contains($path, '/public/assets/')) continue;
        $rel = substr($path, strlen($portalDir) + 1);
        $source = (string)file_get_contents($path);
        foreach ($writerBodies(token_get_all($source), $rel) as [, , $writer]) $defined[$writer][] = $rel;
        foreach ($actionArguments($source, $rel) as $call) {
            $calls++;
            $toks = $call['tokens'];
            $strings = array_values(array_filter($toks, static fn($t): bool => is_array($t) && $t[0] === T_CONSTANT_ENCAPSED_STRING));
            $words = static fn($t): string => $call['prefix'] . trim($t[1], "'\"");
            $expression = implode('', array_map(static fn($t): string => is_array($t) ? $t[1] : $t, $toks));
            $q = array_search('?', $toks, true); $c = array_search(':', $toks, true);
            if (count($toks) === 1 && $strings !== []) {
                $literal[$words($strings[0])][] = "$rel:{$call['line']}";
            } elseif ($q !== false && $c !== false && $q < $c
                && is_array($toks[$q + 1] ?? null) && $toks[$q + 1][0] === T_CONSTANT_ENCAPSED_STRING && $c === $q + 2) {
                // a choice: the "yes" side is one literal; the "no" side is one literal or a prefix family
                $literal[$words($toks[$q + 1])][] = "$rel:{$call['line']}";
                $no = array_slice($toks, $c + 1);
                if (count($no) === 1 && is_array($no[0]) && $no[0][0] === T_CONSTANT_ENCAPSED_STRING) $literal[$words($no[0])][] = "$rel:{$call['line']}";
                elseif (is_array($no[0] ?? null) && $no[0][0] === T_CONSTANT_ENCAPSED_STRING && ($no[1] ?? null) === '.') $built[$words($no[0])][] = "$rel:{$call['line']}";
                else $other[$rel][$expression][] = $call['line'];
            } elseif (is_array($toks[0] ?? null) && $toks[0][0] === T_CONSTANT_ENCAPSED_STRING && ($toks[1] ?? null) === '.') {
                $built[$words($toks[0])][] = "$rel:{$call['line']}";
            } else {
                $other[$rel][$expression][] = $call['line'];
            }
        }
    }
}
$unlabelled = array_values(array_filter(array_keys($literal), static fn(string $code): bool => !isset(MP_AUDIT_ACTION_LABELS[$code])));
sort($unlabelled);
t('H1: the writer calls were found (' . $calls . ' calls, ' . count($literal) . ' literal actions, '
    . count($built) . ' families)', $calls >= 220 && count($literal) >= 190 && count($built) >= 7);
t('H1: mp_audit_write() calls are read too', isset($literal['westy_workflow_start'], $literal['patch_rollout_health_gate'], $literal['repair_refused']));
t('H1: Frontera helper calls include both viewer and device verification actions',
    isset($literal['frontera_viewer_issued'], $literal['frontera_wfh_viewer_issued'],
        $literal['frontera_device_verified'], $literal['frontera_wfh_device_verified']));
t('H1: each helper\'s callers are read, with what it puts in front of the action',
    isset($literal['customer_portal_enrollment_created'], $literal['customer_portal_operation_requested'], $literal['customer_portal_operation_needs_help'],
        $literal['customer_portal_operation_service_verified'], $literal['community_script_publish'], $literal['security_action_request'], $literal['login'])
    && !isset($literal['enrollment_created']) && !isset($literal['needs_help']));
$misplaced = array_values(array_filter(array_keys($writers), static fn(string $w): bool => ($defined[$w] ?? []) !== [$writers[$w][2]]));
t('H1: each writer is defined once, in the file named for it (' . implode(', ', $misplaced) . ')', $misplaced === []);
t('H2: every literal action has words, both sides of a choice included (' . implode(', ', $unlabelled) . ')', $unlabelled === []);
$unlisted = array_values(array_diff(array_keys($built), array_keys($families)));
t('H3: every family of built actions is listed here (' . implode(', ', $unlisted) . ')', $unlisted === []);
$missing = [];
foreach ($families as $prefix => $codes) {
    if (!is_array($codes) || $codes === []) { $missing[] = $prefix . '(no list)'; continue; }
    foreach ($codes as $code) { if (!str_starts_with($code, $prefix) || !isset(MP_AUDIT_ACTION_LABELS[$code])) $missing[] = $code; }
}
t('H4: every family lists the actions it can record, and each has words (' . implode(', ', $missing) . ')', $missing === []);
$strays = [];
foreach ($other as $file => $expressions) {
    foreach ($expressions as $expression => $lines) {
        if (!isset($computed[$file][$expression])) $strays[] = "$file:" . implode('/', $lines) . " $expression";
    }
}
t('H5: every other computed action is listed here by its file and expression (' . implode(', ', $strays) . ')', $strays === []);
$stale = [];
foreach ($computed as $file => $expressions) {
    foreach (array_keys($expressions) as $expression) { if (!isset($other[$file][$expression])) $stale[] = "$file $expression"; }
}
t('H5: nothing listed as computed has stopped being computed (' . implode(', ', $stale) . ')', $stale === []);
t('H5: each computed Frontera action is used only at its reviewed Stop writer call',
    count($other['public/frontera.php']['$audit'] ?? []) === 1
    && count($other['lib/frontera_wfh_session.php'][$assignedStopExpression] ?? []) === 1);
foreach ($computed as $file => $expressions) {
    foreach ($expressions as $expression => [$why, $from, $pattern, $codes]) {
        preg_match_all($pattern, (string)file_get_contents($portalDir . '/' . $from), $m);
        $read = array_values(array_unique(array_merge(...array_slice($m, 1))));
        sort($read); $listed = $codes; sort($listed);
        $wordless = array_values(array_filter($codes, static fn(string $code): bool => !isset(MP_AUDIT_ACTION_LABELS[$code])));
        t("H5: $file $expression ($why) can record exactly the listed actions, read back from $from, and each has words ("
            . implode(', ', array_merge(array_diff($read, $listed), array_diff($listed, $read), $wordless)) . ')',
            $read !== [] && $read === $listed && $wordless === []);
    }
}
// Where a family's action comes straight from a page's $action branches, every branch is listed.
$branches = static function (string $file) use ($portalDir): array {
    preg_match_all("~\\\$action\\s*===\\s*'([a-z_]+)'~", (string)file_get_contents($portalDir . '/' . $file), $m);
    return array_values(array_unique($m[1]));
};
foreach (['snmp_client_' => 'public/network_integrations.php', 'unifi_' => 'public/unifi_network.php',
    'unifi_account_' => 'public/unifi_account.php'] as $prefix => $file) {
    $extra = array_values(array_diff(array_map(static fn(string $a): string => $prefix . $a, $branches($file)), $families[$prefix]));
    t("H6: each action $file handles is listed under $prefix (" . implode(', ', $extra) . ')', $extra === [] && $branches($file) !== []);
}
$tokenProbe = $actionArguments("<?php audit(fn_with(1, 2), null, 'probe_after_comma', 'x'); mp_audit_write(\$p, f(1, 2), null, null, 'probe_write', 'x');");
t('H7: a comma inside an earlier argument does not hide the action',
    count($tokenProbe) === 2 && trim($tokenProbe[0]['tokens'][0][1], "'") === 'probe_after_comma' && trim($tokenProbe[1]['tokens'][0][1], "'") === 'probe_write');
$qualifiedProbe = $actionArguments("<?php \\audit(null, null, 'probe_qualified', 'x'); \\mp_audit_write(\$p, 1, null, null, 'probe_qualified_write', 'x');");
t('H7: a writer called by its full name (\\audit()) is read too',
    count($qualifiedProbe) === 2 && $qualifiedProbe[0]['writer'] === 'audit' && trim($qualifiedProbe[0]['tokens'][0][1], "'") === 'probe_qualified'
    && $qualifiedProbe[1]['writer'] === 'mp_audit_write' && trim($qualifiedProbe[1]['tokens'][0][1], "'") === 'probe_qualified_write');

/* H9. H does not read a writer's own call inside its body, because that call only passes the caller's
   action on. Every writer's body is read here to hold it to that: mp_audit_write() writes the row and
   holds no writer call, and every other writer holds exactly one, whose action is the writer's own action
   parameter with the rest of the writer's prefix in front. So a second audit() added inside a helper, or
   a helper that records an action of its own, fails here instead of passing H2 unread. */
$parameters = static function (array $tokens, int $function): array {
    // the names of the parameters of the function whose `function` token is at $function, in order
    $names = []; $depth = 0; $index = 0;
    for ($p = $function, $n = count($tokens); $p < $n; $p++) {
        $t = $tokens[$p];
        if ($t === '(' || $t === '[' || (is_array($t) && $t[0] === T_ATTRIBUTE)) { $depth++; continue; }
        if ($t === ')' || $t === ']') { if (--$depth === 0) break; continue; }
        if ($depth === 1 && $t === ',') $index++;
        elseif ($depth === 1 && is_array($t) && $t[0] === T_VARIABLE && !isset($names[$index])) $names[$index] = $t[1];
    }
    return $names;
};
$passesOn = static function (string $source, string $file, string $name) use ($writers, $writerBodies, $writerCalls, $parameters): string {
    // '' when the writer's body keeps the promise, otherwise what is wrong with it
    $tokens = token_get_all($source);
    $bodies = array_values(array_filter($writerBodies($tokens, $file), static fn(array $b): bool => $b[2] === $name));
    if (count($bodies) !== 1) return "$name is defined " . count($bodies) . " times in $file";
    [$from, $to, , $function] = $bodies[0];
    $inside = array_values(array_filter($writerCalls($tokens, $file), static fn(array $c): bool => $c['at'] > $from && $c['at'] < $to));
    if ($name === 'mp_audit_write') return $inside === [] ? '' : "$name holds " . count($inside) . ' writer calls, not none';
    if (count($inside) !== 1) return "$name holds " . count($inside) . ' writer calls, not one';
    [$at, $prefix] = $writers[$name];
    [$innerAt, $innerPrefix] = $writers[$inside[0]['writer']];
    $param = $parameters($tokens, $function)[$at] ?? null;
    $action = $inside[0]['args'][$innerAt] ?? [];
    $rest = str_starts_with($prefix, $innerPrefix) ? substr($prefix, strlen($innerPrefix)) : null;   // what the writer adds itself
    $isParam = static fn($t): bool => is_array($t) && $t[0] === T_VARIABLE && $t[1] === $param;
    $kept = $param !== null && ($rest === '' ? count($action) === 1 && $isParam($action[0])
        : $rest !== null && count($action) === 3 && is_array($action[0]) && $action[0][0] === T_CONSTANT_ENCAPSED_STRING
            && trim($action[0][1], "'\"") === $rest && $action[1] === '.' && $isParam($action[2]));
    $expression = implode('', array_map(static fn($t): string => is_array($t) ? $t[1] : $t, $action));
    $want = ($rest === null ? "(a prefix inside $prefix) . " : ($rest === '' ? '' : "'$rest' . ")) . ($param ?? '(its action parameter)');
    return $kept ? '' : "$name passes $expression to {$inside[0]['writer']}(), not $want";
};
$broken = [];
foreach ($writers as $name => [, , $file]) {
    $why = $passesOn((string)file_get_contents($portalDir . '/' . $file), $file, $name);
    if ($why !== '') $broken[] = $why;
}
t('H9: each writer only passes its caller\'s action on, through exactly one writer call, and mp_audit_write() holds none ('
    . implode('; ', $broken) . ')', $broken === []);
$probe = static fn(string $body): string => $passesOn("<?php function mp_cp_audit(PDO \$pdo, array \$s, string \$action, string \$reference): void { $body }",
    'lib/customer_portal.php', 'mp_cp_audit');
$keep = "mp_audit_write(\$pdo, 1, null, null, 'customer_portal_' . \$action, 'x', null, true);";
$chain = static fn(string $action): string => $passesOn("<?php function mp_co_finish(PDO \$pdo, array \$r, string \$state, ?array \$result, int \$now): void { mp_cp_audit(\$pdo, [], $action, 'r'); }",
    'lib/customer_device_operations.php', 'mp_co_finish');
t('H9: the body check fails a second writer call (a closure\'s or a \\audit() too), a fixed action, a wrong prefix, another variable or no call',
    $probe($keep) === ''
    && $probe($keep . " audit(null, null, 'probe_hidden', '');") !== ''
    && $probe($keep . " \\audit(null, null, 'probe_hidden', '');") !== ''
    && $probe($keep . " \$f = static function () { audit(null, null, 'probe_hidden', ''); };") !== ''
    && $probe("mp_audit_write(\$pdo, 1, null, null, 'customer_portal_probe', 'x', null, true);") !== ''
    && $probe("mp_audit_write(\$pdo, 1, null, null, 'customer_' . \$action, 'x', null, true);") !== ''
    && $probe("mp_audit_write(\$pdo, 1, null, null, 'customer_portal_' . \$reference, 'x', null, true);") !== ''
    && $probe('') !== ''
    && $chain("'operation_' . \$state") === '' && $chain("'customer_portal_operation_' . \$state") !== '' && $chain('$state') !== ''
    && $passesOn("<?php function mp_audit_write(PDO \$pdo) { audit(null, null, 'probe_hidden', ''); }", 'lib/bootstrap.php', 'mp_audit_write') !== '');

/* ── I. Who or what an entry was about, by name. ─────────────────────────────────────────────── */
$clients = [12 => 'Harbor Dental', 30 => 'Tanner Engineering', 44 => '  '];
$people = [7 => 'Jordan Silva', 8 => 'Maya Reyes'];
t('I1: a setup link names its client', mp_audit_subject('deploy_create', 'client=12 site= bundle=1', $clients, $people) === 'Harbor Dental');
t('I2: the client#N shape too', mp_audit_subject('unifi_create', 'client#30 connection#3', $clients, $people) === 'Tanner Engineering');
t('I3: a teammate change names the teammate', mp_audit_subject('user_delete', 'user_id=7 removed', $clients, $people) === 'Jordan Silva');
t('I4: only the number at the very start is read; a later one is not',
    mp_audit_subject('deploy_create', 'client=12 site=client=30 bundle=1', $clients, $people) === 'Harbor Dental'
    && mp_audit_subject('user_set_email', 'user_id=8 set user_id=7', $clients, $people) === 'Maya Reyes');
t('I5: typed text that looks like a number never names anyone (a policy called "Foo client=12")',
    mp_audit_subject('policy_save', 'name=Foo client=12', $clients, $people) === ''
    && mp_audit_subject('policy_group_add', 'client=0 name=Foo client=12', $clients, $people) === ''
    && mp_audit_subject('lan_scan', 'label=client#12', $clients, $people) === ''
    && mp_audit_subject('sso_mfa_report', 'reason=x sub=user_id=7', $clients, $people) === '');
t('I6: an action that writes a client\'s NAME after client= is never read (the installer downloads)',
    mp_audit_subject('agent_download', 'client=12 Dental variant=x64', $clients, $people) === ''
    && mp_audit_subject('mac_agent_download', 'client=30', $clients, $people) === '');
t('I7: the number must be whole, start the detail and end at a space or the end',
    mp_audit_subject('deploy_create', ' client=12', $clients, $people) === '' && mp_audit_subject('deploy_create', 'client=12x', $clients, $people) === ''
    && mp_audit_subject('deploy_create', 'client=012', $clients, $people) === '' && mp_audit_subject('deploy_create', 'client=120', $clients, $people) === ''
    && mp_audit_subject('user_restore', 'user_id=7', $clients, $people) === 'Jordan Silva'
    && mp_audit_subject('network_map.edit', "client#12\taction=add edits=1", $clients, $people) === 'Harbor Dental');
t('I8: a number that is not one of this MSP\'s is left unnamed, never guessed',
    mp_audit_subject('deploy_create', 'client=99 site=', $clients, $people) === '' && mp_audit_subject('deploy_create', 'client=44', $clients, $people) === ''
    && mp_audit_subject('user_delete', 'user_id=99 removed', $clients, $people) === '' && mp_audit_subject('deploy_create', 'client=12', [], []) === '');
t('I9: the key is the action\'s own: a client action never reads a person\'s number, nor the other way round',
    mp_audit_subject('deploy_create', 'user_id=7', $clients, $people) === '' && mp_audit_subject('user_delete', 'client=12', $clients, $people) === '');
$subjectActions = array_keys(MP_AUDIT_SUBJECT_KEYS);
$readAll = array_filter($subjectActions, static fn(string $a): bool => !isset(MP_AUDIT_ACTION_LABELS[$a]) || !in_array(MP_AUDIT_SUBJECT_KEYS[$a], ['client=', 'client#', 'user_id='], true));
t('I10: every action read for a name has words and one of the three keys', $readAll === [] && count($subjectActions) >= 20);

t('H8: a few of the new words', mp_audit_action_label('tenant_suspend') === 'Suspended an MSP'
    && mp_audit_action_label('android_enrollment_created') === 'Created a setup code for an Android phone or tablet'
    && mp_audit_action_label('unifi_account_map') === 'Matched a UniFi site to a client'
    && mp_audit_action_label('snmp_client_test_credential') === 'Started a network connection test'
    && mp_audit_action_label('tenant_rename') === 'Renamed an MSP'
    && mp_audit_action_label('westy_workflow_start') === 'Started a repair from an approved policy'
    && mp_audit_action_label('repair_refused') === 'Refused a repair because its approval expired or changed'
    && mp_audit_action_label('customer_portal_enrollment_created') === 'Created a setup link'
    && mp_audit_action_label('community_script_import') === 'Copied a script from the shared script library'
    && mp_audit_action_label('security_action_request') === 'Asked Bitdefender for a quick scan'
    && mp_audit_action_label('snmp_lldp_enabled') === 'Turned on network map discovery for network equipment'
    && mp_audit_action_label('remote_verification_receipt') === 'Recorded the result of a remote access test');

echo "\n";
if ($FAIL > 0) { echo "PHASE 6.3 AUDIT TRAIL TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " checks failed.\n"; exit(1); }
echo "PHASE 6.3 AUDIT TRAIL TESTS PASSED: all $PASS checks passed.\n";
