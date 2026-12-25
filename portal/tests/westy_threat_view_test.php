<?php
/** Westy's diagnosis on the page of a threat as it is drawn, in every state. --html prints the cards for the browser test. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/westy_threat_view.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$passed = 0;
function wt_check(bool $ok, string $what): void
{
    global $passed;
    if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); }
    $passed++;
}
$now = gmmktime(14, 31, 0, 12, 24, 2026);
$ref = bd_test_incident_ref(123);
$hostile = '"><img src=x onerror=alert(1)> <a href="https://bad.example.invalid">x</a>';
$computers = [['id' => 5, 'name' => 'PC-5', 'online' => true], ['id' => 6, 'name' => 'PC <6>', 'online' => true], ['id' => 7, 'name' => 'PC-7', 'online' => false]];
$pc = static fn(int $id): array => ['id' => $id, 'client_id' => 21, 'hostname' => "PC-$id", 'display_name' => ''];
$incident = bd_test_incident(123);
$unnamed = bd_test_incident(123, ['computer' => null]);
$tech = ['id' => 3, 'role' => 'tech'];
$report = static fn(string $verdict, string $short = 'A script of your own ran.', string $next = 'Close it in GravityZone.', string $text = "First line.\n  Second line."): string => "Verdict: $verdict\nIn short: $short\nNext step: $next\n\n$text";
$row = static fn(array $change = []): array => $change + ['id' => 41, 'agent_id' => 5, 'agent_name' => 'PC-5', 'user_id' => 3, 'user_name' => 'Pat', 'state' => 'waiting', 'reason' => '', 'session_id' => null,
    'matched_job_id' => null, 'mail_state' => '', 'mail_at' => null, 'created_at' => '2026-12-24 14:20:00', 'started_at' => null, 'finished_at' => null, 'report' => null, 'pending' => false, 'probe_count' => 0, 'checks_done' => 0, 'mail_tries' => 0, 'waiting_for' => ''];
$working = static fn(array $change = []): array => $row($change + ['state' => 'working', 'session_id' => 77, 'started_at' => '2026-12-24 14:21:00', 'probe_count' => 3]);
$done = static fn(string $verdict, array $change = []): array => $working($change + ['state' => 'done', 'finished_at' => '2026-12-24 14:30:00', 'report' => $report($verdict), 'mail_state' => 'sent', 'mail_at' => '2026-12-24 14:31:00', 'probe_count' => 7, 'checks_done' => 5]);
$draw = static function (array $rows = [], ?array $agent = null, array $o = []) use ($ref, $tech, $computers, $incident, $now): string {
    $o += ['closed' => '', 'allowed' => true, 'user' => $tech, 'computers' => $computers, 'incident' => $incident, 'asks' => '', 'notice' => null, 'now' => $now];
    ob_start();
    westy_threat_render(['notice' => $o['notice']] + westy_threat_card(21, $ref, $o['user'], $rows, $o['computers'], $o['incident'], $agent, $o['asks'], 'token"x', $o['now'], $o['allowed'], $o['closed']));
    return (string)ob_get_clean();
};

if (($argv[1] ?? '') === '--html') {
    $long = str_repeat('LongWordWithoutAnyBreak', 20);
    echo json_encode([
        'none' => $draw([], $pc(5), ['asks' => 'person']),
        'choose' => $draw([], null, ['incident' => $unnamed]),
        'waiting' => $draw([$row()], $pc(5), ['notice' => ['ok' => true, 'message' => westy_threat_start_words('')]]),
        'waitingLater' => $draw([$row()], $pc(5)),
        'check2' => $draw([$working(['probe_count' => 2, 'checks_done' => 1])], $pc(5)),
        'check3' => $draw([$working(['checks_done' => 2])], $pc(5)),
        'approval' => $draw([$working(['pending' => true, 'checks_done' => 2])], $pc(5)),
        'donePending' => $draw([$done('ours', ['mail_state' => 'pending']), $done('attack', ['id' => 40])], null, ['incident' => $unnamed]),
        'done' => $draw([$done('ours'), $done('attack', ['id' => 40])], null, ['incident' => $unnamed]),
        'doneGreen' => $draw([$done('ours', ['matched_job_id' => 9])], $pc(5)),
        'checkBlocked' => $draw([$working(['checks_done' => 1, 'checks_blocked' => 1])], $pc(5)),
        'blocked' => $draw([$done('unclear', ['checks_done' => 4, 'checks_blocked' => 2, 'checks_maybe' => 1])], $pc(5)),
        'long' => $draw([$done('attack', ['agent_name' => $long, 'user_name' => $long, 'report' => $report('attack', $long, $long, "$long\n$hostile")]), $done('harmless', ['id' => 39, 'report' => $report('harmless', $long)])], $pc(5)),
    ], JSON_THROW_ON_ERROR);
    exit;
}

/* ── Nothing yet ── */
$html = $draw([], $pc(5));
wt_check(str_contains($html, '<h2 id="westy-threat-title">Westy&#039;s diagnosis</h2>') && str_starts_with($html, '<section id="westy-threat"') && str_ends_with($html, "</section>\n"), 'one section with a heading');
foreach (['It only looks: it changes nothing.', 'up to 8 checks', 'takes a few minutes', 'emails the alert address', 'You can close this page.'] as $said) wt_check(str_contains($html, $said), "it says: $said");
wt_check(str_contains($html, 'Computer: <strong>PC-5</strong>') && str_contains($html, 'name="agent_id" value="5"') && !str_contains($html, '<select') && !str_contains($html, 'PC &lt;6&gt;'), 'the computer of the threat and no other');
wt_check(str_contains($html, 'method="post" action="westy_threat.php"') && str_contains($html, 'name="csrf" value="token&quot;x"') && str_contains($html, 'name="action" value="start"') && str_contains($html, '>Ask Westy to investigate</button>'), 'one button that asks');
wt_check(!str_contains($html, 'data-westy-poll') && !str_contains($html, 'Ask first'), 'nothing to wait for, no OK needed');
foreach (['person' => 'Your Westy permission is', 'settings' => 'The Westy settings of this client are'] as $asks => $said) wt_check(str_contains($html = $draw([], $pc(5), ['asks' => $asks]), "$said Ask first, so Westy waits for your OK before each check. Keep this page open") && !str_contains($html, 'You can close this page.'), "what makes Westy wait: $asks");
foreach (['threat_refused' => 'Bitdefender doesn&#039;t let Milepost read', 'not_connected' => 'not connected to a Bitdefender company', 'threat_gone' => 'no longer has this threat'] as $closed => $said) {
    wt_check(str_contains($html = $draw([], $pc(5), ['closed' => $closed]), $said) && !str_contains($html, '<form'), "no button for a threat that can't be read: $closed");
}
$old = [['reviewed' => false] + $computers[0], ['reviewed' => true] + $computers[1]];
wt_check(str_contains($html = $draw([], $pc(5), ['computers' => $old]), 'This computer has an older Milepost Agent, so Westy waits for your OK before each check. Keep this page open or come back to it: a "Review and answer the check" link') && !str_contains($html, 'You can close this page.'), 'an older Agent: said before it starts');
wt_check(str_contains($html = $draw([], null, ['computers' => $old, 'incident' => $unnamed]), '<option value="5">PC-5 (asks for your OK before each check)</option>') && str_contains($html, '<option value="6">PC &lt;6&gt;</option>'), 'and in the list');
wt_check(str_contains($html = $draw([$working()], $pc(5), ['computers' => $old]), 'Westy waits for an OK before each check. Keep this page open or come back to it to give your OK.') && !str_contains($html, 'You can close this page.'), 'and while it works');
wt_check(str_contains($html = $draw([], $pc(5), ['allowed' => false]), 'Westy isn&#039;t available for this client now.') && !str_contains($html, '<form'), 'where Westy may not work there is no button that always fails');
$html = $draw([], $pc(7));
wt_check(str_contains($html, 'PC-7 is offline now. Westy needs it online.') && !str_contains($html, '<form'), 'an offline computer has no button');
wt_check(str_contains($html = $draw([], $pc(9)), 'It needs a Windows computer') && !str_contains($html, '<form'), 'nor has one that Westy cannot look at');
$html = $draw([], null, ['incident' => $unnamed]);
wt_check(str_contains($html, '<label for="westy-threat-computer">Computer</label>') && str_contains($html, '<option value="6">PC &lt;6&gt;</option>') && !str_contains($html, 'PC-7') && str_contains($html, 'Bitdefender didn&#039;t name the computer.'), 'nobody knows the computer: those online to choose from');
foreach ([[null, 'Milepost doesn&#039;t know yet which computer'], [$incident, 'Milepost can&#039;t match the computer Bitdefender named.'], [bd_test_extended(125, ['computer_count' => 3]), 'more than one computer']] as [$which, $said]) {
    wt_check(str_contains($draw([], null, ['incident' => $which]), $said), "why there is a choice: $said");
}
$html = $draw([], null, ['computers' => [$computers[2]]]);
wt_check(str_contains($html, 'None of this client&#039;s Windows computers is online now.') && !str_contains($html, '<form'), 'none online');
wt_check(str_contains($draw([], null, ['computers' => []]), 'This client has no Windows computer that Westy can look at.'), 'none at all');

/* ── Under way ── */
$html = $draw([$row()], $pc(5));
wt_check(str_contains($html, 'Westy is starting.') && str_contains($html, 'name="action" value="stop"') && str_contains($html, 'name="id" value="41"') && !str_contains($html, 'value="start"'), 'it starts, and can only be stopped');
wt_check(str_contains($html, 'data-westy-src="bitdefender_threat.php?client_id=21&amp;incident=' . $ref . '&amp;fragment=diagnosis" data-westy-poll>') && preg_match('~<noscript><p><a href="bitdefender_threat\.php\?[^"#]+">~', $html) === 1 && str_contains($html, 'You can close this page.'), 'its script asks how far it is, and without one there is a link');
foreach ([[[$working()], 'Westy is looking at PC-5: check 3 of at most 8.'], [[$working(['probe_count' => 0])], 'Westy is choosing its first check.'], [[$working(['probe_count' => 9])], 'check 8 of at most 8.'],
    [[$row(['agent_id' => 7, 'agent_name' => 'PC-7'])], 'PC-7 is offline. Westy starts when it is back online.'], [[$working(['agent_id' => 7, 'agent_name' => 'PC-7'])], 'PC-7 is offline. Westy goes on when it is back online.'],
    [[$row(['waiting_for' => 'busy'])], 'Westy is waiting for other work to finish first.']] as [$rows, $said]) {
    wt_check(str_contains($draw($rows, $pc(5)), $said), $said);
}
$html = $draw([$working(['pending' => true])], $pc(5));
wt_check(str_contains($html, 'Westy needs your OK for its next check.') && str_contains($html, '<a href="westy_diag.php?session=77">Review and answer the check</a>'), 'a check that needs an OK');
$html = $draw([$working(['pending' => true, 'user_id' => 1, 'user_name' => 'Sam <b>'])], $pc(5));
wt_check(str_contains($html, 'Westy is waiting for Sam &lt;b&gt; to allow its next check.') && !str_contains($html, 'westy_diag.php') && !str_contains($html, '<form'), 'someone else\'s: neither the checks nor the Stop button');
$html = $draw([$working(['user_id' => 1])], $pc(5), ['user' => ['id' => 9, 'role' => 'admin']]);
wt_check(str_contains($html, 'value="stop"') && str_contains($html, 'westy_diag.php?session=77'), 'an administrator can do both');
wt_check(!str_contains($draw([$working(['user_id' => null, 'user_name' => null])], $pc(5), ['user' => ['id' => 0, 'role' => 'tech']]), '<form'), 'one without a person belongs to nobody');

foreach (['done', 'error'] as $status) wt_check(str_contains($html = $draw([$working(['session_status' => $status])], $pc(5)), 'Westy has finished. Milepost is saving the result.') && !str_contains($html, 'value="stop"') && str_contains($html, 'data-westy-poll'), "over, but not saved yet: $status");
wt_check(str_contains($html = $draw([$working(['session_status' => 'aborted'])], $pc(5)), 'Westy was stopped. Milepost is saving that.') && !str_contains($html, 'sends an email') && !str_contains($html, 'value="stop"') && str_contains($html, 'data-westy-poll'), 'stopped on the other page: no email is promised');
wt_check(str_contains($html = $draw([$working(['asks' => 'person'])], $pc(5)), 'The Westy permission is Ask first, so Westy waits for an OK before each check. Keep this page open or come back to it to give your OK.') && !str_contains($html, 'You can close this page.'), 'Ask first counts while it works too');
wt_check(str_contains($html = $draw([$working(['asks' => 'settings'])], $pc(5)), 'The Westy settings of this client are Ask first, so Westy waits for an OK before each check.') && !str_contains($html, 'You can close this page.'), 'and so do the settings of the client');
wt_check(!str_contains($draw([$working(['pending' => true])], $pc(5)), 'You can close this page.') && str_contains($draw([$working()], $pc(5)), 'You can close this page.'), 'never while a check waits for an OK');
wt_check(!str_contains($draw([], null, ['computers' => $old, 'incident' => $unnamed]), 'You can close this page.'), 'nor when one in the list has an older Agent');

/* ── Done ── */
foreach (['attack' => 'tag-sev-critical', 'suspicious' => 'tag-sev-warning', 'harmless' => 'tag', 'ours' => 'tag-sev-warning', 'unclear' => 'tag'] as $verdict => $class) {
    wt_check(preg_match('~<strong class="(?:tag )?' . $class . '">' . preg_quote(e(westy_threat_verdict_words($verdict, false)), '~') . '</strong>~', $draw([$done($verdict)], $pc(5))) === 1, "the verdict in the server's words: $verdict");
}
$html = $draw([$done('ours')], $pc(5));
wt_check(str_contains($html, 'A script of your own ran.') && str_contains($html, 'Close it in GravityZone.') && str_contains($html, "First line.\n  Second line.") && str_contains($html, '<details class="bd-install-details" id="westy-threat-report-41"><summary>'), 'in short, the next step and the rest folded');
wt_check(str_contains($html, 'Milepost can&#039;t confirm that its own work set this off. Read the report and look at the computer before you close the threat.') && !str_contains($html, 'tag-st-resolved'), 'Westy says it was Milepost and Milepost found nothing: a warning');
$html = $draw([$done('ours', ['matched_job_id' => 9])], $pc(5));
wt_check(str_contains($html, 'Milepost itself ran the command that Bitdefender flagged.') && !str_contains($html, 't confirm that') && str_contains($html, 'tag-st-resolved'), 'and when it did find it');
wt_check(str_contains($draw([$done('attack', ['matched_job_id' => 9])], $pc(5)), 'Milepost itself ran the command that Bitdefender flagged.') && !str_contains($draw([$done('harmless')], $pc(5)), 't confirm that'), 'a match is said with every verdict');
wt_check(str_contains($html = $draw([$done('harmless')], $pc(5)), '<p class="alert alert-warning">Nothing proves this for certain.') && str_contains($html, 'Westy is done: Westy thinks it is harmless. Nothing proves this'), 'harmless is an opinion, seen and heard');
foreach (['attack', 'suspicious', 'unclear'] as $verdict) wt_check(str_contains($draw([$done($verdict)], $pc(5)), '<p class="bd-notice">' . e(westy_threat_verdict_note($verdict, false)) . '</p>'), "what to do about it stands on the card: $verdict");
wt_check(str_contains($draw([$done('ours'), $done('attack', ['id' => 40]), $done('harmless', ['id' => 39])], $pc(5)), '<summary>Earlier diagnoses (2) · 1 said: Looks like a real attack</summary>'), 'an earlier attack is not hidden');
wt_check(str_contains($draw([$working()], $pc(5)), '<dd>None done yet') && str_contains($draw([$working(['checks_done' => 2])], $pc(5)), '<dd>2 done'), 'how much is done so far');
$blocked = $draw([$done('unclear', ['checks_done' => 4, 'checks_blocked' => 3])], $pc(5));
wt_check(str_contains($blocked, '<dd>4 done, 3 blocked by the antivirus') && str_contains($blocked, '<p class="alert alert-warning">The antivirus on the computer blocked 3 of Westy&#039;s checks') && !str_contains($draw([$done('unclear')], $pc(5)), 'antivirus'), 'a blocked check is not a done one, and the card says what that means');
wt_check(str_contains($draw([$working(['checks_blocked' => 1])], $pc(5)), '<dd>1 blocked by the antivirus'), 'also while Westy still works');
wt_check(strpos($blocked, 'The antivirus on the computer') < strpos($blocked, '<h3>In short') && substr_count($blocked, 'The antivirus on the computer') === 1 && str_contains($blocked, 'antivirus<br><a href'), 'said once, before anybody reads the next step');
wt_check(str_contains($going = $draw([$working(['checks_blocked' => 1])], $pc(5)), 'Westy goes on with the others.') && !str_contains($going, 'is not known') && substr_count($going, 'The antivirus on the computer') === 1, 'what a block means while Westy works');
wt_check(str_contains($draw([$done('unclear', ['state' => 'failed', 'reason' => 'timeout', 'report' => null, 'checks_blocked' => 1])], $pc(5)), 'The antivirus on the computer blocked one of'), 'and when he did not finish');
wt_check(str_contains($html, 'Westy can be wrong. The threat stays open in GravityZone until someone closes it there.'), 'who closes the threat');
wt_check(str_contains($html, '<dd>Pat, 14:20 UTC</dd>') && str_contains($html, '<dd>5 done · <a href="westy_diag.php?session=77">See the checks</a></dd>') && str_contains($html, 'href="agent.php?id=5">PC-5</a>'), 'who asked, how much was checked, and where');
wt_check(str_contains($html, '>Ask Westy again</button>') && !str_contains($html, 'data-westy-poll') && !str_contains($html, 'value="stop"'), 'it can be asked again, and nothing moves any more');
foreach (['pending' => 'Milepost is about to send it.', 'sending' => 'Milepost is sending it.', 'sent' => 'Sent at 14:31 UTC.', 'no_address' => 'Not sent: no alert address is set.', 'failed' => 'It could not be sent.', 'unknown' => 'Milepost can&#039;t tell if it was sent.'] as $state => $said) {
    $html = $draw([$done('attack', ['mail_state' => $state])], $pc(5));
    wt_check(str_contains($html, "<dt>Email</dt><dd>$said</dd>") && str_contains($html, 'data-westy-poll') === in_array($state, ['pending', 'sending'], true), "the email: $state");
}
wt_check(str_contains($html = $draw([$done('attack', ['mail_state' => 'pending', 'mail_tries' => 1])], $pc(5)), '<dd>It could not be sent yet. Milepost will try again.</dd>') && str_contains($html, 'Email: It could not be sent yet.'), 'one that failed once, also read out');
wt_check(!str_contains($draw([$done('attack', ['mail_state' => 'pending'])], $pc(5), ['now' => $now + 3600]), 'data-westy-poll'), 'an email that never goes out does not keep the page asking');
wt_check(str_contains($draw([$working(['state' => 'stopped', 'finished_at' => '2026-12-24 14:31:00']), $done('attack', ['id' => 40, 'mail_state' => 'pending'])], $pc(5)), 'data-westy-poll'), 'the email of an earlier one is followed too');
wt_check(str_contains($draw([$done('attack')], $pc(5), ['now' => $now + 86400]), 'Sent at Dec 24, 2026 14:31 UTC.'), 'another day has its date');
wt_check(str_contains($draw([$done('unclear', ['report' => null])], $pc(5)), 'Westy ended without a report.') && str_contains($draw([$done('unclear', ['report' => 'Only words.'])], $pc(5)), 'Only words.'), 'no report, and one without its head');

/* ── Failed, stopped, and the ones before ── */
foreach (['failed' => 'offline_timeout', 'stopped' => 'stopped'] as $state => $reason) {
    $html = $draw([$working(['state' => $state, 'reason' => $reason, 'finished_at' => '2026-12-24 14:30:00', 'mail_state' => 'sent', 'mail_at' => '2026-12-24 14:31:00'])], $pc(5));
    wt_check(str_contains($html, e(westy_threat_reason_words($reason))) && str_contains($html, 'Sent at 14:31 UTC.') && str_contains($html, '>Ask Westy again</button>') && !str_contains($html, 'In short'), "$state: why, the email and the button again");
}
$html = $draw([$working(), ...array_map(static fn(int $id): array => $done('harmless', ['id' => $id, 'session_id' => 100 + $id, 'user_id' => $id % 2 ? 3 : 1]), range(1, 7))], $pc(5));
wt_check(str_contains($html, '<summary>Earlier diagnoses (5)</summary>') && substr_count($html, '<li>') === 5 && substr_count($html, 'See the checks') === 4, 'five earlier ones at most, with a link only to one\'s own checks');
wt_check(substr_count($html, '<h3>Next step</h3>') === 5 && substr_count($html, "First line.\n  Second line.") === 5 && substr_count($html, '<dt>Email</dt><dd>Sent at') === 5 && !str_contains($html, 'data-westy-now>Westy is done'), 'each of them in full: an email leads here');
preg_match_all('/ id="([^"]+)"/', $html, $ids);
wt_check($ids[1] === array_unique($ids[1]), 'no id twice');

/* ── Text from a model ── */
$html = $draw([$done('attack', ['report' => $report('attack', $hostile, $hostile, $hostile . "\u{202E}txt.exe\u{200B}"), 'agent_name' => $hostile, 'user_name' => $hostile]), $done('attack', ['id' => 40, 'report' => $report('attack', $hostile), 'agent_name' => $hostile, 'user_name' => $hostile])],
    ['display_name' => $hostile] + $pc(5), ['notice' => ['ok' => false, 'message' => $hostile]]);
wt_check(!str_contains($html, '<img') && !str_contains($html, 'href="https') && substr_count($html, e('"><img src=x onerror=alert(1)>')) >= 8, 'is only text');
wt_check(preg_match('/[\x{202E}\x{200B}]/u', $html) === 0, 'without characters that turn it around');
preg_match_all('/(?:href|action)="([^"]*)"/', $html, $links);
wt_check(array_filter($links[1], static fn(string $to): bool => preg_match('/^(?:agent\.php\?id=\d+|westy_diag\.php\?session=\d+|westy_threat\.php)$/D', $to) !== 1) === [], 'every address is Milepost\'s own');
wt_check(str_contains($html, '<p class="alert" role="alert">') && str_contains($draw([$row()], $pc(5), ['notice' => ['ok' => true, 'message' => 'Fine.']]), '<p class="alert alert-ok" role="status">Fine.</p>'), 'what the last click led to');

/* ── The mark ── */
$mark = static fn(string $html): string => preg_match('/data-westy-mark="([a-f0-9]{16})"/', $html, $m) === 1 ? $m[1] : '';
wt_check($mark($draw([$row()], $pc(5))) !== '' && $mark($draw([$row()], $pc(5))) === $mark($draw([$row()], $pc(5), ['notice' => ['ok' => true, 'message' => 'x'], 'now' => $now + 60])), 'the same card has the same mark, with or without a notice');
wt_check($mark($draw([$row()], $pc(5))) !== $mark($draw([$working()], $pc(5))), 'another state another one');
foreach (['', 'already_open', 'computer', 'offline', 'westy_off', 'rate', 'else'] as $code) wt_check(preg_match('/^[^—–]+\.$/u', westy_threat_start_words($code)) === 1, "words for: $code");
wt_check(preg_match('/customer|—|–/iu', strip_tags($draw([], $pc(5)) . $draw([$working()], $pc(5)) . $draw([$done('ours')], $pc(5)))) === 0, 'plain words that say client');
echo "ok - $passed Westy threat view checks passed\n";
