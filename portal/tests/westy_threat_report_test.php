<?php
/** What Westy is told, how its report is read, and what a mail about a threat may hold. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/westy_threat_report.php';
$checks = 0;
function wtr_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }

/* ── The instructions ── */
$lines = westy_threat_instructions(29);
$all = implode("\n", $lines);
wtr_check(array_is_list($lines) && $lines === array_filter($lines, 'is_string') && !str_contains($all, "\u{2014}") && strlen($all) < 9500, 'a list of short lines');
foreach (array_keys(westy_threat_checks()) as $check) wtr_check(str_contains($all, " $check: ") === !in_array($check, WESTY_THREAT_CHECKS_OFF, true), "names the check $check only while it is on");
wtr_check(!str_contains($all, 'Most threats'), 'and nothing makes it expect one answer');
foreach (['Before you advise to isolate', 'its network scan', '"SAME TEXT IN"', 'Convincing signs of an attack always count more', 'never makes a threat harmless', "Westy's startup entry", 'never make the verdict ours', 'shown by "SAME COMMAND AS"', 'you have not checked it', WESTY_THREAT_BLOCKED, WESTY_THREAT_MAYBE_BLOCKED, 'Do not ask for that check again', "can't be checked at the moment"] as $words) wtr_check(str_contains($all, $words), "explains $words");
foreach (['threat, threat_steps, threat_steps_more', 'milepost_activity', 'described to you, never quoted', 'do not guess what the command does', 'on the page of the threat', '"something else"', '"(user)"', 'SAME COMMAND AS', 'SAME BEGINNING AS', 'not_read', 'left_out', 'dropped_by_milepost', 'a path is never accepted', '8 probes', 'denied', "Verdict: ", "In short: ", "Next step: "] as $words) wtr_check(str_contains($all, $words), "explains $words");
preg_match_all('/\[\{"check".*?\}\]/', $all, $m);
wtr_check(count($m[0]) === 2 && westy_threat_check_allowed(westy_threat_check_compile($m[0][0], []), 29) && westy_threat_check_compile($m[0][1], ['n3' => ['path' => 'C:\a.exe', 'user' => '']]) !== null, 'its own examples are allowed');
wtr_check(!str_contains($all, 'Ask for these first'), 'nothing about a test');
$GLOBALS['CONFIG']['security_gateway'] = ['threat_checks_trial_agent_id' => 29];
$trial = implode("\n", westy_threat_instructions(29));
foreach (array_keys(westy_threat_checks()) as $check) wtr_check(str_contains($trial, " $check: "), "the test computer has the check $check");
wtr_check(str_contains($trial, 'Ask for these first, in this order, one at a time') && str_contains($trial, implode(', ', WESTY_THREAT_CHECKS_OFF)) && !str_contains($trial, 'clear without a check') && str_contains($all, 'clear without a check') && !str_contains($trial, "can't be checked at the moment") && strlen($trial) < 10500 && implode("\n", westy_threat_instructions(30)) === $all, 'and runs them first, and no other computer does');
unset($GLOBALS['CONFIG']);

/* ── The head of a report ── */
$head = "Verdict: ours\nIn short: A script did it.\nNext step: Close it.\n\nThe details.\nVerdict: attack";
wtr_check(westy_threat_report_parse($head) === ['verdict' => 'ours', 'short' => 'A script did it.', 'next' => 'Close it.', 'text' => "The details.\nVerdict: attack"], 'as agreed');
foreach (['attack', 'suspicious', 'harmless', 'ours', 'unclear'] as $verdict) wtr_check(westy_threat_report_parse(str_replace('ours', $verdict, $head))['verdict'] === $verdict, $verdict);
foreach (["**Verdict:** Ours.\r\n**In short:** A script did it.\r\n\r\n**Next step:** Close it.\r\n\r\nx", "## Verdict: OURS\nin short: A script did it.\nnext step: Close it.", "\n\n  Verdict : ours \nIn short: A script did it.\nNext step: Close it."] as $loose) {
    $read = westy_threat_report_parse($loose);
    wtr_check([$read['verdict'], $read['short'], $read['next']] === ['ours', 'A script did it.', 'Close it.'], 'small differences are fine');
}
foreach (['', 'All fine.', "I looked.\n$head", "Verdict: safe\nIn short: a\nNext step: b", "Verdict: attack or harmless\nIn short: a\nNext step: b", "Verdict: harmless, ours\nIn short: a\nNext step: b", "Verdict: ours", "Verdict: ours\nNext step: b\nIn short: a", "In short: a\nVerdict: ours\nNext step: b", "Verdict: ours\nIn short: \u{200B}\nNext step: b", "Verdict: harmless\nIn short: a\nNext step: \u{202E}"] as $odd) {
    wtr_check(westy_threat_report_parse($odd) === ['verdict' => 'unclear', 'short' => '', 'next' => '', 'text' => $odd], 'anything else is unclear, and its text is kept');
}
wtr_check(westy_threat_report_parse(null) === ['verdict' => 'unclear', 'short' => '', 'next' => '', 'text' => ''], 'no report');
wtr_check(mb_strlen(westy_threat_report_parse("Verdict: ours\nIn short: " . str_repeat('é', 900) . "\nNext step: b")['short']) === 500, 'a long line is cut');

/* ── The words ── */
$verdicts = ['attack', 'suspicious', 'harmless', 'ours', 'unclear'];
$words = array_map(static fn(string $verdict): string => westy_threat_verdict_words($verdict, false), $verdicts);
wtr_check($words === ['Looks like a real attack', 'Needs a closer look', 'Westy thinks it is harmless', "Needs a closer look: may be Milepost's own work", "Westy can't tell"] && westy_threat_verdict_words('else', true) === $words[4], 'a verdict that calms is Westy\'s opinion');
wtr_check(array_diff(array_map(static fn(string $verdict): string => westy_threat_verdict_words($verdict, true), $verdicts), $words) === [3 => "Set off by Milepost's own work"], 'only a command that Milepost found makes it a fact');
$notes = array_map(static fn(string $verdict): string => westy_threat_verdict_note($verdict, false), $verdicts);
wtr_check(count(array_unique($notes)) === 5 && str_contains($notes[2], 'before you close') && str_contains($notes[3], "can't confirm that its own work") && str_contains(westy_threat_verdict_note('ours', true), 'ran the command'), 'what to do with each');
$reasons = ['threat_gone', 'threat_unread', 'threat_refused', 'not_connected', 'person_gone', 'westy_off', 'computer_moved', 'timeout', 'approval_timeout', 'offline_timeout', 'busy_timeout', 'stopped', 'switched_off', 'other_computer', 'westy_failed', 'error'];
$words = array_map('westy_threat_reason_words', $reasons);
wtr_check(count(array_unique($words)) === count($reasons) && array_filter($words, static fn(string $w): bool => !str_ends_with($w, '.') || str_contains($w, '_')) === [], 'a sentence for each reason');
wtr_check(westy_threat_reason_words('') === '' && westy_threat_reason_words('new_one') === westy_threat_reason_words('error'), 'none, and one that is not known');

/* ── The mail ── */
$ref = 'inc_' . str_repeat('a', 32);
$row = ['state' => 'done', 'reason' => '', 'client_id' => 4, 'incident_ref' => $ref, 'incident_number' => 17, 'severity' => 'High'];
[$subject, $text] = westy_threat_mail($row, westy_threat_report_parse("Verdict: attack\nIn short: Someone ran C:\\Temp\\bad.exe here.\nNext step: Disconnect it.\n\nThe secret details."), 'Sample & Client', 'PC-1.sample.invalid', 'https://portal.example.invalid/');
wtr_check($subject === 'Threat on PC-1: Looks like a real attack', 'the subject');
foreach (['Result: Looks like a real attack', 'Client: Sample & Client', 'Computer: PC-1', 'Incident: 17', 'Severity: High', 'What to do: Read the report now and act on it.'] as $line) wtr_check(str_contains($text, "$line\n"), $line);
wtr_check(str_contains($text, "\nhttps://portal.example.invalid/bitdefender_threat.php?client_id=4&incident=$ref\n") && substr_count($text, '://') === 1 && preg_match('/secret details|bad\.exe|Someone ran|Disconnect/', $text) === 0, 'one link, to the page, and no word of the report');
[$subject, $text] = westy_threat_mail($row, westy_threat_report_parse($head), 'Sample', 'PC-1', 'https://portal.example.invalid');
wtr_check($subject === "Threat on PC-1: Needs a closer look: may be Milepost's own work" && str_contains($text, 'What to do: Milepost can\'t confirm that its own work set this off. Read the report and look at the computer before you close the threat.'), 'the email is as careful as the page');
wtr_check(westy_threat_mail(['matched_job_id' => 9] + $row, westy_threat_report_parse($head), 'Sample', 'PC-1', 'https://portal.example.invalid')[0] === "Threat on PC-1: Set off by Milepost's own work", 'also when Milepost found it');
[$subject, $text] = westy_threat_mail(['state' => 'failed', 'reason' => 'timeout', 'incident_number' => null, 'severity' => ''] + $row, westy_threat_report_parse(null), '', '', 'https://portal.example.invalid');
wtr_check($subject === 'Threat on a computer: Westy did not finish' && str_contains($text, 'Why: Westy did not finish within 2 hours.') && !str_contains($text, 'Incident:') && !str_contains($text, 'Severity:') && !str_contains($text, "can't tell"), 'one that did not finish');
[$subject, $text] = westy_threat_mail($row, westy_threat_report_parse($head), "x\r\nBcc: a@evil.com", "pc\r\nBcc: http://evil.com/x", 'https://portal.example.invalid');
wtr_check(preg_match('/[\r\n]/', $subject) === 0 && preg_match('/^Bcc/mi', $text) === 0 && !str_contains($subject . $text, 'evil.com'), 'a name can add no line and no link');
/* ── Checks that never ran ── */
foreach ([[[], '', ''], [['checks_done' => 4], '4 done', ''], [['checks_done' => 4, 'checks_blocked' => 3], '4 done, 3 blocked by the antivirus', "The antivirus on the computer blocked 3 of Westy's checks. What they would have shown is not known. If Bitdefender shows a new threat on this computer from the same time, it may be one of Westy's blocked checks."],
    [['checks_blocked' => 1], '1 blocked by the antivirus', "The antivirus on the computer blocked one of Westy's checks. What it would have shown is not known. If Bitdefender shows a new threat on this computer from the same time, it may be Westy's blocked check."],
    [['checks_done' => 1, 'checks_maybe' => 1], '1 done, 1 maybe blocked by the antivirus', "The antivirus on the computer may have blocked one of Westy's checks. What it would have shown is not known. If Bitdefender shows a new threat on this computer from the same time, it may be Westy's blocked check."],
    [['checks_blocked' => 1, 'checks_maybe' => 2], '1 blocked by the antivirus, 2 maybe blocked', "The antivirus on the computer blocked one of Westy's checks and may have blocked 2 more. What they would have shown is not known. If Bitdefender shows a new threat on this computer from the same time, it may be one of Westy's blocked checks."]] as [$counts, $short, $long]) {
    wtr_check(westy_threat_checks_words($counts) === $short && westy_threat_blocked_note($counts) === $long, "counted: $short");
    $text = westy_threat_mail($counts + $row, westy_threat_report_parse($head), 'Sample', 'PC-1', 'https://portal.example.invalid')[1];
    wtr_check(str_contains($text, 'Checks: ') === ($short !== '') && str_contains($text, "\nChecks: $short\n") === ($short !== '') && ($long === '' ? !str_contains($text, 'antivirus') : str_contains($text, "\n\nKeep in mind: $long\n\n")), "and in the email: $short");
}
echo "PASS: Westy threat report ($checks checks)\n";
