<?php
/** What Westy is told, how its report is read, and what a mail about a threat may hold. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/westy_threat_report.php';
$checks = 0;
function wtr_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }

/* ── The instructions ── */
$lines = westy_threat_instructions();
$all = implode("\n", $lines);
wtr_check(array_is_list($lines) && $lines === array_filter($lines, 'is_string') && !str_contains($all, "\u{2014}") && strlen($all) < 7000, 'a list of short lines');
foreach (array_keys(westy_threat_checks()) as $check) wtr_check(str_contains($all, "$check: "), "names the check $check");
foreach (['threat, threat_steps, threat_steps_more', 'milepost_activity', 'SAME COMMAND AS', 'SAME BEGINNING AS', 'not_read', 'left_out', '8 probes', 'denied', "Verdict: ", "In short: ", "Next step: "] as $words) wtr_check(str_contains($all, $words), "explains $words");
preg_match_all('/\[\{"check".*?\}\]/', $all, $m);
wtr_check(count($m[0]) === 2 && westy_threat_check_compile($m[0][0]) !== null && westy_threat_check_compile($m[0][1]) !== null, 'its own examples are allowed');

/* ── The head of a report ── */
$head = "Verdict: ours\nIn short: A script did it.\nNext step: Close it.\n\nThe details.\nVerdict: attack";
wtr_check(westy_threat_report_parse($head) === ['verdict' => 'ours', 'short' => 'A script did it.', 'next' => 'Close it.', 'text' => "The details.\nVerdict: attack"], 'as agreed');
foreach (['attack', 'suspicious', 'harmless', 'ours', 'unclear'] as $verdict) wtr_check(westy_threat_report_parse(str_replace('ours', $verdict, $head))['verdict'] === $verdict, $verdict);
foreach (["**Verdict:** Ours.\r\n**In short:** A script did it.\r\n\r\n**Next step:** Close it.\r\n\r\nx", "## Verdict: OURS\nin short: A script did it.\nnext step: Close it.", "\n\n  Verdict : ours \nIn short: A script did it.\nNext step: Close it."] as $loose) {
    $read = westy_threat_report_parse($loose);
    wtr_check([$read['verdict'], $read['short'], $read['next']] === ['ours', 'A script did it.', 'Close it.'], 'small differences are fine');
}
foreach (['', 'All fine.', "I looked.\n$head", "Verdict: safe\nIn short: a\nNext step: b", "Verdict: attack or harmless\nIn short: a\nNext step: b", "Verdict: harmless, ours\nIn short: a\nNext step: b", "Verdict: ours", "Verdict: ours\nNext step: b\nIn short: a", "In short: a\nVerdict: ours\nNext step: b"] as $odd) {
    wtr_check(westy_threat_report_parse($odd) === ['verdict' => 'unclear', 'short' => '', 'next' => '', 'text' => $odd], 'anything else is unclear, and its text is kept');
}
wtr_check(westy_threat_report_parse(null) === ['verdict' => 'unclear', 'short' => '', 'next' => '', 'text' => ''], 'no report');
wtr_check(mb_strlen(westy_threat_report_parse("Verdict: ours\nIn short: " . str_repeat('é', 900) . "\nNext step: b")['short']) === 500, 'a long line is cut');

/* ── The words ── */
$words = array_map('westy_threat_verdict_words', ['attack', 'suspicious', 'harmless', 'ours', 'unclear']);
wtr_check($words === ['Looks like a real attack', 'Needs a closer look', 'Looks harmless', "Set off by Milepost's own work", "Westy can't tell"] && westy_threat_verdict_words('else') === $words[4], 'the verdicts');
$reasons = ['threat_gone', 'threat_unread', 'person_gone', 'westy_off', 'computer_moved', 'timeout', 'approval_timeout', 'offline_timeout', 'busy_timeout', 'stopped', 'switched_off', 'westy_failed', 'error'];
$words = array_map('westy_threat_reason_words', $reasons);
wtr_check(count(array_unique($words)) === count($reasons) && array_filter($words, static fn(string $w): bool => !str_ends_with($w, '.') || str_contains($w, '_')) === [], 'a sentence for each reason');
wtr_check(westy_threat_reason_words('') === '' && westy_threat_reason_words('new_one') === westy_threat_reason_words('error'), 'none, and one that is not known');

/* ── What goes into a mail ── */
foreach (['A script of Milepost set it off.', 'Close it, and tell the person at 09:15:30.', 'Version 3.5 is fine (really).', "It isn't one."] as $plain) wtr_check(westy_threat_mail_clean($plain) === $plain, "stays: $plain");
foreach (['C:\Temp\a.exe', '\\\\server\share', 'evil.exe', 'evil.com', '(evil.com)', 'https://evil.com/x', 'HTTP://x', 'www.evil', 'a@evil', '10.0.0.1', '10.0.0.1:443', 'fe80::1', '2001:db8:0:1:2:3:4:5', '::1', 'a/b', '<b>', "evil\u{3002}com", "evil\u{FF0E}com", "evil\u{2024}com",
    "ev\u{200B}il.com", "https:\u{FF0F}\u{FF0F}evil", 'x-.com', 'пример.рф', str_repeat('a', 32), str_repeat('é', 32)] as $word) {
    wtr_check(westy_threat_mail_clean("Remove $word now") === 'Remove (see the page) now', 'left out: ' . $word);
}
wtr_check(westy_threat_mail_clean("one\r\nBcc: two\0 \u{2028}three\u{202E}") === 'one Bcc: two three' && westy_threat_mail_clean("a.exe b.exe c.exe") === '(see the page)' && westy_threat_mail_clean('') === '' && westy_threat_mail_clean("\xff\xfe") !== "\xff\xfe", 'one line, each gap once');
$long = westy_threat_mail_clean(str_repeat('word ', 200));
wtr_check(mb_strlen($long) <= 300 && str_ends_with($long, '...'), 'at most 300 characters');

/* ── The mail ── */
$ref = 'inc_' . str_repeat('a', 32);
$row = ['state' => 'done', 'reason' => '', 'client_id' => 4, 'incident_ref' => $ref, 'incident_number' => 17, 'severity' => 'High'];
[$subject, $text] = westy_threat_mail($row, westy_threat_report_parse("Verdict: attack\nIn short: Someone ran C:\\Temp\\bad.exe here.\nNext step: Disconnect it.\n\nThe secret details."), 'Sample & Client', 'PC-1.sample.invalid', 'https://portal.example.invalid/');
wtr_check($subject === 'Threat on PC-1: Looks like a real attack', 'the subject');
foreach (['Result: Looks like a real attack', 'Client: Sample & Client', 'Computer: PC-1', 'Incident: 17', 'Severity: High', 'In short: Someone ran (see the page) here.', 'Next step: Disconnect it.'] as $line) wtr_check(str_contains($text, "$line\n"), $line);
wtr_check(str_contains($text, "\nhttps://portal.example.invalid/bitdefender_threat.php?client_id=4&incident=$ref\n") && substr_count($text, '://') === 1 && !str_contains($text, 'secret details') && !str_contains($text, 'bad.exe'), 'one link, to the page, and nothing of the report itself');
[$subject, $text] = westy_threat_mail(['state' => 'failed', 'reason' => 'timeout', 'incident_number' => null, 'severity' => ''] + $row, westy_threat_report_parse(null), '', '', 'https://portal.example.invalid');
wtr_check($subject === 'Threat on a computer: Westy did not finish' && str_contains($text, 'Why: Westy did not finish within 2 hours.') && !str_contains($text, 'Incident:') && !str_contains($text, 'Severity:') && !str_contains($text, "can't tell"), 'one that did not finish');
[$subject, $text] = westy_threat_mail($row, westy_threat_report_parse($head), "x\r\nBcc: a@evil.com", "pc\r\nBcc: http://evil.com/x", 'https://portal.example.invalid');
wtr_check(preg_match('/[\r\n]/', $subject) === 0 && preg_match('/^Bcc/mi', $text) === 0 && !str_contains($subject . $text, 'evil.com'), 'a name can add no line and no link');
echo "PASS: Westy threat report ($checks checks)\n";
