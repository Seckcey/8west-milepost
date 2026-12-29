<?php
/** The memory test Westy may ask for: only these bytes, a person approves it, and an answer in one form. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/westy_autonomy.php';
require_once __DIR__ . '/../lib/westy_crash_checks.php';
require_once __DIR__ . '/../lib/westy_memory_test.php';
$checks = 0;
function wmt_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }

// What Windows PowerShell answered with made-up settings (westy_memory_test.ps1 -Emit), read by the server.
if (($argv[1] ?? '') === '--answers') {
    $got = [];
    foreach (file($argv[2], FILE_IGNORE_NEW_LINES) as $line) if (preg_match('/^\x{FEFF}?(\w+) (schedule|cancel|read) (\{.*\})$/u', $line, $m) === 1) $got[$m[1]] = westy_memory_read($m[2], $m[3]);
    $want = ['scheduled' => 'scheduled', 'refused' => 'not_set', 'server' => 'server', 'virtual' => 'virtual', 'no_test' => 'no_test', 'already' => 'already', 'other' => 'other_start', 'on' => 'bitlocker',
        'encrypting' => 'bitlocker', 'unread' => 'bitlocker_unread', 'no_settings' => 'not_read', 'cancel' => 'canceled', 'gone' => 'gone', 'cancel_other' => 'other_start', 'cancel_failed' => 'not_set'];
    foreach ($want as $key => $result) wmt_check(($got[$key]['result'] ?? null) === $result, "$key: " . json_encode($got[$key] ?? null));
    wmt_check($got['read_none']['results'] === [] && $got['read_none']['start'] === 'none' && $got['read_waiting']['start'] === 'test', 'no result yet, and still waiting');
    wmt_check(array_column($got['read_errors']['results'], 'id') === [1102, 1101] && westy_memory_found($got['read_errors']['results'], '2026-12-01 00:00:00')['outcome'] === 'errors', 'the results in the log');
    wmt_check(array_key_exists('read_broken', $got) && $got['read_broken'] === null, 'a log that can not be read is no answer');
    echo "westy_memory_test_test --answers: $checks checks OK\n";
    exit(0);
}

$scripts = [];
foreach (['schedule', 'cancel', 'read'] as $which) $scripts[$which] = westy_memory_script($which);

/* The bytes */
foreach ($scripts as $which => $script) {
    wmt_check(preg_match('/\A[\x20-\x7E\n]+\z/', $script) === 1 && trim($script) === $script, "$which: printable ASCII, and trimming changes nothing");
    wmt_check(strlen($script) <= WESTY_THREAT_CHECK_BYTES, "$which: short enough to start in a command: " . strlen($script));
    wmt_check(endpoint_shell_scrub($script) === $script && endpoint_shell_script_plan($script) === null, "$which: nothing looks like a secret, and it is no command pipeline");
    foreach (['Invoke-Expression', 'iex ', 'Add-Type', 'ComObject', 'Download', 'WebClient', 'Start-', 'Set-', 'Remove-', 'New-Item', 'Out-File', 'Stop-', 'Restart-', 'Clear-', 'Suspend-', 'Resume-', 'Disable', 'Enable-', '-ComputerName', 'Base64',
        'shutdown', 'mdsched', 'recovery', '/set', '/delete ', '/default', '/export', '/import'] as $word) wmt_check(stripos($script, $word) === false, "$which: has no $word");
    wmt_check(substr_count($script, '{') === substr_count($script, '}') && preg_match('/@[A-Z]+@/', $script) !== 1 && str_ends_with($script, "\nEmit"), "$which: complete, and ends with the answer");
}
wmt_check(substr_count($scripts['schedule'], '& $tool') === 1 && str_contains($scripts['schedule'], "& \$tool /bootsequence '{memdiag}'"), 'scheduling sets one thing, for one start');
wmt_check(substr_count($scripts['cancel'], '& $tool') === 1 && str_contains($scripts['cancel'], "& \$tool /deletevalue '{bootmgr}' bootsequence"), 'canceling takes away one thing');
wmt_check(!str_contains($scripts['read'], '& $tool'), 'reading changes nothing');
$order = array_map(static fn(string $word): int|false => strpos($scripts['schedule'], $word), ["'server'", "'virtual'", "'no_test'", "'already'", "'bitlocker_unread'", "'bitlocker'}", '/bootsequence']);
$sorted = $order; sort($sorted);
wmt_check(!in_array(false, $order, true) && $order === $sorted, 'every reason to skip a computer comes before the change');
// A checkout on Windows has other line ends. The bytes must stay the same, or an approval made on one host fails on another.
$dir = sys_get_temp_dir() . '/wmt-' . bin2hex(random_bytes(6));
mkdir($dir);
$source = str_replace(["\r\n", "\n"], ["\n", "\r\n"], (string)file_get_contents(__DIR__ . '/../lib/westy_memory_test.php'));
file_put_contents("$dir/lib.php", str_replace('__DIR__', var_export(realpath(__DIR__ . '/../lib'), true), $source));
file_put_contents("$dir/run.php", '<?php require __DIR__ . "/lib.php"; foreach (["schedule","cancel","read"] as $w) echo hash("sha256", westy_memory_script($w));');
$other = (string)shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$dir/run.php"));
array_map('unlink', ["$dir/lib.php", "$dir/run.php"]);
rmdir($dir);
wmt_check($other === implode('', array_map(static fn(string $s): string => hash('sha256', $s), $scripts)), 'the same bytes from a Windows checkout');

/* Whose script it is, and who decides */
$mine = $scripts['schedule'];
wmt_check(westy_autonomy_identity($mine) === ['key' => 'memory:schedule', 'script' => $mine, 'class' => 'person_only'] && westy_autonomy_class($mine) === 'C3', 'the scheduling is recognised as a change that a person decides');
foreach (['cancel', 'read'] as $which) wmt_check(westy_autonomy_identity($scripts[$which]) === null && westy_autonomy_class($scripts[$which]) === 'C4', "$which: Westy can not ask for it");
foreach (["$mine ", "$mine\n", "$mine;calc", str_replace("\n", "\r\n", $mine), substr($mine, 0, -1), str_replace('if($b){return \'bitlocker\'}', '', $mine), "bcdedit /bootsequence '{memdiag}'"] as $changed) {
    wmt_check(westy_memory_identity($changed) === null && westy_autonomy_identity($changed) === null && westy_autonomy_class($changed) === 'C4', 'other bytes are not');
}
wmt_check(westy_memory_ran($mine) && westy_memory_ran(str_replace('no_test', 'no_tool', $mine)) && !westy_memory_ran($scripts['read']) && !westy_memory_ran('Get-Process'), 'the answer to the words of an earlier release is read too');

/* A script of its own that does the same: no level and no review lets it run without a person */
$fine = ['decision' => 'ordinary', 'review_available' => true, 'rules' => 'auto'];
foreach (["bcdedit /bootsequence '{memdiag}'", 'mdsched.exe', 'bcdedit /boot`sequence "{mem""diag}"', 'bcdedit.exe /bootsequence "{b2721d73-1db4-4c62-bf78-c548a880142d}" /addfirst', 'Start-ScheduledTask -TaskPath "\\Microsoft\\Windows\\MemoryDiagnostic\\" -TaskName RunFullMemoryDiagnostic',
    str_replace("return 'bitlocker'", 'return $null', $mine), "$mine\n", $scripts['cancel'], $scripts['read']] as $n => $own) {
    $review = $fine + ['power' => ['answer' => 'no', 'reason' => 'none', 'what' => 'Reads state', 'script_sha256' => hash('sha256', $own)]];
    wmt_check(westy_memory_by_hand($own) && westy_autonomy_decision('auto', $own, null, true, $review) === 'prompt' && westy_autonomy_hold_reason($review, $own) === WESTY_MEMORY_BY_HAND, "own words $n: a person decides, and reads why");
}
$log = "Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-MemoryDiagnostics-Results'} -MaxEvents 5";
$review = $fine + ['power' => ['answer' => 'no', 'reason' => 'none', 'what' => 'Reads state', 'script_sha256' => hash('sha256', $log)]];
wmt_check(!westy_memory_by_hand($log) && !westy_memory_by_hand($mine) && westy_autonomy_decision('auto', $log, null, true, $review) === 'run', 'reading the log is still an ordinary check');
wmt_check(westy_autonomy_decision('auto', $mine, null, true, $review) === 'prompt', 'and the exact check asks as well');

/* How Westy asks */
wmt_check(westy_crash_check_compile('[{"check":"memory_test"}]') === $mine && westy_crash_check_compile('[{"check":"crash_dumps"}]') === westy_crash_check_script(), 'both names work');
foreach (['[{"check":"memory_test","force":true}]', '[{"check":"memory_test"},{"check":"crash_dumps"}]', '[{"check":"memory_test_cancel"}]'] as $ask) {
    try { westy_crash_check_compile($ask); wmt_check(false, "refused: $ask"); } catch (InvalidArgumentException) { wmt_check(true, "refused: $ask"); }
}
wmt_check(str_contains(westy_memory_instruction(), '[{"check":"memory_test"}]') && str_contains(westy_memory_instruction(), 'never restart') && str_ends_with(westy_memory_instruction('STATE.'), ' STATE.'), 'Westy is told how, and what the server knows');
foreach (['7 days', "won't restart", 'BitLocker', "can't be used"] as $said) wmt_check(str_contains(WESTY_MEMORY_CARD, $said), "the person who approves reads: $said");

/* The answers */
$answer = static fn(string $which, array $more): string => json_encode($more + ['check' => "memory_test_$which", 'now_utc' => '2026-12-29 01:00:00', 'booted' => '2026-12-28 08:00:00', 'not_read' => [], 'left_out' => (object)[]]);
foreach (['2026-02-31 08:00:00', '2026-12-28 24:00:01', '0000-00-00 00:00:00', '2026-13-01 08:00:00'] as $never) {
    wmt_check(westy_memory_read('schedule', $answer('schedule', ['result' => 'scheduled', 'now_utc' => $never])) === null && westy_memory_read('schedule', $answer('schedule', ['result' => 'scheduled', 'booted' => $never])) === null
        && westy_memory_read('read', $answer('read', ['start' => 'none', 'signed_in' => true, 'results' => [['at' => $never, 'id' => 1101]]])) === null, "no such time, so no answer: $never");
}
wmt_check(westy_memory_read('read', $answer('read', ['start' => 'none', 'signed_in' => true, 'results' => [['at' => '2028-02-29 23:59:59', 'id' => 1101]]])) !== null, 'a leap day is a day');
$say = static fn(string $said): array => json_decode(westy_memory_answer($said), true, 8, JSON_THROW_ON_ERROR);
$yes = $say($answer('schedule', ['result' => 'scheduled']));
wmt_check($yes['scheduled'] === true && $yes['note'] === WESTY_MEMORY_SCHEDULED, 'scheduled');
foreach ([$answer('schedule', ['result' => 'not_set']), 'no answer'] as $said) wmt_check($say($said)['scheduled'] === 'not known' && $say($said)['note'] === WESTY_MEMORY_NO_ANSWER, 'not confirmed is not "not scheduled"');
foreach (westy_memory_refusals() as $result => $words) {
    $no = $say($answer('schedule', ['result' => $result]));
    wmt_check($no['scheduled'] === false && $no['note'] === $words && str_contains($words, 'not scheduled'), "$result: in our words");
}
foreach (['', 'PRIVATE Access denied', 'null', '[]', $answer('read', ['result' => 'scheduled']), $answer('schedule', ['result' => 'PRIVATE']), $answer('schedule', []), $answer('schedule', ['result' => 'scheduled', 'extra' => 'PRIVATE'])] as $said) {
    wmt_check(($no = $say($said))['scheduled'] === 'not known' && !str_contains(json_encode($no), 'PRIVATE'), 'no answer of ours: ' . $said);
}
wmt_check(westy_memory_read('cancel', $answer('cancel', ['result' => 'gone']))['result'] === 'gone' && westy_memory_read('schedule', $answer('cancel', ['result' => 'gone'])) === null, 'each answer belongs to one script');
$read = static fn(array $more): ?array => westy_memory_read('read', $answer('read', $more + ['start' => 'none', 'signed_in' => true, 'results' => []]));
wmt_check($read([])['results'] === [] && $read(['results' => [['at' => '2026-12-29 00:30:00', 'id' => 1101]]])['results'][0]['id'] === 1101, 'results');
wmt_check($read(['not_read' => ['System log: access denied']]) === null && $read(['results' => null]) === null && $read(['start' => 'PRIVATE']) === null, 'what could not be looked for is not "no result"');

/* What the results mean */
$row = static fn(string $at, int $id): array => ['at' => "2026-12-29 $at", 'id' => $id];
$since = '2026-12-29 00:00:00';
wmt_check(westy_memory_found([], $since) === null && westy_memory_found([$row('00:10:00', 9999)], $since) === null, 'nothing yet');
wmt_check(westy_memory_found([['at' => '2026-12-28 23:59:59', 'id' => 1102]], $since) === null, 'the result of an earlier test is not this one');
foreach (WESTY_MEMORY_EVENTS as $id => $outcome) wmt_check(westy_memory_found([$row('00:10:00', $id)], $since) === ['outcome' => $outcome, 'event_id' => $id, 'event_at' => '2026-12-29 00:10:00'], "event $id");
wmt_check(westy_memory_found([$row('00:20:00', 1101), $row('00:10:00', 1202)], $since)['outcome'] === 'errors' && westy_memory_found([$row('00:20:00', 1103), $row('00:10:00', 1201)], $since)['outcome'] === 'passed', 'errors count more than anything else');
foreach (westy_memory_outcomes() as $outcome => [$title, $text]) {
    wmt_check($title !== '' && ($text !== '' || $outcome === 'not_scheduled') && !preg_match('/cancell/', $title . $text), "$outcome has words");
    if ($outcome !== 'passed') wmt_check(!preg_match('/found none|No memory errors/', $title . $text), "$outcome is never a pass");
}
echo "westy_memory_test_test: $checks checks OK\n";
