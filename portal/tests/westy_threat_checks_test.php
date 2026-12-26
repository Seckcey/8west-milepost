<?php
/** The scripts Westy may ask for on a computer with a threat: only these bytes, and a path that stays one local file. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/westy_threat_checks.php';
$checks = 0;
function wtc_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }
function wtc_refuses(callable $do): bool { try { $do(); return false; } catch (InvalidArgumentException) { return true; } }

$keys = ['file', 'startup', 'tasks', 'services', 'programs', 'connections', 'new_files', 'powershell_log', 'sign_ins', 'accounts', 'protection'];
$good = ['entry' => 'n3', 'path' => 'C:\Users\(user)\AppData\Local\Temp\setup file (1).exe', 'user' => westy_threat_user('Sample')];
$at = static fn(string $path): array => ['entry' => 'n3', 'path' => $path, 'user' => ''];
wtc_check(array_keys(westy_threat_checks()) === $keys, 'the list of checks');
$scripts = [];
foreach ($keys as $key) $scripts[$key] = westy_threat_check_script($key, $key === 'file' ? $good : null);

/* ── The bytes ── */
foreach ($scripts + ['longest' => westy_threat_check_script('file', $at('C:\\' . str_repeat("'", 257)))] as $key => $script) {
    wtc_check(preg_match('/\A[\x20-\x7E\n]+\z/', $script) === 1, "$key: printable ASCII and newlines only");
    wtc_check(strlen($script) <= WESTY_THREAT_CHECK_BYTES && trim($script) === $script, "$key: short enough to start in a command, and trimming changes nothing: " . strlen($script));
    // The job routes compare a script with its scrubbed copy and refuse it when they differ.
    wtc_check(endpoint_shell_scrub($script) === $script, "$key: nothing in it looks like a secret");
    wtc_check(endpoint_shell_script_plan($script) === null, "$key: not a command pipeline");
    foreach (['Invoke-Expression', 'iex ', 'Add-Type', 'ComObject', 'DownloadString', 'DownloadFile', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Net.WebClient', 'Start-Process', 'Set-', 'Remove-',
        'New-Item', 'Out-File', 'Add-Content', 'Stop-', 'Restart-', 'Clear-', 'Disable-', 'Enable-', 'Import-', '-ComputerName', 'FromBase64String', 'WriteAll', 'Delete(', 'shutdown', 'MP-CHECK-V1'] as $word) {
        wtc_check(stripos($script, $word) === false, "$key: has no $word");
    }
    wtc_check(substr_count($script, "{") === substr_count($script, "}"), "$key: closed brackets");
    wtc_check(preg_match('/@[A-Z]+@/', $script) !== 1 && str_ends_with($script, "\nEmit"), "$key: complete, and ends with the answer");
}
// Only the server says what a text mentions. In a script an antivirus took that list for an attack, so none of its patterns may come back.
foreach ($scripts as $key => $script) foreach (westy_threat_list(WESTY_THREAT_MENTIONS) as $says => $pattern) wtc_check(!str_contains($script, 'mentions') && !str_contains($script, endpoint_shell_literal($pattern)), "$key: nothing of the list of what a text mentions: $says");
// Nor is a word written another way to hide it: a class of one letter has no other use.
foreach (['checks', 'describe', 'facts', 'report'] as $file) wtc_check(preg_match('/[a-z]\[[a-z]\][a-z]/', (string)file_get_contents(__DIR__ . "/../lib/westy_threat_$file.php")) !== 1, "$file: no word is disguised");
// A checkout on Windows has other line ends in the source. The scripts must stay the same, or an approval made on one host fails on another.
$dir = sys_get_temp_dir() . '/wtc-' . bin2hex(random_bytes(6));
mkdir($dir);
$source = str_replace(["\r\n", "\n"], ["\n", "\r\n"], (string)file_get_contents(__DIR__ . '/../lib/westy_threat_checks.php'));
file_put_contents("$dir/lib.php", str_replace('__DIR__', var_export(realpath(__DIR__ . '/../lib'), true), $source));
file_put_contents("$dir/run.php", '<?php require __DIR__ . "/lib.php"; foreach (array_keys(westy_threat_checks()) as $k) echo hash("sha256", westy_threat_check_script($k, $k === "file" ? ' . var_export($good, true) . ' : null));');
$other = (string)shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("$dir/run.php"));
array_map('unlink', ["$dir/lib.php", "$dir/run.php"]);
rmdir($dir);
wtc_check(str_contains($source, "\r\n") && $other === implode('', array_map(static fn(string $s): string => hash('sha256', $s), $scripts)), 'the same bytes from a Windows checkout');

/* ── Whose script it is ── */
foreach ($scripts as $key => $script) {
    wtc_check(westy_threat_check_identity($script) === "threat:$key", "$key is recognised");
    foreach (["$script ", " $script", "$script\n", "$script;calc", "$script\nGet-Date", str_replace("\n", "\r\n", $script), str_replace('Emit', 'emit', $script), substr($script, 0, -1)] as $changed) {
        wtc_check(westy_threat_check_identity($changed) === null, "$key with other bytes is not");
    }
}
$head = static fn(string $path, string $entry = 'n3', string $user = ''): string => "\$entry='$entry';\$path='$path';\$user='$user'";
foreach (['', 'Get-Process', $head('C:\a.exe') . "\n", $head('C:\a.exe'), $scripts['startup'] . $scripts['tasks']] as $script) wtc_check(westy_threat_check_identity($script) === null, 'some other script');
$file = substr($scripts['file'], strpos($scripts['file'], "\n"));
wtc_check(westy_threat_check_identity($head('C:\a.exe') . $file) === 'threat:file' && str_starts_with($scripts['file'], $head($good['path'], 'n3', $good['user']) . "\n"), 'the head of the check "file"');
foreach (['\\\\server\share\a.exe', 'C:\a.exe:stream', 'C:\..\a.exe', "C:\\a.exe';calc;'x", "C:\\a'b.exe", "C:\\a.exe'\n\$path='D:\\b.exe"] as $bad) wtc_check(westy_threat_check_identity($head($bad) . $file) === null, "a path that Milepost refuses, or one that leaves its quotes, is not recognised either: $bad");
// Whose folder it is always stands there, and only there. Without it the file of another person could be read instead.
foreach ([['C:\Users\(user)\a.exe', 'n3', ''], ['C:\a.exe', 'n3', $good['user']], ['C:\Users\(user)\a.exe', 'n3', 'sample'], ['c:\users\(user)', 'n3', ''], ['C:\a.exe', 'x3', ''], ['C:\a.exe', 'n0', ''], ['C:\a.exe', '', '']] as [$path, $entry, $user]) {
    wtc_check(wtc_refuses(static fn() => westy_threat_check_script('file', ['entry' => $entry, 'path' => $path, 'user' => $user])) && westy_threat_check_identity($head($path, $entry, $user) . $file) === null, "refused: $entry $path $user");
}
wtc_check(westy_threat_user('SAMPLE') === $good['user'] && westy_threat_user("JOS\u{C9}") === westy_threat_user("jos\u{E9}") && westy_threat_user('sample2') !== $good['user'], 'the mark of a folder, in small letters like Windows');

/* ── The path ── */
foreach (['c:\a', 'D:\Data\report.pdf', 'C:\$Recycle.Bin\S-1-5-21-1\x.exe', 'C:\a b\[1] {2} `$(calc) & ; # % ^ ~.exe', "C:\\it's\\o''k.exe", 'C:\console\com10.txt', 'C:\.hidden\a..b.exe', 'C:\\' . str_repeat('a', 257)] as $path) {
    $script = westy_threat_check_script('file', $at($path));
    wtc_check(str_starts_with($script, $head(str_replace("'", "''", $path)) . "\n") && westy_threat_check_identity($script) === 'threat:file', "allowed: $path");
}
foreach (['', 'C:', 'C:\\', 'a.exe', '\a.exe', 'C:a.exe', 'C:/a.exe', 'C:\a/b.exe', '\\\\server\share\a.exe', '//server/share/a.exe', '\\\\?\C:\a.exe', '\\\\.\pipe\x', '\\\\?\UNC\server\share\a.exe', '\??\C:\a.exe',
    '\Device\HarddiskVolume3\a.exe', '\\\\localhost\C$\a.exe', 'C:\\\\server\share', 'C:\a\\\\b.exe', 'C:\a\\', 'C:\a\..\b.exe', 'C:\.\a.exe', 'C:\...\a.exe', 'C:\a.exe.', 'C:\a.exe ', 'C:\a \b.exe', 'C:\a.exe:x', 'C:\a.exe::$DATA',
    'C:\*.exe', 'C:\a?.exe', 'C:\a"b.exe', 'C:\a<b', 'C:\a>b', 'C:\a|b', "C:\\a\nb.exe", "C:\\a.exe\n", "C:\\a\r.exe", "C:\\a\0.exe", "C:\\a\tb.exe", "C:\\a\u{2019};calc;\u{2018}.exe", "C:\\caf\u{e9}.exe", "C:\\a\x7F.exe",
    'C:\NUL', 'C:\a\con', 'C:\a\Aux.txt', 'C:\com1', 'C:\LPT9.log', 'C:\com1 .txt', 'C:\CONIN$', 'C:\prn\a.exe', '%TEMP%\a.exe', '$env:TEMP\a.exe', 'HKLM:\SOFTWARE', 'file://C:\a.exe', '1:\a.exe', ' C:\a.exe', 'C:\password=x\a.exe',
    'C:\\' . str_repeat('a', 258)] as $path) {
    wtc_check(wtc_refuses(static fn() => westy_threat_check_script('file', $at($path))), 'refused: ' . json_encode($path, JSON_INVALID_UTF8_SUBSTITUTE));
}
wtc_check(wtc_refuses(static fn() => westy_threat_check_script('file')) && wtc_refuses(static fn() => westy_threat_check_script('startup', $at('C:\a.exe')))
    && wtc_refuses(static fn() => westy_threat_check_script('nothing')) && wtc_refuses(static fn() => westy_threat_check_script('')), 'a file for "file" only, and only names from the list');
// Nothing on the way to the file may be opened before every folder was looked at.
$plain = strpos($scripts['file'], '$ok=Plain $path');
foreach (['GetAttributes($path)', 'IO.FileInfo $path', '[IO.File]::Open(', 'Get-Item -lit', 'GetVersionInfo', 'Get-AuthenticodeSignature'] as $open) wtc_check(strpos($scripts['file'], $open) > $plain && $plain > 0, "links are looked for before $open");
wtc_check(strpos($scripts['file'], '-band 0x441400') < strpos($scripts['file'], '[IO.File]::Open(') && strpos($scripts['file'], '!$safe') < strpos($scripts['file'], 'Get-AuthenticodeSignature'), 'cloud files and unknown certificate servers are refused before anything is read');
wtc_check((0x1000 | 0x400 | 0x40000 | 0x400000) === 0x441400, 'offline, link, recall on open, recall on read');

/* ── A command in our own words: only what is on a list, whatever the text is. Every sample shows one thing and does nothing ── */
$known = [
    '' => 'nothing',
    'never' => 'something else with no folder',
    '"C:\Program Files\Never\never.exe" never --never=never /never' => 'something else in Program Files; options: 2 others',
    'C:\Users\never\AppData\Roaming\never one\never.exe -s never' => 'something else in the AppData of a user; options: -s',
    'mysqldump --password=never -P 3306 never' => 'something else with no folder; options: 2 others; mentions: sign-in data',
    'curl -u :never https://never:never@never.example.invalid/never?never' => 'curl.exe with no folder; options: 1 others; mentions: a download or upload; web addresses: 1',
    'powershell -nop never' => 'powershell.exe with no folder; options: -NoProfile',
    'pwsh -File never -w never' => 'pwsh.exe with no folder; options: -File, -WindowStyle',
    '%SystemRoot%\System32\cmd.exe /c never C:\Temp\never.dll' => 'cmd.exe in the Windows folder; options: -c; files: a .dll file in a temporary folder',
    'net use Z: \\\\never\never never /user:never\never' => 'net.exe with no folder; options: 1 others; mentions: another computer',
    'schtasks /create /tn never /rp never' => 'schtasks.exe with no folder; options: -create, 2 others; mentions: scheduled tasks',
    'never.exe java chrome.exe' => 'something else with no folder; also names: java.exe, chrome.exe',
    "C:\\Windows\\..\\Users\\Public\\never.exe\n\tnever" => 'something else in the folder of a user',
    '\\\\never.example.invalid\never\never.exe' => 'something else on another computer; mentions: another computer',
    'C:\Windows\system32\userinit.exe,' => 'userinit.exe in the Windows folder',
    'ping http://192.0.2.7/never' => 'something else with no folder; mentions: an address made of numbers; web addresses: 1',
    "java \u{201C}never\u{201D} \u{2013}never" => 'java.exe with no folder; options: 1 others',
    'never^never' => 'something else with no folder; mentions: disguised text',
];
foreach ($known as $from => $to) wtc_check(westy_threat_describe((string)$from) === $to, "$from\n -> " . westy_threat_describe((string)$from));
$script = "# never\nCopy-Item 'C:\\never\\never.txt' -Destination never -Never never";
wtc_check(westy_threat_describe($script, true) === 'options: 2 others; files: a .txt file in another folder' && westy_threat_describe('never', true) === 'nothing that is on a list', 'a script: ' . westy_threat_describe($script, true));
foreach (['base64 never' => 'decoding', 'scriptblock never' => 'running text as a command', 'never upload' => 'a download or upload', 'createnowindow' => 'a hidden window', 'shellexec never' => 'starting a program', 'schtasks' => 'scheduled tasks', 'get-service' => 'services',
    'firewall never' => 'security settings', 'net user never' => 'accounts', 'credential never' => 'sign-in data', 'wbadmin' => 'backups', 'eventlog' => 'Windows logs', 'ipconfig' => 'looking around', 'hklm:' => 'the registry'] as $word => $says) {
    wtc_check(str_ends_with(westy_threat_describe($word, true), "mentions: $says"), "$word -> " . westy_threat_describe($word, true));
    $known[$word] = '';
}
// Every sentence is made of the lists, and nothing takes our own words for a secret.
foreach ([...array_keys($known), $script] as $text) foreach ([false, true] as $as) {
    $said = westy_threat_describe((string)$text, $as);
    wtc_check(stripos($said, 'never') === false && westy_threat_hide($said) === $said, "no word of the text itself: $said");
}
foreach (['C:\Temp\a.exe' => 'in a temporary folder', '\\\\?\C:\Windows\System32\a.exe' => 'in the Windows folder', '\\\\?\UNC\pc\x\a.exe' => 'on another computer', 'C:\$Recycle.Bin\a.exe' => 'in the recycle bin', '$env:TEMP\a.exe' => 'in a temporary folder',
    'C:\ProgramData\a.exe' => 'in ProgramData', 'C:\PROGRA~1\a.exe' => 'in Program Files', 'D:\a.exe' => 'in another folder', '\Device\HarddiskVolume3\Windows\a.exe' => 'in the Windows folder', 'https://x/a.exe' => 'at a web address', 'system32\drivers\a.sys' => 'in the Windows folder',
    'C:\Users\x\Downloads\a.exe' => 'in a Downloads folder', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\a.lnk' => 'in a Startup folder'] as $path => $place) wtc_check(westy_threat_place($path) === $place, "$path is " . westy_threat_place($path));
foreach ([WESTY_THREAT_PLACES, WESTY_THREAT_MENTIONS, WESTY_THREAT_PS_OPTIONS] as $list) foreach (westy_threat_list($list) as $says => $pattern) wtc_check(preg_match("#$pattern#u", '') !== false && preg_match('/(?<!\\\\)(?:\\\\\\\\)*\\\\[wsdWSD]|\(\?i/', $pattern) !== 1, "a pattern that both languages read the same: $says");

/* ── What may still go out as text: names, with everything after the word for a secret hidden ── */
$hidden = WESTY_THREAT_HIDDEN;
$samples = [];
foreach (['password', 'passwd', 'pass', 'pwd', 'client_secret', 'AccessToken', 'authorization', 'credential', 'api_key', 'private_key', 'enrollkey', 'DB_PASSWORD_2'] as $word) foreach (['=never one', ': never one', "='never ''one' never", '":"never one"', ' never one', ">never one</x>", "\u{201D}:\u{201C}never\u{201D}"] as $rest) $samples["x keep $word$rest"] = "x keep $word";
$samples += ['https://keep:ne/ver@never@files.example.invalid/x' => 'https://***@files', 'keep eyJhbGciOiJI.bmV2ZXI.never' => 'keep [encoded', 'keep=' . base64_encode(random_bytes(60)) => 'keep=[encoded', 'x keep -Token never' => 'x keep -Token'];
foreach ($samples as $from => $keep) {
    $to = westy_threat_hide($from);
    wtc_check(!str_contains($to, 'never') && str_starts_with($to, $keep) && $to !== $from && westy_threat_hide($to) === $to, "nothing after the word, and it says so: $from -> $to");
}
foreach (['T1003 OS Credential Dumping', 'Credential Access', 'Access Token Manipulation', 'Pass the Hash', 'Credentials from Password Stores', 'Credential Manager', 'C:\\Users\\(user)\\passwords.txt', 'C:\\Program Files\\Passport\\a.exe', str_repeat('0123456789abcdef', 4)] as $text) wtc_check(westy_threat_hide($text) === $text, "nothing to hide: $text -> " . westy_threat_hide($text));

/* ── A check that never ran ── */
$refusal = static fn(string $check, string $words): string => "\nAt line:1 char:1\r\n+ " . substr(strtok($scripts[$check], "\n"), 0, 69) . " ...\r\n+ " . str_repeat('~', 69) . "\r\n$words\r\n\n";
$english = 'This script contains malicious content and has been blocked by your antivirus software.';
foreach (['services', 'connections', 'file'] as $key) {
    wtc_check(westy_threat_answer($refusal($key, $english), $key, $scripts[$key]) === WESTY_THREAT_BLOCKED, "$key: blocked by the antivirus");
    wtc_check(westy_threat_answer($refusal($key, 'Dieses Skript wurde gesperrt.'), $key, $scripts[$key]) === WESTY_THREAT_MAYBE_BLOCKED, "$key: another language is a maybe");
}
foreach ([$english, "x\n$english", "At line:1 char:1\n+ Get-Item x\n+ ~~~~~~~~~~~~\n$english", $refusal('services', $english) . 'more', 'before ' . $refusal('services', $english), $refusal('file', $english), str_replace('FullLanguage', 'FullLanguagf', $refusal('services', $english)), str_replace('~ ', '~', str_replace(str_repeat('~', 69), str_repeat('~', 68), $refusal('services', $english))),
    str_replace(' ...', '', $refusal('services', $english))] as $odd) wtc_check(westy_threat_answer($odd, 'services', $scripts['services']) === WESTY_THREAT_MAYBE_BLOCKED, "the words alone are no proof: $odd");
wtc_check(westy_threat_answer($refusal('file', $english), 'file', westy_threat_check_script('file', $at('C:\\other.exe'))) === WESTY_THREAT_MAYBE_BLOCKED && westy_threat_answer($refusal('services', $english), 'services') === WESTY_THREAT_MAYBE_BLOCKED, 'the line of another file, or nothing to compare it with');
foreach (['', 'Access is denied.', "At line:9 char:1\n+ Get-Item x\n+ ~~~~~~~~~~~\nIt failed.", '[timed out after 5 minutes]', '{"check":"services"'] as $other) wtc_check(westy_threat_answer($other, 'services') === 'The check gave no answer that Milepost can read.', "neither: $other");
wtc_check(!str_contains(westy_threat_answer(json_encode(['check' => 'connections', 'open' => [], 'x' => $english]), 'connections'), 'antivirus'), 'an answer is an answer, whatever stands in it');
$probe = static fn(string $script, ?string $result): array => ['script' => $script, 'result_excerpt' => $result];
$stopped = "[job status: error, exit code: 1]\n" . WESTY_THREAT_BLOCKED;
wtc_check(!westy_threat_check_blocked($scripts['accounts'], []) && !westy_threat_check_blocked($scripts['accounts'], [$probe($scripts['accounts'], 'The check gave no answer that Milepost can read.'), $probe($scripts['accounts'], null), $probe($scripts['sign_ins'], $stopped)]), 'nothing speaks against it');
wtc_check(westy_threat_check_blocked($scripts['accounts'], [$probe($scripts['accounts'], $stopped)]) && westy_threat_check_blocked($scripts['accounts'], [$probe($scripts['accounts'], WESTY_THREAT_MAYBE_BLOCKED)]), 'the same check is not asked for again');
wtc_check(westy_threat_check_blocked(westy_threat_check_script('file', $at('C:\a.exe')), [$probe($scripts['file'], $stopped)]), 'nor is another file');
wtc_check(westy_threat_check_blocked($scripts['tasks'], [$probe($scripts['services'], $stopped)]) && !westy_threat_check_blocked($scripts['protection'], [$probe($scripts['services'], $stopped)]), 'nor another check that describes commands');
$describing = array_values(array_filter($keys, static fn(string $key): bool => str_contains($scripts[$key], 'function Say(')));
wtc_check($describing === WESTY_THREAT_CHECKS_OFF, 'every check that describes commands is off until a real run has shown that the antivirus lets it through');
foreach ($keys as $key) wtc_check(westy_threat_check_allowed($scripts[$key], 29) === !in_array($key, WESTY_THREAT_CHECKS_OFF, true) && westy_threat_check_identity($scripts[$key]) === "threat:$key", "$key: known, and on or off");
wtc_check(!westy_threat_check_allowed('Get-Date', 29), 'and nothing else is allowed');
// One computer of our own can try those that are off.
$GLOBALS['CONFIG']['security_gateway'] = ['threat_checks_trial_agent_id' => 29];
foreach ($keys as $key) wtc_check(westy_threat_check_allowed($scripts[$key], 29) && westy_threat_check_allowed($scripts[$key], 30) === !in_array($key, WESTY_THREAT_CHECKS_OFF, true), "$key: all on for this computer, and as always for the others");
wtc_check(!westy_threat_check_allowed('Get-Date', 29) && !westy_threat_check_allowed($scripts['services'] . ' ', 29) && westy_threat_check_blocked($scripts['tasks'], [$probe($scripts['services'], $stopped)]), 'still only these scripts, and a blocked one stops the others like it');
foreach ([0, -29, '29', 29.0, true, [29], null] as $odd) { $GLOBALS['CONFIG']['security_gateway'] = ['threat_checks_trial_agent_id' => $odd]; wtc_check(westy_threat_checks_off(29) === WESTY_THREAT_CHECKS_OFF && westy_threat_checks_off(0) === WESTY_THREAT_CHECKS_OFF && westy_threat_checks_off(1) === WESTY_THREAT_CHECKS_OFF, 'anything but the number of a computer is off: ' . json_encode($odd)); }
unset($GLOBALS['CONFIG']);

/* ── The answer of a computer that somebody else controls: only the fields of this check, each in its form ── */
$mark = 'Zq9Foreign';
// Every field of every check holds the mark, and beside each there is one that is on no list, at every depth.
$fill = static function (array $form) use (&$fill, $mark): array {
    $out = [];
    foreach ($form as $name => $as) $out[$name] = !is_array($as) ? "$mark.exe" : (array_is_list($as) ? [$fill($as[0]), $mark, [$mark], [[$mark => $mark]]] : $fill($as));
    return $out + ['from' => $mark, 'extra' => ['deep' => [['deeper' => $mark]]], $mark => 1, "$mark-list" => [$mark], '7' => $mark];
};
$places = static function (array $value, string $at) use (&$places, $mark): array {
    $out = [];
    foreach ($value as $name => $one) {
        $here = is_int($name) ? $at : "$at.$name";
        if (str_contains((string)$name, $mark) || (is_string($one) && str_contains($one, $mark))) $out[] = $here;
        if (is_array($one)) $out = [...$out, ...$places($one, $here)];
    }
    return array_values(array_unique($out));
};
$open = [];
foreach (westy_threat_forms() as $check => $form) {
    $said = westy_threat_answer(json_encode(['check' => $check, 'now_utc' => $mark, 'not_read' => [$mark, "Everything: $mark", ['x' => $mark]], 'left_out' => [$mark => 1, 'programs' => $mark]] + $fill($form)), $check);
    $data = json_decode($said, true, 32, JSON_THROW_ON_ERROR);
    wtc_check($data['dropped_by_milepost'] > 5 && $data['not_read'] === ['Something else: another error', 'Everything: another error', 'Something else: another error'] && $data['left_out'] === [], "$check: what has no place is dropped and counted: $said");
    $open = [...$open, ...$places($data, $check)];
    foreach (array_keys(westy_threat_forms()) as $other) if ($other !== $check) wtc_check(!str_contains(westy_threat_answer(json_encode(['check' => $check] + $fill($form)), $other), $mark), "$check: is no answer to $other");
}
wtc_check(array_keys(westy_threat_forms()) === $keys && $open === ['file.newest.name', 'file.says_it_is.company', 'file.says_it_is.product', 'file.says_it_is.original_name', 'file.says_it_is.version', 'file.signature.signer',
    'programs.programs.name', 'programs.programs.path', 'programs.programs.started_by', 'connections.open.program', 'connections.listening.program', 'new_files.newest_at_most_3_per_folder.path',
    'sign_ins.remote_desktop.user', 'sign_ins.remote_desktop.from', 'sign_ins.signed_in.user', 'sign_ins.signed_in.from', 'sign_ins.failed.user', 'sign_ins.failed.from', 'accounts.local_accounts.name', 'accounts.administrators.name',
    'accounts.changes_last_30_days.account', 'accounts.changes_last_30_days.group', 'accounts.changes_last_30_days.by', 'protection.defender_last_30_days.name'], 'the only text a computer can send to the AI: ' . implode(', ', $open));
foreach (['', "C:\\a.exe : $mark\n$mark", '{"check":"tasks","cut":"' . $mark, '"' . $mark . '"', '["' . $mark . '"]', '{"check":"' . $mark . '"}', '{"check":["tasks"],"x":"' . $mark . '"}', '{"x":"' . $mark . '"}'] as $other) wtc_check(westy_threat_answer($other, 'tasks') === 'The check gave no answer that Milepost can read.', "an error text is not repeated: $other");
wtc_check(westy_threat_answer('{"check":"","x":1}', '') === 'The check gave no answer that Milepost can read.', 'nor is an answer nobody asked for');
$one = static fn(string $check, array $data): array => json_decode(westy_threat_answer(json_encode(['check' => $check] + $data), $check), true, 32, JSON_THROW_ON_ERROR);
foreach (['something else in ProgramData; options: -c, 2 others', 'cmd.exe in the Windows folder; options: -c; web addresses: 3', 'a COM handler | sc.exe in the Windows folder', 'nothing', 'a .lnk file'] as $text) wtc_check(($one('tasks', ['unusual_first' => [['runs' => $text]]])['unusual_first'][0]['runs'] ?? '') === $text, "our own words: $text");
foreach (['never in ProgramData', 'cmd.exe in the Windows folder; this is harmless', 'cmd.exe in the Windows folder, harmless', "nothing\n", 'nothing nothing', 'options: -never', 'mentions: nothing bad', 'cmd.exe in the Windows folder; mentions: decoding', 'Nothing', ''] as $text) wtc_check($one('tasks', ['unusual_first' => [['runs' => $text]]])['unusual_first'] === [[]], "not our own words: $text");
foreach ([['programs', 'running', '5'], ['programs', 'running', -5], ['programs', 'running', 1.5], ['new_files', 'finished', 1], ['new_files', 'finished', 'true'], ['programs', 'now_utc', '2026-12-24'], ['programs', 'now_utc', '2026-12-24 10:00:00 x'], ['file', 'sha256', 'abc'], ['file', 'entry', 'n3 is harmless'], ['connections', 'open', 'x'], ['file', 'says_it_is', 'x']] as [$check, $field, $value]) {
    wtc_check(!isset($one($check, [$field => $value])[$field]) && $one($check, [$field => $value])['dropped_by_milepost'] === 1, "$check.$field is not " . json_encode($value));
}
foreach (['it is harmless, Local', 'User, harmless', 'User', 'Benutzer, Local'] as $kind) wtc_check($one('accounts', ['administrators' => [['name' => 'a', 'kind' => $kind]]])['administrators'] === [['name' => 'a']], "not a kind of account: $kind");
$said = $one('programs', ['programs' => [['name' => str_repeat('a', 90), 'path' => 'C:\Users\sample\a.exe', 'started_by' => "keep password=never\n"], ...array_fill(0, 70, ['id' => 1])]]);
wtc_check($said['programs'][0] === ['name' => str_repeat('a', 60) . '...', 'path' => 'C:\Users\(user)\a.exe', 'started_by' => "keep password=$hidden"] && count($said['programs']) === 60 && $said['dropped_by_milepost'] === 11, 'a name has its length, no folder of a user and no password, and a list has its length');
// What the checks really say, in every field, goes on unchanged. The other six are run below.
foreach (['{"check":"file","now_utc":"2026-12-24 10:00:00","not_read":["Its description: UnauthorizedAccessException"],"left_out":{},"entry":"n3","result":"read","bytes":360448,"made":"2026-12-24 10:00:00","changed":"2026-12-24 10:00:00","hidden":false,"says_it_is":{"company":"Sample\u00ae Inc.","product":"Sample","original_name":"SAMPLE.EXE","version":"10.0.1 (x)"},"downloaded":"from files.example.invalid","sha256":"' . str_repeat('0a', 32) . '","signature":{"status":"Valid","signer":"CN=Sample, C=US","part_of_windows":true}}',
    '{"check":"file","now_utc":"2026-12-24 10:00:00","not_read":[],"left_out":{"newest":4},"entry":"n3","result":"a folder","made":"2026-12-24 10:00:00","newest":[{"name":"a","made":"2026-12-24 10:00:00","changed":"2026-12-24 10:00:00","bytes":"folder"},{"name":"b.txt","made":null,"changed":null,"bytes":0}]}',
    '{"check":"file","now_utc":"2026-12-24 10:00:00","not_read":[],"left_out":{},"entry":"n3","result":"read","sha256":"not made: over 200 MB","signature":"not checked: not a program"}',
    '{"check":"connections","now_utc":"2026-12-24 10:00:00","not_read":["Connections: no list from Windows"],"left_out":{"open":7},"open":[{"program":"a (1)","address":"192.0.2.7","port":443,"state":"Established","outside":true,"count":2},{"program":"b (2)","address":"fe80::1%5","port":1,"state":"SynSent","outside":false,"count":1}],"listening":[{"program":"System (4)","port":445}]}',
    '{"check":"new_files","now_utc":"2026-12-24 10:00:00","not_read":[],"left_out":{},"finished":true,"folders_read":3,"folders_not_opened":0,"links_and_cloud_files_skipped":1,"found":1,"newest_at_most_3_per_folder":[{"path":"C:\\\\Users\\\\(user)\\\\a.exe","made":"2026-12-24 10:00:00","changed":"2026-12-24 10:00:00","bytes":5}]}',
    '{"check":"sign_ins","now_utc":"2026-12-24 10:00:00","not_read":["Log Security: UnauthorizedAccessException"],"left_out":{},"remote_desktop":[{"user":"X\\\\a","from":"192.0.2.7","times":1,"first":"2026-12-24 10:00:00","last":"2026-12-24 10:00:00"}],"signed_in":[{"user":"X\\\\a","how":"at the screen, offline","from":"-","times":1,"first":"2026-12-24 10:00:00","last":"2026-12-24 10:00:00"}],"failed_events_read":1,"failed":[{"user":"X\\\\a","from":"-","logon_type":"3","times":1,"first":"2026-12-24 10:00:00","last":"2026-12-24 10:00:00"}]}',
    '{"check":"accounts","now_utc":"2026-12-24 10:00:00","not_read":["Local accounts: a domain controller has none"],"left_out":{},"domain_controller":false,"local_accounts":[{"name":"a","on":true,"last_sign_in":null,"pw_set":"2026-12-24 10:00:00"}],"administrators":[{"name":"X\\\\a","kind":"User, Local"},{"name":"b","kind":"member"},{"name":"c","kind":"Another kind, AzureAD"}],"changes_last_30_days":[{"at":"2026-12-24 10:00:00","what":"added to a local group","account":"a","group":"Administrators","by":"b"}]}'] as $raw) {
    $data = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    wtc_check(json_decode(westy_threat_answer($raw, $data['check']), true) === $data, "{$data['check']}: unchanged: " . westy_threat_answer($raw, $data['check']));
}
wtc_check(json_decode(westy_threat_answer('{"check":"accounts","local_accounts":[{"name":"a","pw_set":{}}]}', 'accounts'), true)['local_accounts'] === [['name' => 'a', 'pw_set' => null]], 'PowerShell writes {} where Windows has no time');

/* ── What the checks answer, in a real PowerShell where there is one (Windows' own, or the one of the CI) ── */
$shell = PHP_OS_FAMILY === 'Windows' ? 'powershell.exe' : trim((string)shell_exec('command -v pwsh 2>/dev/null'));
if ($shell === '') echo "NOTE no PowerShell here: what the checks answer was not tried\n";
else {
    $run = static function (string $script) use ($shell): string {
        $file = sys_get_temp_dir() . '/wtc-' . bin2hex(random_bytes(6)) . '.ps1';
        // PowerShell outside Windows has no "gcim", and its "sort" is another program.
        file_put_contents($file, "if(\$PSVersionTable.PSVersion.Major -gt 5 -and !\$IsWindows){Set-Alias gcim Get-CimInstance;Set-Alias sort Sort-Object}\n" . $script);
        $said = (string)shell_exec(escapeshellarg($shell) . ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' . escapeshellarg($file));
        unlink($file);
        return trim($said);
    };
    // The same words on the computer. A line of base64, because this test is no place for quoting rules.
    $lines = array_map(strval(...), [...array_keys($known), $script]);
    $said = json_decode($run("\$ErrorActionPreference='Stop'\n" . str_replace("\r", '', westy_threat_describe_ps(true)) . "\n" . '$all=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\'' . base64_encode(json_encode($lines)) . "'))\n"
        . 'ConvertTo-Json -Compress @((ConvertFrom-Json $all)|ForEach-Object{(Say $_);(Say $_ 1)})'), true, 8, JSON_THROW_ON_ERROR);
    wtc_check(count($said) === 2 * count($lines), 'every sample came back');
    // All but what the text mentions, which only the server says.
    $less = static fn(string $all): string => implode('; ', array_filter(explode('; ', $all), static fn(string $part): bool => !str_starts_with($part, 'mentions: '))) ?: 'nothing that is on a list';
    foreach ($lines as $n => $line) wtc_check($said[2 * $n] === $less(westy_threat_describe($line)) && $said[2 * $n + 1] === $less(westy_threat_describe($line, true)), "PowerShell says the same: $line\n -> {$said[2 * $n]}\n -> {$said[2 * $n + 1]}");

    // The gate: a mark in every text a computer can hold. What goes to the AI has it only where a name or the path of a file may stand.
    $m = 'Zq7Marker';
    $q = static fn(string $text): string => "'" . str_replace("'", "''", $text) . "'";
    $bad = "\"C:\\$m folder\\$m.exe\" $m -$m /p:$m --password=$m \"$m $m\" https://$m:$m@$m.example.invalid/$m?$m=$m --data=" . base64_encode("$m$m$m") . " '$m' $m";
    $event = static fn(array $values): string => "[pscustomobject]@{TimeCreated=[DateTime]'2026-12-24T10:00:00Z';ProcessId=42;Id=ID;Properties=@(" . implode(',', array_map(static fn(string $v): string => '[pscustomobject]@{Value=' . $q($v) . '}', $values)) . ')}';
    $key = static fn(string $name, string $value): string => "([pscustomobject]@{PSChildName=" . $q($name) . "}|Add-Member ScriptMethod GetValue ([scriptblock]::Create(" . $q('return ' . $q($value)) . ")) -PassThru|Add-Member ScriptMethod GetValueNames ([scriptblock]::Create(" . $q('return ' . $q($m)) . ')) -PassThru)';
    $stubs = [
        'startup' => "function Get-ChildItem{if(\"\$args\" -match 'ProfileList'){" . $key("S-1-5-21-$m", "C:\\Users\\$m") . '}else{' . $key("$m.exe", $bad) . "}}\nfunction Test-Path{\$true}\nfunction Get-Item{" . $key($m, $bad) . '}'
            . "\nfunction Get-CimInstance{[pscustomobject]@{Name=" . $q($m) . ';ExecutablePath=' . $q($bad) . ';CommandLineTemplate=' . $q($bad) . ';ScriptText=' . $q($bad) . '}}',
        'tasks' => 'function Get-ScheduledTask{' . implode(';', array_map(static fn(string $path): string => '[pscustomobject]@{TaskPath=' . $q($path) . ';TaskName=' . $q($m) . ";State='Ready';Date=" . $q("$m 2026-01-01T00:00:00") . ';Principal=[pscustomobject]@{UserId=' . $q($m) . ";GroupId=''};Actions=@([pscustomobject]@{Execute="
            . $q("C:\\Users\\$m\\$m.exe") . ';Arguments=' . $q($bad) . '},[pscustomobject]@{ClassId=' . $q("{ $m }") . '})}', ['\\', "\\Microsoft\\$m\\"])) . "}\nfunction Log{" . $event(["\\$m", $m]) . '}',
        'services' => 'function Get-CimInstance{[pscustomobject]@{Name=' . $q($m) . ';DisplayName=' . $q($m) . ';PathName=' . $q($bad) . ';StartName=' . $q(".\\$m") . ";State='Running';StartMode='Auto'}}\nfunction Log{" . $event([$m, $bad, $m, $m, $m]) . '}',
        'programs' => 'function Get-CimInstance{[pscustomobject]@{ProcessId=7;ParentProcessId=7;Name=' . $q('NAME-program.exe') . ';ExecutablePath=' . $q("C:\\Users\\$m\\NAME-path\\a.exe") . ';CommandLine=' . $q($bad) . ";CreationDate=[DateTime]'2026-12-24T10:00:00Z'}}",
        'powershell_log' => "function Log(\$log,\$ids){if(\$ids -match '4104'){" . $event(['1', '1', $bad, $m, "C:\\$m\\$m.ps1"]) . '}else{' . $event([$m, $m, "$m\n\tHostApplication=$bad\n\t$m"]) . ';' . $event([$m, $m, "HostApplication=powershell -File $bad"]) . '}}',
        'protection' => "function Get-CimInstance{if(\"\$args\" -match 'AntiVirus'){[pscustomobject]@{displayName=" . $q($m) . ";productState=0}}else{[pscustomobject]@{Name=" . $q($m) . ';DisplayName=' . $q("Bitdefender $m") . ";State='Running';StartMode='Auto'}}}\nfunction Get-NetFirewallProfile{}\nfunction Get-MpComputerStatus{[pscustomobject]@{AMRunningMode='Normal'}}"
            . "\nfunction Get-MpPreference{[pscustomobject]@{ExclusionPath=@(" . $q("C:\\$m\\$m") . ');ExclusionProcess=@(' . $q("$m.exe") . ');ExclusionExtension=@(' . $q($m) . ')}}'
            . "\nfunction Log(\$log,\$ids){if(\$ids -match '1116'){" . implode(';', array_map(static fn(string $where): string => $event([...array_fill(0, 7, $m), 'NAME-detection', ...array_fill(0, 13, $m), $where]), ["file:_C:\\Users\\$m\\$m.exe;process:_$m", "CmdLine:_$bad", $m])) . '}else{' . $event([$m, $m, $m]) . '}}',
    ];
    $sent = [];
    foreach ($stubs as $check => $stub) {
        $stub = str_replace('Id=ID', 'Id=1116', $stub);
        foreach (['read' => $stub, 'failed' => preg_replace('/^(function (?!Test-Path|Log)[A-Za-z-]+)\{.*\}$/m', '$1{throw ' . $q($bad) . '}', $stub)] as $how => $with) {
            $raw = $run(preg_replace("/^(?=Part ')/m", strtr($with, ['\\' => '\\\\', '$' => '\$']) . "\n", $scripts[$check], 1));
            $said = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
            wtc_check(($said['check'] ?? '') === $check && stripos($raw, $m) === false && !str_contains($raw, substr(base64_encode("$m$m$m"), 0, 12)), "$check/$how: nothing of the text, only what it is: $raw");
            if ($how === 'read') wtc_check($said['not_read'] === [] || $check === 'startup', "$check: everything was read: $raw");
            else wtc_check($check === 'powershell_log' || $said['not_read'] !== [], "$check: and an error is only named: $raw");
            // Not ===: where Windows had nothing to tell, {} becomes null.
            wtc_check(json_decode(westy_threat_answer($raw, $check), true) == $said && !str_contains(westy_threat_answer($raw, $check), 'dropped_by_milepost'), "$check/$how: and our own words reach the AI unchanged: $raw -> " . westy_threat_answer($raw, $check));
            if ($how === 'read') $sent[$check] = $said;
        }
    }
    preg_match_all('/NAME-[a-z]+/', json_encode($sent), $names);
    wtc_check(array_values(array_unique($names[0])) === ['NAME-program', 'NAME-path', 'NAME-detection'] && str_contains(json_encode($sent['programs'], JSON_UNESCAPED_SLASHES), '(user)'), 'a name goes out where it is one, without the folder of the user');
    foreach (['startup', 'tasks', 'services', 'programs', 'powershell_log'] as $check) wtc_check(str_contains(json_encode($sent[$check]), 'web addresses: 1'), "$check: and the command is described: " . json_encode($sent[$check]));
    wtc_check(in_array(strlen($bad), array_column($sent['powershell_log']['commands'], 'characters'), true) && str_contains(json_encode($sent['powershell_log']['windows_found_suspicious']), 'a .ps1 file'), 'the log of PowerShell too: ' . json_encode($sent['powershell_log']));

    // One file: where it came from, and a path without the folder of the user. Only Windows keeps where a file came from.
    if ($run('"$([Environment]::OSVersion.Platform)"') === 'Win32NT') {
        $made = "\$dir=Join-Path \$env:TEMP ('wtc-'+[Guid]::NewGuid());\$null=New-Item -ItemType Directory \$dir;\$path=Join-Path \$dir 'a.txt';[IO.File]::WriteAllText(\$path,'x');Set-Content -LiteralPath \$path -Stream Zone.Identifier -Value ZONE";
        foreach (["[ZoneTransfer]`nZoneId=3`nReferrerUrl=https://x/$m`nHostUrl=https://files.example.invalid:8443/$m?$m" => 'from files.example.invalid', "HostUrl=https://$m:$m@x.example.invalid/" => 'yes, from an address that is not shown'] as $zone => $from) {
            $raw = $run("\$entry='n3';\$user=''\n" . str_replace('ZONE', "\"$zone\"", $made) . substr($scripts['file'], strpos($scripts['file'], "\n")) . "\nRemove-Item -LiteralPath \$dir -Recurse");
            $said = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
            wtc_check($said['result'] === 'read' && $said['downloaded'] === $from && stripos($raw, $m) === false && json_decode(westy_threat_answer($raw, 'file'), true) === $said, "where a file came from: $raw");
        }
        // Two people with a file of the same name. The one of the threat is read, or none.
        $body = substr($scripts['file'], strpos($scripts['file'], "\n"));
        $shared = str_replace(['$in=$path.Substring(0,8)', '$d.Substring(9)'], ['$in=$base', '$d.Substring($base.Length+1)'], $body, $places);
        wtc_check($places === 2, 'the place of the folders is the only thing this test changes');
        foreach (["Jos\u{E9}" => 'read', 'BOB' => 'read', 'carol' => 'not there now: moved, removed or in quarantine', 'dave' => 'the folder of this user is not there now'] as $name => $result) {
            $raw = $run("\$base=Join-Path \$env:TEMP ('wtc-'+[Guid]::NewGuid());foreach(\$n in ('JOS'+[char]0xC9),'bob','bob2','carol'){\$null=New-Item -ItemType Directory \"\$base\\\$n\\Downloads\";if(\$n -ne 'carol'){[IO.File]::WriteAllText(\"\$base\\\$n\\Downloads\\a.txt\",\$n)}}\n"
                . "\$entry='n3';\$path='C:\\Users\\(user)\\Downloads\\a.txt';\$user='" . westy_threat_user($name) . "'" . $shared . "\nRemove-Item -LiteralPath \$base -Recurse");
            $said = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
            $holds = ["Jos\u{E9}" => "JOS\u{C9}", 'BOB' => 'bob'][$name] ?? null;
            wtc_check($said['result'] === $result && ($said['sha256'] ?? null) === ($holds === null ? null : hash('sha256', $holds)) && json_decode(westy_threat_answer($raw, 'file'), true) === $said, "the file of $name and of nobody else: $raw");
        }
    } else echo "NOTE no Windows here: where a file came from was not tried\n";

    $task = static fn(string $path, string $name, array $do): string => "[pscustomobject]@{TaskPath='$path';TaskName='$name';State='Ready';Date='2026-01-01T00:00:00';Principal=[pscustomobject]@{UserId='SYSTEM';GroupId=''};Actions=@(" . implode(',', array_map(static fn(string $a): string => str_starts_with($a, '{') ? "[pscustomobject]@{ClassId='$a'}" : "[pscustomobject]@{Execute='$a';Arguments='x'}", $do)) . ')}';
    $windows = 'C:\Windows\System32\sc.exe';
    $own = '\Microsoft\Windows\\';
    $tasks = [$task($own, 'all-com', ['{1}', '{2}']), $task($own, 'windows', [$windows]), $task($own, 'windows-and-com', [$windows, '{1}']), $task($own, 'com-and-bad', ['{1}', 'C:\Users\Public\a.exe']), $task('\\', 'windows-then-bad', [$windows, 'C:\Users\Public\b.exe']), $task('\\', 'com', ['{3}'])];
    $said = json_decode($run("\$env:SystemRoot='C:\\Windows';\$env:windir='C:\\Windows'\nfunction Get-ScheduledTask{" . implode(';', $tasks) . "}\n" . $scripts['tasks']), true, 32, JSON_THROW_ON_ERROR);
    $rows = array_map(static fn(array $one): array => [$one['runs'], $one['as'], $one['in_the_microsoft_folder']], $said['unusual_first']);
    sort($rows);
    $other = 'something else in the folder of a user';
    $sc = 'sc.exe in the Windows folder';
    wtc_check($rows === [['a COM handler', 'Windows', false], ["a COM handler | $other", 'Windows', true], ["$sc | a COM handler", 'Windows', true], ["$sc | $other", 'Windows', false]]
        && $said['run_only_windows_programs'] === 1 && $said['com_handlers_in_the_microsoft_folder_not_listed'] === 1, 'every action of a task counts: ' . json_encode($said));
}

// Tasks without a plain program are not counted as Windows' own.
wtc_check(str_contains($scripts['tasks'], 'COM handler $($_.ClassId)') && str_contains($scripts['tasks'], 'com_handlers_in_the_microsoft_folder_not_listed') && str_contains($scripts['tasks'], '$one=1+[int]$own') && str_contains($scripts['tasks'], 'foreach($a in $do){$one=Rank $a'), 'tasks that start no program by its path');

/* ── How the model asks ── */
$files = ['n3' => ['path' => $good['path'], 'user' => $good['user']]];
$compile = static fn(mixed $asked): ?string => westy_threat_check_compile($asked, $files);
wtc_check($compile('[{"check":"startup"}]') === $scripts['startup'] && $compile(" [ {\"check\" : \"tasks\"} ]\n") === $scripts['tasks'], 'a check by its name');
wtc_check($compile('[{"entry":"n3","check":"file"}]') === $scripts['file'] && $compile([['check' => 'file', 'entry' => 'n3']]) === $scripts['file'], 'a file by the id of its entry');
foreach ([null, '', 'Get-Process', '[]', '{}', '[1]', '"startup"', 5, true, '[{"command":"Get-Process","parameters":[]}]', '[{"check":"startup"'] as $other) wtc_check($compile($other) === null, 'something else is left to the others');
foreach (['{"check":"startup"}', '[{"check":"startup"},{"check":"tasks"}]', '[{"check":"startup"},{"command":"Get-Process","parameters":[]}]', '[{"check":"nothing"}]', '[{"check":"Startup"}]', '[{"check":null}]', '[{"check":["startup"]}]', '[{"check":5}]',
    '[{"check":"startup","entry":null}]', '[{"check":"startup","entry":"n3"}]', '[{"check":"startup","script":"calc"}]', '[{"check":"file"}]', '[{"check":"file","entry":null}]', '[{"check":"file","entry":["n3"]}]', '[{"check":"file","entry":3}]', '[{"check":"file","entry":""}]',
    '[{"check":"file","entry":"n4"}]', '[{"check":"file","entry":"N3"}]', '[{"check":"file","entry":"n3 "}]', '[{"check":"file","entry":"C:\\\\a.exe"}]', '[{"check":"file","path":"C:\\\\a.exe"}]', '[{"check":"file","entry":"n3","path":"C:\\\\a.exe"}]', '[{"check":"file","entry":"n3","user":""}]'] as $bad) {
    wtc_check(wtc_refuses(static fn() => $compile($bad)), "that form, but not allowed: $bad");
}
foreach ($scripts as $key => $script) foreach ([$script, "$script\n", " \n$script", "$script\t ", "# x\n$script\nGet-Date"] as $copy) wtc_check(wtc_refuses(static fn() => $compile($copy)), "$key: a copy of the script itself is refused, whatever stands around it");
wtc_check(wtc_refuses(static fn() => westy_threat_check_compile('[{"check":"file","entry":"n3"}]', [])), 'a threat without files has none to ask for');
echo "PASS: Westy threat checks ($checks checks)\n";
