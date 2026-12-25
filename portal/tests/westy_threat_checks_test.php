<?php
/** The scripts Westy may ask for on a computer with a threat: only these bytes, and a path that stays one local file. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/westy_threat_checks.php';
$checks = 0;
function wtc_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }
function wtc_refuses(callable $do): bool { try { $do(); return false; } catch (InvalidArgumentException) { return true; } }

$keys = ['file', 'startup', 'tasks', 'services', 'programs', 'connections', 'new_files', 'powershell_log', 'sign_ins', 'accounts', 'protection'];
$good = 'C:\Users\sample\AppData\Local\Temp\setup file (1).exe';
wtc_check(array_keys(westy_threat_checks()) === $keys, 'the list of checks');
$scripts = [];
foreach ($keys as $key) $scripts[$key] = westy_threat_check_script($key, $key === 'file' ? $good : null);

/* ── The bytes ── */
foreach ($scripts + ['longest' => westy_threat_check_script('file', 'C:\\' . str_repeat("'", 257))] as $key => $script) {
    wtc_check(preg_match('/\A[\x20-\x7E\n]+\z/', $script) === 1, "$key: printable ASCII and newlines only");
    wtc_check(strlen($script) <= 8192 && trim($script) === $script, "$key: at most 8192 bytes, and trimming changes nothing");
    // The job routes compare a script with its scrubbed copy and refuse it when they differ.
    wtc_check(endpoint_shell_scrub($script) === $script, "$key: nothing in it looks like a secret");
    wtc_check(endpoint_shell_script_plan($script) === null, "$key: not a command pipeline");
    foreach (['Invoke-Expression', 'iex ', 'Add-Type', 'ComObject', 'DownloadString', 'DownloadFile', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Net.WebClient', 'Start-Process', 'Set-', 'Remove-',
        'New-Item', 'Out-File', 'Add-Content', 'Stop-', 'Restart-', 'Clear-', 'Disable-', 'Enable-', 'Import-', '-ComputerName', 'FromBase64String', 'WriteAll', 'Delete(', 'shutdown', 'MP-CHECK-V1'] as $word) {
        wtc_check(stripos($script, $word) === false, "$key: has no $word");
    }
    wtc_check(substr_count($script, '{') === substr_count($script, '}') && substr_count($script, '(') - substr_count($script, ')') <= 1, "$key: closed brackets");
    wtc_check(!str_contains($script, '@CHECK@') && !str_contains($script, '@MAX@') && str_ends_with($script, "\nEmit"), "$key: complete, and ends with the answer");
}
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
foreach (['', 'Get-Process', "\$path='C:\\a.exe'\n", '$path=' . "'C:\\a.exe'", $scripts['startup'] . $scripts['tasks']] as $script) wtc_check(westy_threat_check_identity($script) === null, 'some other script');
$file = substr($scripts['file'], strpos($scripts['file'], "\n"));
foreach (['\\\\server\share\a.exe', 'C:\a.exe:stream', 'C:\..\a.exe'] as $bad) wtc_check(westy_threat_check_identity("\$path='$bad'$file") === null, "a path that Milepost refuses is not recognised either: $bad");
wtc_check(westy_threat_check_identity("\$path='C:\\a.exe';calc;'x'$file") === null && westy_threat_check_identity("\$path='C:\\a'b.exe'$file") === null
    && westy_threat_check_identity("\$path=\"C:\\a.exe\"$file") === null && westy_threat_check_identity("\$path='C:\\a.exe'\n\$path='D:\\b.exe'$file") === null, 'nor one that leaves its quotes');

/* ── The path ── */
foreach ([$good, 'c:\a', 'D:\Data\report.pdf', 'C:\$Recycle.Bin\S-1-5-21-1\x.exe', 'C:\a b\[1] {2} `$(calc) & ; # % ^ ~.exe', "C:\\it's\\o''k.exe", 'C:\console\com10.txt', 'C:\.hidden\a..b.exe', 'C:\\' . str_repeat('a', 257)] as $path) {
    $script = westy_threat_check_script('file', $path);
    wtc_check(str_starts_with($script, "\$path='" . str_replace("'", "''", $path) . "'\n") && westy_threat_check_identity($script) === 'threat:file', "allowed: $path");
}
foreach (['', 'C:', 'C:\\', 'a.exe', '\a.exe', 'C:a.exe', 'C:/a.exe', 'C:\a/b.exe', '\\\\server\share\a.exe', '//server/share/a.exe', '\\\\?\C:\a.exe', '\\\\.\pipe\x', '\\\\?\UNC\server\share\a.exe', '\??\C:\a.exe',
    '\Device\HarddiskVolume3\a.exe', '\\\\localhost\C$\a.exe', 'C:\\\\server\share', 'C:\a\\\\b.exe', 'C:\a\\', 'C:\a\..\b.exe', 'C:\.\a.exe', 'C:\...\a.exe', 'C:\a.exe.', 'C:\a.exe ', 'C:\a \b.exe', 'C:\a.exe:x', 'C:\a.exe::$DATA',
    'C:\*.exe', 'C:\a?.exe', 'C:\a"b.exe', 'C:\a<b', 'C:\a>b', 'C:\a|b', "C:\\a\nb.exe", "C:\\a.exe\n", "C:\\a\r.exe", "C:\\a\0.exe", "C:\\a\tb.exe", "C:\\a\u{2019};calc;\u{2018}.exe", "C:\\caf\u{e9}.exe", "C:\\a\x7F.exe",
    'C:\NUL', 'C:\a\con', 'C:\a\Aux.txt', 'C:\com1', 'C:\LPT9.log', 'C:\com1 .txt', 'C:\CONIN$', 'C:\prn\a.exe', '%TEMP%\a.exe', '$env:TEMP\a.exe', 'HKLM:\SOFTWARE', 'file://C:\a.exe', '1:\a.exe', ' C:\a.exe', 'C:\password=x\a.exe',
    'C:\\' . str_repeat('a', 258)] as $path) {
    wtc_check(wtc_refuses(static fn() => westy_threat_check_script('file', $path)), 'refused: ' . json_encode($path, JSON_INVALID_UTF8_SUBSTITUTE));
}
wtc_check(wtc_refuses(static fn() => westy_threat_check_script('file')) && wtc_refuses(static fn() => westy_threat_check_script('startup', 'C:\a.exe')) && wtc_refuses(static fn() => westy_threat_check_script('startup', ''))
    && wtc_refuses(static fn() => westy_threat_check_script('nothing')) && wtc_refuses(static fn() => westy_threat_check_script('')), 'a path for "file" only, and only names from the list');
// Nothing on the way to the file may be opened before every folder was looked at.
$plain = strpos($scripts['file'], '$ok=Plain $path');
foreach (['GetAttributes($path)', 'IO.FileInfo $path', '[IO.File]::Open(', 'Get-Item -LiteralPath', 'GetVersionInfo', 'Get-AuthenticodeSignature'] as $open) wtc_check(strpos($scripts['file'], $open) > $plain && $plain > 0, "links are looked for before $open");
wtc_check(strpos($scripts['file'], '-band 0x441400') < strpos($scripts['file'], '[IO.File]::Open(') && strpos($scripts['file'], '!$safe') < strpos($scripts['file'], 'Get-AuthenticodeSignature'), 'cloud files and unknown certificate servers are refused before anything is read');
wtc_check((0x1000 | 0x400 | 0x40000 | 0x400000) === 0x441400, 'offline, link, recall on open, recall on read');

// A script in the log can hold a secret, whoever wrote it: the names of its commands and the hosts it speaks to, never its text.
wtc_check(!str_contains($scripts['powershell_log'], ';text=') && !preg_match('/=\$t[;}]|command=\$_\.command/', $scripts['powershell_log']), 'no text of a script from the log');

/* ── What two checks answer, in a real PowerShell where there is one (Windows' own, or the one of the CI) ── */
$shell = PHP_OS_FAMILY === 'Windows' ? 'powershell.exe' : trim((string)shell_exec('command -v pwsh 2>/dev/null'));
if ($shell === '') echo "NOTE no PowerShell here: what the checks answer was not tried\n";
else {
    $answer = static function (string $script) use ($shell): array {
        $file = sys_get_temp_dir() . '/wtc-' . bin2hex(random_bytes(6)) . '.ps1';
        file_put_contents($file, $script);
        $said = (string)shell_exec(escapeshellarg($shell) . ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' . escapeshellarg($file));
        unlink($file);
        return json_decode(trim($said), true, 32, JSON_THROW_ON_ERROR);
    };
    $event = static fn(array $values): string => "[pscustomobject]@{TimeCreated=[DateTime]'2026-12-24T10:00:00Z';ProcessId=42;Properties=@(" . implode(',', array_map(static fn(string $v): string => "[pscustomobject]@{Value='" . str_replace("'", "''", $v) . "'}", $values)) . ')}';
    $body = '$x = ConvertTo-SecureString never-one -AsPlainText -Force; [IO.File]::ReadAllText("C:\\never\\two"); $y.Append("https://user:never-three@bad.example.invalid/never?k=never")';
    $ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe';
    $commands = [
        $ps . ' -NoProfile -ExecutionPolicy Bypass -Command ' . $body,
        '"' . $ps . '" -w hidden -c "' . str_replace('"', '\\"', $body) . '"',
        'powershell ConvertTo-SecureString never-four -AsPlainText -Force',
        'powershell -c "$p = \\\\\\"never seven!\\\\\\"; never8; iex $p; & ""C:\\never nine\\never.txt""; (never:ten) | C:\\never\\tool.exe"',
        'powershell.exe -nop -enc ' . str_repeat('bmV2ZXI', 12),
        $ps . ' -ExecutionPolicy Bypass -File "C:\Some Folder\a.ps1" never-five -Password never-six',
        'C:\Program Files\Some Host\host.exe never-seven',
        $ps,
    ];
    $stub = "function Log(\$log,\$ids){if(\$ids -match '4104'){" . $event(['1', '1', $body, 'id', 'C:\Temp\a.ps1']) . '}else{' . implode(';', array_map(static fn(string $c): string => $event(['a', 'b', "x\n\tHostApplication=$c\n\ty"]), $commands)) . "}}\nPart 'Suspicious text'";
    $said = $answer(str_replace("Part 'Suspicious text'", $stub, $scripts['powershell_log']));
    $text = json_encode($said, JSON_UNESCAPED_SLASHES);
    wtc_check(!str_contains($text, 'never') && !str_contains($text, 'bmV2') && $said['not_read'] === [], "no text of a script and no argument: $text");
    $log = $said['windows_found_suspicious'][0];
    wtc_check(str_contains($log['uses'], 'ConvertTo-SecureString') && str_contains($log['uses'], 'ReadAllText') && $log['web_addresses'] === 'bad.example.invalid' && $log['length'] === strlen($body), 'but what it uses');
    $rows = array_column($said['commands'], null, 'length');
    $row = static fn(int $n): array => $rows[strlen($commands[$n])];
    wtc_check(count($rows) === 8 && str_contains($row(0)['uses'], 'ConvertTo-SecureString') && $row(0)['options'] === '-NoProfile -ExecutionPolicy Bypass' && $row(0)['web_addresses'] === 'bad.example.invalid', 'a script in the command');
    wtc_check($row(1)['program'] === $ps && $row(1)['options'] === '-w hidden' && str_contains($row(1)['uses'], 'ConvertTo-SecureString'), 'quoted');
    wtc_check($row(2)['uses'] === 'ConvertTo-SecureString' && $row(4)['runs'] === 'an encoded script' && $row(5)['runs'] === 'the file C:\Some Folder\a.ps1' && $row(7)['runs'] === 'nothing named', 'the other ways: ' . $text);
    wtc_check($row(3)['uses'] === 'iex tool.exe', 'what broken quotation marks leave outside is no command: ' . $row(3)['uses']);
    wtc_check(str_ends_with($row(6)['program'], 'host.exe') && $row(6)['runs'] === 'options that are not shown', 'another program');

    $task = static fn(string $path, string $name, array $do): string => "[pscustomobject]@{TaskPath='$path';TaskName='$name';State='Ready';Date='2026-01-01T00:00:00';Principal=[pscustomobject]@{UserId='SYSTEM';GroupId=''};Actions=@(" . implode(',', array_map(static fn(string $a): string => str_starts_with($a, '{') ? "[pscustomobject]@{ClassId='$a'}" : "[pscustomobject]@{Execute='$a';Arguments='x'}", $do)) . ')}';
    $windows = 'C:\Windows\System32\sc.exe';
    $own = '\Microsoft\Windows\\';
    $tasks = [$task($own, 'all-com', ['{1}', '{2}']), $task($own, 'windows', [$windows]), $task($own, 'windows-and-com', [$windows, '{1}']), $task($own, 'com-and-bad', ['{1}', 'C:\Users\Public\a.exe']), $task('\\', 'windows-then-bad', [$windows, 'C:\Users\Public\b.exe']), $task('\\', 'com', ['{3}'])];
    $said = $answer("\$env:SystemRoot='C:\\Windows';\$env:windir='C:\\Windows'\nfunction Get-ScheduledTask{" . implode(';', $tasks) . "}\n" . $scripts['tasks']);
    $names = array_map(static fn(array $one): string => substr($one['name'], (int)strrpos($one['name'], '\\') + 1), $said['unusual_first']);
    sort($names);
    wtc_check($names === ['com', 'com-and-bad', 'windows-and-com', 'windows-then-bad'] && $said['run_only_windows_programs'] === 1 && $said['com_handlers_in_the_microsoft_folder_not_listed'] === 1, 'every action of a task counts: ' . json_encode($said));
}

// Where a file came from can name a person or carry a key. Tasks without a plain program are not counted as Windows' own.
wtc_check(str_contains($scripts['file'], "-TotalCount 1000)) -replace '[?#]\S*','?***') 400"), 'an address without what stands behind its question mark');
wtc_check(str_contains($scripts['tasks'], 'COM handler $($_.ClassId)') && str_contains($scripts['tasks'], 'com_handlers_in_the_microsoft_folder_not_listed') && str_contains($scripts['tasks'], '$one=1+[int]$own') && str_contains($scripts['tasks'], 'foreach($a in $do){$one=Rank $a'), 'tasks that start no program by its path');

/* ── How the model asks ── */
wtc_check(westy_threat_check_compile('[{"check":"startup"}]') === $scripts['startup'] && westy_threat_check_compile(" [ {\"check\" : \"tasks\"} ]\n") === $scripts['tasks'], 'a check by its name');
wtc_check(westy_threat_check_compile(json_encode([['path' => $good, 'check' => 'file']])) === $scripts['file'] && westy_threat_check_compile([['check' => 'file', 'path' => $good]]) === $scripts['file'], 'a file with its path');
foreach ([null, '', 'Get-Process', '[]', '{}', '[1]', '"startup"', 5, true, '[{"command":"Get-Process","parameters":[]}]', '[{"check":"startup"', $scripts['startup']] as $other) wtc_check(westy_threat_check_compile($other) === null, 'something else is left to the others');
foreach (['{"check":"startup"}', '[{"check":"startup"},{"check":"tasks"}]', '[{"check":"startup"},{"command":"Get-Process","parameters":[]}]', '[{"check":"nothing"}]', '[{"check":"Startup"}]', '[{"check":null}]', '[{"check":["startup"]}]', '[{"check":5}]',
    '[{"check":"startup","path":null}]', '[{"check":"startup","path":"C:\\\\a.exe"}]', '[{"check":"startup","script":"calc"}]', '[{"check":"file"}]', '[{"check":"file","path":null}]', '[{"check":"file","path":["C:\\\\a.exe"]}]',
    '[{"check":"file","path":"C:\\\\a.exe","more":1}]', '[{"check":"file","path":"\\\\\\\\server\\\\share\\\\a.exe"}]', '[{"check":"file","path":"C:\\\\a\\u2019;calc.exe"}]'] as $bad) {
    wtc_check(wtc_refuses(static fn() => westy_threat_check_compile($bad)), "that form, but not allowed: $bad");
}
echo "PASS: Westy threat checks ($checks checks)\n";
