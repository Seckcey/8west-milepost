<?php
/** The fixed scripts for our own Agent around a change at Bitdefender: their text, and what counts as an answer. No database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_agent_scripts.php';

function sc_same(mixed $expected, mixed $actual, string $what): void
{
    if ($expected !== $actual) throw new RuntimeException($what . ': expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
}
function sc_refused(callable $call, string $what): void
{
    try { $call(); } catch (InvalidArgumentException) { return; }
    throw new RuntimeException($what . ': was not refused');
}

/* ── The text ── */
$file = "ST_PC-1_2026-12-24_10-00-00 'a' \$(b).zip";
$texts = ['prepare' => mp_bd_agent_script('prepare'), 'find' => mp_bd_agent_script('find'), 'delete' => mp_bd_agent_script('delete', ['file' => $file]), 'removal' => mp_bd_agent_script('removal')];
sc_same(array_keys($texts), array_keys(MP_BD_AGENT_SCRIPTS), 'these four');
foreach ($texts as $name => $text) {
    sc_same(0, preg_match('/[^\n\x20-\x7e]/', $text), "$name: ASCII and one kind of line end");
    // The Agent passes a script this short on the command line, so it is never a file that someone could change.
    sc_same(true, strlen(base64_encode(mb_convert_encoding($text, 'UTF-16LE', 'UTF-8'))) <= 24000, "$name: short enough");
    foreach (['Invoke-Expression', 'iex', 'Invoke-WebRequest', 'Invoke-RestMethod', 'WebClient', 'HttpClient', 'Sockets', 'Start-BitsTransfer', 'Start-Process', 'Diagnostics.Process', 'Add-Type',
        'ScriptBlock', 'http', 'shutdown.exe', '-StartupType Disabled', 'MP-CHECK-V1', '$env:', '$args', '-Recurse', 'param('] as $word) {
        sc_same(0, preg_match('/(?<![A-Za-z])' . preg_quote($word, '/') . '(?![A-Za-z])/i', $text), "$name: no $word");
    }
    sc_same(1, substr_count($text, "\nexit 0"), "$name: one way out");
    sc_same("\nexit 0", substr($text, -7), "$name: at the end");
}
sc_same(1, substr_count(MP_BD_AGENT_PS_DELETE, '@FILE@'), 'one place for the file name');
sc_same(str_replace('@FILE@', base64_encode($file), MP_BD_AGENT_PS_DELETE), $texts['delete'], 'and nothing else is put in');
sc_same(false, str_contains($texts['delete'], $file), 'the name itself is not in the script');
foreach (['prepare', 'find', 'delete'] as $name) {
    sc_same(1, substr_count($texts[$name], "\$folder = '" . MP_BD_LOG_FOLDER . "'\n"), "$name: the one folder");
    sc_same(true, str_contains($texts[$name], "\$trusted = @('S-1-5-18', 'S-1-5-32-544')\n"), "$name: SYSTEM and Administrators only");
    sc_same(true, str_contains($texts[$name], '[IO.FileAttributes]::ReparsePoint) { return \'link\' }'), "$name: a link is a link");
    sc_same(true, preg_match('/^  Confirm-Folder$/m', $texts[$name]) === 1, "$name: looks at the folder first");
}
$folder = strpos($texts['prepare'], "\n  if (\$kind -eq 'folder') { Confirm-Folder }\n");
sc_same(true, $folder !== false && $folder < strpos($texts['prepare'], '::GetFileSystemEntries(') && $folder < strpos($texts['prepare'], '::SetAttributes(') && $folder < strpos($texts['prepare'], '::Delete('), 'prepare looks at a folder that is there before it touches anything in it');
sc_same(true, strpos($texts['find'], "\n  Confirm-Folder\n") < strpos($texts['find'], 'GetFiles()'), 'find looks at the folder before it reads it');
sc_same(true, strpos($texts['delete'], "\n  Confirm-Folder\n") < strpos($texts['delete'], '::Delete('), 'delete looks at the folder before it deletes');
sc_same(1, substr_count($texts['delete'], '::Delete('), 'delete deletes one thing');
sc_same(0, substr_count($texts['find'] . $texts['removal'], '::Delete('), 'the others that read delete nothing');
foreach (['Registry64', 'Registry32', "'software\\Bitdefender\\Endpoint Security'", "'EPSecurityService'", "'EPIntegrationService'"] as $what) sc_same(true, str_contains($texts['removal'], $what), "removal: $what");
sc_same(0, preg_match('/SetValue|CreateSubKey|DeleteSubKey|\.Stop\(|\.Start\(|ExecuteCommand|\$true\)\s*$/m', $texts['removal']), 'removal only reads');

/* ── Only a name that may be fetched goes in ── */
foreach (['', '.', '..', 'a\\b.zip', '..\\b.zip', 'a/b.zip', 'C:b.zip', 'a.zip:s', "a\n.zip", 'a*.zip', "a\0.zip", 'NUL', "\xff.zip"] as $bad) {
    sc_refused(static fn() => mp_bd_agent_script('delete', ['file' => $bad]), 'delete ' . json_encode($bad, JSON_INVALID_UTF8_SUBSTITUTE));
}
sc_refused(static fn() => mp_bd_agent_script('delete'), 'delete without a name');
sc_refused(static fn() => mp_bd_agent_script('delete', ['file' => 'a.zip', 'more' => 1]), 'delete with more');
sc_refused(static fn() => mp_bd_agent_script('delete', ['file' => ['a.zip']]), 'delete with a list');
sc_refused(static fn() => mp_bd_agent_script('find', ['file' => 'a.zip']), 'find takes nothing');
sc_refused(static fn() => mp_bd_agent_script('other'), 'no other script');
sc_refused(static fn() => mp_bd_agent_script_result('other', 0, '{}'), 'nor its answer');

/* ── Answers ── */
$find = static fn(?string $output, ?int $exit = 0): array => mp_bd_agent_script_result('find', $exit, $output);
sc_same(['ok' => true, 'reason' => '', 'file' => 'ST_PC-1.zip', 'bytes' => 123], $find("{\"v\":1,\"ok\":true,\"file\":\"ST_PC-1.zip\",\"bytes\":123}\r\n"), 'a file');
sc_same("Pr\u{fc}f \u{754c}.zip", $find('{"v":1,"ok":true,"file":"Pr\u00fcf \u754c.zip","bytes":0}')['file'], 'letters of any language');
sc_same(true, $find('{"v":1,"ok":true,"file":"a;b.zip","bytes":104857601}')['ok'], 'what may not be fetched is still found');
$bad = ['ok' => false, 'reason' => 'bad_answer'];
foreach (['more keys' => '{"v":1,"ok":true,"file":"a.zip","bytes":1,"x":1}', 'fewer keys' => '{"v":1,"ok":true,"file":"a.zip"}',
    'two answers' => "{\"v\":1,\"ok\":true,\"file\":\"a.zip\",\"bytes\":1}\n{\"v\":1,\"ok\":true,\"file\":\"b.zip\",\"bytes\":1}",
    'one key twice' => '{"v":1,"ok":true,"file":"a.zip","file":"b.zip","bytes":1}', 'text before it' => 'WARNING {"v":1,"ok":true,"file":"a.zip","bytes":1}',
    'text after it' => "{\"v\":1,\"ok\":true,\"file\":\"a.zip\",\"bytes\":1}\nerror", 'a path' => '{"v":1,"ok":true,"file":"..\\\\a.zip","bytes":1}', 'a path with /' => '{"v":1,"ok":true,"file":"x/a.zip","bytes":1}',
    'a stream' => '{"v":1,"ok":true,"file":"a.zip:s","bytes":1}', 'the parent' => '{"v":1,"ok":true,"file":"..","bytes":1}', 'a line end in the name' => '{"v":1,"ok":true,"file":"a.zip\u000a","bytes":1}',
    'no name' => '{"v":1,"ok":true,"file":"","bytes":1}', 'too long a name' => '{"v":1,"ok":true,"file":"' . str_repeat('a', 256) . '","bytes":1}',
    'negative bytes' => '{"v":1,"ok":true,"file":"a.zip","bytes":-1}', 'bytes as text' => '{"v":1,"ok":true,"file":"a.zip","bytes":"1"}', 'half bytes' => '{"v":1,"ok":true,"file":"a.zip","bytes":1.5}',
    'another version' => '{"v":2,"ok":true,"file":"a.zip","bytes":1}', 'ok as text' => '{"v":1,"ok":"true","file":"a.zip","bytes":1}', 'facts and not ok' => '{"v":1,"ok":false,"file":"a.zip","bytes":1}',
    'a reason and ok' => '{"v":1,"ok":true,"reason":"no_file"}', 'an unknown reason' => '{"v":1,"ok":false,"reason":"C:\\\\Users"}', 'a list' => '[1]', 'nothing' => '', 'no output' => null,
    'the answer of another script' => '{"v":1,"ok":true,"installed":false}'] as $what => $output) sc_same($bad, $find($output), $what);
foreach ([1, -2, null] as $exit) sc_same(['ok' => false, 'reason' => 'script_failed'], $find('{"v":1,"ok":true,"file":"a.zip","bytes":1}', $exit), 'exit code ' . var_export($exit, true));
foreach (MP_BD_AGENT_REFUSALS as $reason) sc_same(['ok' => false, 'reason' => $reason], $find('{"v":1,"ok":false,"reason":"' . $reason . '"}'), $reason);
// Every reason a script can give is one that is understood.
preg_match_all("/Stop-Work '([a-z_]+)'/", implode("\n", $texts), $given);
sc_same([], array_values(array_diff($given[1], MP_BD_AGENT_REFUSALS)), 'no unknown reasons');
sc_same(['ok' => true, 'reason' => '', 'free' => 5], mp_bd_agent_script_result('prepare', 0, '{"v":1,"ok":true,"free":5}'), 'prepared');
sc_same(['ok' => true, 'reason' => '', 'deleted' => false], mp_bd_agent_script_result('delete', 0, '{"v":1,"ok":true,"deleted":false}'), 'already gone');
foreach ([true, false] as $so) sc_same(['ok' => true, 'reason' => '', 'installed' => $so], mp_bd_agent_script_result('removal', 0, '{"v":1,"ok":true,"installed":' . json_encode($so) . '}'), 'installed or not');
foreach (['{"v":1,"ok":true,"installed":null}', '{"v":1,"ok":true,"installed":0}', '{"v":1,"ok":true}', ''] as $output) sc_same($bad, mp_bd_agent_script_result('removal', 0, $output), "not known is never 'gone': $output");
echo "bitdefender_agent_scripts_test: OK\n";
