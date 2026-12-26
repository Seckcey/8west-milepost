<?php
declare(strict_types=1);
/**
 * The only checks Westy may ask for while it investigates a threat, beside the reviewed diagnostics it already had.
 *
 * The names, commands and paths of a threat come from an attacker, and so may anything the model asks for. So the model
 * picks a check by name and Milepost writes the script. The one value it may give is the path for "file".
 *
 * Every script reads and changes nothing, runs in Windows PowerShell 5.1 as SYSTEM, ends by itself, and answers with one
 * line of JSON: what could not be read is in not_read, and how many rows were dropped is in left_out. A script never opens
 * a path it read on the computer: a path to another computer would send the computer's own sign-in there.
 *
 * No script answers with the text of a command, a task, a startup entry, a service, a registry value or a script, nor with the name
 * someone gave one of them. Free text is only the names and paths of files and programs, names of accounts and computers, network
 * addresses and what Defender calls something it found.
 *
 * There is no check for what starts by itself, scheduled tasks, services, programs that run now or the PowerShell log: Bitdefender
 * took some of those checks for an attack and made a new threat of them. Don't bring them back, and never change the text of a check
 * only to get past an antivirus.
 */
require_once __DIR__ . '/westy_threat_describe.php';

/** Westy is shown 4,000 bytes of a result (WESTY_UNTRUSTED_FIELD_BYTES). A longer answer would lose its end. */
const WESTY_THREAT_CHECK_ANSWER = 3800;

/** What is kept of a check that never ran. The page, the AI and the counts go by these sentences. */
const WESTY_THREAT_BLOCKED = 'Blocked by the antivirus on this computer, as Windows reports. The check did not run.';
const WESTY_THREAT_MAYBE_BLOCKED = 'Windows refused to run this check. Maybe the antivirus on this computer blocked it. The check did not run.';

/** What each check shows, for the model. */
function westy_threat_checks(): array
{
    return [
        'file' => 'The file of one entry of the threat, by the id of that entry: size, times, SHA-256, signature, where it was downloaded from. Only for entries that say "path (can be checked)".',
        'connections' => 'Open network connections and listening ports, with the program that has them.',
        'new_files' => 'Programs and scripts that were made or changed in the last 7 days in places where a user or malware can write.',
        'sign_ins' => 'Sign-ins of the last 7 days at the screen and by Remote Desktop, and failed sign-ins by account and address.',
        'accounts' => 'Local accounts, members of Administrators, and accounts that were made, removed or changed in the last 30 days.',
        'protection' => 'Whether Bitdefender, Microsoft Defender, the firewall and the logs are on, what Defender found, and whether a log was cleared.',
    ];
}

/**
 * The exact script of one check. Only "file" is about something: one file of westy_threat_files(), with the id of its entry.
 * @param ?array{entry:string,path:string,user:string} $file
 */
function westy_threat_check_script(string $check, ?array $file = null): string
{
    if (!isset(westy_threat_checks()[$check])) throw new InvalidArgumentException('There is no check with this name.');
    if (($check === 'file') !== ($file !== null)) throw new InvalidArgumentException('The check "file" needs a file, and no other check takes one.');
    if ($file === null) return westy_threat_check_build($check);
    ['entry' => $entry, 'path' => $path, 'user' => $user] = $file;
    westy_threat_check_path($path);
    // A path in the folder of a user always says whose folder it is, or the file of another person could be read instead.
    if (preg_match('/\An[1-9][0-9]{0,8}\z/', $entry) !== 1 || preg_match('/\A(?:[0-9a-f]{16})?\z/', $user) !== 1
        || (preg_match('~\A[a-z]:\\\\users\\\\\(user\)(?:\\\\|\z)~i', $path) === 1) !== ($user !== '')) throw new InvalidArgumentException('This is no file of a threat.');
    return "\$entry='$entry';\$path=" . endpoint_shell_literal($path) . ";\$user='$user'\n" . westy_threat_check_build('file');
}

/** The mark of a user's folder: it finds the folder again on the computer, and the name itself is neither kept nor sent. */
function westy_threat_user(string $folder): string
{
    return substr(hash('sha256', mb_convert_case($folder, MB_CASE_LOWER_SIMPLE, 'UTF-8')), 0, 16);
}

/** Refuses every path that is not plainly one file or folder on a drive of the computer itself. */
function westy_threat_check_path(string $path): void
{
    // Printable ASCII only: PowerShell also ends a text at a typographic quote.
    $ok = strlen($path) <= 260 && preg_match('~\A[A-Za-z]:\\\\[^\x00-\x1F\x7F-\xFF:*?"<>|/]+\z~', $path) === 1 && endpoint_shell_scrub($path) === $path;
    foreach ($ok ? explode('\\', substr($path, 3)) : [] as $part) {
        // "..", a name that Windows shortens, or a device such as NUL or COM1 is not the file it seems to be.
        if ($part === '' || preg_match('~[. ]\z|\A(?:con|prn|aux|nul|conin\$|conout\$|com[0-9]|lpt[0-9]) *(?:\.|\z)~i', $part) === 1) $ok = false;
    }
    if (!$ok) throw new InvalidArgumentException('The path must be the full path of one file or folder on a local drive, such as C:\Folder\file.exe.');
}

/** 'threat:<check>' when these bytes are exactly a script that Milepost writes itself, else null. */
function westy_threat_check_identity(string $script): ?string
{
    if (preg_match('/\A\$entry=\'(n[1-9][0-9]*)\';\$path=\'((?:[^\'\n]|\'\')*)\';\$user=\'([0-9a-f]*)\'\n/', $script, $m) === 1) {
        try { return hash_equals(westy_threat_check_script('file', ['entry' => $m[1], 'path' => str_replace("''", "'", $m[2]), 'user' => $m[3]]), $script) ? 'threat:file' : null; }
        catch (InvalidArgumentException) { return null; }
    }
    foreach (array_keys(westy_threat_checks()) as $check) {
        if ($check !== 'file' && hash_equals(westy_threat_check_build($check), $script)) return "threat:$check";
    }
    return null;
}

/**
 * The script for [{"check":".."}] or [{"check":"file","entry":"n3"}], or null when it is something else. Throws when it is that form
 * but not allowed. No path is ever taken from the AI: it can only name an entry of $files, the list of this threat.
 * @param array<string,array{path:string,user:string}> $files westy_threat_files()
 */
function westy_threat_check_compile(mixed $probeScript, array $files): ?string
{
    // Every script of a check has this line. The AI never gets one, and a copy could hold a path of its own.
    if (is_string($probeScript) && str_contains($probeScript, "[ordered]@{check='")) throw new InvalidArgumentException('A check is asked for by its name.');
    $asked = is_string($probeScript) ? json_decode(trim($probeScript), true, 8) : $probeScript;
    if (!is_array($asked)) return null;
    $list = array_is_list($asked) ? $asked : [$asked];
    if (array_filter($list, static fn(mixed $entry): bool => is_array($entry) && array_key_exists('check', $entry)) === []) return null;
    if ($list !== $asked || count($list) !== 1) throw new InvalidArgumentException('Ask for one check at a time, as a list with one entry.');
    $one = $list[0];
    if (!is_string($one['check']) || !isset(westy_threat_checks()[$one['check']])) throw new InvalidArgumentException('There is no check with this name.');
    if (!endpoint_shell_keys($one, $one['check'] === 'file' ? ['check', 'entry'] : ['check'])) {
        throw new InvalidArgumentException($one['check'] === 'file' ? 'The check "file" needs an entry and nothing else.' : 'Only the check "file" takes an entry.');
    }
    if ($one['check'] !== 'file') return westy_threat_check_script($one['check']);
    if (!is_string($one['entry']) || !isset($files[$one['entry']])) throw new InvalidArgumentException('This threat has no entry with this id and a file that can be checked.');
    return westy_threat_check_script('file', ['entry' => $one['entry']] + $files[$one['entry']]);
}

/**
 * Whether the antivirus of the computer already stopped this check in the same investigation. Asking again would only make another alarm.
 * @param list<array{script:string,result_excerpt:?string}> $probes
 */
function westy_threat_check_blocked(string $script, array $probes): bool
{
    $name = westy_threat_check_identity($script);
    foreach ($name === null ? [] : $probes as $probe) {
        $text = (string)($probe['result_excerpt'] ?? '');
        if (!str_ends_with($text, WESTY_THREAT_BLOCKED) && !str_ends_with($text, WESTY_THREAT_MAYBE_BLOCKED)) continue;
        if (westy_threat_check_identity((string)$probe['script']) === $name) return true;
    }
    return false;
}

function westy_threat_check_build(string $check): string
{
    static $built = [];
    if (isset($built[$check])) return $built[$check];
    $body = westy_threat_check_bodies()[$check];
    $script = WESTY_THREAT_PS_START;
    foreach (['Plain' => WESTY_THREAT_PS_PLAIN, 'Place|Known|Kind' => westy_threat_place_ps(), 'Own' => WESTY_THREAT_PS_OWN, 'Log' => WESTY_THREAT_PS_LOG] as $calls => $function) {
        if (preg_match("/\\b(?:$calls) /", $body) === 1) $script .= "\n" . $function;
    }
    // A Windows checkout gives this file other line ends. The bytes are compared, so they must be the same everywhere.
    $script = str_replace(["\r", '@CHECK@', '@MAX@'], ['', $check, (string)WESTY_THREAT_CHECK_ANSWER], "$script\n$body\nEmit");
    return $built[$check] = strtr($script, WESTY_THREAT_PS_SHORT);
}

/** The Agent starts a script of up to 9,000 characters in its command, and a longer one from a file on the computer. So the names are short. */
const WESTY_THREAT_CHECK_BYTES = 9000;
const WESTY_THREAT_PS_SHORT = ['ForEach-Object' => '%', 'Where-Object' => '?', 'Select-Object' => 'select', 'Sort-Object' => 'sort', 'Group-Object' => 'group', 'Get-CimInstance' => 'gcim', 'Get-ChildItem' => 'gci', '-ErrorAction SilentlyContinue' => '-ea 0', '-OperationTimeoutSec' => '-ot', '-LiteralPath' => '-lit', '[void]$notes.Add(' => 'Note(',
    '$places' => '$pl', '$known' => '$kl', '$files' => '$fl', '$clock' => '$cl'];

/**
 * What a check answered, before it is stored and any AI reads it. Whoever controls the computer controls this text, so it is read by
 * the form of the check that was asked for. What has no place in that form is dropped and counted, never repeated.
 */
function westy_threat_answer(string $output, string $check, ?string $script = null): string
{
    $form = westy_threat_forms()[$check] ?? null;
    $data = json_decode(trim($output), true, 16);
    if ($form === null || !is_array($data) || ($data['check'] ?? null) !== $check) return westy_threat_no_answer($output, $script);
    $lists = array_keys(array_filter($form, static fn(mixed $one): bool => is_array($one) && array_is_list($one)));
    $dropped = 0;
    $out = westy_threat_form($data, ['now_utc' => 'time', 'left_out' => array_fill_keys($lists, 'number')] + $form, $dropped, ['check', 'not_read']);
    $notes = is_array($data['not_read'] ?? null) ? array_slice(array_values($data['not_read']), 0, 8) : [];
    $out = ['check' => $check, 'now_utc' => $out['now_utc'] ?? null, 'not_read' => array_map(static fn(mixed $note): string => westy_threat_note($check, $note), $notes)] + $out;
    if (isset($out['left_out'])) $out['left_out'] = (object)$out['left_out'];
    if ($dropped > 0) $out['dropped_by_milepost'] = $dropped;
    return json_encode($out, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
}

/**
 * Why there is no answer. An antivirus stops a script before its first line: Windows then repeats that line and says so in the
 * language of the computer, without any code. Only the English words are known, so another language is a maybe, and so are these
 * words without the rest. The computer says all this itself: one that is taken over can say it too. $script: the check that was sent.
 */
function westy_threat_no_answer(string $output, ?string $script): string
{
    $words = 'This script contains malicious content and has been blocked by your antivirus software\.';
    // Windows shows the beginning of the line, " ..." when that is not all of it, and a line under just what it shows.
    if ($script !== null && preg_match("/\A\s*At line:1 char:1\R\+ ([^\r\n]{20,}?)( \.\.\.)?\R\+ (~+)\s*$words\s*\z/", $output, $m) === 1) {
        $first = strtok($script, "\n");
        if (strlen($m[3]) === strlen($m[1]) && ($m[2] === '' ? $m[1] === $first : str_starts_with($first, $m[1]))) return WESTY_THREAT_BLOCKED;
    }
    if (preg_match("/$words/", $output) === 1 || preg_match('/^\+ (?:if\(\$ExecutionContext\.SessionState|\$entry=).*\R\+ +~{10,}/m', $output) === 1) return WESTY_THREAT_MAYBE_BLOCKED;
    return 'The check gave no answer that Milepost can read.';
}

/** The fields of $data that $form has. $known: read elsewhere, so not counted as dropped. */
function westy_threat_form(array $data, array $form, int &$dropped, array $known = []): array
{
    $out = [];
    foreach ($data as $key => $value) {
        if (in_array($key, $known, true)) continue;
        $as = $form[$key] ?? null;
        // Where Windows had nothing to tell, PowerShell writes null or {}.
        if ($as !== null && ($value === null || ($value === [] && !is_array($as)))) { $out[$key] = null; continue; }
        if (is_array($as) && is_array($value)) {
            if (!array_is_list($as)) { $out[$key] = westy_threat_form($value, $as, $dropped); continue; }
            if (array_is_list($value)) {
                $out[$key] = [];
                foreach ($value as $n => $row) if (is_array($row) && $n < 60) $out[$key][] = westy_threat_form($row, $as[0], $dropped); else ++$dropped;
                continue;
            }
        }
        // The signature is a sentence of ours, or a row.
        if ($key === 'signature' && is_string($value)) $as = 'not checked: not a program|not checked: its certificate names a server Milepost does not know';
        $value = is_string($as) ? westy_threat_form_value($value, $as) : null;
        if ($value === null) ++$dropped; else $out[$key] = $value;
    }
    return $out;
}

/** One value in the form number, yes/no, time, "text 60", "path 160", or a pattern that all of it must fit. Else null. */
function westy_threat_form_value(mixed $value, string $as): mixed
{
    if ($as === 'number') return is_int($value) && $value >= 0 ? $value : null;
    if ($as === 'yes/no') return is_bool($value) ? $value : null;
    if ($as === 'number|folder' && is_int($value)) return westy_threat_form_value($value, 'number');
    if (!is_string($value)) return null;
    if ($as === 'time') $as = WESTY_THREAT_TIME;
    if (preg_match('/\A(text|path) ([0-9]+)\z/', $as, $m) !== 1) return strlen($value) <= WESTY_THREAT_CHECK_ANSWER && preg_match('~\A(?:' . $as . ')\z~u', $value) === 1 ? $value : null;
    // The only text that the computer chooses itself: names.
    $value = (string)preg_replace('/\p{C}+/u', ' ', mb_scrub($value, 'UTF-8'));
    if ($m[1] === 'path') $value = (string)preg_replace('~' . WESTY_THREAT_USER_FOLDER . '~iu', '$1(user)', $value);
    if (mb_strlen($value) > (int)$m[2] + 3) $value = mb_substr($value, 0, (int)$m[2]) . '...';
    return westy_threat_hide($value);
}

/** What could not be read: the name of the part and the reason, both from our own lists. */
function westy_threat_note(string $check, mixed $note): string
{
    preg_match_all("/\b(?:Part|(Log)) '([^']+)'/", westy_threat_check_bodies()[$check], $m, PREG_SET_ORDER);
    $parts = ['The folder', 'Local accounts', 'Everything', ...array_map(static fn(array $one): string => trim("$one[1] $one[2]"), $m)];
    $note = is_string($note) ? $note : '';
    foreach ($parts as $part) if (str_starts_with($note, "$part: ")) {
        return "$part: " . (preg_match('~\A(?:' . WESTY_THREAT_REASONS . ')\z~', $why = substr($note, strlen($part) + 2)) === 1 ? $why : 'another error');
    }
    return 'Something else: another error';
}

const WESTY_THREAT_TIME = '\d{4}-\d\d-\d\d \d\d:\d\d:\d\d';
const WESTY_THREAT_REASONS = 'only partly read(?:, it took too long)?|not read, there is a link beside the file|no list from Windows|a domain controller has none|Windows allows only limited scripts here|the answer was too long'
    . '|(?:UnauthorizedAccess|Security|PSSecurity|CommandNotFound|ItemNotFound|DriveNotFound|FileNotFound|DirectoryNotFound|PathTooLong|IO|Cim|CimJob|Management|COM|EventLog|EventLogNotFound|EventLogReading|EventLogInvalidData|EventLogProviderDisabled'
    . '|ParameterBinding|Runtime|MethodInvocation|MethodException|PropertyNotFound|GetValueInvocation|InvalidOperation|InvalidCast|PSInvalidCast|PSInvalidOperation|PSArgument|PSNotSupported|Argument|ArgumentNull|ArgumentOutOfRange|NullReference|IndexOutOfRange'
    . '|NotSupported|PlatformNotSupported|NotImplemented|Format|Overflow|Cryptographic|Win32|Timeout|OperationCanceled|TypeInitialization|PrincipalNotFound|GroupNotFound|UserNotFound|AccessDenied)(?:Exception)?';

/**
 * The form of every answer. "text" and "path" are names that the computer chooses, up to that many characters. All others are
 * numbers, times and words of our own lists. A row in brackets is a list of such rows.
 */
function westy_threat_forms(): array
{
    static $forms = null;
    if ($forms !== null) return $forms;
    $words = static fn(array $list): string => '(?:' . implode('|', array_map(static fn(string $one): string => preg_quote($one, '~'), $list)) . ')';
    $known = '(?:(?:' . str_replace(' ', '|', WESTY_THREAT_PROGRAMS) . ')\.exe|something else)';
    $place = $words([...array_keys(westy_threat_list(WESTY_THREAT_PLACES)), 'in another folder']);
    $kind = '(?:a \.(?:' . WESTY_THREAT_FILES . ') file|a file of another kind)';
    $running = '(?:Running|Stopped|Paused|(?:Start|Stop|Continue|Pause) Pending|Unknown)?, (?:Auto|Manual|Disabled|Boot|System|Unknown)?';
    $times = ['times' => 'number', 'first' => 'time', 'last' => 'time'];
    return $forms = [
        'file' => ['entry' => 'n[1-9]\d{0,8}', 'result' => 'read|a folder|could not be reached|not there now: moved, removed or in quarantine|the folder of this user is not there now|not on a fixed local drive, not opened|a link or a cloud file, or behind one: not opened',
            'bytes' => 'number', 'made' => 'time', 'changed' => 'time', 'hidden' => 'yes/no', 'newest' => [['name' => 'text 100', 'made' => 'time', 'changed' => 'time', 'bytes' => 'number|folder']],
            'says_it_is' => ['company' => 'text 80', 'product' => 'text 80', 'original_name' => 'text 80', 'version' => 'text 40'], 'downloaded' => 'from [A-Za-z0-9.-]{1,100}|yes, from an address that is not shown', 'sha256' => '[0-9a-f]{64}|not made: over 200 MB',
            'signature' => ['status' => 'Valid|UnknownError|NotSigned|HashMismatch|NotTrusted|NotSupportedFileFormat|Incompatible', 'signer' => 'text 160', 'part_of_windows' => 'yes/no']],
        'connections' => ['open' => [['program' => 'text 60', 'address' => '[0-9A-Fa-f:.]{2,45}(?:%[0-9]{1,10})?', 'port' => 'number', 'state' => 'Established|SynSent', 'outside' => 'yes/no', 'count' => 'number']], 'listening' => [['program' => 'text 60', 'port' => 'number']]],
        'new_files' => ['finished' => 'yes/no', 'folders_read' => 'number', 'folders_not_opened' => 'number', 'links_and_cloud_files_skipped' => 'number', 'found' => 'number', 'newest_at_most_3_per_folder' => [['path' => 'path 190', 'made' => 'time', 'changed' => 'time', 'bytes' => 'number']]],
        'sign_ins' => ['remote_desktop' => [['user' => 'text 60', 'from' => 'text 60'] + $times], 'signed_in' => [['user' => 'text 80', 'how' => 'at the screen(?:, offline)?|Remote Desktop', 'from' => 'text 60'] + $times],
            'failed_events_read' => 'number', 'failed' => [['user' => 'text 80', 'from' => 'text 60', 'logon_type' => '\d{0,3}'] + $times]],
        'accounts' => ['domain_controller' => 'yes/no', 'local_accounts' => [['name' => 'text 60', 'on' => 'yes/no', 'last_sign_in' => 'time', 'pw_set' => 'time']], 'administrators' => [['name' => 'text 80', 'kind' => '(?:User|Group|Computer|Another kind), (?:Local|ActiveDirectory|AzureAD|MicrosoftAccount|Unknown)|member']],
            'changes_last_30_days' => [['at' => 'time', 'what' => 'account (?:made|switched on|removed)|pw reset|added to a (?:domain|local|universal) group', 'account' => 'text 90', 'group' => 'text 60', 'by' => 'text 60']]],
        'protection' => ['services' => [['name' => 'EP(?:Security|Protected|Integration|Update)Service|EPRedline|WinDefend|WdNisSvc|Sense|mpssvc|wscsvc|EventLog|another service of Bitdefender', 'state' => $running]],
            'antivirus' => [['name' => '(?i:bitdefender|defender|norton|mcafee|sophos|eset|avast|avg|kaspersky|trend micro|webroot|malwarebytes|crowdstrike|sentinel)|another product', 'on' => 'yes/no', 'up_to_date' => 'yes/no']],
            'firewall' => [['network' => 'Domain|Private|Public', 'on' => 'True|False|NotConfigured']], 'defender' => ['mode' => '(?:Normal|Passive Mode|SxS Passive Mode|EDR Block Mode|Not running)?', 'real_time' => 'yes/no', 'tamper_protection' => 'yes/no', 'signatures' => 'time'],
            'defender_does_not_scan' => [['what' => "$kind or a folder $place|the program $known $place|every file like this: $kind", 'times' => 'number']],
            'defender_last_30_days' => [['at' => 'time', 'what' => 'found|acted on|real-time protection switched off|scanning switched off', 'name' => 'text 90', 'where' => "(?i:file|containerfile|process|cmdline|amsi|regkey|runkey|service|taskscheduler|webfile|behavior) $place"]],
            'logs_cleared_last_30_days' => [['at' => 'time', 'log' => '(?i:Security|System|Application|Windows PowerShell|Microsoft-Windows-PowerShell/Operational)|another log']]],
    ];
}

/**
 * Cut: one short line. Put: a list and how many rows were dropped. Part: one part may fail. What Windows says about it can quote a path
 * or a command, so only the kind of the error is told, or our own words after "!".
 * Emit: ASCII only, because the Agent reads the answer in the code page of the computer, and shorter until it fits.
 */
const WESTY_THREAT_PS_START = <<<'PS'
if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){'{"check":"@CHECK@","not_read":["Everything: Windows allows only limited scripts here"]}';exit}
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue'
$clock=[Diagnostics.Stopwatch]::StartNew();$notes=New-Object Collections.ArrayList
$r=[ordered]@{check='@CHECK@';now_utc=[DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss');not_read=@();left_out=[ordered]@{}}
function Note($x){$null=$notes.Add($x)}
function Left($s){$clock.Elapsed.TotalSeconds -lt $s}
function Cut($v,$n=150){$t="$v" -replace '[\x00-\x1f\x7f]+',' ';if($t.Length -gt $n){$t.Substring(0,$n)+'...'}else{$t}}
function Utc($d){if($d -is [DateTime] -and $d.Year -gt 1601){$d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}}
function Put($name,$list,$n){$list=@($list|Where-Object{$null -ne $_});$r[$name]=@($list|Select-Object -First $n);if($list.Count -gt $n){$r.left_out[$name]=$list.Count-$n}}
function Why($e){if("$e" -cmatch '^!([a-z ,0-9]+)$'){$matches[1]}else{$e.Exception.GetBaseException().GetType().Name}}
function Part($name,$do){try{$null=&$do}catch{[void]$notes.Add("${name}: "+(Why $_))}}
function Emit{
$r.not_read=@($notes|Select-Object -First 8)
for(){
$j=[regex]::Replace((ConvertTo-Json $r -Depth 4 -Compress),'[^\x20-\x7e]',{'\u{0:x4}' -f [int][char]$args[0].Value})
if($j.Length -le @MAX@){return $j}
$big=$r.Keys|Where-Object{$r[$_] -is [array] -and $r[$_].Count -gt 1}|Sort-Object{(ConvertTo-Json $r[$_] -Depth 4 -Compress).Length} -Descending|Select-Object -First 1
if(!$big){return '{"check":"@CHECK@","not_read":["Everything: the answer was too long"]}'}
$keep=[int][Math]::Floor($r[$big].Count*0.9);$r.left_out[$big]=[int]$r.left_out[$big]+$r[$big].Count-$keep
$r[$big]=@($r[$big][0..($keep-1)])
}}
PS;

/** True for a path on a fixed drive that no link leads elsewhere. Looks at each folder before it goes into it. Throws when it is gone. */
const WESTY_THREAT_PS_PLAIN = <<<'PS'
function Plain($p){
if($p -notmatch '^[A-Za-z]:\\' -or (New-Object IO.DriveInfo $p.Substring(0,1)).DriveType -ne 'Fixed'){return $false}
$at=$p.Substring(0,2)
foreach($x in $p.Substring(3).Split('\')){if($x){$at+='\'+$x;if([int][IO.File]::GetAttributes($at) -band 0x400){return $false}}}
$true}
PS;

/** The path of a file without the name of the user's folder. */
const WESTY_THREAT_PS_OWN = "function Own(\$p){\"\$p\" -replace '" . WESTY_THREAT_USER_FOLDER . "','\$1(user)'}";

/** The newest events first, until a number of seconds after the start of the script. Windows may search a big log for minutes. */
const WESTY_THREAT_PS_LOG = <<<'PS'
function Log($log,$ids,$days,$max,$until,$also=''){
$out=New-Object Collections.ArrayList
try{
$q=New-Object Diagnostics.Eventing.Reader.EventLogQuery($log,[Diagnostics.Eventing.Reader.PathType]::LogName,"*[System[($ids) and TimeCreated[timediff(@SystemTime)<=$(86400000*$days)]]]$also")
$q.ReverseDirection=$true;$reader=New-Object Diagnostics.Eventing.Reader.EventLogReader($q);$reader.BatchSize=16
while($out.Count -lt $max){
$ms=$until*1000-$clock.ElapsedMilliseconds
if($ms -lt 1){throw 'time'}
$e=$reader.ReadEvent([TimeSpan]::FromMilliseconds($ms));if(!$e){break}
[void]$out.Add($e)}
}catch{[void]$notes.Add("Log ${log}: "+$(if(Left $until){Why $_}else{'only partly read, it took too long'}))}
$out}
PS;

function westy_threat_check_bodies(): array
{
    return [
        // The description of a file may come from a language folder beside it, so a link there could lead to another computer.
        // The certificates in a signature name the addresses of their issuers, and Windows fetches a missing one from there.
        // An attacker can put any address in, so the signature is only checked when every one of them is a known issuer.
        'file' => <<<'PS'
Part 'The file' {
$r.entry=$entry;$r.result='read'
if((New-Object IO.DriveInfo $path.Substring(0,1)).DriveType -ne 'Fixed'){$r.result='not on a fixed local drive, not opened';return}
$sha=[Security.Cryptography.SHA256]::Create()
function Hex($b){[BitConverter]::ToString($b).Replace('-','').ToLower()}
if($user){
$in=$path.Substring(0,8);$end=$path.Substring(15);$path=''
foreach($d in [IO.Directory]::GetDirectories($in)){if((Hex $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($d.Substring(9).ToLowerInvariant()))).StartsWith($user)){$path="$d$end"}}
if(!$path){$r.result='the folder of this user is not there now';return}}
try{$ok=Plain $path}catch{
$x=$_.Exception;if($x.InnerException){$x=$x.InnerException}
$r.result=if($x -is [IO.FileNotFoundException] -or $x -is [IO.DirectoryNotFoundException]){'not there now: moved, removed or in quarantine'}else{'could not be reached'};return}
$a=if($ok){[int][IO.File]::GetAttributes($path)}else{0x400}
if($a -band 0x441400){$r.result='a link or a cloud file, or behind one: not opened';return}
if($a -band 16){
$r.result='a folder';$d=New-Object IO.DirectoryInfo $path;$r.made=Utc $d.CreationTime
$all=New-Object Collections.ArrayList
foreach($e in $d.EnumerateFileSystemInfos()){if($all.Count -ge 5000 -or !(Left 20)){[void]$notes.Add('The folder: only partly read');break};[void]$all.Add($e)}
Put 'newest' ($all|Sort-Object CreationTimeUtc -Descending|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 100);made=(Utc $_.CreationTime);changed=(Utc $_.LastWriteTime);bytes=$(if($_ -is [IO.FileInfo]){$_.Length}else{'folder'})}}) 30
return}
$f=New-Object IO.FileInfo $path;$r.bytes=$f.Length;$r.made=Utc $f.CreationTime;$r.changed=Utc $f.LastWriteTime;$r.hidden=[bool]($a -band 6)
Part 'Its description' {
foreach($d in $f.Directory.EnumerateDirectories()){if([int]$d.Attributes -band 0x400){throw '!not read, there is a link beside the file'}}
$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($path);$r.says_it_is=[ordered]@{company=(Cut $v.CompanyName 80);product=(Cut $v.ProductName 80);original_name=(Cut $v.OriginalFilename 80);version=(Cut $v.FileVersion 40)}}
Part 'Where it came from' {if(Get-Item -LiteralPath $path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue){
$z=[Text.Encoding]::ASCII.GetString([byte[]](Get-Content -LiteralPath $path -Stream 'Zone.Identifier' -Encoding Byte -TotalCount 1000))
$r.downloaded=if($z -match 'HostUrl=[a-z]+://([a-z0-9.-]{1,100})(:\d+)?([/\r\n]|$)'){"from $($matches[1])"}else{'yes, from an address that is not shown'}}}
if($f.Length -gt 200MB){$r.sha256='not made: over 200 MB';return}
$program=$false;$safe=$false
$s=[IO.File]::Open($path,'Open','Read','ReadWrite,Delete')
try{
$r.sha256=Hex $sha.ComputeHash($s)
$s.Position=0;$h=New-Object byte[] 4096;$n=$s.Read($h,0,4096)
$program=$n -gt 512 -and $h[0] -eq 77 -and $h[1] -eq 90
if($program){
$o=[BitConverter]::ToInt32($h,60)+24;$o+=$(if([BitConverter]::ToUInt16($h,$o) -eq 0x20b){144}else{128})
$at=[BitConverter]::ToUInt32($h,$o);$size=[BitConverter]::ToUInt32($h,$o+4);$safe=$size -eq 0
if($size -gt 0 -and $size -lt 4MB -and $at+$size -le $f.Length){
$b=New-Object byte[] $size;$s.Position=$at;$n=0;while($n -lt $size){$k=$s.Read($b,$n,$size-$n);if(!$k){break};$n+=$k}
$t=[Text.Encoding]::GetEncoding(28591).GetString($b);$oid='\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x02'
$known='(digicert|microsoft|sectigo|usertrust|comodoca|comodo|globalsign|entrust|godaddy|starfieldtech|ssl|symcb|symantec|verisign|thawte|geotrust|quovadisglobal)\.com|globalsign\.net|entrust\.net|certum\.pl'
$safe=[regex]::Matches($t,$oid).Count -eq [regex]::Matches($t,"$oid\x86(?:[\x00-\x7f]|\x81[\x80-\xff])http://([A-Za-z0-9-]+\.)*($known)/",'Singleline').Count}}
}finally{$s.Close()}
$r.signature=if(!$program){'not checked: not a program'}elseif(!$safe){'not checked: its certificate names a server Milepost does not know'}else{
$g=Get-AuthenticodeSignature -LiteralPath $path
[ordered]@{status="$($g.Status)";signer=(Cut $g.SignerCertificate.Subject 160);part_of_windows=[bool]$g.IsOSBinary}}
}
PS,
        'connections' => <<<'PS'
Part 'Connections' {
$names=@{};foreach($p in Get-Process){$names[[int]$p.Id]=$p.ProcessName}
$all=@(Get-NetTCPConnection -ErrorAction SilentlyContinue|Where-Object{"$($_.State)" -match '^(Established|Listen|SynSent)$'}|ForEach-Object{[pscustomobject]@{program=(Cut "$($names[[int]$_.OwningProcess]) ($($_.OwningProcess))" 60);state="$($_.State)";local=[int]$_.LocalPort;on="$($_.LocalAddress)";address="$($_.RemoteAddress)";port=[int]$_.RemotePort}})
if(!$all){throw '!no list from Windows'}
$near='^(127\.|::1$|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|f[cd])'
$open=@($all|Where-Object{$_.state -ne 'Listen' -and $_.address -notmatch '^(127\.|::1$)'}|Group-Object program,address,port|ForEach-Object{$g=$_.Group[0];[pscustomobject]@{program=$g.program;address=$g.address;port=$g.port;state=$g.state;outside=($g.address -notmatch $near);count=$_.Count}})
Put 'open' ($open|Sort-Object @{Expression='outside';Descending=$true},program) 40
Put 'listening' ($all|Where-Object{$_.state -eq 'Listen' -and $_.on -notmatch '^(127\.|::1$)'}|Select-Object program,@{n='port';e={$_.local}} -Unique|Sort-Object port) 40}
PS,
        // Folder by folder, the upper ones first, so a deep tree can't use up the time before Downloads or Temp is read.
        'new_files' => <<<'PS'
Part 'New files' {
$types='.exe .dll .scr .com .pif .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse .wsf .hta .msi .lnk .iso .img .jar .sys .cpl .xll .chm'.Split(' ')
$since=[DateTime]::UtcNow.AddDays(-7);$found=New-Object Collections.ArrayList;$todo=New-Object Collections.Queue;$closed=0;$links=0;$folders=0
$c=$env:SystemDrive
foreach($d in @("$c\Users",6),@("$c\ProgramData",4),@("$c\Windows\Temp",3),@("$c\PerfLogs",3),@("$c\Windows",0)){try{if(Plain $d[0]){$todo.Enqueue($d)}else{$links++}}catch{}}
$todo.Enqueue(@("$c\",0))
while($todo.Count -and (Left 28) -and $found.Count -lt 4000){
$dir,$deep=$todo.Dequeue();$folders++
try{foreach($e in (New-Object IO.DirectoryInfo $dir).EnumerateFileSystemInfos()){
$a=[int]$e.Attributes
if($a -band 0x400){$links++}
elseif($a -band 16){if($deep -gt 0 -and $e.Name -notmatch '^(node_modules|Extensions|INetCache|WinSxS|Package Cache)$'){$todo.Enqueue(@($e.FullName,($deep-1)))}}
elseif($types -contains $e.Extension -and ($e.CreationTimeUtc -gt $since -or $e.LastWriteTimeUtc -gt $since)){[void]$found.Add($e)}
if(!(Left 30)){break}
}}catch{$closed++}}
$r.finished=$todo.Count -eq 0;$r.folders_read=$folders;$r.folders_not_opened=$closed;$r.links_and_cloud_files_skipped=$links;$r.found=$found.Count
$per=@{}
Put 'newest_at_most_3_per_folder' ($found|Sort-Object {if($_.CreationTimeUtc -gt $_.LastWriteTimeUtc){$_.CreationTimeUtc}else{$_.LastWriteTimeUtc}} -Descending|ForEach-Object{
$d=$_.DirectoryName;$per[$d]=1+$per[$d]
if($per[$d] -le 3){[pscustomobject]@{path=(Cut (Own $_.FullName) 190);made=(Utc $_.CreationTime);changed=(Utc $_.LastWriteTime);bytes=$_.Length}}}) 30}
PS,
        'sign_ins' => <<<'PS'
Part 'Remote Desktop' {Put 'remote_desktop' (Log 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' 'EventID=21 or EventID=25' 7 300 8|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);user=(Cut $_.Properties[0].Value 60);from=(Cut $_.Properties[2].Value 60)}}|Where-Object{$_.from -ne 'LOCAL'}|Group-Object user,from|ForEach-Object{[pscustomobject]@{user=$_.Group[0].user;from=$_.Group[0].from;times=$_.Count;first=$_.Group[-1].at;last=$_.Group[0].at}}) 15}
Part 'Sign-ins' {
$kinds=@{'2'='at the screen';'10'='Remote Desktop';'11'='at the screen, offline'}
Put 'signed_in' (Log 'Security' 'EventID=4624' 7 400 22 "[EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);user=(Cut "$($_.Properties[6].Value)\$($_.Properties[5].Value)" 80);how=$kinds["$($_.Properties[8].Value)"];from=(Cut $_.Properties[18].Value 60)}}|Where-Object{$_.user -notmatch '\\(DWM|UMFD)-\d+$'}|Group-Object user,how,from|ForEach-Object{$g=$_.Group;[pscustomobject]@{user=$g[0].user;how=$g[0].how;from=$g[0].from;times=$_.Count;first=$g[-1].at;last=$g[0].at}}) 20}
Part 'Failed sign-ins' {
$bad=@(Log 'Security' 'EventID=4625' 7 1500 38);$r.failed_events_read=$bad.Count
Put 'failed' ($bad|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);user=(Cut "$($_.Properties[6].Value)\$($_.Properties[5].Value)" 80);kind="$($_.Properties[10].Value)";from=(Cut $_.Properties[19].Value 60)}}|Group-Object user,from|Sort-Object Count -Descending|ForEach-Object{$g=$_.Group;[pscustomobject]@{user=$g[0].user;from=$g[0].from;logon_type=$g[0].kind;times=$_.Count;first=$g[-1].at;last=$g[0].at}}) 15}
PS,
        // Get-LocalGroupMember fails when one member no longer exists. The names then come from the older interface, on this computer only.
        'accounts' => <<<'PS'
$dc=$false
Part 'The role of this computer' {$dc=(Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10).DomainRole -ge 4;$r.domain_controller=$dc}
if($r.domain_controller){[void]$notes.Add('Local accounts: a domain controller has none')}else{
Part 'Local accounts' {Put 'local_accounts' (Get-LocalUser|Sort-Object Enabled,PasswordLastSet -Descending|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 60);on=$_.Enabled;last_sign_in=(Utc $_.LastLogon);pw_set=(Utc $_.PasswordLastSet)}}) 25}
Part 'Administrators' {
$who=try{Get-LocalGroupMember -SID 'S-1-5-32-544'|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 80);kind="$(if($_.ObjectClass -match '^(User|Group|Computer)$'){$matches[1]}else{'Another kind'}), $($_.PrincipalSource)"}}}catch{
$group=(Get-LocalGroup -SID 'S-1-5-32-544').Name
([ADSI]"WinNT://$env:COMPUTERNAME/$group,group").psbase.Invoke('Members')|ForEach-Object{[pscustomobject]@{name=(Cut ($_.GetType().InvokeMember('ADsPath','GetProperty',$null,$_,$null) -replace '^WinNT://') 80);kind='member'}}}
Put 'administrators' $who 25}}
Part 'Changes' {
$words=@{4720='account made';4722='account switched on';4724='pw reset';4726='account removed';4728='added to a domain group';4732='added to a local group';4756='added to a universal group'}
Put 'changes_last_30_days' (Log 'Security' 'EventID=4720 or EventID=4722 or EventID=4724 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756' 30 200 35|ForEach-Object{
$p=$_.Properties;$in=$_.Id -in 4728,4732,4756
[pscustomobject]@{at=(Utc $_.TimeCreated);what=$words[[int]$_.Id];account=(Cut $(if($in){"$($p[0].Value) $($p[1].Value)"}else{$p[0].Value}) 90);group=$(if($in){Cut $p[2].Value 60});by=(Cut $p[$(if($in){6}else{4})].Value 60)}}) 20}
PS,
        'protection' => <<<'PS'
Part 'Services' {Put 'services' (Get-CimInstance Win32_Service -OperationTimeoutSec 15|ForEach-Object{$n=if($_.Name -match '^(EP(Security|Protected|Integration|Update)Service|EPRedline|WinDefend|WdNisSvc|Sense|mpssvc|wscsvc|EventLog)$'){$matches[1]}elseif($_.DisplayName -like 'Bitdefender*'){'another service of Bitdefender'};if($n){[pscustomobject]@{name=$n;state="$($_.State), $($_.StartMode)"}}}) 20}
Part 'Antivirus known to Windows (not on servers)' {Put 'antivirus' (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 8|ForEach-Object{[pscustomobject]@{name=$(if($_.displayName -match 'bitdefender|defender|norton|mcafee|sophos|eset|avast|avg|kaspersky|trend micro|webroot|malwarebytes|crowdstrike|sentinel'){$matches[0]}else{'another product'});on=([int]$_.productState -band 0xF000) -eq 0x1000;up_to_date=([int]$_.productState -band 0xF0) -eq 0}}) 6}
Part 'Firewall' {Put 'firewall' (Get-NetFirewallProfile -PolicyStore ActiveStore|ForEach-Object{[pscustomobject]@{network="$($_.Name)";on="$($_.Enabled)"}}) 3}
Part 'Microsoft Defender' {
$m=Get-MpComputerStatus;$r.defender=[ordered]@{mode="$($m.AMRunningMode)";real_time=$m.RealTimeProtectionEnabled;tamper_protection=$m.IsTamperProtected;signatures=(Utc $m.AntivirusSignatureLastUpdated)}
$p=Get-MpPreference;Put 'defender_does_not_scan' (@($p.ExclusionPath|Where-Object{$_}|ForEach-Object{"$(Kind $_) or a folder $(Place $_)"})+@($p.ExclusionProcess|Where-Object{$_}|ForEach-Object{"the program $(Known $_) $(Place $_)"})+@($p.ExclusionExtension|Where-Object{$_}|ForEach-Object{"every file like this: $(Kind ('x.'+"$_".Trim('.')))"})|Group-Object|ForEach-Object{[pscustomobject]@{what=$_.Name;times=$_.Count}}) 15}
Part 'Defender log' {
$words=@{1116='found';1117='acted on';5001='real-time protection switched off';5010='scanning switched off';5012='scanning switched off'}
Put 'defender_last_30_days' (Log 'Microsoft-Windows-Windows Defender/Operational' 'EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010 or EventID=5012' 30 100 32|ForEach-Object{$found=$_.Id -lt 5000;[pscustomobject]@{at=(Utc $_.TimeCreated);what=$words[[int]$_.Id];name=$(if($found){Cut $_.Properties[7].Value 90});where=$(if($found -and "$($_.Properties[21].Value)" -match '^(file|containerfile|process|cmdline|amsi|regkey|runkey|service|taskscheduler|webfile|behavior):_?([^;]*)'){"$($matches[1]) $(Place $matches[2])"})}}) 12}
Part 'Cleared logs' {Put 'logs_cleared_last_30_days' (@(Log 'Security' 'EventID=1102' 30 10 36)+@(Log 'System' 'EventID=104' 30 10 40)|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);log=$(if($_.Id -eq 1102){'Security'}elseif("$($_.Properties[2].Value)" -match '^(System|Application|Windows PowerShell|Microsoft-Windows-PowerShell/Operational)$'){$matches[1]}else{'another log'})}}) 10}
PS,
    ];
}
