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
 */
require_once __DIR__ . '/endpoint_shell_policy.php';

/** Westy is shown 4,000 bytes of a result (WESTY_UNTRUSTED_FIELD_BYTES). A longer answer would lose its end. */
const WESTY_THREAT_CHECK_ANSWER = 3800;

/** What each check shows, for the model. */
function westy_threat_checks(): array
{
    return [
        'file' => 'One file or folder on a local drive, by its full path: size, times, SHA-256, signature, where it was downloaded from.',
        'startup' => 'What starts by itself: Run keys, Startup folders, sign-in settings, debuggers and WMI events.',
        'tasks' => 'Scheduled tasks, those that run something unusual first, and tasks added in the last 30 days.',
        'services' => 'Services that run from outside the Windows folder, and services and drivers installed in the last 30 days.',
        'programs' => 'Programs that run now, with their command and what started them, unusual places first.',
        'connections' => 'Open network connections and listening ports, with the program that has them.',
        'new_files' => 'Programs and scripts that were made or changed in the last 7 days in places where a user or malware can write.',
        'powershell_log' => 'PowerShell of the last 7 days: which commands and web addresses are in the scripts that Windows itself found suspicious (checks of Milepost can be among them), and how PowerShell was started. The text of a script is never shown.',
        'sign_ins' => 'Sign-ins of the last 7 days at the screen and by Remote Desktop, and failed sign-ins by account and address.',
        'accounts' => 'Local accounts, members of Administrators, and accounts that were made, removed or changed in the last 30 days.',
        'protection' => 'Whether Bitdefender, Microsoft Defender, the firewall and the logs are on, what Defender found, and whether a log was cleared.',
    ];
}

/** The exact script of one check. Only "file" takes a path. */
function westy_threat_check_script(string $check, ?string $path = null): string
{
    if (!isset(westy_threat_checks()[$check])) throw new InvalidArgumentException('There is no check with this name.');
    if ($check !== 'file') {
        if ($path !== null) throw new InvalidArgumentException('Only the check "file" takes a path.');
        return westy_threat_check_build($check);
    }
    if ($path === null) throw new InvalidArgumentException('The check "file" needs a path.');
    westy_threat_check_path($path);
    return '$path=' . endpoint_shell_literal($path) . "\n" . westy_threat_check_build('file');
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
    if (preg_match('/\A\$path=\'((?:[^\'\n]|\'\')*)\'\n/', $script, $m) === 1) {
        try { return hash_equals(westy_threat_check_script('file', str_replace("''", "'", $m[1])), $script) ? 'threat:file' : null; }
        catch (InvalidArgumentException) { return null; }
    }
    foreach (array_keys(westy_threat_checks()) as $check) {
        if ($check !== 'file' && hash_equals(westy_threat_check_build($check), $script)) return "threat:$check";
    }
    return null;
}

/** The script for [{"check":"..","path":".."}], or null when it is something else. Throws when it is that form but not allowed. */
function westy_threat_check_compile(mixed $probeScript): ?string
{
    $asked = is_string($probeScript) ? json_decode(trim($probeScript), true, 8) : $probeScript;
    if (!is_array($asked)) return null;
    $list = array_is_list($asked) ? $asked : [$asked];
    if (array_filter($list, static fn(mixed $entry): bool => is_array($entry) && array_key_exists('check', $entry)) === []) return null;
    if ($list !== $asked || count($list) !== 1) throw new InvalidArgumentException('Ask for one check at a time, as a list with one entry.');
    $entry = $list[0];
    if (!is_string($entry['check']) || !isset(westy_threat_checks()[$entry['check']])) throw new InvalidArgumentException('There is no check with this name.');
    if (!endpoint_shell_keys($entry, $entry['check'] === 'file' ? ['check', 'path'] : ['check'])) {
        throw new InvalidArgumentException($entry['check'] === 'file' ? 'The check "file" needs a path and nothing else.' : 'Only the check "file" takes a path.');
    }
    if ($entry['check'] === 'file' && !is_string($entry['path'])) throw new InvalidArgumentException('The path must be a text.');
    return westy_threat_check_script($entry['check'], $entry['path'] ?? null);
}

function westy_threat_check_build(string $check): string
{
    static $built = [];
    if (isset($built[$check])) return $built[$check];
    $body = westy_threat_check_bodies()[$check];
    $script = WESTY_THREAT_PS_START;
    foreach (['Plain ' => WESTY_THREAT_PS_PLAIN, 'Rank ' => WESTY_THREAT_PS_RANK, 'Log ' => WESTY_THREAT_PS_LOG] as $call => $function) {
        if (str_contains($body, $call)) $script .= "\n" . $function;
    }
    // A Windows checkout gives this file other line ends. The bytes are compared, so they must be the same everywhere.
    $hide = '';
    foreach (WESTY_THREAT_HIDE as [$what, $instead]) $hide .= " -creplace '$what','$instead'";
    return $built[$check] = str_replace(["\r", '@CHECK@', '@MAX@', '@HIDE@'], ['', $check, (string)WESTY_THREAT_CHECK_ANSWER, $hide], "$script\n$body\nEmit");
}

/** Words that announce a secret. */
const WESTY_THREAT_SECRET_WORD = '(?:passw(?:or)?ds?|(?<![a-z])pass(?!thru|ive|port)(?:phrases?|codes?|keys?)?|pwd|secrets?|tokens?|authorization|bearer|(?<![a-z])creds?|credentials?|securestring|cookies?|enrollkey|(?:api|access|account|shared|private|encryption|signing|client).?keys?)';

const WESTY_THREAT_HIDDEN = '[hidden from here on: it may be a password]';

/**
 * What must never reach an AI, and what stands there instead. For PHP and for Windows PowerShell, so no quotation mark of
 * either stands in it by itself. $1 is what stays.
 *
 * After a word that announces a secret nothing is shown any more, up to the end of that text. Where a secret ends is not
 * guessed: every rule about quotation marks was wrong for one more way to write them.
 */
const WESTY_THREAT_HIDE = [
    // user:password@ in an address.
    ['(://)(?:[^\s/@:]*:(?!\d{1,5}(?:[/?#]|$))\S*|[^\s/]*)@', '$1***@'],
    // An encoded script. What it says is only shown after the same rules ran on the readable text.
    ['(?i)((?:[-/]|[^\x00-\x7f\w])e(?:c|n[codeman]*)?[\s:"\x27\x60\\\\]+)[a-z0-9+/]{8,}={0,2}', '$1[script]'],
    // Any other long text in base64, but no checksum. And a signed token.
    ['(?<![A-Za-z0-9+/=])(?![0-9a-fA-F]+(?![A-Za-z0-9+/=]))(?=[A-Z0-9+/]*[a-z])(?=[a-z0-9+/]*[A-Z])(?=[A-Za-z+/]*[0-9])[A-Za-z0-9+/]{40,}={0,2}|\beyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?', '[encoded text]'],
    ['(?is)(' . WESTY_THREAT_SECRET_WORD . '(?:[\w-]*(?:\s*(?!\[hidden )[^\w\s.\\\\/)\]-]|\\\\+["\x27])|(?:[_-][\w-]*)?\s+(?=\S)(?!(?:access|dump(?:ing|ed|er)?|manipulation|theft|steal(?:ing|ers?)|harvest(?:ing|er)|guard|stores|spraying|guessing|cracking|polic(?:y|ies)|filters?|providers?|managers?|impersonation|the (?:hash|ticket|key))\b|(?<=credentials )(?:from|in|and|or|were|stored)\b))'
        // The same word as an option: then everything after it is its value.
        . '|(?<!\w)[-/]{1,2}[\w-]{0,40}?' . WESTY_THREAT_SECRET_WORD . '[\w-]*\s'
        // Options and commands that take one without such a word.
        . '|(?<!\w)[-/]{1,2}(?:pw?|rp|ntlm|rc4|aes\d*|hash(?:es)?)(?:\s*[:=]|\s(?!-s\s))|[?&](?:sig|key|code|auth|pw)=|(?<!\w)(?:-u|--(?:proxy-)?user)[\s=]*["\x27]?[^\s:"\x27]+:(?!//|\\\\)'
        . '|\bnet1?(?:\.exe)?["\x27]?\s+(?:use\s|user\s+(?:/\S+\s+)*[^\s/]\S*\s+(?:/\S+\s+)*(?=[^\s/]))'
        . '|\b(?:7z\w*|(?:un|win)?rar|mysql\w*|mariadb\w*|sqlcmd|osql|bcp|psexec\w*|plink|pscp|sshpass)(?:\.exe)?\b.*?\s[-/](?:hp|pw?))(?=.).*', '$1' . WESTY_THREAT_HIDDEN],
];

/** The one place where a text that may hold a secret is made fit for an AI. */
function westy_threat_hide(string $text): string
{
    $text = mb_scrub($text, 'UTF-8');
    foreach (WESTY_THREAT_HIDE as [$what, $instead]) {
        $text = preg_replace('~' . $what . '~u', $instead, $text);
        if ($text === null) return '[too long to look for passwords, so not shown]';
    }
    return $text;
}

function westy_threat_secret_name(string $name): bool
{
    return preg_match('~' . WESTY_THREAT_SECRET_WORD . '~iu', mb_scrub($name, 'UTF-8')) !== 0;
}

/**
 * What a check or a built-in command answered, before it is stored and any AI reads it. In JSON every text is looked at by
 * itself, together with its name. Anything else is one text.
 */
function westy_threat_answer(string $output): string
{
    $data = json_decode(trim($output), false, 32);
    if (!is_array($data) && !is_object($data)) return westy_threat_hide($output);
    return json_encode(westy_threat_answer_part($data, false), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
}

function westy_threat_answer_part(mixed $value, bool $secret): mixed
{
    if (is_string($value)) return $secret && $value !== '' ? WESTY_THREAT_HIDDEN : westy_threat_hide($value);
    if (is_int($value) || is_float($value)) return $secret ? WESTY_THREAT_HIDDEN : $value;
    if (is_array($value)) return array_map(static fn(mixed $one): mixed => westy_threat_answer_part($one, $secret), $value);
    if (!is_object($value)) return $value;
    // {"name":"DB_PASSWORD","value":"..."}
    $named = false;
    foreach (get_object_vars($value) as $key => $one) if (is_string($one) && in_array(strtolower((string)$key), ['name', 'key', 'property'], true) && westy_threat_secret_name($one)) $named = true;
    $out = new stdClass();
    foreach (get_object_vars($value) as $key => $one) {
        $out->{$key} = westy_threat_answer_part($one, $secret || westy_threat_secret_name((string)$key) || ($named && in_array(strtolower((string)$key), ['value', 'data'], true)));
    }
    return $out;
}

/**
 * Cut: one short line without what may be a secret. Put: a list and how many rows were dropped. Part: one part may fail.
 * Emit: ASCII only, because the Agent reads the answer in the code page of the computer, and shorter until it fits.
 */
const WESTY_THREAT_PS_START = <<<'PS'
if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){'{"check":"@CHECK@","not_read":["Everything: Windows allows only limited scripts here"]}';exit}
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue'
$clock=[Diagnostics.Stopwatch]::StartNew();$notes=New-Object Collections.ArrayList
$r=[ordered]@{check='@CHECK@';now_utc=[DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss');not_read=@();left_out=[ordered]@{}}
function Left($s){$clock.Elapsed.TotalSeconds -lt $s}
function Cut($v,$n=150){$t="$v" -replace '[\x00-\x1f\x7f]+',' '@HIDE@;if($t.Length -gt $n){$t.Substring(0,$n)+'...'}else{$t}}
function Utc($d){if($d -is [DateTime] -and $d.Year -gt 1601){$d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}}
function Put($name,$list,$n){$list=@($list|Where-Object{$null -ne $_});$r[$name]=@($list|Select-Object -First $n);if($list.Count -gt $n){$r.left_out[$name]=$list.Count-$n}}
function Part($name,$do){try{$null=&$do}catch{[void]$notes.Add("${name}: "+(Cut $_.Exception.Message 90))}}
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

/** What is worth a look first: 0 where users can write, 1 script hosts and odd places, 2 Program Files, 3 Windows itself, 4 nothing. */
const WESTY_THREAT_PS_RANK = <<<'PS'
$hosts='(?i)\b(powershell|pwsh|cmd|[wc]script|mshta|rundll32|regsvr32|msbuild|installutil)(\.exe)?\b'
function Rank($s){
if("$s" -match '^\s*$'){4}elseif($s -match '\\Users\\|\\ProgramData\\|\\Temp\\|Recycle|\\PerfLogs\\|%(temp|tmp|appdata|localappdata|programdata|public)%'){0}
elseif($s -match $hosts){1}elseif($s -match '^\W*([A-Z]:\\Windows|SystemRoot%?|windir%?|System32)\\((System32|SysWOW64|WinSxS|SystemApps|Microsoft\.NET|servicing)\\|drivers\\|\w+\.exe\W*$)|^[\w.]+$'){3}
elseif($s -match '^\W*([A-Z]:\\Program Files|%ProgramFiles)'){2}else{1}}
PS;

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
}catch{[void]$notes.Add("Log ${log}: "+$(if(Left $until){Cut $_.Exception.Message 90}else{'only partly read, it took too long'}))}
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
$r.path=$path;$r.result='read'
if((New-Object IO.DriveInfo $path.Substring(0,1)).DriveType -ne 'Fixed'){$r.result='not on a fixed local drive, not opened';return}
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
foreach($d in $f.Directory.EnumerateDirectories()){if([int]$d.Attributes -band 0x400){throw 'not read, there is a link beside the file'}}
$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($path);$r.says_it_is=[ordered]@{company=(Cut $v.CompanyName 80);product=(Cut $v.ProductName 80);original_name=(Cut $v.OriginalFilename 80);version=(Cut $v.FileVersion 40)}}
Part 'Where it came from' {if(Get-Item -LiteralPath $path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue){$r.downloaded=Cut ([Text.Encoding]::ASCII.GetString([byte[]](Get-Content -LiteralPath $path -Stream 'Zone.Identifier' -Encoding Byte -TotalCount 1000)) -replace '[?#]\S*','?***') 400}}
if($f.Length -gt 200MB){$r.sha256='not made: over 200 MB';return}
$program=$false;$safe=$false
$s=[IO.File]::Open($path,'Open','Read','ReadWrite,Delete')
try{
$r.sha256=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($s)).Replace('-','').ToLower()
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
        // The registry of a user who is not signed in is not loaded, and loading it would change something.
        'startup' => <<<'PS'
$list=New-Object Collections.ArrayList;$users=@{}
function Row($where,$name,$value){[void]$list.Add([pscustomobject]@{where=$where;name=(Cut $name 60);runs=(Cut $value);rank=(Rank $value)})}
Part 'Users' {foreach($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'){$users[$k.PSChildName]=[string]$k.GetValue('ProfileImagePath')}}
$roots=[ordered]@{'HKEY_LOCAL_MACHINE\SOFTWARE'='all users';'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node'='all users, 32-bit'}
$away=0
foreach($s in $users.Keys){if(Test-Path -LiteralPath "Registry::HKEY_USERS\$s" -ErrorAction SilentlyContinue){$roots["HKEY_USERS\$s\SOFTWARE"]=($users[$s] -split '\\')[-1]}else{$away++}}
$r.users_not_signed_in_and_not_read=$away
Part 'Run keys' {foreach($h in @($roots.Keys)){foreach($k in 'Run','RunOnce','Policies\Explorer\Run'){
$key=Get-Item -LiteralPath "Registry::$h\Microsoft\Windows\CurrentVersion\$k" -ErrorAction SilentlyContinue
if($key){foreach($n in $key.GetValueNames()){Row "$k, $($roots[$h])" $n $key.GetValue($n,$null,'DoNotExpandEnvironmentNames')}}}}}
Part 'Startup folders' {
$dirs=@($users.Values|Where-Object{$_ -match '^[A-Za-z]:\\Users\\'}|ForEach-Object{"$_\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"})+"$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
foreach($d in $dirs){
try{$ok=Plain $d}catch{continue}
if(!$ok){[void]$notes.Add('Startup folder behind a link: '+(Cut $d 80));continue}
foreach($f in (New-Object IO.DirectoryInfo $d).GetFiles()){if($f.Name -ne 'desktop.ini'){Row "Startup folder, changed $(Utc $f.LastWriteTime)" $f.Name $f.FullName}}}}
Part 'Sign-in settings' {
$key=Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
foreach($n in 'Shell','Userinit'){$v=[string]$key.GetValue($n);if($v -and $v -notmatch '^(explorer\.exe|[A-Z]:\\Windows\\system32\\userinit\.exe,?)$'){Row 'Sign-in setting, not the usual value' $n $v}}
$v=[string](Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').GetValue('AppInit_DLLs');if($v){Row 'Loaded into every program' 'AppInit_DLLs' $v}}
Part 'Debuggers' {foreach($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue -ErrorVariable no){$v=$k.GetValue('Debugger');if($v){Row 'Runs instead of this program' $k.PSChildName $v}}
if($no){throw "$($no.Count) keys could not be opened"}}
Part 'WMI events' {foreach($c in Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -OperationTimeoutSec 10){Row 'WMI event' $c.Name "$($c.ExecutablePath) $($c.CommandLineTemplate)$($c.ScriptText)"}}
Put 'starts_by_itself' ($list|Sort-Object rank,where|Select-Object where,name,runs) 40
PS,
        'tasks' => <<<'PS'
Part 'Tasks' {
$all=@(Get-ScheduledTask);$r.tasks=$all.Count;$com=0
$rows=foreach($t in $all){
if(!(Left 30)){[void]$notes.Add('Tasks: only partly read, it took too long');break}
$do=@($t.Actions|ForEach-Object{if($_.Execute){"$($_.Execute) $($_.Arguments)".Trim()}elseif($_.ClassId){"COM handler $($_.ClassId)"}})
$own="$($t.TaskPath)" -like '\Microsoft\*';$rank=4;$plain=0
foreach($a in $do){$one=Rank $a
if($own -and $a -match '^COM handler \S+$'){$plain++;$one=4}elseif($one -eq 3 -and $a -notmatch '\\'){$one=1+[int]$own}
if($one -lt $rank){$rank=$one}}
if($plain -and $plain -eq $do.Count){$com++;continue}
if($plain -and $rank -gt 2){$rank=2}
[pscustomobject]@{name=(Cut "$($t.TaskPath)$($t.TaskName)" 110);runs=(Cut ($do -join ' | '));as=(Cut "$($t.Principal.UserId)$($t.Principal.GroupId)" 50);state="$($t.State)";made=(Cut $t.Date 19);rank=$rank;own=$own}}
Put 'unusual_first' ($rows|Where-Object{$_.rank -lt 3}|Sort-Object rank,own,@{Expression='made';Descending=$true}|Select-Object name,runs,as,state,made) 25
$r.run_only_windows_programs=@($rows|Where-Object{$_.rank -ge 3}).Count;$r.com_handlers_in_the_microsoft_folder_not_listed=$com}
Part 'Added tasks' {Put 'added_last_30_days' (Log 'Microsoft-Windows-TaskScheduler/Operational' 'EventID=106' 30 100 40|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);name=(Cut $_.Properties[0].Value 110);by=(Cut $_.Properties[1].Value 50)}}) 10}
PS,
        'services' => <<<'PS'
Part 'Services' {
$all=@(Get-CimInstance Win32_Service -OperationTimeoutSec 20|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 60);shown_as=(Cut $_.DisplayName 60);runs=(Cut $_.PathName);as=(Cut $_.StartName 40);state="$($_.State), $($_.StartMode)";rank=(Rank $_.PathName)}})
$r.services=$all.Count;$r.in_the_windows_folder=@($all|Where-Object{$_.rank -ge 3}).Count
Put 'other_services' ($all|Where-Object{$_.rank -lt 3}|Sort-Object rank,name|Select-Object name,shown_as,runs,as,state) 25}
Part 'Installed services' {Put 'installed_last_30_days' (Log 'System' 'EventID=7045' 30 100 40|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);name=(Cut $_.Properties[0].Value 60);runs=(Cut $_.Properties[1].Value);kind=(Cut $_.Properties[2].Value 30);as=(Cut $_.Properties[4].Value 40)}}) 12}
PS,
        // One row for each program, but one for each command when the program only runs what it is told to.
        'programs' => <<<'PS'
Part 'Programs' {
$all=@(Get-CimInstance Win32_Process -OperationTimeoutSec 25);$names=@{};foreach($p in $all){$names[[int]$p.ProcessId]=$p.Name}
$r.running=$all.Count
$rows=$all|Sort-Object CreationDate -Descending|ForEach-Object{
$what=if("$($_.ExecutablePath) $($_.Name)" -match $hosts){"$($_.ExecutablePath) $($_.CommandLine)"}else{"$($_.ExecutablePath)"}
[pscustomobject]@{id=$_.ProcessId;name=(Cut $_.Name 60);runs=(Cut $(if($_.CommandLine){$_.CommandLine}else{$_.ExecutablePath}) 200);started_by="$(Cut $names[[int]$_.ParentProcessId] 60) ($($_.ParentProcessId))";at=(Utc $_.CreationDate);same=1;rank=(Rank $what);what=$what}}
$r.windows_own=@($rows|Where-Object{$_.rank -ge 3}).Count
Put 'programs' ($rows|Where-Object{$_.rank -lt 3}|Group-Object what|ForEach-Object{$_.Group[0].same=$_.Count;$_.Group[0]}|Sort-Object rank,@{Expression='at';Descending=$true}|Select-Object id,name,runs,started_by,at,same) 30}
PS,
        'connections' => <<<'PS'
Part 'Connections' {
$names=@{};foreach($p in Get-Process){$names[[int]$p.Id]=$p.ProcessName}
$all=@(Get-NetTCPConnection -ErrorAction SilentlyContinue|Where-Object{"$($_.State)" -match '^(Established|Listen|SynSent)$'}|ForEach-Object{[pscustomobject]@{program=(Cut "$($names[[int]$_.OwningProcess]) ($($_.OwningProcess))" 60);state="$($_.State)";local=[int]$_.LocalPort;on="$($_.LocalAddress)";address="$($_.RemoteAddress)";port=[int]$_.RemotePort}})
if(!$all){throw 'Windows gave no list'}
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
if($per[$d] -le 3){[pscustomobject]@{path=(Cut $_.FullName 190);made=(Utc $_.CreationTime);changed=(Utc $_.LastWriteTime);bytes=$_.Length}}}) 30}
PS,
        // Windows gives a script block the level "warning" when it finds it suspicious itself, also while the log is not switched on.
        // Any script can hold a secret, whoever wrote it. So this names what a script uses, and never repeats its text. With broken
        // quotation marks a text can look like a command, so only what is shaped like a name counts.
        // Each name stands alone: some have the name of a secret, and what follows one of those is hidden.
        'powershell_log' => <<<'PS'
function Uses($t){$bad=$null;@([Management.Automation.PSParser]::Tokenize(("$t" -replace '\\+"','"'),[ref]$bad)|ForEach-Object{$n=$_.Content;switch("$($_.Type)"){'Command'{if($n -match '^[a-z]{2,20}-[a-z]{2,40}$' -or (Test-Path -LiteralPath "Alias:$n")){$n}elseif($n -match '([\w.-]{1,60}\.(exe|com|dll|msi|bat|cmd|ps1|vbs|js))$'){$matches[1]}}
'Member'{if($n -match '^[a-z]\w{1,60}$'){$n}}
'Type'{if($n -match '^\[?[a-z][\w.]{1,80}(\[\])?\]?$'){$n}}}}|Select-Object -Unique|Select-Object -First 25|ForEach-Object{Cut $_ 60})}
function Hosts($t){@([regex]::Matches("$t",'(?i)https?://(?:[^/\s\x27"@]*@)?([\w.-]+)')|ForEach-Object{$_.Groups[1].Value}|Select-Object -Unique|Select-Object -First 6|ForEach-Object{Cut $_ 80})}
function Started($c){
$o=[pscustomobject]@{program='';options='';runs='nothing named';uses=@();web=@()}
$all=[regex]::Match($c,'(?i)^\s*(?:"([^"]*)"|((?:[a-z]:|\\\\)(?:(?! -)[^"])*?\.exe)(?=\s|$)|(\S+))\s*(.*)$')
$o.program=Cut ($all.Groups[1].Value+$all.Groups[2].Value+$all.Groups[3].Value) 110;$rest=$all.Groups[4].Value
if($o.program -notmatch '(?i)(^|\\)(powershell(_ise)?|pwsh)(\.exe)?$'){if($rest){$o.runs='options that are not shown'};return $o}
$known=[regex]::Match($rest,'(?i)^(?:[-/](?:nop[a-z]*|noni[a-z]*|nol[a-z]*|noe[a-z]*|sta|mta|(?:ex[a-z]*|ep|w|wi[a-z]*|v[a-z]*|inp[a-z]*|if|o|ou[a-z]*|of|ps[a-z]*|config[a-z]*)\s+[\w."-]+)(?:\s+|$))+')
$o.options=Cut $known.Value.Trim() 160;$rest=$rest.Substring($known.Length)
if(!$rest){return $o}
if($rest -match '(?i)^[-/]f[a-z]*\s+(?:"([^"]*)"|(\S+))'){$o.runs='the file '+(Cut "$($matches[1])$($matches[2])" 150);return $o}
if($rest -match '(?i)^[-/](?:e|ec|en[a-z]*)\s'){$o.runs='an encoded script';return $o}
$text=$rest -replace '(?i)^[-/]c[a-z]*\s+';if($text -match '^"(.*)"\s*$'){$text=$matches[1]}
$o.runs='a script in the command itself';$o.uses=@(Uses $text);$o.web=@(Hosts $text);$o}
Part 'Suspicious text' {Put 'windows_found_suspicious' (Log 'Microsoft-Windows-PowerShell/Operational' 'EventID=4104 and Level=3' 7 150 15|Where-Object{$_.Properties[0].Value -eq 1}|ForEach-Object{$t="$($_.Properties[2].Value)"
[pscustomobject]@{at=(Utc $_.TimeCreated);process=$_.ProcessId;file=(Cut $_.Properties[4].Value 110);length=$t.Length;uses=@(Uses $t);web_addresses=@(Hosts $t)}}) 12}
Part 'Commands' {
$mine='^\S*powershell\.exe"? -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand '
$rows=@(Log 'Windows PowerShell' 'EventID=400' 7 1200 32|ForEach-Object{if("$($_.Properties[2].Value)" -match 'HostApplication=([^\r\n]*)'){[pscustomobject]@{at=$_.TimeCreated;command=$matches[1]}}})
$r.times_started=$rows.Count
$sums=@($rows|Group-Object command|ForEach-Object{[pscustomobject]@{last=(Utc $_.Group[0].at);times=$_.Count;length=$_.Name.Length;like_milepost=($_.Name -match $mine);command=$_.Name}})
Put 'commands' ($sums|Where-Object{!$_.like_milepost}|Select-Object -First 16|ForEach-Object{$c=Started $_.command;[pscustomobject]@{last=$_.last;times=$_.times;length=$_.length;program=$c.program;options=$c.options;runs=$c.runs;uses=$c.uses;web_addresses=$c.web}}) 15
Put 'started_the_way_milepost_does' ($sums|Where-Object{$_.like_milepost}|Select-Object last,times,length) 8}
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
$who=try{Get-LocalGroupMember -SID 'S-1-5-32-544'|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 80);kind="$($_.ObjectClass), $($_.PrincipalSource)"}}}catch{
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
Part 'Services' {Put 'services' (Get-CimInstance Win32_Service -OperationTimeoutSec 15|Where-Object{$_.Name -match '^(EP(Security|Protected|Integration|Update)Service|EPRedline|WinDefend|WdNisSvc|Sense|mpssvc|wscsvc|EventLog)$' -or $_.DisplayName -like 'Bitdefender*'}|ForEach-Object{[pscustomobject]@{name=(Cut $_.Name 50);shown_as=(Cut $_.DisplayName 70);state="$($_.State), $($_.StartMode)"}}) 20}
Part 'Antivirus known to Windows (not on servers)' {Put 'antivirus' (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 8|ForEach-Object{[pscustomobject]@{name=(Cut $_.displayName 80);on=([int]$_.productState -band 0xF000) -eq 0x1000;up_to_date=([int]$_.productState -band 0xF0) -eq 0}}) 6}
Part 'Firewall' {Put 'firewall' (Get-NetFirewallProfile -PolicyStore ActiveStore|ForEach-Object{[pscustomobject]@{network="$($_.Name)";on="$($_.Enabled)"}}) 3}
Part 'Microsoft Defender' {
$m=Get-MpComputerStatus;$r.defender=[ordered]@{mode="$($m.AMRunningMode)";real_time=$m.RealTimeProtectionEnabled;tamper_protection=$m.IsTamperProtected;signatures=(Utc $m.AntivirusSignatureLastUpdated)}
$p=Get-MpPreference;Put 'defender_does_not_scan' (@($p.ExclusionPath)+@($p.ExclusionProcess)+@($p.ExclusionExtension)|Where-Object{$_}|ForEach-Object{Cut $_ 120}) 15}
Part 'Defender log' {
$words=@{1116='found';1117='acted on';5001='real-time protection switched off';5010='scanning switched off';5012='scanning switched off'}
Put 'defender_last_30_days' (Log 'Microsoft-Windows-Windows Defender/Operational' 'EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010 or EventID=5012' 30 100 32|ForEach-Object{$found=$_.Id -lt 5000;[pscustomobject]@{at=(Utc $_.TimeCreated);what=$words[[int]$_.Id];name=$(if($found){Cut $_.Properties[7].Value 90});where=$(if($found){Cut $_.Properties[21].Value 160})}}) 12}
Part 'Cleared logs' {Put 'logs_cleared_last_30_days' (@(Log 'Security' 'EventID=1102' 30 10 36)+@(Log 'System' 'EventID=104' 30 10 40)|ForEach-Object{[pscustomobject]@{at=(Utc $_.TimeCreated);log=$(if($_.Id -eq 1102){'Security'}else{Cut $_.Properties[2].Value 80})}}) 10}
PS,
    ];
}
