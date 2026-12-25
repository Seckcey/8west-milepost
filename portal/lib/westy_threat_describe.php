<?php
declare(strict_types=1);
/**
 * How a command, a task, a startup entry, a service or a registry value is told to an AI: only with the words of the lists in this
 * file. What is on no list becomes "something else" and is counted, never quoted, so no password in it has to be found first.
 *
 * The lists and patterns work in PHP, for what Bitdefender sent, and in Windows PowerShell, so that a check says the same without
 * the text leaving the computer. They run on small letters (westy_threat_low, Low), without \w and \s, which the two read differently.
 */
require_once __DIR__ . '/endpoint_shell_policy.php';

/** Where a file is run from. The first line that fits counts. */
const WESTY_THREAT_PLACES = <<<'LIST'
in a temporary folder => \\te?mp(?:\\|$)|[%:]te?mp\b
in a Downloads folder => \\downloads\\
in a Startup folder => \\startup(?:\\|$)
in the AppData of a user => \\appdata\\|[%:](?:local)?appdata
in the folder of a user => \\users\\|[%:](?:userprofile|public)
in ProgramData => \\programdata\\|[%:](?:programdata|allusers)
in the recycle bin => \\\$?recycle
on another computer => ^\\\\(?![?.]\\)|^\\\\\?\\unc\\
at a web address => ^[a-z]+://
in Program Files => ^(?:[a-z]:|\\device\\harddiskvolume[0-9]+)\\progra(?:m files|~)|^(?:%|\$env:)programfiles
in the Windows folder => ^(?:(?:[a-z]:|\\device\\harddiskvolume[0-9]+)\\windows|(?:%|\$env:)(?:systemroot|windir)%?|\\systemroot|system32)\\
with no folder => ^[^\\/]*$
LIST;

/** Programs that are called by their name. */
const WESTY_THREAT_PROGRAMS = 'powershell pwsh cmd wscript cscript mshta rundll32 regsvr32 msbuild installutil msiexec certutil bitsadmin curl schtasks sc net reg wmic vssadmin bcdedit wevtutil taskkill whoami svchost userinit explorer'
    . ' msedge chrome firefox outlook winword excel java python psexec 7z anydesk teamviewer rustdesk sethc utilman osk eightwestagent';

/** Kinds of files. */
const WESTY_THREAT_FILES = 'exe|com|scr|pif|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|jar|lnk|iso|py|txt|dat|tmp|zip|pdf|docm?|xlsm?';

/** Options, and how PowerShell may shorten its own. None that is followed by a password. */
const WESTY_THREAT_OPTIONS = 'c k s i x f q r qn quiet silent create delete run add transfer urlcache decode nologo service background';
const WESTY_THREAT_PS_OPTIONS = <<<'LIST'
-NoProfile => nop[a-z]*
-NonInteractive => noni[a-z]*
-EncodedCommand => e|ec|enc[a-z]*
-ExecutionPolicy => ep|ex[a-z]*
-WindowStyle => w|wi[a-z]*
-Command => c|comm[a-z]*
-File => f|file
LIST;

/** What a command or a script speaks of. The first ten say how it works. The others name a purpose. A letter in brackets keeps a virus scanner from taking the list for the thing itself. */
const WESTY_THREAT_MENTIONS = <<<'LIST'
an encoded script => [-/]e(?:c|n[codeman]*)?[ :"']+[a-z0-9+/]{16}
decoding => base64|\bdecode
running text as a command => \biex\b|-expression|scriptblock
a download or upload => webrequest|restmethod|webclient|bitstransfer|bitsadmin|urlcache|download|upload|\b(?:iwr|irm|curl|wget)\b
a hidden window => [-/]w[a-z]* +["']?(?:hidden|1\b)|createnowindow
script rules switched off => [-/]e(?:p|x[a-z]*) +["']?(?:bypass|unrest)
starting a program => start.process|\bsaps\b|shellexec|process call
disguised text => \^[a-z]|`[a-z]|["'] ?\+ ?["']|\[char|-bxor|-join
another computer => (?:^|[ "'=])\\\\[a-z0-9._-]+\\
an address made of numbers => ://[0-9.]+(?:[:/]|$)
scheduled tasks => schtasks|scheduledtask
services => \bsc(?:\.exe)? +(?:config|create|stop|delete)|-service\b
security settings => mppref|firewall|a[m]si|exclusion
accounts => \bnet1?(?:\.exe)? +(?:user|localgroup|group)\b|local(?:user|group)|aduser
sign-in data => l[s]ass|credential|securestring|passw
backups => shadow|wbadmin|bcdedit
Windows logs => wevtutil|eventlog
looking around => whoami|nltest|systeminfo|ipconfig|adcomputer
the registry => \breg(?:\.exe)? +(?:add|delete|save)|itemproperty|hk(?:lm|cu)|currentversion\\run
LIST;

/** The program, by its quotation marks or its ending, and what follows it. */
const WESTY_THREAT_COMMAND = '^(?:"([^"]*)"|((?:[a-z]:|%[a-z0-9_]+%|\\\\)\\\\[^"]*?\.(?:exe|com|scr|pif|bat|cmd|dll|sys))(?= |$)|([^ ]+)) ?(.*)$';
const WESTY_THREAT_OPTION = '(?<![^ "\'(])[-/]{1,2}([a-z][a-z0-9_-]*)';
const WESTY_THREAT_NAMED = '(?<![a-z0-9_.$-])(@PROGRAMS@)(?:\.exe)?(?![a-z0-9_\\\\.-])';
const WESTY_THREAT_FILE = '((?:[a-z]:|%[a-z0-9_]+%|\$env:[a-z0-9_]+|\\\\)\\\\[^"\'<>|;,*?]{0,200}?)\.(@FILES@)(?![a-z0-9_])';
const WESTY_THREAT_USER_FOLDER = '^((?:[a-z]:|\\\\device\\\\harddiskvolume[0-9]+)\\\\users\\\\)(?!(?:public|default|all users)\\\\)[^\\\\]+';

/** @return array<string,string> what is said => the pattern for it */
function westy_threat_list(string $lines): array
{
    $list = [];
    foreach (explode("\n", str_replace("\r", '', $lines)) as $line) { [$says, $pattern] = explode(' => ', $line, 2); $list[$says] = $pattern; }
    return $list;
}

function westy_threat_pattern(string $pattern): string
{
    return str_replace(['@PROGRAMS@', '@FILES@'], [str_replace(' ', '|', WESTY_THREAT_PROGRAMS), WESTY_THREAT_FILES], $pattern);
}

function westy_threat_matches(string $pattern, string $text): bool
{
    return preg_match('#' . $pattern . '#u', $text) === 1;
}

/** One line in small letters, with ordinary spaces and dashes. */
function westy_threat_low(string $text): string
{
    return strtolower(trim((string)preg_replace(['/[\x00-\x20\x7f\x{a0}]+/u', '/[\x{2013}-\x{2015}]/u'], [' ', '-'], mb_scrub($text, 'UTF-8')), ' '));
}

/** Where the file of this path is, in one of our own words. */
function westy_threat_place(string $path): string
{
    $path = preg_replace('~^\\\\\\\\\?\\\\(?!unc\\\\)|^\\\\\?\?\\\\~', '', trim(westy_threat_low($path), " \"'(&@"));
    foreach (westy_threat_list(WESTY_THREAT_PLACES) as $says => $pattern) if (westy_threat_matches($pattern, $path)) return $says;
    return 'in another folder';
}

/** The name of a program from the list, else "something else". */
function westy_threat_known(string $program): string
{
    $name = preg_replace('~^.*[\\\\/]|(?:\.exe)?[,;"\']*$~s', '', westy_threat_low($program));
    return in_array($name, explode(' ', WESTY_THREAT_PROGRAMS), true) ? "$name.exe" : 'something else';
}

/** A command in our own words. $script: the text of a script, which begins with no program. The same as Say on the computer. */
function westy_threat_describe(string $text, bool $script = false): string
{
    $text = $rest = westy_threat_low($text);
    if ($text === '') return 'nothing';
    $out = $options = $files = $mentions = [];
    if (!$script) {
        if (preg_match('~' . WESTY_THREAT_COMMAND . '~u', $text, $m) !== 1) return 'something else';
        $program = $m[1] . $m[2] . $m[3];
        $rest = $m[4];
        $out[] = westy_threat_known($program) . ' ' . westy_threat_place($program);
    }
    $others = 0;
    preg_match_all('~' . WESTY_THREAT_OPTION . '~u', $rest, $m);
    foreach ($m[1] as $word) {
        $says = null;
        if (westy_threat_matches('powershell|pwsh', $text)) foreach (westy_threat_list(WESTY_THREAT_PS_OPTIONS) as $name => $pattern) if ($says === null && westy_threat_matches("^(?:$pattern)$", $word)) $says = $name;
        if ($says === null && in_array($word, explode(' ', WESTY_THREAT_OPTIONS), true)) $says = "-$word";
        if ($says === null) ++$others; else $options[$says] = $says;
    }
    if ($others > 0) $options[] = "$others others";
    if ($options !== []) $out[] = 'options: ' . implode(', ', $options);
    preg_match_all('~' . westy_threat_pattern(WESTY_THREAT_NAMED) . '~u', $rest, $m);
    if ($m[1] !== []) $out[] = 'also names: ' . implode(', ', array_map(static fn(string $name): string => "$name.exe", array_unique(array_slice($m[1], 0, 8))));
    preg_match_all('~' . westy_threat_pattern(WESTY_THREAT_FILE) . '~u', $rest, $m, PREG_SET_ORDER);
    foreach ($m as [, $path, $kind]) $files[] = "a .$kind file " . westy_threat_place($path);
    if ($files !== []) $out[] = 'files: ' . implode(', ', array_unique(array_slice($files, 0, 5)));
    foreach (westy_threat_list(WESTY_THREAT_MENTIONS) as $says => $pattern) if (westy_threat_matches($pattern, $text)) $mentions[] = $says;
    if ($mentions !== []) $out[] = 'mentions: ' . implode(', ', $mentions);
    $web = preg_match_all('~[a-z]{3,5}://~', $text);
    if ($web > 0) $out[] = "web addresses: $web";
    return $out === [] ? 'nothing that is on a list' : implode('; ', $out);
}

/** The same for Windows PowerShell. $mentions: how many lines of that list the script has room for. Without it only names and places of files. */
function westy_threat_describe_ps(?int $mentions): string
{
    $list = static fn(string $lines): string => implode(',', array_map(static fn(string $says, string $pattern): string => endpoint_shell_literal($says) . ',' . endpoint_shell_literal($pattern),
        array_keys(westy_threat_list($lines)), westy_threat_list($lines)));
    // The names stand in the script once.
    $text = static fn(string $pattern): string => str_replace(['@PROGRAMS@', '@FILES@'], ["'+(\$known -join '|')+'", "'+\$files+'"], '(' . endpoint_shell_literal($pattern) . ')');
    $script = WESTY_THREAT_PS_PLACE . ($mentions !== null ? "\n" . WESTY_THREAT_PS_SAY : '');
    return str_replace(['@PLACES@', '@KNOWN@', '@KINDS@', '@OPTIONS@', '@PSOPTIONS@', '@MENTIONS@', '@COMMAND@', '@OPTION@', '@NAMED@', '@FILE@'],
        [$list(WESTY_THREAT_PLACES), WESTY_THREAT_PROGRAMS, WESTY_THREAT_FILES, WESTY_THREAT_OPTIONS, $list(WESTY_THREAT_PS_OPTIONS), $list(implode("\n", array_slice(explode("\n", WESTY_THREAT_MENTIONS), 0, $mentions))),
            endpoint_shell_literal(WESTY_THREAT_COMMAND), endpoint_shell_literal(WESTY_THREAT_OPTION), $text(WESTY_THREAT_NAMED), $text(WESTY_THREAT_FILE)], $script);
}

const WESTY_THREAT_PS_PLACE = <<<'PS'
$places=@PLACES@
$known='@KNOWN@'.Split(' ');$files='@KINDS@'
function Low($v){("$v" -creplace '[\x00-\x20\x7f\xa0]+',' ' -creplace '[\u2013-\u2015]','-').Trim(' ').ToLowerInvariant()}
function First($list,$t,$whole){for($i=0;$i -lt $list.Count;$i+=2){if($t -cmatch $(if($whole){'^(?:'+$list[$i+1]+')$'}else{$list[$i+1]})){return $list[$i]}}}
function Place($p){$x=First $places ((Low $p).Trim(' "''(&@') -creplace '^\\\\\?\\(?!unc\\)|^\\\?\?\\');if($x){$x}else{'in another folder'}}
function Known($p){$n=(Low $p) -creplace '^.*[\\/]' -creplace '(?:\.exe)?[,;"'']*$';if($known -ccontains $n){"$n.exe"}else{'something else'}}
function Kind($p){if((Low $p) -cmatch "\.($files)$"){"a .$($matches[1]) file"}else{'a file of another kind'}}
PS;

const WESTY_THREAT_PS_SAY = <<<'PS'
$options='@OPTIONS@'.Split(' ')
$short=@PSOPTIONS@
$mentions=@MENTIONS@
function Say($v,$script){
$t=Low $v;$rest=$t;if(!$t){return 'nothing'}
$o=@();$see=@();$more=0
function Find($p){[regex]::Matches($rest,$p)}
if(!$script){$g=[regex]::Match($t,@COMMAND@).Groups;$p=$g[1].Value+$g[2].Value+$g[3].Value;$rest=$g[4].Value;$o+="$(Known $p) $(Place $p)"}
foreach($m in Find @OPTION@){$w=$m.Groups[1].Value;$x=$null
if($t -cmatch 'powershell|pwsh'){$x=First $short $w 1}
if(!$x -and $options -ccontains $w){$x="-$w"}
if(!$x){$more++}elseif($see -cnotcontains $x){$see+=$x}}
if($more){$see+="$more others"}
if($see){$o+='options: '+($see -join ', ')}
$x=@(Find @NAMED@|ForEach-Object{$_.Groups[1].Value+'.exe'}|Select-Object -Unique -First 8);if($x){$o+='also names: '+($x -join ', ')}
$x=@(Find @FILE@|ForEach-Object{"a .$($_.Groups[2].Value) file $(Place $_.Groups[1].Value)"}|Select-Object -Unique -First 5);if($x){$o+='files: '+($x -join ', ')}
$x=@(for($i=0;$i -lt $mentions.Count;$i+=2){if($t -cmatch $mentions[$i+1]){$mentions[$i]}});if($x){$o+='mentions: '+($x -join ', ')}
$rest=$t;$x=@(Find '[a-z]{3,5}://').Count;if($x){$o+="web addresses: $x"}
if($o){$o -join '; '}else{'nothing that is on a list'}}
PS;

/* ── The free text that still goes to an AI: names, and paths of files ── */

/** Words that announce a secret. */
const WESTY_THREAT_SECRET_WORD = '(?:passw(?:or)?ds?|(?<![a-z])pass(?!thru|ive|port)(?:phrases?|codes?|keys?)?|pwd|secrets?|tokens?|authorization|bearer|(?<![a-z])creds?|credentials?|securestring|cookies?|enrollkey|(?:api|access|account|shared|private|encryption|signing|client).?keys?)';

const WESTY_THREAT_HIDDEN = '[hidden from here on: it may be a password]';

/**
 * A name can hold a secret by mistake. After a word that announces one nothing is shown any more: where it ends is not guessed.
 * Commands never come here, they are described.
 */
function westy_threat_hide(string $text): string
{
    $text = mb_scrub($text, 'UTF-8');
    foreach ([
        ['(://)\S*@', '$1***@'],
        ['(?<![A-Za-z0-9+/])(?![0-9a-fA-F]+(?![A-Za-z0-9+/=]))(?=[A-Z0-9+/]*[a-z])(?=[a-z0-9+/]*[A-Z])(?=[A-Za-z+/]*[0-9])[A-Za-z0-9+/]{40,}={0,2}|\beyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?', '[encoded text]'],
        ['(?is)(' . WESTY_THREAT_SECRET_WORD . '(?:[\w-]*(?:\s*(?!\[hidden )[^\w\s.\\\\/)\]-]|\\\\+["\'])|(?:[_-][\w-]*)?\s+(?=\S)(?!(?:access|dump(?:ing|ed|er)?|manipulation|theft|steal(?:ing|ers?)|harvest(?:ing|er)|guard|stores|spraying|guessing|cracking|polic(?:y|ies)|filters?|providers?|managers?|impersonation|the (?:hash|ticket|key))\b|(?<=credentials )(?:from|in|and|or|were|stored)\b))'
            . '|(?<!\w)[-/]{1,2}[\w-]{0,40}?' . WESTY_THREAT_SECRET_WORD . '[\w-]*\s)(?=.).*', '$1' . WESTY_THREAT_HIDDEN],
    ] as [$what, $instead]) {
        $text = preg_replace('~' . $what . '~u', $instead, $text);
        if ($text === null) return '[too long to look for passwords, so not shown]';
    }
    return $text;
}

/** One line, without what may be a secret, of at most $max characters. */
function westy_threat_line(string $text, int $max): string
{
    $text = westy_threat_hide(trim(preg_replace('/[\s\p{C}]+/u', ' ', mb_scrub($text, 'UTF-8')) ?? ''));
    return mb_strlen($text) > $max ? mb_substr($text, 0, $max) . '...[cut]' : $text;
}

/** The name or the path of a file, without the name of the user's folder. What looks like more than that is only described. */
function westy_threat_path(string $path, int $max): string
{
    $path = trim(preg_replace('/[\s\p{C}]+/u', ' ', mb_scrub($path, 'UTF-8')) ?? '');
    if ($path === '') return '';
    if (preg_match('~^(?:[A-Za-z]:(?=\\\\))?[^/:*?"\'<>|=;@%]*$~u', $path) !== 1 || preg_match('~ [-/]\w|\.(?:' . WESTY_THREAT_FILES . ') ~i', $path) === 1) return 'not shown, it is no plain file name: ' . westy_threat_known($path) . ' ' . westy_threat_place($path);
    return westy_threat_line((string)preg_replace('~' . WESTY_THREAT_USER_FOLDER . '~iu', '$1(user)', $path), $max);
}

/** A network address: the numbers, or the name of the computer. Never what else stands in a web address. */
function westy_threat_address(string $address): string
{
    $address = trim($address);
    if (filter_var($address, FILTER_VALIDATE_IP) !== false) return $address;
    return preg_match('~^(?:[a-z][a-z0-9+.-]{1,9}://)?((?:[a-z0-9_-]{1,40}\.){1,8}[a-z0-9-]{1,24})(?::\d{1,5})?(?:[/?#][^@]*)?$~iD', $address, $m) === 1 ? $m[1] : 'not shown, it is no plain address';
}

/** Which part of the registry a key belongs to. */
function westy_threat_key(string $path): string
{
    $path = westy_threat_low($path);
    $whose = match (true) {
        westy_threat_matches('^(?:hkey_local_machine|hklm|\\\\registry\\\\machine)', $path) => ' of the computer',
        westy_threat_matches('^(?:hkey_users|hku|hkey_current_user|hkcu|\\\\registry\\\\user)', $path) => ' of a user',
        default => '',
    };
    foreach (['\\\\currentversion\\\\(?:policies\\\\explorer\\\\)?run' => 'what starts at sign-in', '\\\\winlogon' => 'the sign-in settings', 'image file execution options' => 'programs that run instead of others',
        '\\\\services\\\\' => 'services', 'windows defender' => 'the settings of Microsoft Defender', '\\\\taskcache' => 'scheduled tasks', '\\\\policies\\\\' => 'policies', '\\\\uninstall' => 'installed programs',
        '\\\\control\\\\lsa|\\\\(?:sam|security)\\\\' => 'the sign-in data of Windows', '\\\\classes\\\\' => 'what opens which file'] as $pattern => $says) {
        if (westy_threat_matches($pattern, $path)) return $says . $whose;
    }
    return 'another part' . $whose;
}

/** The name of a registry value from the list, else "something else". */
function westy_threat_value(string $name): string
{
    foreach (['Shell', 'Userinit', 'Debugger', 'AppInit_DLLs', 'ImagePath', 'ServiceDll', 'Start', 'DisableAntiSpyware', 'DisableRealtimeMonitoring', 'EnableLUA', '(Default)'] as $known) if (strcasecmp($known, trim($name)) === 0) return $known;
    return 'something else';
}

/**
 * A sentence of Bitdefender. It can repeat a command, so only plain words, short numbers and names of programs stay. After the
 * first option or quotation mark nothing does.
 */
function westy_threat_story(string $text, int $max): string
{
    $text = westy_threat_hide(trim(preg_replace('/[\s\p{C}]+/u', ' ', mb_scrub($text, 'UTF-8')) ?? ''));
    $out = [];
    foreach (explode(' ', $text) as $word) {
        if (preg_match('~^\(?[-/–—―]+[\p{L}\d]|["`“”„«»=]|^\(?[\'‘’]~u', $word) === 1) { $out[] = '[the rest is not shown]'; break; }
        $plain = preg_match('~^\(?(?:\p{L}{1,30}(?:[\'’-]\p{L}{1,30}){0,3}|\d{1,4}|T\d{4}(?:\.\d{3})?|[\w-]{1,40}\.(?:exe|dll|sys|ps1|bat|cmd|vbs|js|msi|lnk))\)?[.,;:!?]?$~iu', $word) === 1;
        if ($plain || end($out) !== '[...]') $out[] = $plain ? $word : '[...]';
    }
    $text = implode(' ', $out);
    return mb_strlen($text) > $max ? mb_substr($text, 0, $max) . '...[cut]' : $text;
}
