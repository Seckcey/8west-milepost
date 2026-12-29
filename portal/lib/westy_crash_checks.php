<?php
/**
 * What Windows recorded about blue screens, for Westy. He asks for the check by its name and Milepost writes the script, so he never
 * copies one. It only reads. A crash file holds memory of the computer: the file, its memory and its stack never leave the computer,
 * only the facts in westy_crash_form() do.
 */
declare(strict_types=1);
require_once __DIR__ . '/westy_threat_checks.php';
require_once __DIR__ . '/westy_memory_test.php';

/** The names Westy can ask for, and what each shows. */
function westy_crash_checks(): array
{
    return ['crash_dumps' => 'Blue screens: the time, stop code and parameters of the newest crash files and of crashes in the System log, and the driver when a crash file shows one. Reads only; no memory contents leave the computer.'];
}

/** For the planner, next to the other checks. */
function westy_crash_instruction(): string
{
    return 'Named checks: put [{"check":"crash_dumps"}] in probe_script, with nothing else in it, and Milepost runs its own reviewed script. '
        . json_encode(westy_crash_checks(), JSON_UNESCAPED_SLASHES)
        . ' Use it for blue screens, stop codes and unexplained restarts, instead of a script of your own that opens crash files. In its answer "how" says how far a driver can be trusted: '
        . 'named or pointed into by Windows, or found at the crash address, is strong, one that a parameter points into or that is seen on the stack is only a hint, and a part of Windows is seldom the cause. '
        . 'Several different stop codes on one computer suggest memory or other hardware; say that this is a lead and not proof.';
}

/** What the computer may send. The server adds words to it, and Westy is shown 4,000 bytes. */
const WESTY_CRASH_SENT = 2900;

/** The script for [{"check":"crash_dumps"}] or [{"check":"memory_test"}], or null when it is something else. Throws when it is that form but not allowed. */
function westy_crash_check_compile(mixed $probeScript): ?string
{
    if (!is_string($probeScript) || !str_starts_with($probeScript = trim($probeScript), '[')) return null;
    $list = json_decode($probeScript, true, 8);
    if (!is_array($list) || array_filter($list, static fn(mixed $one): bool => is_array($one) && array_key_exists('check', $one)) === []) return null;
    if (!array_is_list($list) || count($list) !== 1) throw new InvalidArgumentException('ask for one named check at a time, as a list with one entry');
    if (!is_string($list[0]['check']) || !isset((westy_crash_checks() + westy_memory_checks())[$list[0]['check']])) throw new InvalidArgumentException('there is no named check like this');
    if (count($list[0]) !== 1) throw new InvalidArgumentException('a named check takes nothing but its name');
    return $list[0]['check'] === 'memory_test' ? westy_memory_script('schedule') : westy_crash_check_script();
}

function westy_crash_check_script(): string
{
    static $built = null;
    if ($built !== null) return $built;
    $script = implode("\n", [WESTY_THREAT_PS_START, WESTY_THREAT_PS_PLAIN, WESTY_THREAT_PS_LOG, WESTY_CRASH_PS, 'Emit']);
    // A Windows checkout gives this file other line ends. The bytes are compared, so they must be the same everywhere.
    return $built = strtr(str_replace(["\r", '@CHECK@', '@MAX@'], ['', 'crash_dumps', (string)WESTY_CRASH_SENT], $script), WESTY_THREAT_PS_SHORT);
}

/** 'crash:crash_dumps' when these bytes are exactly the script that Milepost writes, else null. */
function westy_crash_check_identity(string $script): ?string
{
    return hash_equals(westy_crash_check_script(), $script) ? 'crash:crash_dumps' : null;
}

/**
 * One: one crash file. The first 0x2000 bytes are the same in every 64-bit crash file. Only a small one (type 4) has the part after it:
 * a list of the loaded drivers, their names, and the stack. Every place in the file comes from the file, so Bytes checks each.
 * Hit: the number of the driver that an address is in. A name is only taken from the names of the listed drivers, never from another place.
 * About: ($drv, because Part has a $name of its own) what the file of a driver says about itself now. Is: there, on a fixed drive, and no link on the way.
 */
const WESTY_CRASH_PS = <<<'PS'
$w=$env:SystemRoot;$about=[ordered]@{};$stamp=@{};$seen=@{};$paths=@{};$rows=New-Object Collections.ArrayList
function U4($x,$o){[BitConverter]::ToUInt32($x,$o)}
function U8($x,$o){[BitConverter]::ToUInt64($x,$o)}
function Bytes($s,[long]$at,[long]$n){
if($n -lt 1 -or $at -lt 0 -or $at+$n -gt $s.Length){throw '!cut off'}
$x=New-Object byte[] $n;$null=$s.Seek($at,'Begin');$g=0
while($g -lt $n){$k=$s.Read($x,$g,$n-$g);if($k -lt 1){throw '!cut off'};$g+=$k}
,$x}
function Text($s,[long]$at){
$n=U4 (Bytes $s $at 4) 0
if($n -lt 1 -or $n -gt 260){throw '!cut off'}
$t=([Text.Encoding]::Unicode.GetString((Bytes $s ($at+4) ($n*2))).Trim([char]0) -split '[\\/]')[-1].ToLower()
if($t -match '^[a-z0-9_.-]{1,60}$'){$t}else{throw '!cut off'}}
function Is($p){try{$k=Plain $p}catch{return $false};if(!$k){throw '!a link'};$true}
function Open($p){if(!(Is $p)){throw '!cut off'};[IO.File]::Open($p,'Open','Read','ReadWrite,Delete')}
function Hex($v){'{0:x}' -f $v}
function Find($name){
foreach($p in "$w\System32\drivers\$name","$w\System32\$name"){if(Is $p){return $p}}
if(!$paths.Count){$paths['']='';$k=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
foreach($x in $k.GetSubKeyNames()){if(!(Left 30)){break};$q=$k.OpenSubKey($x);if($q){$v="$($q.GetValue('ImagePath'))" -replace '^\\\?\?\\','' -replace '^\\?SystemRoot\\',"$w\" -replace '^System32\\',"$w\System32\";$q.Dispose();if($v -like '*.sys'){$paths[$v.Split('\')[-1].ToLower()]=$v}}}}
$p=$paths[$name];if($p -and (Is $p)){$p}}
function About($drv){
if($about.Contains($drv)){return}
$a=[ordered]@{name=$drv};$about[$drv]=$a
Part 'Driver files' {
$p=Find $drv;if(!$p){return}
$a.changed=Utc ([IO.File]::GetLastWriteTimeUtc($p))
$f=Open $p
try{$stamp[$drv]=U4 (Bytes $f ((U4 (Bytes $f 0x3c 4) 0)+8) 4) 0}finally{$f.Dispose()}
if($p -notlike "$w\System32\*" -and $p -notlike "$env:ProgramFiles\*"){return}
$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($p);$c="$($v.CompanyName)".Trim()
if($c -match '^[\p{L}\p{N} .,&()+-]{1,50}$'){$a.company=$c}
if($v.FileVersion){$a.version='{0}.{1}.{2}.{3}' -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart}}}
function Ours($m){$about[$m].company -match '^Microsoft '}
function Drivers($s,$h,$row){
$t=Bytes $s 0x2000 0x48
$at=U4 $t 0x30;$n=U4 $t 0x34;$pool=U4 $t 0x38;$pn=U4 $t 0x3c
if($n -lt 1 -or $n -gt 2000 -or ([long]$pool-$at) -ne $n*0x90 -or $pn -gt 0x100000){throw '!another form'}
$d=Bytes $s $at ($n*0x90);$z=New-Object IO.MemoryStream(,(Bytes $s $pool $pn))
$base=New-Object uint64[] $n;$of=New-Object int[] $n
for($i=0;$i -lt $n;$i++){$base[$i]=U8 $d ($i*0x90+0x38);$of[$i]=$i}
[Array]::Sort($base,$of)
function Hit($v){$k=[Array]::BinarySearch($base,$v);if($k -lt 0){$k=-$k-2};if($k -ge 0 -and $v-$base[$k] -lt (U4 $d ($of[$k]*0x90+0x48))){$of[$k]}else{-1}}
function Name($i){Text $z ([long](U4 $d ($i*0x90))-$pool)}
function Say($i){$m=Name $i;About $m
if($stamp[$m] -and $stamp[$m] -ne (U4 $d ($i*0x90+0x88)) -and !(Ours $m)){$row.changed=(@("$($row.changed)".Split('|')|Where-Object{$_})+$m|Select-Object -Unique) -join '|'}
$m}
$k=U4 $t 0x40;if($k){Part 'Drivers in a crash file' {$m=Text $s $k;for($i=0;$i -lt $n -and (Left 25);$i++){if((Name $i) -eq $m){$row.named=Say $i;break}}}}
1..4|ForEach-Object{$i=Hit (U8 $h (0x38+8*$_));if($i -ge 0){$row["in$_"]=Say $i}}
$size=U4 $t 0x2c;if($size -lt 8 -or ($row.named,$row.in2,$row.in3,$row.in4|Where-Object{$_ -and !(Ours $_)})){return}
$c=Bytes $s (U4 $t 0x28) ([Math]::Min($size,0x8000));$had=@{};$on=@();$low=$base[0]
for($o=0;$o+8 -le $c.Length -and $on.Count -lt 5;$o+=8){
$v=[BitConverter]::ToUInt64($c,$o);if($v -lt $low -or $had[$v]){continue}
$had[$v]=1;if(!(Left 25)){throw '!only partly read, it took too long'}
$i=Hit $v;if($i -lt 0 -or $had[$i]){continue}
$had[$i]=1;$m=Say $i;if(!(Ours $m)){$on+=$m}}
if($on){$row.stack=$on -join '|'}}
function One($p,$deep){
$s=Open $p
try{
$h=Bytes $s 0 0x2000
if([Text.Encoding]::ASCII.GetString($h,0,8) -cne 'PAGEDU64'){throw '!not a 64 bit crash file'}
$row=[ordered]@{at=Utc ([DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($h,0xfa8)));up_minutes=[long][Math]::Floor((U8 $h 0x1030)/6e8);build=U4 $h 0xc;code=(Hex (U4 $h 0x38)) -replace '^100000(..)$','$1'}
1..4|ForEach-Object{$row["p$_"]=Hex (U8 $h (0x38+8*$_))}
$seen["$($row.code) $($row.p1) $($row.p2) $($row.p3) $($row.p4)"]=1
if($deep -and (U4 $h 0xf98) -eq 4){Part 'Drivers in a crash file' {Drivers $s $h $row}}
$row}finally{$s.Dispose()}}
Part 'Crash settings' {
$c=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
$r.saves=[int]$c.CrashDumpEnabled
$r.usual_folder=!$c.MinidumpDir -or [Environment]::ExpandEnvironmentVariables($c.MinidumpDir).TrimEnd('\') -eq "$w\Minidump"}
Part 'Crash files' {if(!(Is "$w\Minidump")){return}
$all=@((New-Object IO.DirectoryInfo "$w\Minidump").GetFiles('*.dmp')|Sort-Object LastWriteTimeUtc -Descending)
$r.small_files=$all.Count
foreach($f in $all|Select-Object -First 10){if(!(Left 20)){throw '!only partly read, it took too long'};Part 'One crash file' {[void]$rows.Add((One $f.FullName $true))}}}
Put 'crashes' $rows 10
Part 'The full crash file' {if(Is "$w\MEMORY.DMP"){$r.full_file=One "$w\MEMORY.DMP" $false}}
$ev=@(Log 'System' "Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001" 365 40 40)
$r.log_crashes=$ev.Count
$old=foreach($e in $ev){if("$($e.Properties[0].Value)" -match '^0x([0-9a-f]+) \(0x([0-9a-f]+), 0x([0-9a-f]+), 0x([0-9a-f]+), 0x([0-9a-f]+)\)'){
$q=1..5|ForEach-Object{$z=$matches[$_].TrimStart('0');if($z){$z}else{'0'}};$q[0]=$q[0] -replace '^100000(..)$','$1'
if(!$seen["$q"]){[ordered]@{logged=Utc $e.TimeCreated;code=$q[0];p1=$q[1];p2=$q[2];p3=$q[3];p4=$q[4]}}}}
Put 'only_in_log' $old 15
$used=@($rows|ForEach-Object{$_.named,$_.in1,$_.in2,$_.in3,$_.in4;"$($_.stack)".Split('|')})
Put 'drivers' @($about.Values|Where-Object{$used -contains $_.name}) 12
PS;

/** Whether this check ran, also in the words of an earlier release: a job can be out while Milepost is updated. Its answer is read by the form either way. */
function westy_crash_check_ran(string $script): bool
{
    return str_contains($script, "\$r=[ordered]@{check='crash_dumps';");
}

/** Why a part could not be read, in our own words after "!" or the kind of the error. */
const WESTY_CRASH_PARTS = ['Driver files', 'Drivers in a crash file', 'Crash settings', 'Crash files', 'One crash file', 'The full crash file', 'Log System', 'Everything'];
const WESTY_CRASH_REASONS = 'cut off|a link|another form|not a 64 bit crash file|' . WESTY_THREAT_REASONS;

/** The form of the answer: numbers, times and patterns. Only the company is chosen by the maker of a driver. */
function westy_crash_form(): array
{
    $driver = '[a-z0-9_.-]{1,60}';
    $hex = '[0-9a-f]{1,16}';
    $stop = ['code' => '[0-9a-f]{1,8}', 'p1' => $hex, 'p2' => $hex, 'p3' => $hex, 'p4' => $hex];
    $file = ['at' => 'time', 'up_minutes' => 'number', 'build' => 'number'] + $stop;
    return [
        'saves' => 'number', 'usual_folder' => 'yes/no', 'small_files' => 'number', 'log_crashes' => 'number',
        'crashes' => [$file + ['named' => $driver, 'in1' => $driver, 'in2' => $driver, 'in3' => $driver, 'in4' => $driver, 'stack' => "$driver(?:\\|$driver){0,4}", 'changed' => "$driver(?:\\|$driver){0,9}"]],
        'full_file' => $file,
        'only_in_log' => [['logged' => 'time'] + $stop],
        'drivers' => [['name' => $driver, 'company' => '[\p{L}\p{N} .,&()+-]{1,50}', 'version' => '\d{1,5}(?:\.\d{1,5}){3}', 'changed' => 'time']],
    ];
}

/** Stop codes by Microsoft's names. The number is the parameter that Microsoft describes as the address of the code that failed, 0 when none is. */
function westy_crash_codes(): array
{
    return [
        'a' => ['IRQL_NOT_LESS_OR_EQUAL', 4], '1a' => ['MEMORY_MANAGEMENT', 0], '1e' => ['KMODE_EXCEPTION_NOT_HANDLED', 2], '24' => ['NTFS_FILE_SYSTEM', 0],
        '3b' => ['SYSTEM_SERVICE_EXCEPTION', 2], '4e' => ['PFN_LIST_CORRUPT', 0], '50' => ['PAGE_FAULT_IN_NONPAGED_AREA', 3], '77' => ['KERNEL_STACK_INPAGE_ERROR', 0],
        '7a' => ['KERNEL_DATA_INPAGE_ERROR', 0], '7b' => ['INACCESSIBLE_BOOT_DEVICE', 0], '7e' => ['SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', 2], '7f' => ['UNEXPECTED_KERNEL_MODE_TRAP', 0],
        '8e' => ['KERNEL_MODE_EXCEPTION_NOT_HANDLED', 2], '9c' => ['MACHINE_CHECK_EXCEPTION', 0], '9f' => ['DRIVER_POWER_STATE_FAILURE', 0], 'be' => ['ATTEMPTED_WRITE_TO_READONLY_MEMORY', 0],
        'c1' => ['SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION', 0], 'c2' => ['BAD_POOL_CALLER', 0], 'c4' => ['DRIVER_VERIFIER_DETECTED_VIOLATION', 0], 'c5' => ['DRIVER_CORRUPTED_EXPOOL', 4],
        'd1' => ['DRIVER_IRQL_NOT_LESS_OR_EQUAL', 4], 'e2' => ['MANUALLY_INITIATED_CRASH', 0], 'ef' => ['CRITICAL_PROCESS_DIED', 0], 'f4' => ['CRITICAL_OBJECT_TERMINATION', 0],
        'f7' => ['DRIVER_OVERRAN_STACK_BUFFER', 0], 'fc' => ['ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY', 0], '101' => ['CLOCK_WATCHDOG_TIMEOUT', 0], '80' => ['NMI_HARDWARE_FAILURE', 0], '109' => ['CRITICAL_STRUCTURE_CORRUPTION', 0],
        '113' => ['VIDEO_DXGKRNL_FATAL_ERROR', 0], '116' => ['VIDEO_TDR_FAILURE', 2], '119' => ['VIDEO_SCHEDULER_INTERNAL_ERROR', 0], '124' => ['WHEA_UNCORRECTABLE_ERROR', 0],
        '12b' => ['FAULTY_HARDWARE_CORRUPTED_PAGE', 0], '133' => ['DPC_WATCHDOG_VIOLATION', 0], '139' => ['KERNEL_SECURITY_CHECK_FAILURE', 0], '13a' => ['KERNEL_MODE_HEAP_CORRUPTION', 0],
        '154' => ['UNEXPECTED_STORE_EXCEPTION', 0], '19' => ['BAD_POOL_HEADER', 0], 'c000021a' => ['WINLOGON_FATAL_ERROR', 0],
    ];
}

/** Codes that often come from memory, disk or processor. A lead, never proof. */
const WESTY_CRASH_HARDWARE = ['1a', '4e', '50', '77', '7a', '80', '9c', '101', '124', '12b', '154'];

/** The strongest thing a crash file says about the driver, and how strong that is. */
function westy_crash_driver(array $crash, array $windows): array
{
    $param = (westy_crash_codes()[$crash['code'] ?? ''] ?? [null, 0])[1];
    $at = $param > 0 ? ($crash["in$param"] ?? null) : null;
    foreach ([[$crash['named'] ?? null, 'named by Windows'], [$at, ($crash['code'] ?? '') === '116' ? 'Windows points into it as the responsible driver' : 'found at the crash address']] as [$name, $how]) {
        if ($name !== null && !isset($windows[$name])) return ['driver' => $name, 'how' => $how];
    }
    // A part of Windows is where a crash shows, and seldom why. What else was on the stack tells more.
    $part = $crash['named'] ?? $at;
    // Another parameter that points into a driver. The computer does not search the stack then, so this must not be lost.
    foreach (['in2', 'in3', 'in4'] as $in) if (isset($crash[$in]) && !isset($windows[$crash[$in]])) return ['driver' => $crash[$in], 'how' => 'a parameter of the crash points into it, a hint'] + ($part === null ? [] : ['part_of_windows' => $part]);
    if (isset($crash['stack'])) return ['driver' => str_replace('|', ', ', $crash['stack']), 'how' => 'only seen on the stack, a hint'] + ($part === null ? [] : ['part_of_windows' => $part]);
    return $part === null ? ['how' => 'no driver can be told'] : ['part_of_windows' => $part, 'how' => 'a part of Windows, seldom the cause'];
}

/** What the check answered, before it is stored in the case and any AI reads it: read by its form, and with the stop codes in words. */
function westy_crash_answer(string $output, ?string $script = null): string
{
    $data = json_decode(trim($output), true, 16);
    if (!is_array($data) || ($data['check'] ?? null) !== 'crash_dumps') return westy_threat_no_answer($output, $script);
    $dropped = 0;
    $form = westy_crash_form();
    $got = westy_threat_form($data, ['now_utc' => 'time', 'left_out' => ['crashes' => 'number', 'only_in_log' => 'number', 'drivers' => 'number']] + $form, $dropped, ['check', 'not_read']);
    // Windows' own files, and the kernel and its like even when their maker could not be read.
    $windows = array_fill_keys(['ntoskrnl.exe', 'ntkrnlmp.exe', 'ntkrnlpa.exe', 'hal.dll', 'win32k.sys', 'win32kbase.sys', 'win32kfull.sys', 'dxgkrnl.sys', 'dxgmms2.sys', 'watchdog.sys', 'fltmgr.sys', 'ntfs.sys', 'ndis.sys', 'tcpip.sys'], true);
    foreach ($got['drivers'] ?? [] as $driver) if (isset($driver['name']) && preg_match('/\AMicrosoft /', (string)($driver['company'] ?? '')) === 1) $windows[$driver['name']] = true;
    $words = static function (array $row): array {
        $code = (string)($row['code'] ?? '');
        $out = ['stop_code' => $code === '' ? 'not read' : '0x' . $code . ' ' . (westy_crash_codes()[$code][0] ?? '(no name in our list)')];
        if (in_array($code, WESTY_CRASH_HARDWARE, true)) $out['often_hardware'] = true;
        return $out + ['parameters' => implode(', ', array_map(static fn(int $n): string => '0x' . ($row["p$n"] ?? '?'), [1, 2, 3, 4]))];
    };
    $time = static fn(array $row): array => ['at_utc' => $row['at'] ?? null, 'running_for_minutes' => $row['up_minutes'] ?? null, 'windows_build' => $row['build'] ?? null];
    $notes = is_array($data['not_read'] ?? null) ? array_slice(array_values($data['not_read']), 0, 8) : [];
    $out = ['check' => 'crash_dumps', 'now_utc' => $got['now_utc'] ?? null,
        'windows_saves' => match ($got['saves'] ?? null) { null => 'not read', 0 => 'no crash files: this is switched off', 1 => 'a complete crash file', 2 => 'a crash file of the kernel', 3 => 'small crash files', 7 => 'an automatic crash file', default => 'another kind of crash file' }];
    if (($got['usual_folder'] ?? true) === false) $out['note'] = 'Small crash files are saved in another folder, which this check does not read.';
    $out += ['small_crash_files' => $got['small_files'] ?? 0, 'crashes_in_the_log_last_year' => $got['log_crashes'] ?? null,
        'crashes' => array_map(static fn(array $row): array => $time($row) + $words($row) + westy_crash_driver($row, $windows)
                + (isset($row['changed']) ? ['driver_files_changed_since' => str_replace('|', ', ', $row['changed'])] : []), $got['crashes'] ?? [])];
    $full = isset($got['full_file']['code']) ? $time($got['full_file']) + $words($got['full_file']) : null;
    if ($full !== null) $out['full_crash_file'] = $full;
    $out['only_in_the_log'] = array_map(static fn(array $row): array => ['logged_utc' => $row['logged'] ?? null] + $words($row), $got['only_in_log'] ?? []);
    // Who made a driver is what its file claims, so it is told as a claim.
    $out['drivers_now'] = array_map(static function (array $row): array {
        $company = $row['company'] ?? null;
        unset($row['company']);
        return $row + ($company === null ? [] : ['says_it_is_from' => $company]);
    }, $got['drivers'] ?? []);
    $out['not_read'] = array_map(westy_crash_note(...), $notes);
    if ($dropped > 0) $out['dropped_by_milepost'] = $dropped;
    $left = array_filter($got['left_out'] ?? []);
    // The words made it longer. What matters least goes first, the oldest of it before the rest, and how many went is always told: Windows'
    // own files, crashes that only the log knows, other drivers, and a crash file only when nothing else is left.
    for (;;) {
        // Most often it is the newest crash again, which need not be told twice. Told in full once that one had to go.
        if ($full !== null) $out['full_crash_file'] = array_filter($out['crashes'], static fn(array $row): bool => array_intersect_key($row, $full) === $full) === []
            ? $full : ['at_utc' => $full['at_utc'], 'same_crash_as' => 'the one of that time in crashes'];
        if ($left !== []) $out['left_out'] = $left;
        $json = json_encode($out, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        if (strlen($json) <= WESTY_THREAT_CHECK_ANSWER) return $json;
        $own = array_keys(array_filter($out['drivers_now'], static fn(array $row): bool => isset($windows[$row['name'] ?? ''])));
        if ($own !== []) {
            array_splice($out['drivers_now'], end($own), 1);
            $name = 'drivers';
        } elseif ($out['only_in_the_log'] !== []) {
            array_pop($out['only_in_the_log']);
            $name = 'only_in_log';
        } elseif ($out['drivers_now'] !== []) {
            array_pop($out['drivers_now']);
            $name = 'drivers';
        } elseif (count($out['crashes']) > 1) {
            array_pop($out['crashes']);
            $name = 'crashes';
        } else return '{"check":"crash_dumps","not_read":["Everything: the answer was too long"]}';
        $left[$name] = ($left[$name] ?? 0) + 1;
    }
}

/** What could not be read: the part and the reason, both from our own lists. */
function westy_crash_note(mixed $note): string
{
    $note = is_string($note) ? $note : '';
    foreach (WESTY_CRASH_PARTS as $part) if (str_starts_with($note, "$part: ")) {
        return "$part: " . (preg_match('~\A(?:' . WESTY_CRASH_REASONS . ')\z~', $why = substr($note, strlen($part) + 2)) === 1 ? $why : 'another error');
    }
    return 'Something else: another error';
}
