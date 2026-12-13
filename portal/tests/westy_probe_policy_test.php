<?php
/**
 * Phase 6.3 — Westy remote diagnostics: unit tests for lib/westy_probe_policy.php. CLI only.
 * FULLY HERMETIC and DB-FREE.
 *
 *   php portal/tests/westy_probe_policy_test.php
 *
 * Builds a unique private tree beneath the OS temp dir, copies the ACTUAL current
 * westy_probe_policy.php into it, and requires that COPY. The classifier is a standalone PURE
 * library (it requires nothing, calls no db()/cfg()/network/filesystem), so a clean pass here is
 * itself evidence the gate never reaches outside the process. The whole tree is torn down on
 * shutdown. It never touches the checkout's real config.
 *
 * What is pinned (spec docs/PHASE_6_3_WESTY_DIAGNOSTICS.md §2):
 *   A. the four read-only probes actually used in the 2026-09-01 PTSERVER reference session
 *      classify read_only (reproduced faithfully below — the session was run manually through the
 *      jobs channel; no transcript file exists in the repo);
 *   B. every mutating construct the spec names — Set-Service / Stop-Process / Remove-Item /
 *      New-Item / Set-Content / download cradles / Invoke-Expression / iex / -EncodedCommand /
 *      shutdown / msiexec / netsh and the rest of the §2 list — classifies mutating;
 *   C. empty, whitespace, garbage, and unrecognized-but-innocuous input classify unknown
 *      (fail closed; the permission layer treats unknown exactly like mutating);
 *   D. the spec's inert New-Object carve-outs (Random, Diagnostics.Stopwatch) do NOT count as
 *      mutating;
 *   E. the scrubber contract: strings/comments never trip the scan, but a $( ) subexpression
 *      inside a double-quoted string still executes in PowerShell and MUST classify mutating.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$FIXTURE_PREFIX = 'mp-p63wp-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $FIXTURE_PREFIX . bin2hex(random_bytes(9));

$hermetic_rmtree = static function (string $dir) use ($tmpParent, $FIXTURE_PREFIX): void {
    if ($dir === '') return;
    if (is_link($dir)) return;                                   // never delete through a symlinked root
    $real = realpath($dir);
    if ($real === false) return;
    $realN   = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;            // must be strictly BELOW the temp parent
    if (strlen($realN) <= strlen($parentN) + 1) return;
    if (strncmp(basename($realN), $FIXTURE_PREFIX, strlen($FIXTURE_PREFIX)) !== 0) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $p) {
        $path = $p->getPathname();
        if (is_link($path) || $p->isFile()) { @unlink($path); }
        elseif ($p->isDir()) { @rmdir($path); }
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($hermetic_rmtree, $root): void { $hermetic_rmtree($root); });

if (!@mkdir($root, 0700, true) || !@mkdir($root . '/portal/lib', 0700, true)) {
    fwrite(STDERR, "could not create the private fixture tree\n"); exit(2);
}
echo "MP_TEMP_ROOT=$root\n";   // the repo guard asserts this path no longer exists after the process exits.

$portalDir = dirname(__DIR__);
if (!@copy($portalDir . '/lib/westy_probe_policy.php', $root . '/portal/lib/westy_probe_policy.php')) {
    fwrite(STDERR, "copy failed: westy_probe_policy.php\n"); exit(2);
}

require_once $root . '/portal/lib/westy_probe_policy.php';   // the COPY, confined to the private temp tree

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}
function cls(string $script): string { $r = westy_probe_classify($script); return $r['class']; }
function hits(string $script): array { $r = westy_probe_classify($script); return $r['hits']; }

echo "westy probe policy: read-only classifier\n";

/* ── A. The four 2026-09-01 PTSERVER probes classify read_only ─────────────────────────────── */

// 1. RAM / uptime report (Get-CimInstance Win32_OperatingSystem) + Get-PhysicalDisk table.
$probeRamUptimeDisk = <<<'PS'
$os = Get-CimInstance Win32_OperatingSystem
$totalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$freeGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
$up      = (Get-Date) - $os.LastBootUpTime
Write-Output ("RAM total GB: {0}  free GB: {1}" -f $totalGB, $freeGB)
Write-Output ("Uptime: {0} days, {1} hours" -f $up.Days, $up.Hours)
Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, @{n='SizeGB';e={[math]::Round($_.Size / 1GB, 1)}} | Format-Table -AutoSize
PS;

// 2. System-log error-ID sweep (Get-WinEvent -FilterHashtable).
$probeEventSweep = <<<'PS'
$ids = 41, 1074, 6008, 1001, 7034
Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2} -MaxEvents 500 |
    Where-Object { $ids -contains $_.Id } |
    Group-Object Id |
    Sort-Object Count -Descending |
    Select-Object Count, Name |
    Format-Table -AutoSize
PS;

// 3. Top CPU / memory tables (Get-Process) + Get-Service WSearch/SysMain/WinDefend.
$probeProcSvc = <<<'PS'
Write-Output 'Top CPU consumers'
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, CPU | Format-Table -AutoSize
Write-Output 'Top memory consumers'
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 Name, Id, WorkingSet64 | Format-Table -AutoSize
Get-Service WSearch, SysMain, WinDefend | Select-Object Name, Status, StartType | Format-Table -AutoSize
PS;

// 4. SQL-service inventory + registry READS via Get-ItemProperty under HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server.
$probeSqlInventory = <<<'PS'
Get-Service | Where-Object { $_.Name -like 'MSSQL*' -or $_.DisplayName -like '*SQL Server*' } |
    Select-Object Name, DisplayName, Status, StartType | Format-Table -AutoSize
$sqlRoot = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
if (Test-Path $sqlRoot) {
    Get-ItemProperty $sqlRoot | Select-Object InstalledInstances | Format-List
    $instKey = "$sqlRoot\Instance Names"
    if (Test-Path $instKey) {
        Get-ChildItem $instKey | ForEach-Object { Get-ItemProperty $_.PSPath }
    }
}
PS;

foreach ([
    'probe 1: RAM/uptime + physical disks' => $probeRamUptimeDisk,
    'probe 2: System-log error-ID sweep'   => $probeEventSweep,
    'probe 3: top CPU/memory + services'   => $probeProcSvc,
    'probe 4: SQL inventory + HKLM reads'  => $probeSqlInventory,
] as $name => $script) {
    $r = westy_probe_classify($script);
    t("A: $name => read_only", $r['class'] === 'read_only');
    t("A: $name => no hits", $r['hits'] === []);
}

/* ── B. Mutating constructs (spec §2 list) classify mutating ───────────────────────────────── */
foreach ([
    'Set-Service'        => 'Set-Service WSearch -StartupType Disabled',
    'Stop-Process'       => 'Stop-Process -Name sqlservr -Force',
    'Remove-Item'        => "Remove-Item 'C:\\Temp\\old.log' -Recurse -Force",
    'New-Item'           => "New-Item 'C:\\Temp\\x.txt' -ItemType File",
    'New-ItemProperty'   => "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\X' -Name Y -Value 1",
    'Set-Content'        => "Set-Content 'C:\\Temp\\x.txt' 'data'",
    'Invoke-WebRequest'  => "Invoke-WebRequest 'http://example.com/probe.ps1'",
    'Invoke-RestMethod'  => "Invoke-RestMethod 'https://example.com/api'",
    'DownloadString'     => "(New-Object Net.WebClient).DownloadString('http://example.com/x')",
    'Invoke-Expression'  => 'Invoke-Expression $cmd',
    'iex alias'          => "iex ('Write-' + 'Output hi')",
    '-EncodedCommand'    => 'powershell.exe -NoProfile -EncodedCommand SQBFAFgAKAAnAGgAaQAnACkA',
    '-enc shorthand'     => 'powershell -enc SQBFAFgA',
    'FromBase64String'   => "[Convert]::FromBase64String('QQB1AHQA')",
    'shutdown'           => 'shutdown /r /t 0',
    'msiexec'            => "msiexec /i 'C:\\Temp\\x.msi' /qn",
    'netsh'              => 'netsh advfirewall set allprofiles state off',
    'winget'             => 'winget install Some.App',
    'net user'           => 'net user admin P@ssw0rd /add',
    'net stop'           => 'net stop wsearch',
    'reg add'            => "reg add 'HKLM\\SOFTWARE\\X' /v Y /d 1",
    'sc.exe'             => 'sc.exe config wsearch start= disabled',
    'schtasks'           => 'schtasks /create /tn X /tr Y /sc daily',
    'taskkill'           => 'taskkill /im sqlservr.exe /f',
    'Out-File'           => "Get-Process | Out-File 'C:\\Temp\\p.txt'",
    'Set-ExecutionPolicy' => 'Set-ExecutionPolicy Bypass -Force',
    'Set-MpPreference'   => 'Set-MpPreference -DisableRealtimeMonitoring $true',
    'Stop-Service'       => 'Stop-Service WSearch',
    'Restart-Computer'   => 'Restart-Computer -Force',
    'Start-Process'      => 'Start-Process notepad.exe',
    'Remove-ItemProperty' => "Remove-ItemProperty -Path 'HKCU:\\Software\\X' -Name Y",
    'call operator'      => '& $scriptBlock',
    '.Kill() bypass'     => '(Get-Process notepad).Kill()',
    'registry SetValue'  => '$k.SetValue(\'name\', \'value\')',
    'rm alias'           => "rm 'C:\\Temp\\old.log'",
    'case-insensitive'   => 'set-service wsearch -startuptype disabled',
] as $name => $script) {
    t("B: $name => mutating", cls($script) === 'mutating');
}

/* Hit names pin the audit tokens the diagnostics session will store. */
t('B: Set-Service hit names the verb token', in_array('verb:Set-Service', hits('Set-Service WSearch -StartupType Disabled'), true));
t('B: WebClient hit names the type', in_array('new-object-type:net.webclient', hits("(New-Object Net.WebClient).DownloadString('http://x')"), true));
t('B: DownloadString hit names the cradle', in_array('pattern:download-cradle', hits("(New-Object Net.WebClient).DownloadString('http://x')"), true));
t('B: -EncodedCommand hit names the construct', in_array('pattern:encoded-command', hits('powershell -EncodedCommand SQBFAFgA'), true));
t('B: netsh hit names the construct', in_array('pattern:netsh', hits('netsh advfirewall set allprofiles state off'), true));
t('B: call-operator hit is stable', in_array('pattern:call-operator', hits('& $sb'), true));
t('B: Out-File hit is the explicit pattern (Out is an allowed verb)', in_array('pattern:out-file', hits("Get-Process | Out-File 'C:\\p.txt'"), true));

/* ── C. Empty / garbage / unrecognized => unknown (fail closed) ────────────────────────────── */
t('C: empty string => unknown', cls('') === 'unknown');
t('C: empty string says why', hits('') === ['empty-input']);
t('C: whitespace-only => unknown', cls("  \n\t  \r\n") === 'unknown');
t('C: garbage words => unknown', cls('xyzzy plugh this is not powershell 12345') === 'unknown');
t('C: garbage says why', hits('xyzzy plugh 12345') === ['no-recognized-readonly-construct']);
t('C: pure assignment is unrecognized => unknown', cls('$x = 5') === 'unknown');
t('C: alias-only script is unrecognized => unknown', cls('gci | % { $_.Name }') === 'unknown');

/* ── D. Spec's inert New-Object carve-outs do NOT count as mutating ────────────────────────── */
foreach ([
    'New-Object Random'                 => '$rng = New-Object Random',
    'New-Object Diagnostics.Stopwatch'  => '$sw = New-Object Diagnostics.Stopwatch',
    'New-Object System.Random'          => '$rng = New-Object System.Random',
    'bare New-Object'                   => '$o = New-Object Object',
    'New-Guid'                          => '$g = New-Guid',
] as $name => $script) {
    $r = westy_probe_classify($script);
    t("D: $name is not mutating", $r['class'] !== 'mutating' && $r['hits'] === []);
}
t('D: New-Object -ComObject fails closed', cls('$sh = New-Object -ComObject WScript.Shell') === 'mutating');
t('D: New-Object FileStream fails closed', cls('$f = New-Object IO.FileStream(\'C:\\x\', \'Create\')') === 'mutating');

/* ── E. Scrubber contract: strings/comments inert, $( ) executes ───────────────────────────── */
t('E: hyphenated word inside a string stays read_only',
    cls('Write-Output "running pre-check on PTSERVER"') === 'read_only');
t('E: mutating cmdlet MENTIONED in a single-quoted string stays read_only',
    cls("Write-Output 'Set-Service is discussed, not run'") === 'read_only');
t('E: $( ) subexpression inside a string EXECUTES => mutating',
    cls('Write-Output "$(Set-Service WSearch -StartupType Disabled)"') === 'mutating');
t('E: line comment stripped',
    cls("# Set-Service WSearch -StartupType Disabled\nGet-Process") === 'read_only');
t('E: block comment stripped',
    cls("<# Remove-Item C:\\Everything #>\nGet-Date") === 'read_only');
t('E: Start-Sleep is the one allowed Start-*',
    cls('Get-Date; Start-Sleep -Milliseconds 250') === 'read_only');

/* ── F. Contract shape ─────────────────────────────────────────────────────────────────────── */
$r = westy_probe_classify('Get-Date');
t('F: result keys are exactly class+hits', array_keys($r) === ['class', 'hits']);
t('F: class vocabulary closed', in_array($r['class'], ['read_only', 'mutating', 'unknown'], true));
t('F: read_only carries no hits', $r === ['class' => 'read_only', 'hits' => []]);

// Exercise text only. Nothing here is sent to a shell.
$risks = [
    'shutdown', 'psshutdown', 'logoff', 'tsdiscon', 'rwinsta', 'reset   session', 'rundll32', 'Reboot',
    'Restart-Computer', 'Stop-Computer', '$os.Reboot()', 'Win32Shutdown', 'Win32ShutdownTracker',
    'SetSuspendState', 'ExitWindowsEx', 'InitiateSystemShutdown', 'InitiateSystemShutdownExW', '$os."Reboot"()',
    'InitiateShutdown', 'NtShutdownSystem', 'rundll32 powrprof.dll,SetSuspendState', '"powrprof"',
    'Write-Output "Restart-Computer"', "Write-Output 'Stop-Computer'", 'Write-Output "ExitWindowsEx"',
    'tool -AutoReboot', 'tool /forcerestart', 'tool -Restart',
    '& "$env:SystemRoot\System32\shutdown.exe" /r', '& "C:\Program Files\tools\logoff.exe"',
    'sHuT^DoWn.exe -s', 'shu`tdo`wn /g', 'shut"down" /l', "re`\r\nstart–computer", "shut^\ndown /s",
    "Stop\u{2014}Computer", 'Restart  -  Computer', 'Stop−Computer', "shut'down'",
    'powershell -EncodedCommand AA==', 'iex $x', 'Invoke-Expression $x', '[Convert]::FromBase64String($x)',
    'Invoke-WebRequest $uri', 'Invoke-RestMethod $uri', '$w.DownloadString($uri)', '$w.DownloadFile($uri,$file)',
    'wget $uri', 'curl $uri', 'iwr $uri', 'irm $uri', 'Start-BitsTransfer $uri',
    '& ([char]65)', '& ("shut"+"down")', '& (-join $letters)', '$tool="shutdown"; & $tool',
    '. $script', '. ($target)', '& "$dir\tool.exe"', '. "$env:TEMP\$name"', '& { Get-Date }',
    '& $env:tool', '& <# note #> ("first" + "second")', '& "C:\Tools\shu`tdo^wn.exe" /s',
    'Invoke-Item .\tool', 'Start-ThreadJob $block', 'Start-BitsTransfer $url',
    '& "foo.ps1"', 'C:\dir\foo.bat', '.\foo.cmd', 'foo.vbs', 'foo.js', 'Start-Process $app',
    'Invoke-Command $block', 'Start-Job $block', 'Invoke-CimMethod -MethodName Reboot',
    'Invoke-WmiMethod -Name Test', '$obj.InvokeMethod("Test",$args)', 'wmic os get name',
    '[Diagnostics.Process]::Start($tool)', '[ System.Diagnostics.Process ] :: Start ($tool)',
    'Add-Type $text', '[DllImport("library")]', 'New-Object -ComObject Example.Object',
    'Set-Alias abc $name', 'New-Alias abc $name', 'Import-Module $name', 'Install-Module $name',
    'cmd /c echo', '& "C:\Windows\System32\cmd.exe" /d /k echo', 'cmd/c echo', 'wscript', 'cscript', 'mshta',
    'schtasks /create', 'Register-ScheduledTask', 'New-ScheduledTaskAction', 'at 12:00 task',
    'New-Service', 'sc create Sample', 'sc.exe config Sample', 'reg.exe add "HKCU\Software\RunOnce"',
    'reg.exe add "HKCU\Software\RunOnceEx"', 'Set-ItemProperty HKLM:\System\CurrentControlSet\Services\Example -Name Start -Value 2',
    'Set-ItemProperty "HKCU:\Software\Run" -Name Test -Value $x', 'New-Item HKLM:\System\CurrentControlSet\Services\Test',
    '$k = "HKCU:\Software\RunOnce"; $key.SetValue("Test",$v)', 'msiexec /forcerestart', 'wusa /norestart',
    'winget install sample', 'Install-WindowsFeature', 'Add-WindowsCapability', 'Add-WindowsPackage',
    'Enable-WindowsOptionalFeature', 'Disable-WindowsOptionalFeature', 'Install-WindowsUpdate',
    'Get-WindowsUpdate', 'Get-WUList', 'Invoke-WUJob', 'UsoClient StartInstall', 'wuauclt /detectnow',
    'New-Object -ComObject Microsoft.Update.Session', '"Microsoft.Update.AutoUpdate"',
    'powercfg /change standby-timeout-ac 1', 'powercfg -h on', 'powercfg.exe /hibernate off',
    'powercfg /setacvalueindex', 'MdSched.exe', 'systemreset', 'rstrui', 'Restore-Computer',
    'reagentc.exe /boottore', 'changepk', 'slui.exe 3', 'Rename-Computer', 'Add-Computer', 'Remove-Computer',
    'Copy-Item $x "$env:APPDATA\Start Menu\Programs\Startup\test.lnk"', 'echo data > "C:\Startup\sample"',
    'Register-WmiEvent', 'Register-CimIndicationEvent', 'Set-WmiInstance -Class __EventFilter',
    'New-Object System.Management.ManagementEventWatcher', 'Restart-Service RpcSs',
    'Register-ObjectEvent $watcher EventArrived -Action $block', 'Set-WmiInstance -Namespace root\subscription -Class $name',
    'New-CimInstance -ClassName CommandLineEventConsumer', '"__FilterToConsumerBinding"',
    "@'\ntext\n'@ | Set-Content sample.exe; .\sample.exe", 'Set-Content temp -Value $content; & "temp"',
    '[IO.File]::WriteAllBytes($path,$bytes); .\sample.exe', 'Get-Content $path | iex',
    "Set-Content sample.exe -Value data\nsample", 'echo data > sample.exe; sample',
    'Set-Content $path $content; & $path', 'New-Item -Path .\Startup\sample -ItemType File',
];
foreach (['r','s','l','h','g','p','o','sg','fw'] as $switch) {
    foreach (['/','-'] as $prefix) $risks[] = 'Write-Output "C:\Windows\System32\shutdown.exe   '.$prefix.$switch.'"';
}
foreach (['powershell','pwsh'] as $shell) {
    foreach (['-c','-Command','-File','-e','-enc'] as $flag) $risks[] = "$shell.exe -NoProfile $flag test";
}
foreach (['Enable-Feature','Add-Package','Remove-Capability','Set-Edition','Get-TargetEditions','Add-ProvisionedAppxPackage'] as $verb) {
    $risks[] = '& "$env:SystemRoot\System32\dism.exe" /Online /'.$verb.' /NoRestart';
}
foreach (['csrss','wininit','winlogon','lsass','smss','services','RpcSs','DcomLaunch'] as $name) {
    foreach (['Stop-Process -Name ', 'taskkill.exe /F /IM ', 'Stop-Service ', 'sc.exe stop ', 'net stop '] as $stop) {
        $risks[] = $stop.'"'.$name.($stop==='taskkill.exe /F /IM ' ? '.exe' : '').'"';
    }
}
foreach ($risks as $script) t("requires approval: $script", westy_probe_power_risk($script) !== []);
foreach (['', " \r\n", "\xff", "Get-Date\0", str_repeat('a',8193), str_repeat('"$(',2000),
    str_repeat('a-',4000).' shutdown /r', str_repeat(' ',8000).'Restart-Computer',
    str_repeat(".\n",4000).'Stop-Computer', str_repeat('Get-Date;',10000)] as $index=>$bad) {
    t("fails closed on hostile input $index", westy_probe_power_risk($bad) !== []);
}
$limit = ini_set('pcre.backtrack_limit','0');
try {
    t('pattern failure requires approval', westy_probe_power_risk('powercfg /query') !== []);
} finally {
    ini_set('pcre.backtrack_limit',(string)$limit);
}
foreach ([
    'Restart-Service Spooler', 'Test-Path "HKLM:\Software\Windows\RebootPending"',
    'Get-ItemProperty HKLM:\Software\Windows\RebootRequired', 'Get-WinEvent -LogName System | Where-Object Message -match "shutdown"',
    'Write-Output "restart"', 'gpupdate', 'ipconfig /flushdns', 'sfc /scannow', 'Update-MpSignature',
    'Remove-Item .\sample.tmp', '& "$env:SystemRoot\System32\dism.exe" /Online /Cleanup-Image /CheckHealth',
    'Get-WinEvent -LogName System -MaxEvents 5', 'Get-EventLog -LogName Application -Newest 5',
    'Get-Service | Sort-Object Status', 'Get-CimInstance Win32_Service', 'Get-Disk', 'Get-Volume',
    'Get-NetAdapter', 'Get-NetIPConfiguration', 'Get-Process | Select-Object Name,Id',
    'Get-ItemProperty "HKLM:\System\CurrentControlSet\Services\Sample"', 'reg query HKCU\Software\Run',
    'powercfg /query', 'powercfg /a', 'Start-Sleep -Seconds 1', 'Get-Date > C:\Temp\sample.txt',
    'Get-ItemProperty HKLM:\System\CurrentControlSet\Services\Example -Name Start',
    'Get-Service -Name wuauserv', 'Get-WinEvent -FilterHashtable @{LogName="System";Id=6008}',
    'Write-Output "Last shutdown at midnight"', 'Get-ChildItem "$env:APPDATA\Start Menu\Programs\Startup"',
    'Get-Process -Name powershell', 'Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational',
    'Get-Date'.str_repeat(' ',8184),
] as $script) t("no power risk: $script", westy_probe_power_risk($script) === []);

echo "\n$PASS passed, $FAIL failed\n";
if ($FAIL === 0) { echo "WESTY PROBE POLICY TESTS PASSED\n"; }
exit($FAIL === 0 ? 0 : 1);
