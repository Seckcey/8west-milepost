# Runs the exact memory test scripts of westy_memory_test.php against made-up start settings in this user's registry. The real start
# settings are never opened, and the real bcdedit never runs.
# -Emit: only writes the answers, one per line, for westy_memory_test_test.php --answers.
param([switch]$Emit)
$ErrorActionPreference = 'Stop'
$checks = 0
function Check($ok, $label) { if (!$ok) { throw "FAIL: $label" }; $script:checks++ }

$lib = (Join-Path $PSScriptRoot '..\lib\westy_memory_test.php').Replace('\', '/')
$scripts = @{}
foreach ($which in 'schedule', 'cancel', 'read') {
    $scripts[$which] = (& php -r "require '$lib'; echo westy_memory_script('$which');") -join "`n"
    if ($LASTEXITCODE -ne 0 -or !$scripts[$which]) { throw 'The script could not be read' }
}
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$name = 'mp-memory-' + [Guid]::NewGuid().ToString('N')
$root = (New-Item -ItemType Directory (Join-Path $base $name)).FullName
$boot = "HKCU:\Software\$name"
$test = '{b2721d73-1db4-4c62-bf78-c548a880142d}'
$manager = "$boot\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements"

# Stands for bcdedit: writes down how it was called, and does it unless it is told to fail.
$tool = Join-Path $root 'tool.ps1'
[IO.File]::WriteAllText($tool, @"
[IO.File]::AppendAllText('$root\calls.txt', (`$args -join ' ') + "``n")
if (Test-Path '$root\fail') { throw 'refused' }
if (`$args[0] -eq '/bootsequence') { `$null = New-Item '$manager\24000002' -Force; `$null = New-ItemProperty '$manager\24000002' Element -PropertyType MultiString -Value '$test' }
if (`$args[0] -eq '/deletevalue') { Remove-Item '$manager\24000002' }
"@)
function Swap($text, $from, $to) {
    Check ($text.Split([string[]]$from, 'None').Count -eq 2) "the script has this once, so a test can move it: $from"
    $text.Replace($from, $to)
}
function Invoke-Script($which, [hashtable]$pc = @{}, $log = $null) {
    $pc = @{ type = 1; maker = 'Contoso'; model = 'Desktop 9'; test = $true; start = $null; protection = 0; conversion = 0; settings = $true; fail = $false } + @{} | ForEach-Object { $all = $_; foreach ($k in $pc.Keys) { $all[$k] = $pc[$k] }; $all }
    if (Test-Path $boot) { Remove-Item $boot -Recurse }
    if ($pc.settings) { $null = New-Item $manager -Force }
    if ($pc.test) { $null = New-Item "$boot\$test" -Force }
    if ($pc.start) { $null = New-Item "$manager\24000002" -Force; $null = New-ItemProperty "$manager\24000002" Element -PropertyType MultiString -Value ([string[]]$pc.start) }
    Remove-Item "$root\calls.txt", "$root\fail" -ErrorAction SilentlyContinue
    if ($pc.fail) { [IO.File]::WriteAllText("$root\fail", '') }
    $text = Swap $scripts[$which] "'HKLM:\BCD00000000\Objects'" "'$boot'"
    $text = Swap $text '"$env:SystemRoot\System32\bcdedit.exe"' "'$tool'"
    if ($null -ne $log) { $text = Swap $text "@(Log 'System'" $(if ($log -is [string]) { "@(Log '$log'" } else { '@(Made-Up' }) }
    $fakes = @"
function Get-CimInstance { param(`$ClassName, `$Namespace, `$Filter, [Alias('ot')]`$OperationTimeoutSec)
    switch (`$ClassName) {
        Win32_OperatingSystem { [pscustomobject]@{ ProductType = $($pc.type); LastBootUpTime = [DateTime]::new(2026, 12, 1, 8, 0, 0, [DateTimeKind]::Utc) } }
        Win32_ComputerSystem { [pscustomobject]@{ Manufacturer = '$($pc.maker)'; Model = '$($pc.model)' } }
        Win32_EncryptableVolume { if ('$($pc.protection)' -eq 'none') { throw 'Access denied' }; [pscustomobject]@{ DriveLetter = `$env:SystemDrive } }
        default { throw 'another class' } } }
function Invoke-CimMethod { param(`$InputObject, `$MethodName, [Alias('ot')]`$OperationTimeoutSec)
    [pscustomobject]@{ ReturnValue = 0; ProtectionStatus = $(if ($pc.protection -eq 'none') { 0 } else { $pc.protection }); ConversionStatus = $($pc.conversion) } }
function Made-Up { $(foreach ($e in @($log | Where-Object { $_ -is [hashtable] })) { "[pscustomobject]@{ TimeCreated = [DateTime]::Parse('$($e.at)Z'); Id = $($e.id) };" }) }

"@
    $file = Join-Path $root 'check.ps1'
    [IO.File]::WriteAllText($file, $fakes + $text)
    $said = (& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $file) -join "`n"
    Check ($said.Length -le 1500 -and $said -match '^[\x20-\x7e]+$') "the answer is short plain text: $said"
    $script:calls = if (Test-Path "$root\calls.txt") { [IO.File]::ReadAllText("$root\calls.txt").Trim() } else { '' }
    $script:set = if (Test-Path "$manager\24000002") { @((Get-ItemProperty "$manager\24000002").Element) -join ' ' } else { '' }
    $said
}
$other = '{11111111-2222-3333-4444-555555555555}'
$cases = [ordered]@{
    scheduled = @('schedule', @{}, "/bootsequence {memdiag}", $test)
    refused = @('schedule', @{ fail = $true }, "/bootsequence {memdiag}", '')
    server = @('schedule', @{ type = 3 }, '', '')
    virtual = @('schedule', @{ maker = 'Microsoft Corporation'; model = 'Virtual Machine' }, '', '')
    no_test = @('schedule', @{ test = $false }, '', '')
    already = @('schedule', @{ start = $test }, '', $test)
    other = @('schedule', @{ start = $other }, '', $other)
    on = @('schedule', @{ protection = 1 }, '', '')
    encrypting = @('schedule', @{ conversion = 2 }, '', '')
    unread = @('schedule', @{ protection = 'none' }, '', '')
    no_settings = @('schedule', @{ settings = $false }, '', '')
    cancel = @('cancel', @{ start = $test }, '/deletevalue {bootmgr} bootsequence', '')
    gone = @('cancel', @{}, '', '')
    cancel_other = @('cancel', @{ start = $other, $test }, '', "$other $test")
    cancel_failed = @('cancel', @{ start = $test; fail = $true }, '/deletevalue {bootmgr} bootsequence', $test)
    read_none = @('read', @{}, '', '', @())
    read_waiting = @('read', @{ start = $test }, '', $test)
    read_errors = @('read', @{}, '', '', @(@{ at = '2026-12-20 10:30:00'; id = 1102 }, @{ at = '2026-12-02 10:30:00'; id = 1101 }))
    read_broken = @('read', @{}, '', '', 'No-Such-Log')
}
try {
    foreach ($key in $cases.Keys) {
        $which, $pc, $calls, $set, $log = $cases[$key]
        if ($key -eq 'read_none') { $log = @() }
        $said = Invoke-Script $which $pc $log
        Check ($script:calls -ceq $calls) "${key}: the start settings are changed by one command or none: '$script:calls' $said"
        Check ($script:set -ceq $set) "${key}: what is set after it: '$script:set' $said"
        if ($Emit) { "$key $which $said" }
    }
    if (!$Emit) { "westy_memory_test: $checks checks OK" }
} finally {
    if (Test-Path $boot) { Remove-Item $boot -Recurse }
    Remove-Item -LiteralPath $root -Recurse -Force
}
