[CmdletBinding()]
param([string]$RuntimePath)

function Write-EndpointProcessSnapshot {
    param([Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{1,48}$')][string]$Phase)
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='conhost.exe' OR Name='VBCSCompiler.exe' OR Name='codex.exe' OR Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction Stop)
    $items = @($processes | Sort-Object ProcessId | Select-Object -First 64 | ForEach-Object {
        [ordered]@{ name = $_.Name; pid = $_.ProcessId; parentPid = $_.ParentProcessId; createdUtc = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { $null } }
    })
    Write-Host ('Endpoint process metadata: ' + (@{ phase = $Phase; count = $processes.Count; truncated = ($processes.Count -gt 64); processes = $items } | ConvertTo-Json -Depth 4 -Compress))
}

# Dot-sourcing exposes only the bounded metadata helper. No task is registered.
if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
$guard = [ordered]@{
    actions = $env:GITHUB_ACTIONS -ceq 'true'
    hosted = $env:RUNNER_ENVIRONMENT -ceq 'github-hosted'
    windows = $env:RUNNER_OS -ceq 'Windows'
    repository = $env:GITHUB_REPOSITORY -ceq 'Seckcey/8west-milepost'
    image2025 = @('win25', 'win25-vs2026') -ccontains $env:ImageOS
    build2025 = [Environment]::OSVersion.Version.Build -ge 26100
    desktopPowerShell = $PSVersionTable.PSEdition -ceq 'Desktop'
}
if ($guard.Values -contains $false) {
    Write-Host ('Disposable SYSTEM guard results: ' + ($guard | ConvertTo-Json -Compress))
    throw 'Actual SYSTEM storage checks are restricted to the disposable GitHub Windows 2025 runner and Windows PowerShell.'
}
if (-not $RuntimePath) { throw 'The verified pinned runtime is required.' }
$runtime = [IO.Path]::GetFullPath($RuntimePath)
$null = & (Join-Path $PSScriptRoot '../EndpointRuntime/Test-Runtime.ps1') -Path $runtime
$harness = Join-Path $PSScriptRoot 'bin/Release/net48/EndpointRuntime.Tests.exe'
if (-not (Test-Path -LiteralPath $harness -PathType Leaf)) { throw 'Build the native harness before the SYSTEM test.' }
$id = [Guid]::NewGuid().ToString('N')
$taskName = 'WestyStorageCI-' + $id
$parent = [Environment]::GetFolderPath('CommonApplicationData')
$root = [IO.Path]::GetFullPath((Join-Path $parent ('westy-storage-ci-' + $id)))
if ((Test-Path -LiteralPath $root) -or (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) { throw 'Disposable fixture identity already exists.' }
$security = New-Object Security.AccessControl.DirectorySecurity
$security.SetAccessRuleProtection($true, $false)
$security.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
$created = $false; $registered = $false; $failure = $null
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class WestyStorageFixtureDirectory {
    [StructLayout(LayoutKind.Sequential)] private struct Attributes { public int Length; public IntPtr Descriptor; [MarshalAs(UnmanagedType.Bool)] public bool Inherit; }
    [DllImport("kernel32.dll", EntryPoint="CreateDirectoryW", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateDirectory(string path, ref Attributes attributes);
    public static void CreateNew(string path, byte[] security) {
        var descriptor = Marshal.AllocHGlobal(security.Length);
        try {
            Marshal.Copy(security, 0, descriptor, security.Length);
            var attributes = new Attributes { Length = Marshal.SizeOf(typeof(Attributes)), Descriptor = descriptor };
            if (!CreateDirectory(path, ref attributes)) throw new Win32Exception(Marshal.GetLastWin32Error());
        } finally { Marshal.FreeHGlobal(descriptor); }
    }
}
'@
try {
    # Atomic security at creation; even an existing-directory race must refuse.
    [WestyStorageFixtureDirectory]::CreateNew($root, $security.GetSecurityDescriptorBinaryForm())
    $created = $true
    Copy-Item -LiteralPath $runtime -Destination (Join-Path $root 'codex.exe')
    Copy-Item -LiteralPath $harness -Destination (Join-Path $root 'EndpointRuntime.Tests.exe')
    Copy-Item -LiteralPath ($harness + '.config') -Destination (Join-Path $root 'EndpointRuntime.Tests.exe.config')
    $agentTests = Join-Path $PSScriptRoot '../EightWestAgent.Tests/bin/Release/net48'
    foreach ($file in @('EightWestAgent.Tests.exe', 'EightWestAgent.Tests.exe.config', 'EightWestAgent.exe', 'SharpSnmpLib.dll')) {
        Copy-Item -LiteralPath (Join-Path $agentTests $file) -Destination (Join-Path $root $file)
    }
    $script = @'
$ErrorActionPreference = 'Stop'
try {
    # Preserve every bounded synthetic stderr line; PS5 otherwise promotes the
    # first native stderr line to a terminating exception and loses its stack.
    try {
        $ErrorActionPreference = 'Continue'
        & (Join-Path $PSScriptRoot 'EndpointRuntime.Tests.exe') (Join-Path $PSScriptRoot 'codex.exe') --storage-system $PSScriptRoot *> (Join-Path $PSScriptRoot 'output.log')
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = 'Stop' }
    if ($null -eq $code) { throw 'Native SYSTEM harness did not return an exit code.' }
    if ($code -eq 0) {
        $env:MILEPOST_DISPOSABLE_TRANSFER_CI = Split-Path -Leaf $PSScriptRoot
        try {
            $ErrorActionPreference = 'Continue'
            $LASTEXITCODE = $null
            & (Join-Path $PSScriptRoot 'EightWestAgent.Tests.exe') --file-transfer-system *> (Join-Path $PSScriptRoot 'transfer.log')
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = 'Stop' }
        if ($null -eq $code) { throw 'Transfer SYSTEM harness did not return an exit code.' }
    }
    exit $code
} catch {
    $_ | Out-String | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'launcher-error.log')
    exit 1
}
'@
    $launcher = Join-Path $root 'run.ps1'
    [IO.File]::WriteAllText($launcher, $script, [Text.UTF8Encoding]::new($false))
    $powershell = Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument ('-NoLogo -NoProfile -NonInteractive -File "' + $launcher + '"') -WorkingDirectory $root
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 180) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null = Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings
    $registered = $true
    Write-EndpointProcessSnapshot 'before-system-storage'
    $started = Get-Date
    Start-ScheduledTask -TaskName $taskName
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 250
        $info = Get-ScheduledTaskInfo -TaskName $taskName
        $state = (Get-ScheduledTask -TaskName $taskName).State
        $finished = $info.LastRunTime -ge $started.AddSeconds(-1) -and $state -ne 'Running' -and $info.LastTaskResult -ne 267009
    } while (-not $finished -and $watch.Elapsed.TotalSeconds -lt 180)
    foreach ($name in @('output.log', 'launcher-error.log', 'transfer.log')) {
        $log = Join-Path $root $name
        if (Test-Path -LiteralPath $log) {
            if ((Get-Item -LiteralPath $log).Length -gt 65536) { throw 'Synthetic SYSTEM log exceeded its bound.' }
            Get-Content -LiteralPath $log | ForEach-Object { Write-Host $_ }
        }
    }
    if (-not $finished) { throw 'Disposable SYSTEM storage test exceeded 180 seconds.' }
    if ($info.LastTaskResult -ne 0) { throw ('Actual SYSTEM storage test failed with task result ' + $info.LastTaskResult) }
    if ((Get-Content -LiteralPath (Join-Path $root 'transfer.log')) -cnotcontains 'ALL SYSTEM FILE TRANSFER CHECKS PASSED') {
        throw 'Missing actual SYSTEM file transfer evidence.'
    }
    $resultPath = Join-Path $root 'result.json'
    if (-not (Test-Path -LiteralPath $resultPath) -or (Get-Item -LiteralPath $resultPath).Length -gt 1024) { throw 'Missing or oversized SYSTEM result.' }
    $result = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    $keys = @($result.PSObject.Properties.Name | Sort-Object)
    # 66 existing identity/storage + 48 parser/lifecycle + 18 delivery receipt/Start + 2 module retry
    # assertions. The exact total refuses skipped groups rather than accepting a minimum.
    if (($keys -join ',') -cne 'assertions,passed,system' -or $result.system -isnot [bool] -or -not $result.system -or
        $result.passed -isnot [bool] -or -not $result.passed -or $result.assertions -ne 134) { throw 'SYSTEM result does not prove all 134 identity/storage/delivery/module retry assertions.' }
    Write-Host 'ALL 134 ACTUAL SYSTEM STORAGE AND DELIVERY ASSERTIONS PASSED'
} catch { $failure = $_; throw }
finally {
    try {
        if ($registered) {
            if ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName }
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        }
        if ($created) {
            $resolved = (Get-Item -LiteralPath $root).FullName
            if ([IO.Path]::GetDirectoryName($resolved) -ine $parent -or [IO.Path]::GetFileName($resolved) -cne ('westy-storage-ci-' + $id) -or
                ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Refusing cleanup outside the exact disposable fixture.' }
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
        Write-EndpointProcessSnapshot 'after-system-storage'
    } catch {
        Write-Warning ('Disposable SYSTEM cleanup failed: ' + $_.Exception.Message)
        if ($null -eq $failure) { throw }
    }
}
