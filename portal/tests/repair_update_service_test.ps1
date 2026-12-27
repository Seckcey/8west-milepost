# Execute the pinned catalog bytes with synthetic Windows services, CIM, registry and COM.
param([string]$TimeoutService, [string]$TimeoutState)
$ErrorActionPreference = 'Stop'
function Get-Service($Name) {
    if ($Name -cne $expectedName -or $mode -eq 'missing') { throw 'Private service detail' }
    $result=[pscustomobject]@{Name=$Name;Status=$f.status;StartType=$f.startType}
    $result | Add-Member ScriptMethod Start { Start-Service $this.Name }
    $result
}
function Get-CimInstance($ClassName,$Property,$OperationTimeoutSec) {
    switch ($ClassName) {
        Win32_OperatingSystem { return [pscustomobject]@{ProductType=$(if ($mode -eq 'server') {3} else {1})} }
        Win32_ComputerSystem {
            if ($mode -eq 'domainUnreadable') { throw 'Private domain detail' }
            return [pscustomobject]@{PartOfDomain=($mode -eq 'domain')}
        }
        default { throw 'Unexpected CIM class' }
    }
}
function Get-WmiObject($Class,$Namespace,[switch]$List) {
    if (!$List -or $Class -cne 'StdRegProv' -or $Namespace -cne 'root/default') { throw 'Unexpected registry class' }
    $provider=[pscustomobject]@{}
    $provider | Add-Member ScriptMethod GetMethodParameters {param($method)
        if ($method -cne 'EnumValues') { throw 'Unexpected method' }
        [pscustomobject]@{hDefKey=$null;sSubKeyName=$null}
    }
    $provider | Add-Member ScriptMethod InvokeMethod {param($MethodName,$Arguments,$options)
        $arch=if ([Environment]::Is64BitOperatingSystem) {64} else {32}
        if ($options.Context['__ProviderArchitecture'] -ne $arch -or $options.Context['__RequiredArchitecture'] -ne $true -or $options.Timeout.TotalSeconds -ne 5) { throw 'Wrong registry view' }
        $paths = @('SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU','SOFTWARE\Microsoft\PolicyManager\current\device\Update')
        $index = [array]::IndexOf($paths,$Arguments.sSubKeyName)
        if ($MethodName -cne 'EnumValues' -or $Arguments.hDefKey -ne 2147483650 -or $index -lt 0) { throw 'Unexpected registry read' }
        if ($mode -eq 'policyUnreadable' -or ($index -eq 2 -and $mode -eq 'mdmUnreadable')) { return [pscustomobject]@{ReturnValue=[uint32]5} }
        if ($mode -ceq @('gpo','au','mdm')[$index]) { return [pscustomobject]@{ReturnValue=[uint32]0;sNames=@('Private policy value')} }
        if ($mode -eq 'emptyKey') { return [pscustomobject]@{ReturnValue=[uint32]0;sNames=@()} }
        [pscustomobject]@{ReturnValue=[uint32]2}
    }
    $provider
}
function Set-Service($Name,$StartupType) {
    if ($Name -cne $expectedName) { throw 'Wrong mutation target' }
    if ($TimeoutState -and $StartupType -eq 'Manual') {
        # The parent must actually receive the pre-state on stdout before this simulated mutation.
        $gate=[Threading.EventWaitHandle]::OpenExisting([IO.Path]::GetFileName($TimeoutState))
        try {
            if (!$gate.WaitOne(10000)) { throw 'Pre-state was not received before the startup change' }
            $trace.Add('prestate')
        } finally { $gate.Dispose() }
    }
    $trace.Add($StartupType); $f.startType=$StartupType
    if ($TimeoutState -and $StartupType -eq 'Disabled') {
        [IO.File]::WriteAllText($TimeoutState,(@{trace=$trace;f=$f} | ConvertTo-Json -Depth 3))
    }
    if ($mode -eq 'setFailsAfter' -and $StartupType -eq 'Manual') { throw 'Private error after setting change' }
}
function Start-Service($Name) {
    if ($Name -cne $expectedName) { throw 'Wrong start target' }
    $trace.Add('start')
    if ($mode -in 'alreadyRunning','racedStart') { $f.status='Running'; throw [ComponentModel.Win32Exception]::new(1056) }
    if ($mode -in 'startFails','runningStartFails') { throw 'Private start error' }
    if ($mode -ne 'timeout') { $f.status='Running' }
}
function Stop-Service($Name) {
    if ($Name -cne $expectedName) { throw 'Wrong stop target' }
    $trace.Add('stop'); $f.status='Stopped'
}
function Start-Sleep($Seconds) { $f.wait += $Seconds }
function New-Object($ComObject) {
    if ($expectedName -cne 'wuauserv' -or $ComObject -cne 'Microsoft.Update.Session') { throw 'Wrong COM object' }
    $s = [pscustomobject]@{}
    $s | Add-Member ScriptMethod CreateUpdateSearcher {
        $searcher = [pscustomobject]@{}
        $searcher | Add-Member ScriptMethod GetTotalHistoryCount {
            $trace.Add('interface')
            $f.interfacePid=$PID
            if ($mode -eq 'interfaceTimeout') { [Threading.Thread]::Sleep(90000) }
            if ($mode -in 'interfaceFails','runningInterfaceFails','racedStart') { throw 'Private COM detail' }
            return 0
        }
        return $searcher
    }
    return $s
}
function Get-BitsTransfer([switch]$AllUsers) {
    if (!$AllUsers -or $expectedName -cne 'BITS') { throw 'Wrong BITS read' }
    $trace.Add('interface')
    $f.interfacePid=$PID
    if ($mode -eq 'interfaceTimeout') { [Threading.Thread]::Sleep(90000) }
    if ($mode -in 'interfaceFails','runningInterfaceFails','racedStart') { throw 'Private job detail' }
    'Private job detail'
}
$key='wu-fixture-'+[guid]::NewGuid()
# Inject only the two OS APIs. Completion, cancellation and timing use the real runspace.
$interfaceMocks='$sample=[AppDomain]::CurrentDomain.GetData("'+$key+'"); $mode=$sample.mode; $trace=$sample.trace; $f=$sample.f; $expectedName=$sample.name'
$interfaceMocks += [Environment]::NewLine+'function New-Object {'+(Get-Item Function:New-Object).Definition+'}'+[Environment]::NewLine
$interfaceMocks += 'function Get-BitsTransfer {'+(Get-Item Function:Get-BitsTransfer).Definition+'}'+[Environment]::NewLine
if ($TimeoutService) {
    $expectedName=$TimeoutService; $mode='interfaceTimeout'
    $trace=[Collections.Generic.List[string]]::new(); $f=@{status='Stopped';startType='Disabled';wait=0}
    [AppDomain]::CurrentDomain.SetData($key,@{mode=$mode;trace=$trace;f=$f;name=$expectedName})
    # Supply only the OS APIs when the pinned body submits its query to the real runspace.
    $null=Set-PSBreakpoint -Variable query -Mode Read -Action { $null=$runner.AddScript($interfaceMocks).AddStatement() }
    return
}
$render = & node (Join-Path $PSScriptRoot '../../tests/repo/repair_update_service_catalog.js')
if ($LASTEXITCODE -ne 0) { throw 'Update service catalog unavailable.' }
$catalog = $render | ConvertFrom-Json
$file=Join-Path $PSScriptRoot ('.wu-fixture-'+[guid]::NewGuid()+'.ps1')
$stateFile=$file+'.json'
function Invoke-BlockedInterfaceFixture($body,$name,$clock) {
    $setup=". '$($PSCommandPath.Replace("'","''"))' -TimeoutService '$name' -TimeoutState '$($stateFile.Replace("'","''"))'"
    # The host, switches, UTF-16LE payload and redirected pipes of an encoded start (ScriptFile.cs). The pinned body runs at top level.
    $payload='$ProgressPreference="SilentlyContinue"'+[Environment]::NewLine+$setup+[Environment]::NewLine+$body
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
    $psi=[Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'),"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded")
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $gate=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,[IO.Path]::GetFileName($stateFile))
    $process=$null
    try {
        $process=[Diagnostics.Process]::Start($psi)
        $stderr=$process.StandardError.ReadToEndAsync()
        $first=$process.StandardOutput.ReadLineAsync()
        if (!$first.Wait(10000) -or $first.Result -notlike 'MP-PRESTATE-V1 *') { throw "$name job did not publish its pre-state" }
        $null=$gate.Set()
        $stdout=$process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit([Math]::Max(1,37000-[int]$clock.ElapsedMilliseconds))) { throw "$name job still running 37 seconds after launch" }
        $lines=@($first.Result)+@($stdout.Result -split '\r?\n' | Where-Object { $_ -ne '' })
        if ($stderr.Result -ne '' -or $lines.Count -ne 2 -or $lines[1] -cne 'The repair failed. The startup setting was restored to Disabled.') {
            throw "$name timeout lost its failure output: [$lines] [$($stderr.Result)]"
        }
        $saved=[IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
        Remove-Item -LiteralPath $stateFile
        return @{code=$process.ExitCode;pid=$process.Id;lines=$lines;trace=$saved.trace;f=$saved.f}
    } finally {
        if ($null -ne $process) {
            if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
            $process.Dispose()
        }
        $gate.Dispose()
    }
}
try {
    foreach ($expectedName in 'wuauserv','BITS') {
        foreach ($op in 'diag','fix','undo') {
            $body=$catalog.$expectedName.$op
            $tokens=$null; $errors=$null
            $ast=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$errors)
            if ($errors.Count) { throw 'Invalid PowerShell' }
            $allowed=@('Get-Service','Get-CimInstance','Get-WmiObject','ConvertTo-Json')
            if ($op -eq 'fix') { $allowed+=@('Set-Service','Stop-Service','Start-Sleep',$(if ($expectedName -ceq 'BITS') {'Get-BitsTransfer'} else {'New-Object'})) }
            if ($op -eq 'undo') { $allowed+=@('Stop-Service','Set-Service') }
            foreach ($cmd in $ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true)) {
                if ($cmd.GetCommandName() -cnotin $allowed -or $cmd.InvocationOperator -ne 'Unknown') { throw "Unexpected command $($cmd.Extent.Text)" }
            }
            if ($body -match '(?i)Start-Process|EncodedCommand|WindowStyle|powershell\.exe|ProcessStartInfo') { throw 'Child process in reviewed body' }
            [IO.File]::WriteAllText($file,$body.Replace('$query = {',('$query = {'+[Environment]::NewLine+$interfaceMocks)))
            foreach ($mode in 'idle','running','disabled','alreadyRunning','runningStartFails','domain','gpo','au','mdm','domainUnreadable','policyUnreadable','mdmUnreadable','server','missing','startFails','interfaceFails','timeout','setFailsAfter','interfaceTimeout','runningInterfaceFails','racedStart','emptyKey','pending','boot') {
                $trace=[Collections.Generic.List[string]]::new()
                $f=@{status='Stopped';startType='Disabled';wait=0}
                if ($mode -eq 'idle') { $f.startType='Manual' }
                if ($mode -eq 'running') { $f.startType='Automatic'; $f.status='Running' }
                if ($mode -in 'alreadyRunning','runningStartFails','runningInterfaceFails') { $f.status='Running' }
                if ($mode -eq 'pending') { $f.status='StartPending'; $f.startType='Manual' }
                if ($mode -eq 'boot') { $f.startType='Boot' }
                $start=$f.startType; $status=$f.status
                [AppDomain]::CurrentDomain.SetData($key,@{mode=$mode;trace=$trace;f=$f;name=$expectedName})
                $clock=[Diagnostics.Stopwatch]::StartNew()
                $expectedPid=$PID
                if ($op -eq 'fix' -and $mode -eq 'interfaceTimeout') {
                    $result=Invoke-BlockedInterfaceFixture $body $expectedName $clock
                    $expectedPid=$result.pid; $code=$result.code; $lines=$result.lines; $trace=$result.trace; $f=$result.f
                    Write-Output ("{0} blocked interface: process exit {1} after {2:F1}s" -f $expectedName,$code,$clock.Elapsed.TotalSeconds)
                } else {
                    $lines=@(& $file | ForEach-Object {
                        if ($_ -like 'MP-PRESTATE-V1 *') { $trace.Add('prestate') }
                        $_
                    })
                    $code=$LASTEXITCODE
                }
                if ($lines -match 'Private') { throw 'Leaked free text' }
                if ($op -eq 'undo') {
                    if ($mode -ne 'missing' -and ($code -ne 0 -or $f.startType -cne 'Disabled' -or $f.status -ceq 'Running')) { throw 'Undo failed' }
                    continue
                }
                if ($mode -eq 'missing') {
                    if ($code -ne 1 -or $trace.Count -or $lines.Count -ne 1 -or $lines[0] -like 'MP-*') { throw 'Missing-state contract' }
                    continue
                }
                $values=[ordered]@{name=$expectedName;status=$status;start_type=$start;workstation=($mode -ne 'server');policy_managed=($mode -in 'domain','gpo','au','mdm','domainUnreadable','policyUnreadable','mdmUnreadable')}
                $expected=@(); $want=0; $marker='MP-CHECK-V1 '
                if ($op -eq 'fix') {
                    $marker='MP-PRESTATE-V1 '; $expected+='prestate'
                    $reason=switch ($mode) {
                        server {'not_workstation'}
                        {$_ -in 'domain','gpo','au','mdm','domainUnreadable','policyUnreadable','mdmUnreadable'} {'policy_managed'}
                        {$_ -in 'idle','running'} {'healthy'}
                        {$_ -in 'pending','boot'} {'unsupported_state'}
                        default {'disabled'}
                    }
                    $values.action=if ($reason -ceq 'disabled') {'restore_start_type'} else {'none'}
                    $values.reason=$reason
                    if ($reason -ne 'disabled') { $want=1 }
                    elseif ($mode -eq 'setFailsAfter') { $expected+=@('Manual','Disabled'); $want=1 }
                    else {
                        $expected+=@('Manual','start')
                        if ($mode -notin 'startFails','runningStartFails','timeout') { $expected+='interface' }
                        if ($mode -in 'interfaceFails','interfaceTimeout') { $expected+='stop' }
                        if ($mode -in 'startFails','runningStartFails','interfaceFails','runningInterfaceFails','racedStart','timeout','interfaceTimeout') { $expected+='Disabled'; $want=1 }
                    }
                }
                if ($op -eq 'fix') {
                    if ($trace.Contains('interface') -and $f.interfacePid -ne $expectedPid) { throw 'Interface ran outside the repair process' }
                    if ($mode -eq 'interfaceTimeout' -and ($clock.Elapsed.TotalSeconds -lt 30 -or $clock.Elapsed.TotalSeconds -gt 37)) { throw 'Interface exceeded its time limit' }
                    if ($mode -in 'interfaceFails','interfaceTimeout' -and ($f.status -ne 'Stopped' -or $f.startType -ne 'Disabled')) { throw 'Original stopped state was not restored' }
                    if ($mode -in 'runningInterfaceFails','racedStart' -and ($f.status -ne 'Running' -or $f.startType -ne 'Disabled')) { throw 'Stopped a service started outside this run' }
                }
                if ($code -ne $want -or $lines[0] -cne ($marker+($values | ConvertTo-Json -Compress)) -or
                    ($trace -join ',') -cne ($expected -join ',') -or $f.wait -gt 30 -or ($mode -eq 'timeout' -and $op -eq 'fix' -and $f.wait -ne 30)) {
                    throw "$expectedName/$op/$mode exit $code, trace [$trace], output [$lines]"
                }
            }
        }
    }
} finally {
    [AppDomain]::CurrentDomain.SetData($key,$null)
    foreach ($path in $file,$stateFile) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
}
'Windows Update service fixtures passed.'
