# Installed-agent proofs run only through Invoke-UpdaterProductTest on a clean runner.
function Invoke-FixtureStep([string]$Step, [scriptblock]$Operation) {
    try { & $Operation }
    catch { throw "P1 fixture could not $Step. $($_.Exception.Message)" }
}
function Get-TaskPrincipalSid($Task) {
    $userId = $Task.Definition.Principal.UserId
    if ($userId -like 'S-1-*') { return ([Security.Principal.SecurityIdentifier]::new($userId)).Value }
    return ([Security.Principal.NTAccount]::new($userId)).Translate([Security.Principal.SecurityIdentifier]).Value
}
function Start-ForeignUpdateTask {
    Invoke-FixtureStep 'check the previous update task' {
        $prior = Lookup $update
        if ($prior -and $prior.State -notin 1,3) { throw "The previous installer is in state $($prior.State)." }
    }
    $principal = Invoke-FixtureStep 'create the LOCAL SERVICE principal' {
        New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount
    }
    $action = Invoke-FixtureStep 'create the System32 sleep action' {
        New-ScheduledTaskAction -Execute (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe') -Argument '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 2700"'
    }
    $script:fixtureRegistrationAttempted = $true
    Invoke-FixtureStep 'register the update task' { $null = Register-ScheduledTask -TaskName $update -Action $action -Principal $principal -Force }
    Invoke-FixtureStep 'start the update task' { Start-ScheduledTask -TaskName $update }
    Invoke-FixtureStep 'verify the running instance before the C offer' {
        Wait-For 'a running LOCAL SERVICE update task' {
            $t = Invoke-FixtureStep 'read the started update task' { Lookup $update }
            if (!$t -or (Invoke-FixtureStep 'read the started task state' { $t.State }) -ne 4) { return $false }
            $sid = Invoke-FixtureStep 'read the registered principal SID' { Get-TaskPrincipalSid $t }
            if ($sid -ne $fixtureSid) { throw "Registered principal is $sid, expected LOCAL SERVICE ($fixtureSid)." }
            $instances = @(Invoke-FixtureStep 'read the running instance IDs' { $t.GetInstances(0) | ForEach-Object { [guid]$_.InstanceGuid } })
            if ($instances.Count -ne 1 -or $instances[0] -eq [guid]::Empty) { return $false }
            $script:fixtureInstance = $instances[0]
            return $true
        } 30
    }
    Write-Host "P1 fixture is running before the C offer. Principal $fixtureSid, instance $fixtureInstance."
}
function Remove-ForeignUpdateTask {
    if (!$fixtureRegistrationAttempted) { return }
    $t = Invoke-FixtureStep 'look up the task for cleanup' { Lookup $update }
    if (!$t) { return }
    $sid = Invoke-FixtureStep 'check the principal before cleanup' { Get-TaskPrincipalSid $t }
    if ($sid -ne $fixtureSid) { return }
    $taskState = Invoke-FixtureStep 'read the task state before cleanup' { $t.State }
    if ($taskState -in 2,4) { Invoke-FixtureStep 'stop the remaining LOCAL SERVICE task' { Stop-ScheduledTask -TaskName $update } }
    Invoke-FixtureStep 'remove the remaining LOCAL SERVICE task' { Unregister-ScheduledTask -TaskName $update -Confirm:$false }
}
function Test-NewUpdater($oldReceipt) {
    $priorDirs = @(Dirs | ForEach-Object FullName)
    $stage = if ($oldReceipt) { 'old_update' } else { 'baseline' }
    Wait-CoreModules $stage $versionB
    try { Start-ForeignUpdateTask }
    catch {
        Fail-Proof P1 $_.Exception.Message
        try { Remove-ForeignUpdateTask } catch { Fail-Proof P1 $_.Exception.Message }
    }
    Phase interrupt
    Wait-For 'partial C transfer by B' {
        $new = @(Dirs | Where-Object FullName -notin $priorDirs)
        $sent = @(Events interrupt partial)
        $new.Count -eq 1 -and [IO.File]::Exists((Join-Path $new[0].FullName 'download.msi')) -and
            $sent.Count -eq 1 -and $sent[0].bytes -gt 0 -and $sent[0].bytes -lt $sent[0].total
    } 420
    $partial = @(Dirs | Where-Object FullName -notin $priorDirs)[0].FullName
    Stop-Service EightWestAgent
    Wait-For 'the interrupted transfer to disconnect' { @(Events interrupt disconnected).Count -eq 1 } 30
    if (@(Events interrupt download_end).Count) { throw "P2 the interrupted transfer finished before the stop. $(Observed)" }
    if ((Field (State) VerifyFailCount) -gt 0) { throw "P2 service stop recorded a failure. $(Observed)" }
    Phase upgrade
    Start-Service EightWestAgent
    Wait-For 'interrupted source removal' { !(Test-Path -LiteralPath $partial) } 90
    Wait-For 'complete slow transfer' { @(Events upgrade download_end).Count -eq 1 } 700
    try {
        Wait-For 'registered upgrade definition and recorded source' {
            $src = Field (State) LaunchedUpdateDirectory
            $task = Lookup $update
            if (!$src -or !$task) { return $false }
            try {
                $definition = $task.Xml
                if (!$definition) { return $false }
                $command = ([xml]$definition).Task.Actions.Exec.Command
                if ([IO.Path]::GetFileName($command) -ine 'msiexec.exe') { return $false }
                Assert-Task $task @('msiexec.exe') @(('/i "{0}" /qn /norestart' -f (Join-Path $src 'download.msi')))
            } catch {
                # Scheduler can remove the old registration between lookup and reading its definition.
                if ($_.Exception.GetBaseException().HResult -eq -2147024894) { return $false }
                throw
            }
            $script:upgradeSource = $src
            return $true
        } 120
    } catch { Fail-Proof P1 $_.Exception.Message }
    Wait-For 'C sending an authenticated heartbeat after the interrupted transfer' { (Beat upgrade $versionC) -and (IsRunning) } 420
    Pass-Proof P2 'B removed the partial download and completed the retry into C.'
    try {
        Wait-For 'one C exit-0 receipt and update task cleanup' { (ZeroReceipt $versionC) -and !(Lookup $update) } 120
        Assert-InstallerReceipt (Join-Path $root 'good/agent-template-core.msi') $versionC
    } catch { Fail-Proof P1 $_.Exception.Message }
    if ($oldReceipt) {
        try {
            Assert-OldReceiptUnchanged $oldReceipt 'after B updated to C'
            Pass-Proof P0 "1.28.0 updated itself to B. Its single receipt ($($oldReceipt.Code)) survived two more B heartbeats and the update to C."
        } catch { Fail-Proof P0 $_.Exception.Message }
    }
    if ($failed.ContainsKey('P1')) { return }
    if ((Field (State) RepairSourceDirectory) -ine $upgradeSource -or ![IO.File]::Exists((Join-Path $upgradeSource 'download.msi'))) {
        throw "P1 C did not retain $upgradeSource as its repair source. $(Observed)"
    }
    Invoke-FixtureStep 'confirm that B removed the original task instance' {
        if ($fixtureInstance -in @($scheduler.GetRunningTasks(1) | ForEach-Object { [guid]$_.InstanceGuid })) {
            throw "The LOCAL SERVICE instance $fixtureInstance is still running."
        }
    }
    $began = @(Events upgrade download)
    $ended = @(Events upgrade download_end)
    if ($began.Count -ne 1 -or $ended.Count -ne 1 -or !$began[0].authorized -or ($ended[0].at - $began[0].at) -lt 180) {
        $starts = ($began | ForEach-Object at) -join ','
        $ends = ($ended | ForEach-Object at) -join ','
        throw "P1 transfer starts=[$starts], ends=[$ends]. $(Observed)"
    }
    $times = @($began[0].at) + @(Events upgrade heartbeat | Where-Object { $_.version -ceq $versionB -and $_.at -gt $began[0].at -and $_.at -lt $ended[0].at } |
        ForEach-Object at) + @($ended[0].at)
    for ($i=1; $i -lt $times.Count; $i++) {
        $gap = $times[$i] - $times[$i-1]
        if ($gap -gt 120) { throw "P1 B heartbeat gap was $gap seconds, limit 120. $(Observed)" }
    }
    Pass-Proof P1 "B replaced the LOCAL SERVICE task, sent $($times.Count-2) heartbeats during transfer, and updated to C ($versionC), exit 0."
}

function Test-EnrollmentStop {
    Phase stop
    Install-Fixture 'baseline/agent-template-core.msi'
    Wait-For 'a refused enrollment' { @(Events stop enroll).Count -gt 0 }
    Start-Sleep -Seconds 360
    $rows = @(Events stop enroll)
    $st = State
    $aware = $rows.Count -gt 0 -and (Field $rows[0] aware)
    $validFingerprint = (Field $st EnrollStopFingerprint) -cmatch '^[a-f0-9]{16}$'
    try { $untilUtc = ([datetime](Field $st EnrollStopUntilUtc)).ToUniversalTime() }
    catch { $untilUtc = [datetime]::MinValue }
    $savedKey = [IO.File]::Exists($statePath) -and [IO.File]::ReadAllText($statePath).Contains($enrollment)
    if ($rows.Count -ne 1 -or !$aware -or !(IsRunning) -or !$validFingerprint -or $untilUtc -lt [datetime]::UtcNow.AddDays(2) -or $savedKey) {
        throw "P6 enrollments=$($rows.Count), stop-aware=$aware, valid fingerprint=$validFingerprint, until=$($untilUtc.ToString('o')), key present=$savedKey. $(Observed)"
    }
    Phase rekey
    Set-ItemProperty -LiteralPath $reg -Name EnrollKey -Value $replacementKey
    $rekey = [Diagnostics.Stopwatch]::StartNew()
    Restart-Service EightWestAgent
    Wait-For 'enrollment with the changed key' { @(Events rekey enroll | Where-Object changed).Count -gt 0 } 60
    if ($rekey.Elapsed.TotalSeconds -gt 60) { throw "P6 re-enrollment took $($rekey.Elapsed.TotalSeconds) seconds." }
    Wait-For 'version B after re-key' { Beat rekey $versionB }
    Pass-Proof P6 'One request in six minutes and a successful re-key.'
}

function Test-RefusedPackages {
    $from = Get-Date
    Wait-CoreModules rekey $versionB
    $failures = 0
    foreach ($stage in 'legacy','other','unsigned') {
        Phase $stage
        if ($stage -eq 'legacy') {
            Wait-For 'two answered heartbeats without a package' { @(Events legacy heartbeat).Count -ge 2 }
            if (@(Events legacy download).Count -or (Field (State) VerifyFailCount) -gt 0) { throw "The four-field case must run with no download and a clear back-off. $(Observed)" }
        } else {
            $failures++
            Wait-For "a rejected $stage MSI" {
                $state = State
                $state -and $state.VerifyFailCount -eq $failures -and
                    @(Events $stage download_end).Count -eq 1 -and @(Dirs).Count -eq 0
            } 540
        }
        if (!(Beat $stage $versionB) -or @(Events $stage heartbeat | Where-Object version -cne $versionB).Count -or
            !(IsRunning) -or @(Dirs).Count -or (Lookup $update) -or @(TaskEvents $from $update @(106,140)).Count) { throw "P5 failed for $stage. $(Observed)" }
        Write-Host "Verified P5 $stage."
    }
    Pass-Proof P5 'All three offers were refused and B stayed running.'
}

function Test-SelfHeal {
    $from = Get-Date
    Phase selfheal
    $oldImage = Join-Path $install 'EightWestAgent.s6-running'
    [IO.File]::Move($exe, $oldImage)
    Copy-Item -LiteralPath (Join-Path $root 'C/EightWestAgent.exe') -Destination $exe
    Wait-For 'the self-heal task' {
        $task = Lookup $heal
        if (!$task) { return $false }
        Assert-Task $task @('net.exe','net.exe') @('stop EightWestAgent','start EightWestAgent')
        return $true
    } 420
    Wait-For 'self-heal actions finished' {
        if (!@(TaskEvents $from $heal @(102)).Count) { return $false }
        $task = Lookup $heal
        !$task -or $task.State -in 1,3
    }
    Wait-For 'version C after service restart' { (Beat selfheal $versionC) -and (IsRunning) }
    if (!@(TaskEvents $from $heal @(100)).Count) { throw "P7 self-heal starts=0. $(Observed)" }
    if (Lookup $heal) { Restart-Service EightWestAgent }
    Wait-For 'finished self-heal task removed on startup' { !(Lookup $heal) -and (IsRunning) }
    [IO.File]::Delete($oldImage)
    Pass-Proof P7 "The two-action task restarted the service into $versionC and was removed."
}

function Test-Rollback {
    $rollbackSince = Get-Date
    Install-Baseline
    Wait-CoreModules baseline $versionB
    Phase rollback
    Wait-For 'rollback installer launch' { (Lookup $update) -or @(TaskEvents $rollbackSince $update @(100)).Count } 420
    Wait-For 'rollback receipt and source removal' {
        $code = Receipt $versionC
        (Beat rollback $versionB) -and (IsRunning) -and $code -is [long] -and $code -notin 0,3010 -and
            !(Lookup $update) -and @(Dirs).Count -eq 0
    } 420
    Assert-InstallerReceipt (Join-Path $root 'baseline/agent-template-core.msi') $versionB
    $before = @(Events rollback heartbeat).Count
    Start-Sleep -Seconds 600
    if (@(Events rollback heartbeat).Count -le $before -or @(Events rollback download).Count -ne 1 -or
        @(Events rollback heartbeat | Where-Object version -cne $versionB).Count) { throw "P4 rollback service or retry result changed. $(Observed)" }
    Pass-Proof P4 "MSI exit $(Receipt $versionC), continued B heartbeats and one download in ten minutes."
}
