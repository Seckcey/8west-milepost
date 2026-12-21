[CmdletBinding()]
param([ValidateSet('Fresh','Protection','Resume','Updater','BadSeal','Manual','Lite','Rollback')][string]$Scenario='Protection',
      [string]$PredecessorMsi, [string]$PredecessorSha256, [guid]$ScenarioRun = [guid]::Empty, [switch]$RecoverCleanup,
      [string]$SuccessorMsi, [string]$SuccessorSha256, [string]$SuccessorCatalog,
      [string]$SuccessorCatalogSha256, [string]$SuccessorThumbprint, [string]$SuccessorCommit)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or -not $env:RUNNER_TEMP) {
    throw 'This install/uninstall proof requires a disposable GitHub Windows runner.'
}
if ([bool]$PredecessorMsi -ne [bool]$PredecessorSha256) { throw "${Scenario}: predecessor path present=$([bool]$PredecessorMsi), SHA-256 present=$([bool]$PredecessorSha256); supply both." }
if ($PredecessorMsi -and $Scenario -notin 'Updater','Manual') { throw "${Scenario}: supplied predecessors require Updater or Manual." }
if ($PredecessorMsi -and $PredecessorSha256 -notmatch '\A[0-9a-fA-F]{64}\z') { throw "${Scenario}: supplied predecessor SHA-256 is not 64 hex characters." }
$successorPins = @($SuccessorMsi, $SuccessorSha256, $SuccessorCatalog, $SuccessorCatalogSha256,
                   $SuccessorThumbprint, $SuccessorCommit | Where-Object { $_ })
if ($successorPins.Count -notin 0,6) { throw "${Scenario}: supplied $($successorPins.Count) of 6 successor arguments; supply all six together." }
if ($SuccessorMsi) {
    if (!$PredecessorMsi -or $Scenario -notin 'Updater','Manual') { throw "${Scenario}: a signed successor requires a signed predecessor and Updater or Manual." }
    foreach ($hash in $SuccessorSha256,$SuccessorCatalogSha256) {
        if ($hash -cnotmatch '\A[0-9a-fA-F]{64}\z') { throw "${Scenario}: successor SHA-256 [$hash], expected 64 hex characters." }
    }
    if ($SuccessorThumbprint -cnotmatch '\A[A-F0-9]{40}\z') { throw "${Scenario}: successor thumbprint [$SuccessorThumbprint], expected 40 uppercase hex characters." }
    if ($SuccessorCommit -cnotmatch '\A[a-f0-9]{40}\z') { throw "${Scenario}: successor commit [$SuccessorCommit], expected 40 lowercase hex characters." }
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$root = Join-Path $env:RUNNER_TEMP ('milepost-module-' + $ScenarioRun.ToString('N'))
$evidence = Join-Path $env:RUNNER_TEMP 'milepost-module-evidence'
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) '8 West IT\Agent'
$rdInstalled = Join-Path $env:ProgramFiles 'RustDesk/rustdesk.exe'
$vendorDir = Split-Path $install
$state = Join-Path $env:ProgramData '8WestIT\Agent'
$dataVendor = Split-Path $state
$cache = Join-Path $dataVendor 'InstallerCache'
$rootTask = 'EightWestAgentUpdate'
$store = Join-Path $install 'modules'
$moduleDir = Join-Path $store 'execution'
$cuaModuleDir = Join-Path $store 'computer_use'
$runtimeDir = Join-Path $install 'Runtime'
$cuaDir = Join-Path $install 'Cua'
. (Join-Path $PSScriptRoot 'ModuleFileEvidence.ps1')
. (Join-Path $PSScriptRoot 'ModuleScenarioDeadline.ps1')
if ($Scenario -eq 'Fresh') { . (Join-Path $PSScriptRoot 'FreshRustDeskTrust.ps1') }
$canary = Join-Path $root 'canary'
$agentExe = Join-Path $install 'EightWestAgent.exe'
$rule = 'MilepostModuleProof-' + $ScenarioRun.ToString('N')
function Assert-CleanFixture {
    if (Get-ScheduledTask -TaskName $rootTask -TaskPath '\' -ErrorAction SilentlyContinue) { throw "${Scenario}: clean-machine check found scheduled task [\$rootTask]." }
    foreach ($existingPath in $dataVendor,'HKLM:\SOFTWARE\WOW6432Node\8WestIT\Agent',$rdInstalled,$vendorDir,$install,$state,$evidence,'HKLM:\SOFTWARE\8WestIT\Agent') {
        if (Test-Path -LiteralPath $existingPath) { throw "${Scenario}: clean-machine check found [$existingPath]." }
    }
    foreach ($name in 'RustDesk','EightWestAgent') {
        $existingService = Get-Service $name -ErrorAction SilentlyContinue
        if ($existingService) { throw "${Scenario}: clean-machine check found service [$name], state [$($existingService.Status)]." }
    }
}
$modeFile = Join-Path $root 'mode'
$eventsFile = Join-Path $root 'evidence\events.jsonl'
function Set-Phase([string]$value) {
    Set-FixtureStep "portal phase $value"
    [IO.File]::WriteAllText($modeFile, $value, [Text.Encoding]::ASCII)
}
function Events([string]$phase) {
    if (Test-Path -LiteralPath $eventsFile) {
        $file = [IO.File]::Open($eventsFile, 'Open', 'Read', 'ReadWrite')
        $reader = [IO.StreamReader]::new($file)
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if (!$line.TrimEnd().EndsWith('}')) { continue }
                $event = $line | ConvertFrom-Json
                if (!$phase -or $event.phase -ceq $phase) { $event }
            }
        } finally { $reader.Dispose() }
    }
}
function Assert-ChunkedModuleFraming {
    if ($env:GITHUB_ACTIONS -eq 'true' -and $Scenario -in 'Fresh','Resume' -and $env:MODULE_TEST_FRAMING -cne 'chunked') {
        throw "${Scenario}: CI must run this scenario with MODULE_TEST_FRAMING=chunked."
    }
    if ($env:MODULE_TEST_FRAMING -ne 'chunked') { return }
    $moduleEvents = @(Events '' | Where-Object kind -eq 'module')
    $nonChunkedCount = @($moduleEvents | Where-Object {
        -not $_.PSObject.Properties['framing'] -or $_.framing -ne 'chunked'
    }).Count
    if ($moduleEvents.Count -eq 0 -or $nonChunkedCount -gt 0) {
        throw "${Scenario}: expected at least one module event, all with chunked framing. Module events=$($moduleEvents.Count), non-chunked=$nonChunkedCount."
    }
}
function Wait-Proof([string]$what, [scriptblock]$predicate, [int]$seconds = 720, [scriptblock]$Observation) {
    Set-FixtureStep "wait for $what"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do { if (& $predicate) { return }; Start-Sleep -Seconds 2 } while ($timer.Elapsed.TotalSeconds -lt $seconds)
    $events = @(Events '')
    $counts = @($events | Group-Object kind | ForEach-Object { "$($_.Name)=$($_.Count)" })
    $last = $events | Where-Object kind -eq heartbeat | Select-Object -Last 1
    $heartbeat = if ($last) { "phase=$($last.phase), version=$($last.version), rust_installed=$($last.rust_installed), rust_id=$($last.rust_id), rust_state=[$($last.rust_state)], modules=$(ConvertTo-Json -InputObject $last.modules -Compress)" } else { 'none' }
    $detail = if ($Observation) { & $Observation } else { '' }
    throw "${Scenario}: timed out after ${seconds}s waiting for [$what]. Events [$($counts -join ', ')], last heartbeat [$heartbeat]. $detail"
}
function Test-RustDeskStartWatcher {
    # Learn this runner's actual trace spelling before any product process exists.
    # A WQL equality filter on the 18-character name can discard a shortened kernel image name.
    Register-CimIndicationEvent -Namespace root/cimv2 -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier $rdEvent | Out-Null
    $image = Join-Path $root 'rustdesk-setup.exe'
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32/cmd.exe') -Destination $image
    $control = Start-Process $image -ArgumentList '/d /c exit 0' -PassThru -Wait -WindowStyle Hidden
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $match = Get-Event -SourceIdentifier $rdEvent -ErrorAction SilentlyContinue |
                Where-Object { $_.SourceEventArgs.NewEvent.ProcessID -eq $control.Id -and $_.SourceEventArgs.NewEvent.ParentProcessID -eq $PID } | Select-Object -First 1
            if ($match) {
                $name = [string]$match.SourceEventArgs.NewEvent.ProcessName
                if ($name.Length -lt 'rustdesk-setup'.Length -or !'rustdesk-setup.exe'.StartsWith($name,[StringComparison]::OrdinalIgnoreCase)) {
                    throw "$Scenario RustDesk watcher: control PID $($control.Id) reported unexpected image [$name]."
                }
                Remove-Event -EventIdentifier $match.EventIdentifier
                Write-Host "$Scenario RustDesk watcher: observed control PID $($control.Id), name [$name]; discarded before installation."
                return $name
            }
            Start-Sleep -Milliseconds 150
        } while ($timer.Elapsed.TotalSeconds -lt 30)
        throw "$Scenario RustDesk watcher: observed 0 starts for control PID $($control.Id), parent $PID, image [$image] in 30s."
    } finally { $control.Dispose(); [IO.File]::Delete($image) }
}
function Get-RustDeskStarts {
    foreach ($event in Get-Event -SourceIdentifier $rdEvent -ErrorAction SilentlyContinue) {
        $start = $event.SourceEventArgs.NewEvent
        if ($start.ProcessName -ine $rdImageName) { continue }
        $time = [datetime]::FromFileTimeUtc([long]$start.TIME_CREATED)
        [pscustomobject]@{ Pid=$start.ProcessID; Parent=$start.ParentProcessID; At=($time - [DateTimeOffset]::FromUnixTimeSeconds(0).UtcDateTime).TotalSeconds }
    }
}
function Wait-FreshRustDesk([double]$FirstHeartbeat,[int]$Seconds = 720) {
    $agentService = Get-CimInstance Win32_Service -Filter "Name='EightWestAgent'"
    if (!$agentService) { throw 'A3 Fresh: EightWestAgent service not found while identifying the installer parent PID.' }
    function Read-Observations {
        $starts = @(Get-RustDeskStarts | Sort-Object At)
        $fromService = @($starts | Where-Object Parent -eq $agentService.ProcessId)
        $events = @(Events Fresh)
        $firstModule = $events | Where-Object { $_.kind -eq 'module' -and $_.name -in 'execution','computer_use' } | Sort-Object at | Select-Object -First 1
        $beats = @($events | Where-Object kind -eq heartbeat)
        $installedBeats = @($beats | Where-Object { $_.at -gt $FirstHeartbeat -and $_.rust_installed })
        $idBeats = @($installedBeats | Where-Object { $_.rust_id })
        [pscustomobject]@{
            Starts=$starts; ServiceStarts=$fromService; Installed=$installedBeats; WithId=$idBeats
            FirstModule=$firstModule
            LaterId=@($idBeats | Where-Object { $fromService.Count -and $firstModule -and $_.at -gt $fromService[0].At -and $_.at -gt $firstModule.at })
            Last=($beats | Select-Object -Last 1)
        }
    }
    # Each receipt gets its own wait. A missing first receipt cannot consume a second timeout
    # or hide installed/ID evidence already recorded by the time the shared deadline expires.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $proof = Read-Observations
    foreach ($fact in 'ServiceStarts','Installed','LaterId') {
        while (!$proof.$fact.Count -and $timer.Elapsed.TotalSeconds -lt $Seconds) {
            Start-Sleep -Seconds 2
            $proof = Read-Observations
        }
    }
    $last = $proof.Last
    $observed = if ($last) { "last heartbeat at=$($last.at) rust_installed=$($last.rust_installed) rust_id=$($last.rust_id) rust_state=[$($last.rust_state)]" } else { 'no heartbeat; rust_installed/rust_id/rust_state unobserved' }
    $moduleAt = if ($proof.FirstModule) { $proof.FirstModule.at } else { '<missing>' }
    $idAt = if ($proof.LaterId.Count) { $proof.LaterId[0].at } else { '<missing>' }
    $facts = @(
        "installer starts=$($proof.Starts.Count), from agent PID $($agentService.ProcessId)=$($proof.ServiceStarts.Count), trace name=[$rdImageName], observations=$(ConvertTo-Json -InputObject $proof.Starts -Compress)"
        "later heartbeats with rust_installed=true: $($proof.Installed.Count); $observed"
        "installed heartbeats with rust_id=true: $($proof.WithId.Count), after installer and first module request: $($proof.LaterId.Count), first module at=$moduleAt, qualifying heartbeat at=$idAt; $observed"
    )
    foreach ($fact in $facts) { Write-Host "A3 Fresh: $fact" }
    if (!$proof.ServiceStarts.Count) { throw "A3 Fresh: no module installer start from the service. $($facts[0])" }
    if (!$proof.Installed.Count) { throw "A3 Fresh: RustDesk installation was never reported. $($facts[1])" }
    if (!$proof.FirstModule) { throw "A3 Fresh: first module request missing. $($facts[2])" }
    if (!$proof.LaterId.Count) { throw "A3 Fresh: no later installed heartbeat reported an ID. $($facts[2])" }
    return $proof.ServiceStarts[0].At
}
function Ready([string]$phase,[string]$version) {
    foreach ($beat in @(Events $phase | Where-Object kind -eq heartbeat)) {
        if ($version -and $beat.version -cne $version) { continue }
        if (@($beat.modules).Count -eq 2 -and @($beat.modules | Where-Object { $_.state -ceq 'ready' -and $_.pct -eq 100 }).Count -eq 2 -and
            'execution' -cin $beat.modules.name -and 'computer_use' -cin $beat.modules.name -and 'modules_v1' -in $beat.capabilities) { return $true }
    }
    return $false
}
function Saw-State([string]$phase,[string]$name,[string]$status,[string]$errorSlug) {
    foreach ($beat in @(Events $phase | Where-Object kind -eq heartbeat)) {
        if (@($beat.modules | Where-Object { $_.name -ceq $name -and $_.state -ceq $status -and $_.error -ceq $errorSlug }).Count) { return $true }
    }
    return $false
}
function Remove-FixtureEntry([string]$path,[string[]]$AllowedRoots = @($store,$runtimeDir,$cuaDir)) {
    $p = [IO.Path]::GetFullPath($path)
    if (!($AllowedRoots | Where-Object { $p -ieq $_ -or $p.StartsWith($_ + '\',[StringComparison]::OrdinalIgnoreCase) })) {
        throw 'Unexpected module fixture path.'
    }
    if (!(Test-Path -LiteralPath $p)) { return }
    $entry = Get-Item -Force -LiteralPath $p
    if (!$entry.PSIsContainer) {
        try { [IO.File]::Delete($p) } catch { Write-ModuleFileUsers $p; throw }
        return
    }
    if (!($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($p)) { Remove-FixtureEntry $child $AllowedRoots }
    }
    try { [IO.Directory]::Delete($p,$false) } catch { Write-ModuleFileUsers $p; throw }
}
function Stop-ProductService {
    $scm = Get-CimInstance Win32_Service -Filter "Name='EightWestAgent'"
    $process = Get-Process -Id $scm.ProcessId -ErrorAction Stop
    try {
        if ($process.Path -ine $agentExe) { throw 'Unexpected service process.' }
        $null = $process.Handle
        Stop-Service EightWestAgent
        if (!$process.WaitForExit(20000)) { throw "$Scenario fixture service PID $($process.Id) still running after 20 seconds." }
        $status = (Get-Service EightWestAgent).Status
        if ($status -ne 'Stopped') { throw "$Scenario fixture service status [$status], expected Stopped after PID $($process.Id) exited." }
        Write-Host "Fixture service PID $($process.Id) stopped and exited."
    } finally { $process.Dispose() }
}
function Get-FixtureMsiSecrets {
    # Persisted privately for the separate deadline-cleanup process as well.
    [IO.File]::ReadAllText((Join-Path $root 'msi-enrollment'))
    [IO.File]::ReadAllText((Join-Path $root 'msi-bearer'))
}
function Msi([ValidateSet('/i','/x')][string]$Action, [string]$Package, [string[]]$Options = @(),
             [string]$LogPath, [int]$ExpectedExit = 0, [Diagnostics.Process]$LiveRuntime) {
    # Cleanup can uninstall by registered product code even after the updater changes products.
    if ($Action -ne '/x' -or $Package -notmatch '^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') {
        $Package = Resolve-FixtureFile $Package "$Scenario msiexec $Action"
    }
    $arguments = @($Action,('"{0}"' -f $Package),'/qn','/norestart') + $Options
    if (!$LogPath) { $LogPath = Join-Path $root ("msi-" + [guid]::NewGuid() + ".log") }
    if ($Action -eq '/i') {
        $code = Get-FixtureMsiProperty $Package ProductCode
        [IO.File]::AppendAllText((Join-Path $root 'products.txt'), "$code`r`n")
    }
    Set-FixtureStep "msiexec $Action [$Package]"
    Invoke-FixtureMsiProcess $arguments $LogPath @($ExpectedExit) "$Scenario msiexec $Action [$Package]" $install (Get-FixtureMsiSecrets) -LiveRuntime $LiveRuntime
}
function Save-ServiceLog([switch]$OnDeadline) {
    $name = if ($OnDeadline) { 'deadline' } else { 'evidence' }
    $snapshotFile = if ($OnDeadline) { 'agent-log-deadline.pending' } else { 'agent-log.pending' }
    $snapshot = Join-Path $root $snapshotFile
    Copy-Item -LiteralPath (Join-Path $state 'agent.log') -Destination $snapshot -Force
    try {
        if (!$port) { throw "${Scenario}: service log verification has no portal port." }
        $uri = "https://127.0.0.1:$port/fixture/check-$name"
        for ($attempt = 1; $attempt -le 5; $attempt++) {
            try {
                $reply = Invoke-RestMethod -Method Post -Uri $uri -Body '{}' -ContentType 'application/json' -TimeoutSec 5 -ErrorAction Stop
                break
            } catch {
                Write-Warning "${Scenario}: check-$name attempt $attempt of 5 failed: $($_.Exception.Message)"
                if ($attempt -eq 5) { throw }
                Start-Sleep -Seconds 1
            }
        }
        if (!$reply.clean) { throw "${Scenario}: portal returned clean=False for the service log snapshot." }
        Copy-Item -LiteralPath $snapshot -Destination (Join-Path $evidence 'agent.log') -Force
    }
    finally { [IO.File]::Delete($snapshot) }
}
function Test-InstalledRuntimes([string]$executionPath,[string]$cuaPath) {
    Set-FixtureStep 'verify both installed runtimes from the store'
    & (Join-Path $repo 'agent/EndpointRuntime/Test-Runtime.ps1') -Path $executionPath | Out-Null
    & (Join-Path $repo 'agent/CuaRuntime/Test-Runtime.ps1') -Path $cuaPath | Out-Null
    & (Join-Path $build 'bin/EndpointRuntime.Tests/release/EndpointRuntime.Tests.exe') --module-image $executionPath
    if ($LASTEXITCODE) { throw "$Scenario execution probe for [$executionPath] exited $LASTEXITCODE. See its initialization and cleanup output above." }
    $begin = [DateTime]::UtcNow
    $probe = @(& (Join-Path $build 'bin/WestyDesktop.Windows.Tests/release/WestyDesktop.Windows.Tests.exe') --module-image $cuaPath)
    $code = $LASTEXITCODE
    $probe | ForEach-Object { Write-Host $_ }
    $rootLine = @($probe | Where-Object { $_ -match '^Cua probe root PID [0-9]+$' })
    if ($code -ne 0) { Write-ModuleFileUsers $cuaPath; throw "$Scenario Cua image [$cuaPath] probe exit=$code, expected zero." }
    if ($rootLine.Count -ne 1) { Write-ModuleFileUsers $cuaPath; throw "$Scenario Cua image [$cuaPath] probe root PID records=$($rootLine.Count), expected one." }
    $driverId = [int]($rootLine[0] -replace '^Cua probe root PID ')
    # The pinned upstream driver can spawn a short-lived first-run telemetry child
    # from its own image. Its lifetime is separate from the disposed MCP client.
    foreach ($child in @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$driverId AND Name='cua-driver.exe'")) {
        if ($child.CreationDate.ToUniversalTime() -lt $begin -or $child.ExecutablePath -notin @($cuaStore,$cuaBundle)) { continue }
        if ((Get-ModuleFileIdentity $child.ExecutablePath) -ine (Get-ModuleFileIdentity $cuaPath)) { continue }
        try { $owned = [Diagnostics.Process]::GetProcessById($child.ProcessId) } catch [ArgumentException] { continue }
        try {
            Write-Host "Cua probe child PID $($owned.Id), parent $driverId, image $($child.ExecutablePath)"
            if (!$owned.WaitForExit(30000)) { Write-ModuleFileUsers $cuaPath; throw "Cua probe child PID $($owned.Id) outlived disposal by 30 seconds." }
        } finally { $owned.Dispose() }
    }
}
function Same-File([string]$a,[string]$b) {
    if ((Get-ModuleFileIdentity $a) -ine (Get-ModuleFileIdentity $b)) { throw 'The adopted names do not share a volume and file index.' }
}
function Set-FixtureOwner([string]$path,[Security.Principal.SecurityIdentifier]$sid) {
    $acl = Get-Acl -LiteralPath $path
    $acl.SetOwner($sid)
    Set-Acl -LiteralPath $path -AclObject $acl
    if ((Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) {
        throw "Fixture owner was not applied to $path."
    }
}
function Assert-NoRuntimeActivity([string]$phase) {
    $polls = @(Events $phase | Where-Object kind -eq terminal_poll).Count
    if ($polls) { throw "A5 $phase terminal polls=$polls, expected zero." }
    $starts = @(Get-Event -SourceIdentifier $eventId -ErrorAction SilentlyContinue)
    if ($starts.Count) { throw "A5 $phase runtime starts=$($starts.Count), images=[$(@($starts | ForEach-Object { $_.SourceEventArgs.NewEvent.ProcessName }) -join ', ')], expected zero." }
}
function Assert-Unsupported([string]$phase) {
    & (Join-Path $build 'bin/EightWestAgent.Tests/release/EightWestAgent.Tests.exe') --core-terminal-unavailable $install
    if ($LASTEXITCODE) { throw "A5 $phase unavailable-terminal probe exit=$LASTEXITCODE, expected zero." }
    Assert-NoRuntimeActivity $phase
}
function Test-BlockedStore([string]$phase) {
    Set-Phase $phase
    Start-Service EightWestAgent
    Wait-Proof "A5 $phase blocked without losing heartbeats" {
        (Saw-State $phase execution blocked store_acl) -and (Saw-State $phase computer_use blocked store_acl) -and
            @(Events $phase | Where-Object kind -eq heartbeat).Count -ge 2
    } -Observation {
        "execution blocked=$(Saw-State $phase execution blocked store_acl), computer_use blocked=$(Saw-State $phase computer_use blocked store_acl), heartbeats=$(@(Events $phase | Where-Object kind -eq heartbeat).Count) (expected at least two)."
    }
    Assert-Unsupported $phase
    if (@(Events $phase | Where-Object kind -eq module).Count) { throw "A5: blocked store requested a module in $phase." }
    Stop-ProductService
}
function Assert-Canary {
    $entries = @(Get-ChildItem -LiteralPath $canary -Force -ErrorAction Stop)
    $file = Join-Path $canary 'keep.txt'
    $intact = [IO.File]::Exists($file) -and [IO.File]::ReadAllText($file) -ceq 'canary'
    $observedId = if ([IO.File]::Exists($file)) { Get-ModuleFileIdentity $file } else { '<missing>' }
    if ($entries.Count -ne 1) { throw "$Scenario external canary [$canary] entries=$($entries.Count), expected one." }
    if (!$intact) { throw "$Scenario external canary [$file] contents matched=False, file exists=$([IO.File]::Exists($file))." }
    if ($observedId -ine $canaryId) { throw "$Scenario external canary [$file] NTFS ID [$observedId], expected [$canaryId]." }
}
function Assert-NoPendingCanaryRemoval([string]$LinkPath) {
    $sessionManager = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    try {
        foreach ($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')) {
            foreach ($entry in $sessionManager.GetValue($name)) {
                $path = ([string]$entry -replace '^!?(?:\\\?\?\\|\\\\\?\\)', '').TrimEnd('\')
                if ($path -ieq $canary -or $path.StartsWith($canary + '\', [StringComparison]::OrdinalIgnoreCase) -or
                    ($LinkPath -and $path.StartsWith($LinkPath + '\', [StringComparison]::OrdinalIgnoreCase))) {
                    throw "Expected no deferred operation on the external canary. Observed $name entry for $path."
                }
            }
        }
    } finally { $sessionManager.Close() }
}
. "$PSScriptRoot/InstallerReceipt.ps1"
function Install-ProductFixture {
    # Upgrade scenarios start here with a historical, pre-receipt Agent.
    if (!$upgradeScenario) { $refusals = Get-ReceiptRefusalCount $coreVersion }
    Msi /i $msi @("PORTAL=https://127.0.0.1:$port",('ENROLLKEY=' + $fixtureEnrollment))
    $script:installed = $true
    if (!$upgradeScenario) { Assert-InstallerReceipt $msi $coreVersion $refusals }
}
function Assert-UninstalledTree([string]$LinkPath) {
    $remaining = @(Get-ModuleFixtureTree $install)
    $vendor = Split-Path -Parent $install
    if ((Test-Path -LiteralPath $vendor) -and !(Get-ChildItem -Force -LiteralPath $vendor | Select-Object -First 1)) {
        throw "Expected the empty vendor folder to be removed. Observed $vendor."
    }
    if (!$remaining.Count) { return 0 }
    if (!$LinkPath) { throw "Expected no installation tree after a plain uninstall. Observed $($remaining.Count) entries." }
    # WiX 5.0.2 skips a junction before writing its removal rows. Only the
    # original link and its two otherwise empty ancestors may survive.
    if (Compare-Object @($install,$store,$LinkPath) @($remaining.FullName)) {
        throw "Expected only the junction and its ancestors. Observed [$($remaining.FullName -join ', ')]."
    }
    $entry = Get-Item -Force -LiteralPath $LinkPath
    if ($entry.LinkType -ne 'Junction') { throw "$Scenario [$LinkPath] link type [$($entry.LinkType)], expected Junction." }
    if (@($entry.Target) -notcontains $canary) { throw "$Scenario [$LinkPath] target [$($entry.Target)], expected [$canary]." }
    return $remaining.Count
}
$portal = $null; $cert = $null; $installed = $false; $firewall = $false; $subscription = $false
$msi = Join-Path $root 'fixture-core.msi'
$rdEvent = $null; $signCert = $null; $cleanupPackages = @()
$vendorCanary = Join-Path $vendorDir 'other-product.txt'
$upgradeScenario = $Scenario -in 'Updater','BadSeal','Manual','Lite','Rollback'
$build = Join-Path $root 'build'
$fixtureEnrollment = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$port = 0
$script:fixtureStep = ''
$ownerMarker = Join-Path $root 'fixture-owned'
if ($ScenarioRun -eq [guid]::Empty) {
    if ($RecoverCleanup) { throw 'A cleanup run requires its fixture ID.' }
    if ($Scenario -eq 'Manual') {
        Write-Host 'A9 Companion is not proven on hosted runners because there is no signed-in ordinary Explorer desktop.'
    }
    # Protection has its own 65-minute job. All other product jobs have 44 minutes.
    $minutes = if ($Scenario -eq 'Protection') { 53 } else { 32 }
    Invoke-FixtureWithDeadline $PSCommandPath ([guid]::NewGuid()) ((Get-FixtureJobStart).AddMinutes($minutes))
    return
}
if ($RecoverCleanup) {
    if (![IO.File]::Exists($ownerMarker) -or [IO.File]::ReadAllText($ownerMarker) -cne "$Scenario $ScenarioRun") { throw 'Missing fixture ownership receipt for deadline cleanup.' }
} else {
    Assert-CleanFixture
    foreach ($dir in @($root,$evidence,$canary,(Join-Path $root 'evidence'))) { [void][IO.Directory]::CreateDirectory($dir) }
    [IO.File]::WriteAllText($ownerMarker, "$Scenario $ScenarioRun")
    [IO.File]::WriteAllText((Join-Path $root 'msi-enrollment'),$fixtureEnrollment)
}
try {
    if ($RecoverCleanup) {
        $productCodes = Join-Path $root 'products.txt'
        if ([IO.File]::Exists($productCodes)) { $cleanupPackages = @(Get-Content -LiteralPath $productCodes | Select-Object -Unique) }
        foreach ($code in $cleanupPackages) { if ($code -notmatch '^\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') { throw 'Invalid fixture product code in deadline cleanup.' } }
        foreach ($kind in 'sign','tls') {
            $path = Join-Path $root "$kind.thumbprint"
            if ([IO.File]::Exists($path)) {
                $thumb = [IO.File]::ReadAllText($path)
                if ($thumb -notmatch '^[a-f0-9]{40}$') { throw 'Invalid fixture certificate receipt.' }
                if ($kind -eq 'sign') { $signCert = @{Thumbprint=$thumb} } else { $cert = @{Thumbprint=$thumb} }
            }
        }
        $firewall = [bool](Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)
        Initialize-ModuleFileDiagnostics
        return
    }
    Set-FixtureStep 'compile diagnostics and test harnesses'
    Initialize-ModuleFileDiagnostics
    foreach ($project in @('EightWestAgent','WestyDesktop','EndpointRuntime.Tests','WestyDesktop.Windows.Tests','EightWestAgent.Tests')) {
        dotnet build (Join-Path $repo "agent/$project/$project.csproj") -c Release --artifacts-path $build --nologo
        if ($LASTEXITCODE) { throw "$project build failed." }
    }
    Set-FixtureStep 'fetch pinned execution and Cua media'
    $executionPin = Get-Content -Raw (Join-Path $repo 'agent/EndpointRuntime/runtime.json') | ConvertFrom-Json
    $cuaPin = Get-Content -Raw (Join-Path $repo 'agent/CuaRuntime/runtime.json') | ConvertFrom-Json
    $executionSource = & (Join-Path $repo 'agent/EndpointRuntime/Fetch-Runtime.ps1') -Destination (Join-Path $root 'execution')
    $cuaSource = & (Join-Path $repo 'agent/CuaRuntime/Fetch-Runtime.ps1') -Destination (Join-Path $root 'cua')
    if ($Scenario -eq 'Resume') {
        # Genuine immediately preceding upstream release. Use it only as read-only
        # negative input. It is never installed, run or served by the fixture.
        . (Join-Path $repo 'agent/Invoke-MilepostHttpsDownload.ps1')
        $older = Join-Path $root 'older-codex.exe'
        $oldRelease = 'https://github.com/openai/codex/releases/download/rust-v0.160.0/codex-x86_64-pc-windows-msvc.exe'
        $null = Invoke-MilepostHttpsDownload -Url $oldRelease -OutFile $older -MaximumBytes 536870912
        $oldSignature = Get-AuthenticodeSignature -LiteralPath $older
        if ($oldSignature.Status -ne 'Valid') { throw "Resume: older test image signature status [$($oldSignature.Status)], expected Valid." }
        $signer = $oldSignature.SignerCertificate.GetNameInfo('SimpleName',$false)
        if ($signer -cne 'OpenAI OpCo, LLC') { throw "Resume: older test image signer [$signer], expected [OpenAI OpCo, LLC]." }
        & (Join-Path $build 'bin/EndpointRuntime.Tests/release/EndpointRuntime.Tests.exe') --reject-older-module $older
        if ($LASTEXITCODE) { throw 'The older genuine release passed the current pin.' }
    }
    Set-FixtureStep 'build and validate the scenario MSI'
    $bound = Join-Path $build 'bin/EightWestAgent/release'
    $coreVersion = ((Get-Item "$bound/EightWestAgent.exe").VersionInfo.ProductVersion -split '\+')[0]
    . "$repo/agent/installer/CorePackage.ps1"
    if ($upgradeScenario) { . "$PSScriptRoot/Invoke-CoreUpgradeScenario.ps1" }
    if ($Scenario -in 'Protection','Resume') {
        $flags = @(New-MpFleetLayout $env:MP_FRONTERA_INPUT (Join-Path $bound 'frontera') "$bound/EightWestAgent.exe" $coreVersion 'wss://wake.example.test')
        wix build -arch x64 "$repo/agent/installer/Product.wxs" -ext WixToolset.Util.wixext -d "AgentVersion=$coreVersion.0" -d "WestyBin=$build/bin/WestyDesktop/release" @flags -b $bound -o $msi
        if ($LASTEXITCODE) { throw 'A4: refused RustDesk fixture MSI build failed.' }
        $null = Set-MpCoreSeal $msi "$bound/EightWestAgent.exe" "$build/bin/WestyDesktop/release/WestyDesktop.exe"
    } elseif ($SuccessorMsi) {
        $successor = Get-VerifiedSuccessor
        $coreMsi = $successor.Msi
        $catalogPath = $successor.Catalog
        $verifiedPredecessor = Get-VerifiedPredecessor $PredecessorMsi $PredecessorSha256
        $predecessorThumbprint = (Get-AuthenticodeSignature -LiteralPath $verifiedPredecessor).SignerCertificate.Thumbprint
        if ($predecessorThumbprint -eq $successor.Thumbprint) {
            Write-Host "$Scenario certificate did not rotate. Predecessor and successor share thumbprint [$predecessorThumbprint]."
        } else {
            Write-Host "$Scenario signer thumbprints: predecessor [$predecessorThumbprint], successor [$($successor.Thumbprint)]."
        }
        & "$repo/agent/build-templates.ps1" -FronteraDirectory $env:MP_FRONTERA_INPUT -FronteraWakeTarget 'wss://wake.example.test'
        Write-Host 'Skipping the local executable interlock for supplied media. The signing run checked the catalog against the signed executables.'
        $msi = $coreMsi
    } else {
        $signing = @{}
        if ($Scenario -in 'Updater','BadSeal' -or ($Scenario -eq 'Manual' -and $PredecessorMsi)) {
            $signCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Milepost Core Upgrade Fixture' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
            [IO.File]::WriteAllText((Join-Path $root 'sign.thumbprint'), $signCert.Thumbprint)
            $trust = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
            try { $trust.Open('ReadWrite'); $trust.Add($signCert) } finally { $trust.Close() }
            if ($Scenario -ne 'BadSeal') { $signing = @{ SigningMode='Test'; CertificateThumbprint=$signCert.Thumbprint } }
            if ($Scenario -eq 'Updater') { $signing.TimestampUrl = 'http://timestamp.acs.microsoft.com' }
        }
        & "$repo/agent/build-templates.ps1" -FronteraDirectory $env:MP_FRONTERA_INPUT -FronteraWakeTarget 'wss://wake.example.test' @signing
        $coreMsi = Resolve-FixtureFile (Join-Path $repo 'agent/dist/templates/agent-template-core.msi') "$Scenario core MSI"
        $catalogPath = Resolve-FixtureFile (Join-Path $repo ("agent/dist/packages/" + (& git -C $repo rev-parse HEAD).Trim() + '/windows-package-catalog.json')) "$Scenario core catalog"
        if ($Scenario -in 'Fresh','Updater') { & "$repo/agent/signing/Test-CoreReleaseInterlock.ps1" -CatalogPath $catalogPath -MsiPath $coreMsi }
        $msi = $coreMsi
    }
    & "$repo/agent/Test-MilepostMsi.ps1" -MsiPath $msi -ExpectedVersion $coreVersion -FronteraConsole
    $executionStore = Join-Path $moduleDir "$($executionPin.release)\$($executionPin.filename)"
    $cuaStore = Join-Path $store "computer_use\$($cuaPin.release)\$($cuaPin.filename)"
    $executionBundle = Join-Path $install 'Runtime\codex.exe'
    $cuaBundle = Join-Path $install 'Cua\cua-driver.exe'
    Set-Phase $Scenario
    & openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' `
        -keyout (Join-Path $root 'private.pem') -out (Join-Path $root 'cert.pem') 2>$null
    if ($LASTEXITCODE) { throw 'Runner certificate generation failed.' }
    $cert = Import-Certificate -FilePath (Join-Path $root 'cert.pem') -CertStoreLocation Cert:\LocalMachine\Root
    [IO.File]::WriteAllText((Join-Path $root 'tls.thumbprint'), $cert.Thumbprint)
    $fixture = Join-Path $PSScriptRoot 'module_test_portal.py'
    $portal = Start-Process python -ArgumentList @('-B',('"{0}"' -f $fixture),('"{0}"' -f $root),('"{0}"' -f $executionSource),
        ('"{0}"' -f $cuaSource),$executionPin.sha256,$cuaPin.sha256) -WindowStyle Hidden -PassThru
    Wait-Proof 'local TLS portal' { Test-Path -LiteralPath (Join-Path $root 'port') } 30
    $port = [int][IO.File]::ReadAllText((Join-Path $root 'port'))
    if ($Scenario -eq 'Fresh') {
        Set-FixtureStep 'verify the separate RustDesk module signature in the offline SYSTEM context'
        try { Initialize-FreshRustDeskTrust $coreMsi }
        catch { throw "Fresh fixture precondition: $($_.Exception.Message)" }
    }
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Program $agentExe `
        -RemoteAddress @('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') -Profile Any | Out-Null
    $firewall = $true
    if ($upgradeScenario) {
        try { Invoke-CoreUpgradeScenario -PredecessorMsi $PredecessorMsi -PredecessorSha256 $PredecessorSha256 }
        catch {
            if ($Scenario -ceq 'Updater') { throw "A7 Updater: $($_.Exception.Message) | UpdateResults: $(Get-PredecessorReceiptListing)" }
            throw
        }
        return
    }
    if ($Scenario -in 'Fresh','Protection') {
        Set-FixtureStep 'calibrate the RustDesk process-start watcher'
        $rdEvent = 'MilepostRustDeskStart-' + [guid]::NewGuid().ToString('N')
        $rdImageName = Test-RustDeskStartWatcher
    }
    $phase = if ($Scenario -eq 'Resume') { 'fetch' } else { $Scenario }
    Set-Phase $phase
    $begin = [DateTimeOffset]::UtcNow
    Install-ProductFixture
    $installSeconds = ([DateTimeOffset]::UtcNow - $begin).TotalSeconds
    Wait-Proof "first enrollment and heartbeat ($phase)" { @(Events $phase | Where-Object kind -eq heartbeat).Count }
    $firstBeat = @(Events $phase | Where-Object kind -eq heartbeat)[0]
    $enroll = @(Events $phase | Where-Object kind -eq enroll)
    if ($enroll.Count -ne 1) { throw "A3 ${phase}: observed $($enroll.Count) enrollments, expected one." }
    if ($enroll[0].at -gt $firstBeat.at) { throw "A3 ${phase}: enrollment at $($enroll[0].at) followed heartbeat at $($firstBeat.at)." }
    Write-Host ("{0}: msiexec {1:N2}s; first heartbeat {2:N2}s from install start" -f $phase,$installSeconds,($firstBeat.at - $begin.ToUnixTimeMilliseconds()/1000))
    if ($Scenario -ne 'Resume') {
        if ($Scenario -eq 'Fresh') {
            Set-FixtureStep 'observe RustDesk process start, installation and ID'
            $firstInstaller = Wait-FreshRustDesk $firstBeat.at
        }
        Wait-Proof "$phase two ready modules and terminal poll" { (Ready $phase) -and @(Events $phase | Where-Object kind -eq terminal_poll).Count } -Observation {
            "modules ready=$(Ready $phase), terminal polls=$(@(Events $phase | Where-Object kind -eq terminal_poll).Count)."
        }
        foreach ($name in 'execution','computer_use') {
            $request = @(Events $phase | Where-Object { $_.kind -ceq 'module' -and $_.name -ceq $name })
            if (!$request.Count) { throw "A3 ${phase}: no $name request after first heartbeat at $($firstBeat.at)." }
            if ($request[0].at -le $firstBeat.at) { throw "A3 ${phase}: $name first requested at $($request[0].at), first heartbeat at $($firstBeat.at)." }
        }
        Test-InstalledRuntimes $executionStore $cuaStore
        if ($Scenario -eq 'Fresh') {
            $downloads = @(Events $phase | Where-Object kind -ceq module | Sort-Object at)
            $firstDownload = @($downloads | Where-Object name -cne rustdesk)[0].at
            if ($downloads[0].name -cne 'rustdesk' -or $downloads[0].at -le $firstBeat.at -or $downloads[0].at -ge $firstInstaller) {
                throw 'A3 Fresh: expected a RustDesk module request between the first heartbeat and setup.'
            }
            if ($firstInstaller -le $firstBeat.at) { throw "A3 Fresh: RustDesk started at $firstInstaller, first heartbeat at $($firstBeat.at)." }
            if ($firstInstaller -ge $firstDownload) { throw "A3 Fresh: first installer start=$firstInstaller must precede first runtime request=$firstDownload." }
            $validated = Select-String -LiteralPath "$state/agent.log" -Pattern 'rustdesk_installer_validation_succeeded.*source=package' -Quiet
            if (!$validated) { throw 'A3 Fresh: observed 0 service log lines confirming source=package validation.' }
            if (!(Select-String -LiteralPath "$state/agent.log" -Pattern 'rustdesk_installer_launch_attempted.*file=rustdesk-setup\.exe(?:\s|$)' -Quiet)) { throw 'A3 Fresh: observed 0 service log lines naming rustdesk-setup.exe at launch.' }
            Write-Host "A3 Fresh: enroll=$($enroll[0].at), first heartbeat=$($firstBeat.at), module installer=$firstInstaller, first runtime request=$firstDownload."
            Save-ServiceLog
            [IO.File]::WriteAllText($vendorCanary,'other product')
            Msi /x $msi
            $installed=$false
            if (Test-Path -LiteralPath $install) { throw "A6 Fresh: agent tree [$install] exists after uninstall." }
            if (![IO.File]::Exists($vendorCanary)) { throw "A6 Fresh: sibling [$vendorCanary] is missing after uninstall." }
            if ([IO.File]::ReadAllText($vendorCanary) -cne 'other product') { throw "A6 Fresh: sibling [$vendorCanary] contents matched=False after uninstall." }
            Assert-ChunkedModuleFraming
            return
        }
        Wait-Proof 'A4 blocked RustDesk and continuing heartbeats' { @(Events $phase | Where-Object { $_.kind -ceq 'heartbeat' -and $_.rust_state -ceq 'degraded' -and !$_.rust_installed }).Count }
        $refusedStarts = @(Get-RustDeskStarts)
        if ($refusedStarts.Count) { throw "A4 Protection: refused installer start count=$($refusedStarts.Count), observations=$(ConvertTo-Json -InputObject $refusedStarts -Compress)." }
    }
    if ($Scenario -eq 'Resume') {
        Wait-Proof 'interrupted partial before retry' { (Saw-State fetch execution failed network) -and (Test-Path -LiteralPath ($executionStore + '.part')) } -Observation {
            "execution network failure reported=$(Saw-State fetch execution failed network), partial exists=$([IO.File]::Exists($executionStore + '.part'))."
        }
        $offset = (Get-Item -LiteralPath ($executionStore + '.part')).Length
        if ($offset -le 0 -or $offset -ge $executionPin.size) { throw "Resume: interrupted partial length=$offset, expected between zero and $($executionPin.size) exclusive." }
        if (Test-Path -LiteralPath $executionStore) { throw "Resume: final image [$executionStore] exists during interrupted transfer." }
        Wait-Proof 'a ranged response actively writing' {
            @(Events fetch | Where-Object { $_.kind -eq 'module' -and $_.name -eq 'execution' -and $_.offset -eq $offset }).Count -gt 0 -and
                (Get-Item -LiteralPath ($executionStore + '.part')).Length -gt $offset + 1MB
        } -Observation {
            $part = Get-Item -LiteralPath ($executionStore + '.part') -ErrorAction SilentlyContinue
            $size = if ($part) { $part.Length } else { '<missing>' }
            "requests at offset $offset=$(@(Events fetch | Where-Object { $_.kind -eq 'module' -and $_.name -eq 'execution' -and $_.offset -eq $offset }).Count), partial bytes=$size, expected above $($offset + 1MB)."
        }
        $ownedService = Get-CimInstance Win32_Service -Filter "Name='EightWestAgent'"
        $ownedProcess = Get-Process -Id $ownedService.ProcessId -ErrorAction Stop
        if ($ownedProcess.Path -ine $agentExe) { throw 'Expected the disposable fixture service process.' }
        $ownedProcess.Kill()
        if (!$ownedProcess.WaitForExit(20000)) { throw 'The fixture service did not exit.' }
        $restartOffset = (Get-Item -LiteralPath ($executionStore + '.part')).Length
        if (Test-Path -LiteralPath $executionStore) { throw "Resume: final image [$executionStore] exists after service termination." }
        if ($restartOffset -le $offset -or $restartOffset -ge $executionPin.size) { throw "Resume: partial length after stop=$restartOffset, expected between $offset and $($executionPin.size) exclusive." }
        $service = Get-Service EightWestAgent
        if ($service.Status -ne 'Running') { Start-Service EightWestAgent }
        Wait-Proof 'resumed modules and peer' { (Ready fetch) -and @(Events fetch | Where-Object kind -eq terminal_poll).Count } 1200 -Observation {
            "modules ready=$(Ready fetch), terminal polls=$(@(Events fetch | Where-Object kind -eq terminal_poll).Count)."
        }
        $fetch = @(Events fetch)
        if (!@($fetch | Where-Object { $_.kind -eq 'module' -and $_.name -eq 'execution' -and $_.offset -eq $offset }).Count) { throw 'Range did not match the partial length.' }
        if (!@($fetch | Where-Object { $_.kind -eq 'module' -and $_.name -eq 'execution' -and $_.offset -eq $restartOffset }).Count) { throw 'Restart did not resume the interrupted service transfer.' }
        $beats = @($fetch | Where-Object kind -eq heartbeat)
        if ($beats.Count -lt 3) { throw 'Insufficient heartbeats during the transfer and retry.' }
        foreach ($name in @('execution','computer_use')) {
            $requests = @($fetch | Where-Object { $_.kind -ceq 'module' -and $_.name -ceq $name })
            if (!$requests.Count) { throw "Resume: $name requests=0." }
            if ($requests[0].offset -ne 0) { throw "Resume: first $name request offset=$($requests[0].offset), expected zero." }
            if ($beats[0].at -gt $requests[0].at) { throw "Resume: first heartbeat=$($beats[0].at) after first $name request=$($requests[0].at)." }
            if ($beats[-1].at -lt $requests[-1].at) { throw "Resume: last heartbeat=$($beats[-1].at) before last $name request=$($requests[-1].at)." }
        }
        for ($i=1; $i -lt $beats.Count; $i++) { if ($beats[$i].at - $beats[$i-1].at -gt 120) { throw 'Gap exceeded two heartbeat intervals.' } }
        foreach ($file in $executionBundle,$cuaBundle) {
            if (Test-Path -LiteralPath $file) { throw "Resume: bundled image [$file] exists during store-only fetch." }
        }
        Test-InstalledRuntimes $executionStore $cuaStore
        try { $writer = [IO.File]::OpenWrite($executionStore); $writer.Dispose(); throw 'Service has no execution image lease.' }
        catch [IO.IOException] { if (($_.Exception.GetBaseException().HResult -band 65535) -ne 32) { throw } }

        Assert-ChunkedModuleFraming
        return
    }
    Stop-ProductService; Remove-FixtureEntry $store
    $eventId = 'MilepostRuntimeStart-' + [guid]::NewGuid().ToString('N')
    Register-CimIndicationEvent -Namespace root/cimv2 -Query "SELECT * FROM Win32_ProcessStartTrace WHERE ProcessName='codex.exe' OR ProcessName='cua-driver.exe'" -SourceIdentifier $eventId | Out-Null
    $subscription = $true
    Set-Phase 'tamper'; Start-Service EightWestAgent
    Wait-Proof 'both tampered files refused' { (Saw-State tamper execution failed hash_mismatch) -and (Saw-State tamper computer_use failed hash_mismatch) } -Observation {
        "execution hash_mismatch=$(Saw-State tamper execution failed hash_mismatch), computer_use hash_mismatch=$(Saw-State tamper computer_use failed hash_mismatch)."
    }
    foreach ($name in @('execution','computer_use')) {
        if (!@(Events tamper | Where-Object { $_.kind -ceq 'module' -and $_.name -ceq $name -and $_.offset -eq 0 }).Count) {
            throw "No complete tampered response was requested for $name."
        }
    }
    foreach ($path in @($executionStore,$cuaStore)) {
        foreach ($file in $path,($path+'.part')) {
            if (Test-Path -LiteralPath $file) { throw "A5 tamper: refused file [$file] exists." }
        }
    }
    Assert-NoRuntimeActivity tamper
    Wait-Proof 'two healthy heartbeats during tamper refusal' { @(Events tamper | Where-Object kind -eq heartbeat).Count -ge 2 }
    Assert-Unsupported tamper
    Stop-ProductService
    Remove-FixtureEntry $store
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $runnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    [void][IO.Directory]::CreateDirectory($store)
    Set-FixtureOwner $store $runnerSid
    Test-BlockedStore 'store-owner'
    Set-FixtureOwner $store $admins
    [IO.File]::WriteAllText((Join-Path $canary 'keep.txt'),'canary')
    $canaryId = Get-ModuleFileIdentity (Join-Path $canary 'keep.txt')
    foreach ($directory in @($moduleDir,$cuaModuleDir)) { New-Item -ItemType Junction -Path $directory -Target $canary | Out-Null }
    Test-BlockedStore 'junction'
    Assert-Canary
    foreach ($directory in @($moduleDir,$cuaModuleDir)) {
        Remove-FixtureEntry $directory
        [void][IO.Directory]::CreateDirectory($directory)
        Set-FixtureOwner $directory $admins
        $acl = Get-Acl -LiteralPath $directory
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'Modify','Allow'))
        Set-Acl -LiteralPath $directory -AclObject $acl
    }
    Test-BlockedStore 'acl'
    foreach ($directory in @($moduleDir,$cuaModuleDir)) {
        if (@([IO.Directory]::GetFileSystemEntries($directory)).Count) { throw 'Service wrote beneath an unprotected directory.' }
    }
    Assert-Canary
    Unregister-Event -SourceIdentifier $eventId; $subscription = $false
    Remove-FixtureEntry $store # Discard step 4's deliberately altered ACLs before repopulating.
    $ordinaryDirs = @($store, $moduleDir, (Split-Path $executionStore), $cuaModuleDir, (Split-Path $cuaStore))
    foreach ($case in @('plain','junction')) {
        $phase = "uninstall-$case"
        $uninstallLog = Join-Path $root "$phase.log"
        $link = $null
        try {
            Set-Phase $phase
            if ($case -eq 'plain') {
                Start-Service EightWestAgent
            } else {
                # Independent installation of exactly the same package against the same loopback portal.
                Install-ProductFixture
            }
            Wait-Proof "two ready modules for $phase" { Ready $phase }
            Stop-ProductService
            Test-InstalledRuntimes $executionStore $cuaStore
            if ($case -eq 'junction') {
                $link = Join-Path $store 'uninstall-link'
                New-Item -ItemType Junction -Path $link -Target $canary | Out-Null
            }
            Save-ServiceLog
            Msi /x $msi -LogPath $uninstallLog
            $installed = $false
            Assert-Canary
            Assert-NoPendingCanaryRemoval $link
            Assert-ModuleRemovalPlan $uninstallLog $ordinaryDirs $link
            Assert-ModuleUninstallOrder $uninstallLog $install
            $count = Assert-UninstalledTree $link
            Write-Host "PASS $phase | MSI exit 0 | remaining entries=$count | outside canary intact with no pending removal."
        } catch {
            [Console]::Error.WriteLine("FAILED $phase | $($_.Exception.Message)")
            Write-ModuleMsiEvidence $install $uninstallLog (Get-FixtureMsiSecrets)
            try { Assert-Canary; Assert-NoPendingCanaryRemoval $link; [Console]::Error.WriteLine('Outside canary intact with no pending removal.') }
            catch { [Console]::Error.WriteLine("Outside canary check failed: $($_.Exception.Message)") }
            throw
        } finally {
            # Only the selected evidence is published. The raw per-case log stays private.
            if ([IO.File]::Exists($uninstallLog)) { [IO.File]::Delete($uninstallLog) }
        }
    }
}
catch {
    # Keep the primary failure in the job log even if a cleanup operation also fails.
    Write-Warning "$Scenario failed: $($_.Exception.Message)"
    Set-FixtureStep '' 'failed'
    throw
}
finally {
    Set-FixtureStep 'fixture cleanup'
    try {
        if ($rdEvent) { Unregister-Event -SourceIdentifier $rdEvent -ErrorAction SilentlyContinue }
        if ($subscription) { Unregister-Event -SourceIdentifier $eventId }
        try {
            if (!$RecoverCleanup -and (Test-Path -LiteralPath (Join-Path $state 'agent.log'))) { Save-ServiceLog }
        }
        finally {
            if ($installed) { Msi /x $msi }
            foreach ($code in $cleanupPackages) {
                $uninstall = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$code"
                if (Test-Path -LiteralPath $uninstall) { Msi /x $code }
            }
        }
    }
    finally {
        if ($Scenario -eq 'Fresh') { Remove-FreshRustDeskTrust }
        if ($portal -and !$portal.HasExited) { $portal.Kill(); $portal.WaitForExit() }
        if (Test-Path -LiteralPath $eventsFile) { Copy-Item -LiteralPath $eventsFile -Destination $evidence }
        [IO.File]::Delete((Join-Path $root 'private.pem'))
        if ($cert -and (Test-Path ('Cert:\LocalMachine\Root\' + $cert.Thumbprint))) { Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $cert.Thumbprint) }
        if ($signCert) {
            foreach ($storeName in 'Root','My') {
                $ownedCert = "Cert:\LocalMachine\$storeName\$($signCert.Thumbprint)"
                if (Test-Path $ownedCert) { Remove-Item -LiteralPath $ownedCert }
            }
        }
        if ([IO.File]::Exists($vendorCanary) -and [IO.File]::ReadAllText($vendorCanary) -ceq 'other product') { [IO.File]::Delete($vendorCanary) }
        if ([IO.Directory]::Exists($vendorDir) -and ![IO.Directory]::GetFileSystemEntries($vendorDir).Length) { [IO.Directory]::Delete($vendorDir) }
        if (Test-Path $rdInstalled) {
            $null = Start-Process $rdInstalled -ArgumentList '--uninstall' -PassThru -WindowStyle Hidden
            Wait-Proof 'fixture RustDesk removal' { !(Get-Service RustDesk -ErrorAction SilentlyContinue) -and !(Test-Path $rdInstalled) } 120 -Observation {
                "RustDesk service present=$([bool](Get-Service RustDesk -ErrorAction SilentlyContinue)), installed image [$rdInstalled] exists=$([IO.File]::Exists($rdInstalled))."
            }
        }
        if (Get-Service EightWestAgent -ErrorAction SilentlyContinue) { throw 'Fixture cleanup found the agent service still registered.' }
        if ($firewall) { Remove-NetFirewallRule -Name $rule }
        if (Get-ScheduledTask -TaskName $rootTask -TaskPath '\' -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $rootTask -TaskPath '\' -Confirm:$false }
        foreach ($key in 'HKLM:\SOFTWARE\8WestIT\Agent','HKLM:\SOFTWARE\WOW6432Node\8WestIT\Agent') {
            if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Recurse -Force }
        }
        $owned = @($install,$state,$cache,$root)
        foreach ($path in $owned) { Remove-FixtureEntry $path $owned }
        foreach ($parent in $vendorDir,$dataVendor) {
            if ([IO.Directory]::Exists($parent) -and ![IO.Directory]::GetFileSystemEntries($parent).Length) { [IO.Directory]::Delete($parent) }
        }
        Set-FixtureStep ''
    }
}
