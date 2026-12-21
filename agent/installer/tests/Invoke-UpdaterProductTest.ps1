[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('park','chain','direct','refusals','selfheal','rollback')][string]$Group,
    [switch]$FailureEvidence)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:ImageOS -ne 'win22' -or !$env:RUNNER_TEMP) {
    throw 'This install proof requires a disposable GitHub windows-2022 runner.'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$root = Join-Path $env:RUNNER_TEMP "mpu-$Group"
$vendor = [IO.Path]::GetFullPath((Join-Path $env:ProgramData '8WestIT'))
$statePath = Join-Path $vendor 'Agent/state.json'
$cache = Join-Path $vendor 'InstallerCache'
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) '8 West IT/Agent'
$exe = Join-Path $install 'EightWestAgent.exe'
$reg = 'HKLM:\SOFTWARE\8WestIT\Agent'
$rule = 'Milepost-Updater-' + [guid]::NewGuid().ToString('N')
. (Join-Path $PSScriptRoot 'UpdaterTestEvidence.ps1')
. (Join-Path $PSScriptRoot 'InstallerReceipt.ps1')
. (Join-Path $PSScriptRoot 'New-UpdaterTestMedia.ps1')
. (Join-Path $PSScriptRoot 'HistoricalUpdaterProof.ps1')
. (Join-Path $PSScriptRoot 'UpdaterInstalledProofs.ps1')
$proofs = @{ park=@('P8'); chain=@('P0','P2','P1'); direct=@('P2','P1'); refusals=@('P6','P5'); selfheal=@('P7'); rollback=@('P4') }[$Group]
$passed = @{}
$failed = @{}
$sinceProof = if (Test-Path -LiteralPath $root) { (Get-Item -LiteralPath $root).CreationTime } else { Get-Date }
$folder = $null
$update = 'EightWestAgentUpdate'
$heal = 'EightWestAgentSelfHeal'
$proofLog = 'Microsoft-Windows-TaskScheduler/Operational'
$enrollment = $null
$replacementKey = $null
$redactions = Join-Path $root 'fixture-redactions'
$fixtureSid = 'S-1-5-19'
$fixtureRegistrationAttempted = $false
$fixtureInstance = $null
$goodSigner = $null; $otherSigner = $null; $tls = $null; $portal = $null; $watch = $null
$installed = $false; $firewall = $false; $parkMsiBuilt = $false
if ($FailureEvidence) {
    if (Test-Path -LiteralPath (Join-Path $root 'diagnosed')) { return }
    if ([IO.File]::Exists($redactions)) {
        $enrollment,$replacementKey,$env:MP_UPDATER_FIXTURE_TOKEN = [IO.File]::ReadAllLines($redactions)
    }
    try {
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        $folder = $scheduler.GetFolder('\')
    } catch { Write-Host 'Task Scheduler unavailable for failure evidence.' }
    foreach ($id in $proofs) {
        $passFile = Join-Path $root "$id.pass"
        if ([IO.File]::Exists($passFile)) { $passed[$id] = [IO.File]::ReadAllText($passFile) }
        $failFile = Join-Path $root "$id.fail"
        if ([IO.File]::Exists($failFile)) { $failed[$id] = [IO.File]::ReadAllText($failFile) }
    }
    Show-ProofFailure 'Runner setup or the proof process did not finish.'
    return
}
if (Test-Path -LiteralPath $root) { throw 'The runner already contains the proof directory.' }
$null = [IO.Directory]::CreateDirectory($root)
$enrollment = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$replacementKey = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:MP_UPDATER_FIXTURE_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
try {
    # A fresh diagnostic process on this runner must mask the same three values after a timeout.
    [IO.File]::WriteAllLines($redactions, [string[]]@($enrollment,$replacementKey,$env:MP_UPDATER_FIXTURE_TOKEN))
    Phase setup
    if ((Test-Path -LiteralPath $vendor) -or (Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $reg) -or (Get-Service EightWestAgent -ErrorAction SilentlyContinue)) {
        throw 'An empty machine is required for these installations.'
    }
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('\')
    if ((Lookup $update) -or (Lookup $heal)) { throw 'A fixture task name already exists.' }
    & wevtutil sl $proofLog /e:true
    if ($LASTEXITCODE) { throw 'Task Scheduler history is required.' }
    $project = [xml](Get-Content -Raw (Join-Path $repo 'agent/EightWestAgent/EightWestAgent.csproj'))
    $baseVersion = [version]$project.SelectSingleNode('/Project/PropertyGroup/Version').InnerText
    # Skip the next patch reserved for the console-free recovery build.
    $versionB = "$($baseVersion.Major).$($baseVersion.Minor).$($baseVersion.Build+2)"
    $versionC = "$($baseVersion.Major).$($baseVersion.Minor).$($baseVersion.Build+3)"
    $legacyVersion = "$($baseVersion.Major).$($baseVersion.Minor).$($baseVersion.Build+4)"
    $blockedAddresses = @('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
    $signerParameters = @{ CertStoreLocation='Cert:\CurrentUser\My'; KeyExportPolicy='NonExportable'; NotAfter=(Get-Date).AddDays(2) }
    $kits = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits/10/bin'
    $signTool = (Get-ChildItem -Path "$kits/*/x64/signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1).FullName
    if ($Group -ne 'park') { $goodSigner = New-TestSigner 'release' }
    if ($Group -eq 'refusals') { $otherSigner = New-TestSigner 'other' }
    Build-UpdaterMedia
    & openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj /CN=localhost -addext 'subjectAltName=IP:127.0.0.1' `
        -keyout (Join-Path $root 'tls-key.pem') -out (Join-Path $root 'tls.pem') 2>$null
    if ($LASTEXITCODE) { throw 'Could not create the loopback TLS certificate.' }
    $tls = Import-Certificate -FilePath (Join-Path $root 'tls.pem') -CertStoreLocation Cert:\LocalMachine\Root
    Phase baseline
    $fixture = Join-Path $PSScriptRoot 'updater_test_portal.py'
    $portal = Start-Process python -ArgumentList @('-B',('"{0}"' -f $fixture),('"{0}"' -f $root)) -WindowStyle Hidden -PassThru
    Wait-For 'loopback HTTPS' { Test-Path -LiteralPath (Join-Path $root 'port') } 30
    $port = [int][IO.File]::ReadAllText((Join-Path $root 'port'))
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Program $exe `
        -RemoteAddress $blockedAddresses -Profile Any | Out-Null
    $firewall = $true
    function Install-Baseline {
        Phase baseline
        Install-Fixture 'baseline/agent-template-core.msi'
        Wait-For 'installed B sending authenticated heartbeats' { (Beat baseline $versionB) -and (IsRunning) }
    }
    switch ($Group) {
        'park' { Test-ParkedAgent }
        'chain' {
            $oldReceipt = $null
            try {
                Build-OldUpdaterMedia
                $oldReceipt = Test-OldUpdater
            } catch {
                Fail-Proof P0 $_.Exception.Message
                Write-Host 'P0 failed. Installing B directly from its MSI so P2 and P1 can run.'
                Phase baseline
                if (Get-Service EightWestAgent -ErrorAction SilentlyContinue) { Stop-Service EightWestAgent }
                $grace = [Diagnostics.Stopwatch]::StartNew()
                Wait-For 'the old fixture task to finish before the direct install' {
                    $t = Lookup $update
                    if (!$t -or $t.State -in 1,3) { return $true }
                    if ($t.State -eq 2 -or $grace.Elapsed.TotalSeconds -ge 60) {
                        try { $null = $t.Stop(0) }
                        catch {
                            $remaining = Lookup $update
                            if ($remaining -and $remaining.State -in 2,4) { throw }
                        }
                    }
                    return $false
                } 90
                Fresh-Data -AllowAbsent
                Install-Baseline
            }
            $watch = [UpdaterFileWitness]::new($env:ProgramData, $vendor)
            Test-NewUpdater $oldReceipt
        }
        'direct' {
            Install-Baseline
            $watch = [UpdaterFileWitness]::new($env:ProgramData, $vendor)
            Test-NewUpdater $null
        }
        'refusals' {
            $watch = [UpdaterFileWitness]::new($env:ProgramData, $vendor)
            Test-EnrollmentStop
            Test-RefusedPackages
        }
        'selfheal' {
            Install-Baseline
            $watch = [UpdaterFileWitness]::new($env:ProgramData, $vendor)
            Test-SelfHeal
        }
        'rollback' {
            $watch = [UpdaterFileWitness]::new($env:ProgramData, $vendor)
            Test-Rollback
        }
    }
    if ($watch -and $watch.Failure) { throw $watch.Failure }
    foreach ($id in $proofs) {
        if ($failed.ContainsKey($id)) { throw "$id failed. $($failed[$id])" }
        if (!$passed.ContainsKey($id)) { throw "Proof $id did not record a result." }
    }
}
catch {
    Show-ProofFailure $_.Exception.Message
    throw (Protect-ProofText $_.Exception.Message)
}
finally {
    try {
        try { Remove-ForeignUpdateTask } finally { Remove-Product }
    } catch { Show-ProofFailure $_.Exception.Message; throw (Protect-ProofText $_.Exception.Message) }
    finally {
        if ($watch) { $watch.Dispose() }
        if ($portal -and !$portal.HasExited) { $portal.Kill(); $portal.WaitForExit() }
        if ($firewall -and !(Get-Service EightWestAgent -ErrorAction SilentlyContinue)) { Remove-NetFirewallRule -Name $rule }
        foreach ($cert in @($tls,$goodSigner,$otherSigner)) {
            if ($cert) { Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $cert.Thumbprint) -ErrorAction SilentlyContinue }
        }
        foreach ($cert in @($goodSigner,$otherSigner)) {
            if ($cert) { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue }
        }
        [IO.File]::Delete((Join-Path $root 'tls-key.pem'))
        [IO.File]::Delete($redactions)
    }
}
foreach ($id in $proofs) { Write-Host "PASS $id. $($passed[$id])" }
