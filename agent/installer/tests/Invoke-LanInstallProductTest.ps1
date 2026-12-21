[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:ImageOS -ne 'win22' -or !$env:RUNNER_TEMP -or ![Environment]::Is64BitProcess) {
    throw 'The LAN install product test requires a disposable x64 GitHub windows-2022 runner.'
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$root = Join-Path $env:RUNNER_TEMP ('milepost-lan-product-' + [guid]::NewGuid().ToString('N'))
$request = Join-Path $root 'request.json'
$exe = Join-Path $repo 'agent/EightWestAgent.Tests/bin/Release/net48/EightWestAgent.Tests.exe'
$systemTemp = Join-Path ([Environment]::GetFolderPath('Windows')) 'Temp'
$registry = 'HKLM:\SOFTWARE\8WestIT\LanInstallFixture'
$product = @{ ok = '{A65E3C2B-3857-4398-A9FC-C288BEC20756}'; fail = '{C66BD9C7-604B-437D-A859-F1BD1073A258}' }
$jobs = [Collections.Generic.HashSet[int]]::new()
$nonces = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$hashes = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$baseline = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$cleanupFailures = [Collections.Generic.List[string]]::new()
$systemPolicies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$tokenPolicyName = 'LocalAccountTokenFilterPolicy'
$hadTokenPolicy = $false
$previousTokenPolicy = 0
$restoreTokenPolicy = $false
$tempAccount = $null
$coreSigner = $null
$lastEntryLines = @()

function New-FixtureSecret {
    $bytes = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    'aA1!' + ([Convert]::ToBase64String($bytes).Replace('+', 'B').Replace('/', 'c').TrimEnd('='))
}

function Fixture-TaskNames {
    $svc = New-Object -ComObject Schedule.Service
    $folder = $null
    $tasks = $null
    try {
        $null = $svc.Connect()
        $folder = $svc.GetFolder('\')
        $tasks = $folder.GetTasks(1)
        $names = [Collections.Generic.List[string]]::new()
        foreach ($item in $tasks) {
            try {
                $taskName = [string]$item.Name
                if ($taskName -like 'Milepost install *') { [void]$names.Add($taskName) }
            } finally {
                if ($null -ne $item -and [Runtime.InteropServices.Marshal]::IsComObject($item)) {
                    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item)
                }
            }
        }
        return $names.ToArray()
    } finally {
        if ($null -ne $tasks -and [Runtime.InteropServices.Marshal]::IsComObject($tasks)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($tasks)
        }
        if ($null -ne $folder -and [Runtime.InteropServices.Marshal]::IsComObject($folder)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($folder)
        }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($svc)
    }
}
function Remove-FixtureTaskByName([string]$TaskName) {
    $svc = New-Object -ComObject Schedule.Service
    $folder = $null
    $task = $null
    try {
        $svc.Connect()
        $folder = $svc.GetFolder('\')
        try {
            $task = $folder.GetTask($TaskName)
            try { $task.Stop(0) } catch { }
        } catch { }
        finally {
            if ($null -ne $task -and [Runtime.InteropServices.Marshal]::IsComObject($task)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($task)
            }
        }
        $folder.DeleteTask($TaskName, 0)
    } finally {
        if ($null -ne $folder -and [Runtime.InteropServices.Marshal]::IsComObject($folder)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($folder)
        }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($svc)
    }
}
function Fixture-Folders {
    Get-ChildItem -LiteralPath $systemTemp -Directory -Force -Filter 'milepost-*' |
        Where-Object { $_.Name -cmatch '^milepost-[a-f0-9]{32}$' }
}
function Product-Installed([string]$Code) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    try { $installer.ProductState($Code) -eq 5 }
    finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) }
}
function Remove-FixtureProduct([string]$Code) {
    if (Product-Installed $Code) {
        $msi = Start-Process -FilePath msiexec.exe -ArgumentList @('/x', $Code, '/qn', '/norestart') -Wait -PassThru -WindowStyle Hidden
        if ($msi.ExitCode -ne 0 -or (Product-Installed $Code)) { throw "Fixture uninstall failed ($($msi.ExitCode))." }
    }
}
function Assert-NoResidue {
    if (@(Fixture-TaskNames).Count) { throw 'An install task is still registered.' }
    if (@(Fixture-Folders | Where-Object { !$baseline.Contains($_.Name) }).Count) { throw 'A new installer folder is still present.' }
}
function Assert-NoSmbConnection {
    $mappings = @(Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object {
        $_.RemotePath -ieq "\\$address" -or $_.RemotePath -ilike "\\$address\*"
    })
    $uses = @(& net.exe use 2>$null | Where-Object { $_ -match ('\\\\' + [regex]::Escape($address) + '(\\|\s|$)') })
    $global:LASTEXITCODE = 0
    if ($mappings.Count -or $uses.Count) {
        throw "An SMB connection to $address remained after the entry exited."
    }
}
function Reset-LoopbackSmb {
    foreach ($unc in @("\\$address\admin$", "\\$address\IPC$", "\\$address")) {
        try { & net.exe use $unc /delete /y *> $null } catch { }
    }
    $global:LASTEXITCODE = 0
}
function Get-FixtureErrorCode([Management.Automation.ErrorRecord]$Record) {
    if ($Record.Exception -is [Management.Automation.ParameterBindingException] -or
        $Record.Exception -is [Management.Automation.CommandNotFoundException]) { return $Record.Exception.HResult }
    # The SMB CIM provider uses this error identifier for Windows errors. CIM status numbers use a different namespace.
    if ($Record.FullyQualifiedErrorId -match '^Windows System Error ([0-9]{1,5})(?:,|$)') { return [int]$Matches[1] }
    $unknown = -1
    for ($cause = $Record.Exception; $null -ne $cause; $cause = $cause.InnerException) {
        if ($cause -is [ComponentModel.Win32Exception]) { return $cause.NativeErrorCode }
        $hr = ([long]$cause.HResult) -band 4294967295L
        if (($hr -band 4294901760L) -eq 2147942400L) { return ($hr -band 65535) }
        if ($cause.HResult -lt 0) { $unknown = $cause.HResult }
    }
    return $unknown
}
function Get-IndependentSmbCode([string]$Account, [string]$Secret) {
    try {
        $null = New-SmbMapping -RemotePath "\\$address\admin$" -UserName $Account -Password $Secret -ErrorAction Stop
        return 0
    } catch {
        return (Get-FixtureErrorCode $_)
    } finally {
        try { $null = Remove-SmbMapping -RemotePath "\\$address\admin$" -Force -UpdateProfile:$false -ErrorAction SilentlyContinue } catch { }
        Reset-LoopbackSmb
    }
}
function Get-IndependentSchedulerCode([string]$Account, [string]$Secret) {
    try { $svc = New-Object -ComObject Schedule.Service -ErrorAction Stop }
    catch { throw ('Independent scheduler setup failed ({0}).' -f (Get-FixtureErrorCode $_)) }
    try {
        $null = $svc.Connect($address, $Account, $null, $Secret)
        return 0
    } catch {
        return (Get-FixtureErrorCode $_)
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($svc)
    }
}
function Invoke-Entry([string]$Variant, [switch]$Expiry, [string]$Mode = 'machine', [string]$CredAccount = $null, [string]$CredValue = $null) {
    $jobId = Get-Random -Minimum 100000 -Maximum 2000000000
    if (!$jobs.Add($jobId)) { throw 'Fixture job ID collision.' }
    $nonce = [guid]::NewGuid().ToString('N')
    [void]$nonces.Add("milepost-$nonce")
    $body = @{ ip = $address; fixture = $Variant; level = $level; job_id = $jobId; nonce = $nonce; mode = $Mode }
    if ($Variant -ceq 'core') { $body['core_sha256'] = $coreHash }
    if ($Mode -cne 'machine') {
        $body['cred_user'] = $CredAccount
        $body['cred_pass'] = $CredValue
    }
    $lines = @()
    $exitCode = 1
    try {
        [IO.File]::WriteAllText($request, ($body | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
        $entryFlag = if ($Expiry) { '--lan-install-task-expiry' } else { '--lan-install-product' }
        $lines = @(& $exe $entryFlag $request 2>&1 | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    } finally {
        if (Test-Path -LiteralPath $request) { [IO.File]::Delete($request) }
    }
    $safeLines = [Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        if ($line -cmatch '^LAN-INSTALL-PRODUCT-ERROR [a-zA-Z0-9_]+ 0x[0-9A-F]{8}$' -or
            $line -cmatch '^LAN-INSTALL-PRODUCT task-sddl [^\r\n]+$') {
            Write-Host $line
            $safeLines.Add($line)
        } elseif ($line.StartsWith('LAN-INSTALL-PRODUCT-RESULT ')) {
            $safeLines.Add($line)
        }
    }
    $script:lastEntryLines = $safeLines.ToArray()
    $receipt = @($lines | Where-Object { $_.StartsWith('LAN-INSTALL-PRODUCT-RESULT ') })
    if ($exitCode -ne 0 -or $receipt.Count -ne 1) { throw "Fixture entry failed ($exitCode)." }
    if (!$Expiry -and $level -ceq 'full') { Assert-NoSmbConnection }
    Write-Host $receipt[0]
    $receipt[0].Substring('LAN-INSTALL-PRODUCT-RESULT '.Length) | ConvertFrom-Json
}
function Assert-InstalledResult($Result) {
    if ($Result.v -ne 1 -or @($Result.targets).Count -ne 1) { throw 'Unexpected fixture result envelope.' }
    $row = $Result.targets[0]
    if ($row.ip -cne $address -or $row.state -cne 'installed' -or $row.cleanup -cne 'done' -or $null -eq $row.msi_exit -or
        $row.msi_exit -ne 0 -or $row.detail -cne '' -or $null -ne $row.reason_code -or
        ($Result.states -join ',') -cne 'checking,copying,starting,installing,installed') {
        throw 'Unexpected installed fixture result or progress sequence.'
    }
    Assert-NoResidue
}
function Assert-InstalledFixture($Result) {
    Assert-InstalledResult $Result
    $marker = Get-ItemProperty -LiteralPath $registry
    if ($marker.Marker -ne 1 -or $marker.PortalSeen -cne 'https://portal.example.test' -or $marker.TokenSeen -ne 1) {
        throw 'The installer did not record the expected properties.'
    }
    if (!(Product-Installed $product.ok)) { throw 'The fixture is absent from Windows Installer.' }
    Remove-FixtureProduct $product.ok
    if (Test-Path -LiteralPath $registry) { throw 'A fixture registry marker remains.' }
}
function Test-Fixture([string]$Variant) {
    $result = Invoke-Entry $Variant
    if ($Variant -ceq 'ok') {
        Assert-InstalledFixture $result
        return
    }
    if ($result.v -ne 1 -or @($result.targets).Count -ne 1) { throw 'Unexpected fixture result envelope.' }
    $row = $result.targets[0]
    if ($row.ip -cne $address -or $row.state -cne 'failed' -or $row.cleanup -cne 'done' -or $null -eq $row.msi_exit -or
        $row.msi_exit -ne 1603 -or $row.detail -cne '' -or $row.reason_code -cne 'msi_exit' -or
        ($result.states -join ',') -cne 'checking,copying,starting,installing,failed' -or
        (Test-Path -LiteralPath $registry) -or (Product-Installed $product.fail)) {
        throw 'The refused fixture left install state or returned the wrong reason.'
    }
    Assert-NoResidue
}
function Remove-FixtureFolder([IO.DirectoryInfo]$Folder) {
    if ($Folder.Parent.FullName -ine $systemTemp -or $baseline.Contains($Folder.Name) -or $Folder.Name -cnotmatch '^milepost-[a-f0-9]{32}$' -or
        ($Folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
    $children = @(Get-ChildItem -LiteralPath $Folder.FullName -Force)
    if (@($children | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $_.Name -cnotin @('.milepost-lan-deploy','milepost-agent-push.msi') }).Count) { return }
    $msiFile = Join-Path $Folder.FullName 'milepost-agent-push.msi'
    $ours = $nonces.Contains($Folder.Name) -or ((Test-Path -LiteralPath $msiFile -PathType Leaf) -and
        $hashes.Contains((Get-FileHash -LiteralPath $msiFile -Algorithm SHA256).Hash))
    if ($ours) {
        foreach ($child in $children) { [IO.File]::Delete($child.FullName) }
        [IO.Directory]::Delete($Folder.FullName, $false)
    }
}

if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $registry) -or (Product-Installed $product.ok) -or
    (Product-Installed $product.fail) -or @(Fixture-TaskNames).Count) { throw 'The runner already has fixture state.' }
foreach ($directory in Fixture-Folders) { [void]$baseline.Add($directory.Name) }
[void][IO.Directory]::CreateDirectory($root)
try {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 |
        Sort-Object @{Expression={ $_.RouteMetric + $_.InterfaceMetric }},InterfaceIndex | Select-Object -First 1
    if (!$route) { throw 'The runner has no default IPv4 route.' }
    $address = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -AddressState Preferred |
        Where-Object { !$_.SkipAsSource } | Select-Object -First 1 -ExpandProperty IPAddress
    if (!$address) { throw 'The default-route interface has no usable IPv4 address.' }
    $level = 'starter-only'
    $server = Get-Service LanmanServer -ErrorAction SilentlyContinue
    if ($server -and $server.Status -eq 'Running' -and (Test-Path -LiteralPath ('\\' + $address + '\admin$') -ErrorAction SilentlyContinue)) {
        $level = 'full'
    }
    Reset-LoopbackSmb
    Write-Host "LAN-INSTALL-PRODUCT LEVEL $level"
    dotnet build (Join-Path $repo 'agent/EightWestAgent.Tests/EightWestAgent.Tests.csproj') -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw 'Harness build failed.' }
    $agent = Join-Path (Split-Path $exe) 'EightWestAgent.exe'
    $version = [Reflection.AssemblyName]::GetAssemblyName($agent).Version.ToString(3)
    foreach ($variant in 'ok','fail') {
        $msiFile = Join-Path $root "$variant.msi"
        $argsList = @('build','-arch','x64','-d',"FixtureVersion=$version",'-d',"FixtureProduct=$($product[$variant].Trim('{}'))")
        if ($variant -ceq 'fail') { $argsList += @('-d','FailInstall=1') }
        $argsList += @('-intermediateFolder', (Join-Path $root "obj-$variant"), '-o', $msiFile, (Join-Path $PSScriptRoot 'LanInstallFixture.wxs'))
        & wix @argsList
        if ($LASTEXITCODE -ne 0) { throw "Failed to build the $variant fixture." }
        [void]$hashes.Add((Get-FileHash -LiteralPath $msiFile -Algorithm SHA256).Hash)
    }

    # Phase A: machine mode (OK and failing fixtures)
    Test-Fixture 'ok'
    Test-Fixture 'fail'

    # Phase B & C: explicit local account trials
    if ($level -cne 'full') {
        Write-Host 'LAN-INSTALL-PRODUCT explicit-credentials: NOT TESTED (starter-only)'
    } else {
        $policyKey = Get-Item -LiteralPath $systemPolicies
        try {
            if ($policyKey.GetValueNames() -contains $tokenPolicyName) {
                $hadTokenPolicy = $true
                $previousTokenPolicy = [int]$policyKey.GetValue($tokenPolicyName)
            }
        } finally { $policyKey.Close() }
        $restoreTokenPolicy = $true
        Set-ItemProperty -LiteralPath $systemPolicies -Name $tokenPolicyName -Value 1 -Type DWord

        $accountName = 'mp-li-' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        $validSecret = New-FixtureSecret
        $wrongSecret = New-FixtureSecret
        while ($wrongSecret -ceq $validSecret) { $wrongSecret = New-FixtureSecret }

        $tempAccount = New-LocalUser -Name $accountName -Password (ConvertTo-SecureString $validSecret -AsPlainText -Force) -AccountNeverExpires -PasswordNeverExpires
        $adminsGroup = Get-LocalGroup -SID 'S-1-5-32-544'
        $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
        Add-LocalGroupMember -Group $adminsGroup -Member $tempAccount
        if ($tempAccount.SID.Value -notin @(Get-LocalGroupMember -Group $usersGroup | ForEach-Object { $_.SID.Value })) {
            Add-LocalGroupMember -Group $usersGroup -Member $tempAccount
        }

        Reset-LoopbackSmb
        $bResult = Invoke-Entry 'ok' -Mode 'once' -CredAccount $accountName -CredValue $validSecret
        if ($bResult.v -ne 1 -or @($bResult.targets).Count -ne 1) { throw 'Unexpected Phase B envelope.' }
        $bRow = $bResult.targets[0]
        $bStates = $bResult.states -join ','
        $explicitProven = $false
        $allowedSmbCodes = @(5, 86, 1326, 1327, 1331)
        $allowedSchedCodes = @('0x80070005', '0x8007052E', '0x80070056', '0x80070569')
        if ($bStates -ceq 'checking,failed' -and $bRow.detail -cmatch '^smb win32 ([0-9]+)$' -and
            ([int]$Matches[1]) -in $allowedSmbCodes -and $bRow.reason_code -cin @('auth_failed', 'auth_local_account_filtered')) {
            $smbCode = [int]$Matches[1]
            if ($bRow.cleanup -cne 'none' -or (Test-Path -LiteralPath $registry) -or (Product-Installed $product.ok)) {
                throw 'Refused SMB session left unexpected state.'
            }
            Assert-NoResidue
            $independentCode = Get-IndependentSmbCode $accountName $validSecret
            if ($independentCode -notin $allowedSmbCodes) {
                throw "SMB authentication results (product $smbCode, independent $independentCode)."
            }
            Write-Host "LAN-INSTALL-PRODUCT explicit-credentials: UNPROVEN (smb, $independentCode)"
        } elseif ($bStates -ceq 'checking,failed' -and $bRow.detail -cmatch '^sched connect hr (0x[0-9A-Fa-f]{8})$' -and
            ('0x' + $Matches[1].Substring(2).ToUpperInvariant()) -cin $allowedSchedCodes -and $bRow.reason_code -ceq 'auth_failed') {
            $schedCode = '0x' + $Matches[1].Substring(2).ToUpperInvariant()
            if ($bRow.cleanup -cne 'none' -or (Test-Path -LiteralPath $registry) -or (Product-Installed $product.ok)) {
                throw 'Refused scheduler session left unexpected state.'
            }
            Assert-NoResidue
            $independentCode = Get-IndependentSchedulerCode $accountName $validSecret
            $independentHr = '0x{0:X8}' -f (2147942400L + $independentCode)
            if ($independentHr -cnotin $allowedSchedCodes) {
                throw "Scheduler authentication results (product $schedCode, independent $independentCode)."
            }
            Write-Host "LAN-INSTALL-PRODUCT explicit-credentials: UNPROVEN (scheduler, $independentHr)"
        } else {
            Assert-InstalledFixture $bResult
            Write-Host 'LAN-INSTALL-PRODUCT explicit-credentials: PROVEN'
            $explicitProven = $true
        }

        if ($explicitProven) {
            Reset-LoopbackSmb
            $cWrong = Invoke-Entry 'ok' -Mode 'once' -CredAccount $accountName -CredValue $wrongSecret
            $cWrongRow = $cWrong.targets[0]
            if ($cWrongRow.ip -cne $address -or $cWrongRow.state -cne 'failed' -or $cWrongRow.reason_code -cne 'auth_failed' -or
                $cWrongRow.cleanup -cne 'none' -or $null -ne $cWrongRow.msi_exit -or ($cWrong.states -join ',') -cne 'checking,failed' -or
                (Test-Path -LiteralPath $registry) -or (Product-Installed $product.ok)) {
                throw 'Wrong-secret Phase C trial did not return clean auth_failed.'
            }
            Assert-NoResidue

            Remove-LocalGroupMember -Group $adminsGroup -Member $tempAccount
            Reset-LoopbackSmb
            $cFiltered = Invoke-Entry 'ok' -Mode 'once' -CredAccount $accountName -CredValue $validSecret
            $cFilteredRow = $cFiltered.targets[0]
            if ($cFilteredRow.ip -cne $address -or $cFilteredRow.state -cne 'failed' -or
                $cFilteredRow.reason_code -cne 'auth_local_account_filtered' -or $cFilteredRow.cleanup -cne 'none' -or
                $null -ne $cFilteredRow.msi_exit -or ($cFiltered.states -join ',') -cne 'checking,failed' -or
                (Test-Path -LiteralPath $registry) -or (Product-Installed $product.ok)) {
                throw 'Non-admin Phase C trial did not return clean auth_local_account_filtered.'
            }
            Assert-NoResidue
        }
    }

    # The marker fixtures do not run the Agent. Push a test-signed core through
    # the same staging and task path, then compare against the retained original.
    if ((Get-Service EightWestAgent -ErrorAction SilentlyContinue) -or (Test-Path 'HKLM:\SOFTWARE\8WestIT\Agent')) {
        throw 'The core fixture requires a fresh runner.'
    }
    . "$PSScriptRoot/InstallerReceipt.ps1"
    . "$PSScriptRoot/ModuleFileEvidence.ps1"
    . "$PSScriptRoot/New-UpdaterTestMedia.ps1"
    $scenario = 'LAN'
    $signerParameters = @{ CertStoreLocation='Cert:\CurrentUser\My'; KeyExportPolicy='NonExportable'; NotAfter=(Get-Date).AddDays(1) }
    $coreSigner = New-TestSigner 'LAN'
    & "$repo/agent/build-templates.ps1" -FronteraDirectory $env:MP_FRONTERA_INPUT -FronteraWakeTarget 'wss://wake.example.test' `
        -SigningMode Test -CertificateThumbprint $coreSigner.Thumbprint
    $core = Join-Path $root 'core.msi'
    Copy-Item -LiteralPath "$repo/agent/dist/templates/agent-template-core.msi" -Destination $core
    $coreHash = FileHash $core
    [void]$hashes.Add($coreHash)
    $product.core = Get-FixtureMsiProperty $core ProductCode
    Assert-InstalledResult (Invoke-Entry 'core')
    Assert-InstallerReceipt $core $version
    Remove-FixtureProduct $product.core

    # Phase D: task self-delete (reported, not gating)
    $expired = $false
    try {
        $expiry = Invoke-Entry 'fail' -Expiry
        $endBoundaryUtc = [DateTimeOffset]::FromUnixTimeSeconds($expiry.end_unix).UtcDateTime
        $seenPresent = $false
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            $observationStart = [DateTime]::UtcNow
            if (@(Fixture-TaskNames) -cnotcontains $expiry.task) {
                $expired = $seenPresent -and ($observationStart -ge $endBoundaryUtc)
                break
            }
            $seenPresent = $true
            Start-Sleep -Seconds 2
        } while ($watch.Elapsed.TotalMinutes -lt 4)
    } catch { Write-Host ('Expiry observation failed (' + $_.Exception.GetType().Name + ').') }
    if ($expired) { Write-Host 'LAN-INSTALL-PRODUCT task self-delete: PROVEN' }
    else { Write-Host 'LAN-INSTALL-PRODUCT task self-delete: NOT OBSERVED' }
} catch {
    foreach ($taskName in Fixture-TaskNames) {
        if ($taskName -cmatch '^Milepost install ([0-9]+)-[0-9a-f]{32}$' -and $jobs.Contains([int]$Matches[1])) {
            Write-Host ('Task: ' + $taskName)
        }
    }
    foreach ($directory in Fixture-Folders) { if (!$baseline.Contains($directory.Name)) { Write-Host ('Folder: ' + $directory.Name) } }
    foreach ($entryLine in $lastEntryLines) { Write-Host ('Entry: ' + $entryLine) }
    throw
} finally {
    if ($tempAccount) {
        try { Remove-LocalUser -SID $tempAccount.SID } catch { $cleanupFailures.Add('temporary user') }
    }
    if ($restoreTokenPolicy) {
        try {
            if ($hadTokenPolicy) {
                Set-ItemProperty -LiteralPath $systemPolicies -Name $tokenPolicyName -Value $previousTokenPolicy -Type DWord
            } else {
                $checkKey = Get-Item -LiteralPath $systemPolicies
                try {
                    if ($checkKey.GetValueNames() -contains $tokenPolicyName) {
                        Remove-ItemProperty -LiteralPath $systemPolicies -Name $tokenPolicyName
                    }
                } finally { $checkKey.Close() }
            }
        } catch { $cleanupFailures.Add('token filter policy') }
    }
    try {
        foreach ($taskName in Fixture-TaskNames) {
            if ($taskName -cmatch '^Milepost install ([0-9]+)-[0-9a-f]{32}$' -and $jobs.Contains([int]$Matches[1])) {
                try { Remove-FixtureTaskByName $taskName }
                catch { $cleanupFailures.Add('scheduled task') }
            }
        }
    } catch { $cleanupFailures.Add('task inventory') }
    foreach ($code in $product.Values) {
        try { Remove-FixtureProduct $code } catch { $cleanupFailures.Add('fixture product') }
    }
    try {
        foreach ($directory in Fixture-Folders) {
            if (!$baseline.Contains($directory.Name)) {
                try {
                    Remove-FixtureFolder $directory
                    if (Test-Path -LiteralPath $directory.FullName) { $cleanupFailures.Add('unconfirmed staging directory') }
                } catch { $cleanupFailures.Add('staging directory') }
            }
        }
    } catch { $cleanupFailures.Add('folder inventory') }
    if ($coreSigner) {
        try { Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $coreSigner.Thumbprint) }
        catch { $cleanupFailures.Add('test trust') }
        try { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $coreSigner.Thumbprint) -DeleteKey }
        catch { $cleanupFailures.Add('test signer') }
    }
    try { if (Test-Path -LiteralPath $request) { [IO.File]::Delete($request) } } catch { $cleanupFailures.Add('request file') }
    $resolved = (Resolve-Path -LiteralPath $root).Path
    $parent = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($resolved) -ine $parent -or [IO.Path]::GetFileName($resolved) -cnotmatch '^milepost-lan-product-[a-f0-9]{32}$' -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected fixture directory.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
    if ($cleanupFailures.Count) { throw ('Fixture cleanup failed for ' + ($cleanupFailures -join ', ') + '.') }
}
