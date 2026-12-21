[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:ImageOS -ne 'win22' -or !$env:RUNNER_TEMP -or ![Environment]::Is64BitProcess) {
    throw 'The installed direct MSI test requires a disposable x64 GitHub windows-2022 runner.'
}
. "$PSScriptRoot/InstallerReceipt.ps1"
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$root = Join-Path $env:RUNNER_TEMP 'milepost-direct-msi'
$vendor = [IO.Path]::GetFullPath((Join-Path $env:ProgramData '8WestIT'))
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) '8 West IT\Agent'
$regPath = 'SOFTWARE\8WestIT\Agent'
$registry = "HKLM:\$regPath"
$serviceLog = Join-Path $vendor 'Agent\agent.log'
$upgradeCode = '{7B3F2A14-9C6E-4D2B-AE51-8F0C2D6A1E90}'
$rule = 'Milepost-DirectMsi-' + [guid]::NewGuid().ToString('N')
$userName = 'mp-s5-' + [guid]::NewGuid().ToString('N').Substring(0,10)
$signer = $tls = $phpServer = $portal = $client = $user = $null
$ownsFirewall = $false
$failures = [Collections.Generic.List[string]]::new()

function Products {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    try { @($installer.RelatedProducts($upgradeCode)) }
    finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) }
}
function Wait-Proof([string]$Reason, [scriptblock]$Check, [int]$Seconds = 90) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($portal -and $portal.HasExited) { throw 'Loopback HTTPS process exited.' }
        if ($phpServer -and $phpServer.HasExited) { throw 'Loopback PHP process exited.' }
        if (& $Check) { Write-Host "PASS observed $Reason."; return }
        Start-Sleep -Milliseconds 300
    } while ($watch.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out waiting for $Reason."
}
function Invoke-TestMsi([string[]]$Arguments) {
    $process = Start-Process msiexec.exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden -Wait
    if ($process.ExitCode -ne 0) { throw "Windows Installer exit $($process.ExitCode)." }
}
function Uninstall-Trial {
    $products = @(Products)
    if ($products.Count -gt 1) { throw 'Unexpected number of installed fixture products.' }
    if ($products.Count -eq 1) { Invoke-TestMsi @('/x',$products[0],'/qn') }
    if ((Get-Service EightWestAgent -ErrorAction SilentlyContinue) -or @(Products).Count) { throw 'Test product did not uninstall.' }
    # Uninstall preserves machine identity. Archive this trial's data before the next fresh install.
    $parentDir = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    $archive = [IO.Path]::GetFullPath((Join-Path $parentDir ('mp-s5-data-' + [guid]::NewGuid().ToString('N'))))
    if ([IO.Path]::GetDirectoryName($vendor) -ine $parentDir -or [IO.Path]::GetFileName($vendor) -cne '8WestIT' -or
        [IO.Path]::GetDirectoryName($archive) -ine $parentDir -or (Test-Path -LiteralPath $archive)) { throw 'Unexpected fixture data path.' }
    if ([IO.Directory]::Exists($vendor)) { Move-Item -LiteralPath $vendor -Destination $archive }
    if (Test-Path -LiteralPath $registry) {
        $key = Get-Item -LiteralPath $registry
        try {
            if ($key.GetValueNames() -contains 'EnrollKey') { throw 'Uninstall retained the enrollment credential.' }
        } finally { $key.Close() }
    }
}
function Events([string]$Phase) {
    $snapshot = $client.GetStringAsync("$origin/fixture/status").GetAwaiter().GetResult() | ConvertFrom-Json
    @($snapshot.events | Where-Object phase -ceq $Phase)
}
. "$PSScriptRoot/DirectMsiDiagnostics.ps1"

function Assert-StandardUserCannotRead {
    [DirectMsiRegistryProbe]::Verify($userName, $password, $user.SID.Value)
    Write-Host "PASS row 15 $($phase): fixture SID, non-administrator, readable HKLM control and access denied at the agent key."
}
function Assert-RefreshEvents($Rows) {
    $offers = $refusals = $after = 0
    foreach ($row in $Rows) {
        if ($row.event -ceq 'offer') { $offers++ }
        if ($row.event -ceq 'stage' -and $offers) { throw 'S5b row 15 observed a stage after the offer.' }
        if ($row.event -ceq 'refresh_exchange') {
            if ($offers -ne 1 -or !$row.valid -or $row.status -ne 403) { throw 'S5b row 14 invalid authenticated refresh exchange.' }
            $refusals++
        }
        if ($row.event -ceq 'heartbeat' -and $refusals) {
            if (!$row.valid -or $row.has_refresh) { throw 'S5b row 14 invalid heartbeat after refusal.' }
            $after++
        }
    }
    if ($offers -ne 1 -or $refusals -ne 1 -or $after -lt 2) { throw 'S5b row 14 requires one offer, one refused rotation and two quiet heartbeats.' }
    Write-Host 'PASS S5b rows 14 and 15: one authenticated rotation refused, subsequent check-ins quiet, no stage after offer.'
}

function Assert-Events([string]$Phase) {
    $all = @(Events $Phase)
    $wire = @($all | Where-Object event -ceq wire)
    if ($wire.Count) {
        throw (@($wire | ForEach-Object { "Row 13 $($_.reason) in captured $($_.section) at line $($_.line) | $($_.text)" }) -join [Environment]::NewLine)
    }
    if ($Phase -ceq 'empty') {
        if ($all.Count) { throw 'Row 18 tokenless installation contacted an enrollment, heartbeat or stage endpoint.' }
        Write-Host 'PASS empty requests: no fixture enrollment key, exchange, heartbeat or stage report.'
        return
    }
    $exchange = @($all | Where-Object event -ceq exchange)
    $beats = @($all | Where-Object event -ceq heartbeat)
    $reports = @($all | Where-Object event -ceq stage)
    if ($exchange.Count -ne 1 -or !$beats.Count -or @($all | Where-Object { !$_.valid -or $_.event -ceq 'key_enrollment' }).Count) {
        $invalid = @($all | Where-Object { !$_.valid -or $_.event -ceq 'key_enrollment' } | ForEach-Object { "$($_.event)/$($_.stage)/$($_.status)" })
        throw "Row 13 $Phase requires one token-only exchange and an authenticated heartbeat. Exchanges=$($exchange.Count), heartbeats=$($beats.Count), invalid receipts=[$($invalid -join ', ')]."
    }
    if (@($all | Where-Object uid -cne $exchange[0].uid).Count) { throw 'Install events named different devices.' }
    if ($Phase -ceq 'refresh') { Assert-RefreshEvents $all }
    if (@($reports | Group-Object stage | Where-Object Count -ne 1).Count) { throw 'An install stage was sent more than once.' }
    $required = @('agent_start','enroll_exchange','complete')
    if ($Phase -ceq 'suffix') {
        $required += 'rustdesk_install','module_fetch'
        if (@($reports | Where-Object status -ne 503).Count) { throw 'The suffix trial must refuse every stage report.' }
    }
    foreach ($stage in $required) {
        if ($stage -cnotin @($reports | ForEach-Object stage)) { throw "Missing $stage report in $Phase." }
    }
    Write-Host "PASS $Phase requests: no fixture enrollment key, one token-only exchange, authenticated heartbeat, same device, required stages once ($($required -join ', '))."
}

function Assert-InstalledRegistry([string]$Phase) {
    $key = Get-Item -LiteralPath $registry
    $problems = [Collections.Generic.List[string]]::new()
    try {
        Test-RegistryValues $key $problems
        $slot = $key.GetValue('EnrollKey', '<missing>')
        if ($Phase -cne 'empty' -and $slot -cne $instruction) {
            $problems.Add("Row 15 expected the fixture instruction in the protected slot | EnrollKey=$(Protect-FixtureLine $slot)")
        }
        foreach ($name in 'EnrollToken','InstallSource') {
            $value = $key.GetValue($name, '<missing>')
            if ($value -cne '') { $problems.Add("Row 15 expected an empty $name after intake | $name=$(Protect-FixtureLine $value)") }
        }
    } finally { $key.Close() }
    if ($problems.Count) { throw ($problems -join [Environment]::NewLine) }
    Write-Host "PASS $Phase installed registry: intake values cleared, credential slot checked, no fixture enrollment key or unknown digest."
}

function Assert-RefreshStateAndLogs {
    $state = Get-Content -Raw -LiteralPath (Join-Path $vendor 'Agent/state.json') | ConvertFrom-Json
    if ($state.PreviousEnrollKey -cne '' -or $state.PendingEnrollFingerprint -cne '' -or $state.LastGoodEnrollKey -cne $instruction) {
        throw 'S5b row 11 previous credential was not restored and settled in state.json.'
    }
    if (!(Test-Path -LiteralPath $serviceLog -PathType Leaf)) { throw 'Missing installed agent log.' }
    $logs = @(Get-ChildItem -LiteralPath $root,$vendor -Filter '*.log*' -Recurse -File)
    $logs += Get-Item -LiteralPath (Join-Path $root 'events.jsonl')
    foreach ($file in $logs) {
        if (Select-String -LiteralPath $file.FullName -SimpleMatch $refreshCode -Quiet) { throw 'S5b row 14 offered code appeared in a log.' }
    }
    Write-Host 'PASS S5b rows 11 and 14: restored state and logs checked.'
}

function Add-TrialFailure([Management.Automation.ErrorRecord]$Record) {
    $where = "$([IO.Path]::GetFileName($Record.InvocationInfo.ScriptName)) line $($Record.InvocationInfo.ScriptLineNumber)"
    $sourceLine = Protect-FixtureLine ([string]$Record.InvocationInfo.Line).Trim()
    $finding = "$phase | $where | $sourceLine | $(Protect-FixtureLine $Record.Exception.GetBaseException().Message)"
    if ($phase -ceq 'refresh') { $finding = $finding -replace [regex]::Escape($refreshCode),'<REFRESH>' }
    Write-Host $finding
    $failures.Add($finding)
}

function Show-InstallObservations {
    # Both observations follow the acceptance trials and have a separate receiver phase.
    $log = Join-Path $root 'key-observation.log'
    $again = Join-Path $root 'same-version.log'
    try {
        [IO.File]::WriteAllText((Join-Path $root 'phase'),'observations',[Text.Encoding]::ASCII)
        $neutral = Join-Path $root 'Milepost.msi'
        Invoke-TestMsi @('/i',('"{0}"' -f $neutral),'/qn',"PORTAL=$origin","ENROLLKEY=$fixtureKey",'/l*v',('"{0}"' -f $log))
        try { Assert-InstallerReceipt $neutral $receiptVersion } catch { Add-TrialFailure $_ }
        if (!(Select-String -LiteralPath $log -Pattern '^=== .*logging' -Quiet)) { throw 'No verbose Windows Installer log for the ENROLLKEY observation.' }
        $hits = @(Select-String -LiteralPath $log -SimpleMatch $fixtureKey)
        if ($hits.Count) {
            $hit = $hits | Where-Object Line -match 'Executing op:\s*RegAddValue\(Name=EnrollKey,' | Select-Object -First 1
            if (!$hit) { $hit = $hits | Where-Object Line -match 'Executing op:' | Select-Object -First 1 }
            if (!$hit) { $hit = $hits[0] }
            Write-Host "EXISTING ISSUE (not S5): ENROLLKEY in verbose log: yes, line $($hit.LineNumber), $(Protect-FixtureLine $hit.Line)"
        } else { Write-Host 'EXISTING ISSUE (not S5): ENROLLKEY in verbose log: no' }
        Invoke-TestMsi @('/i',('"{0}"' -f $saved),'/qn',"PORTAL=$origin",'/l*v',('"{0}"' -f $again))
        try { Assert-InstallerReceipt $saved $receiptVersion } catch { Add-TrialFailure $_ }
        $lines = [IO.File]::ReadAllLines($again)
        if (!($lines -match '^=== .*logging')) { throw 'No verbose Windows Installer log for the same-version observation.' }
        $writes = @{ EnrollToken=0; InstallSource=0 }
        $namedSource = 'no write'
        for ($index = 0; $index -lt $lines.Length; $index++) {
            $line = $lines[$index]
            if ($line -match 'Executing op:\s*RegAddValue\(Name=(EnrollToken|InstallSource),') {
                $writes[$Matches[1]]++
                if ($Matches[1] -ieq 'InstallSource') {
                    $namedSource = if ($line.IndexOf($name,[StringComparison]::OrdinalIgnoreCase) -ge 0) { 'yes' } else { 'no' }
                }
            } elseif ($line -notmatch 'Component: cmpRegConfig;') { continue }
            Write-Host "Same-version MSI at line $($index+1) | $(Protect-FixtureLine $line)"
        }
        Write-Host "REPORT ONLY same-version named MSI, same ProductCode, msiexec /i: EnrollToken writes=$($writes.EnrollToken), InstallSource writes=$($writes.InstallSource), downloaded name in last InstallSource=$namedSource, log lines=$($lines.Length)."
    } catch {
        Write-Host "REPORT ONLY observation incomplete at script line $($_.InvocationInfo.ScriptLineNumber) | $(Protect-FixtureLine $_.Exception.GetBaseException().Message)"
    } finally {
        try { Uninstall-Trial }
        catch { Write-Host "REPORT ONLY observation cleanup at script line $($_.InvocationInfo.ScriptLineNumber) | $(Protect-FixtureLine $_.Exception.GetBaseException().Message)" }
    }
}

& "$PSScriptRoot/Test-DirectMsiDiagnostics.ps1"
foreach ($path in $root,$vendor,$install,$registry) {
    if (Test-Path -LiteralPath $path) { throw 'The direct MSI proof requires a fresh runner.' }
}
if (@(Products).Count -or (Get-Service EightWestAgent -ErrorAction SilentlyContinue)) { throw 'Milepost is already installed.' }
[void][IO.Directory]::CreateDirectory($root)
try {
    $signer = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Milepost Direct MSI Fixture' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    try { $store.Open('ReadWrite'); $store.Add($signer) } finally { $store.Close() }
    $msiPath = "$repo/agent/dist/templates/agent-template-core.msi"
    $size = $null
    try {
        & "$repo/agent/build-templates.ps1" -FronteraDirectory $env:MP_FRONTERA_INPUT -FronteraWakeTarget 'wss://wake.example.test' -SigningMode Test -CertificateThumbprint $signer.Thumbprint -TimestampUrl 'http://timestamp.acs.microsoft.com'
    } finally {
        # The build itself can reject an oversized signed MSI before it writes the catalog.
        if (Test-Path -LiteralPath $msiPath -PathType Leaf) {
            $signature = Get-AuthenticodeSignature -LiteralPath $msiPath
            if ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Thumbprint -ceq $signer.Thumbprint) {
                $size = (Get-Item -LiteralPath $msiPath).Length
                Write-Host "Test-signed core MSI size = $size bytes"
                Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value "Test-signed core MSI size = $size bytes"
                if ($size -ge 30000000) { throw 'Test-signed core MSI reached the 30,000,000-byte limit.' }
            }
        }
    }
    if ($null -eq $size) { throw 'No core signed by the fixture certificate.' }
    $commit = (& git -C $repo rev-parse HEAD).Trim()
    $msi = Get-Item -LiteralPath $msiPath
    $catalog = "$repo/agent/dist/packages/$commit/windows-package-catalog.json"
    & "$repo/agent/signing/Test-CoreReleaseInterlock.ps1" -CatalogPath $catalog -MsiPath $msi.FullName
    $publicDigests = Get-DirectMsiDigests $msi.FullName $catalog $repo
    $receiptVersion = (Get-Content -Raw -LiteralPath $catalog | ConvertFrom-Json).versions.agent

    $site = Join-Path $root 'publication'
    $tree = Join-Path $site 'installers'
    $package = Join-Path $tree "packages/$commit/core"
    [void][IO.Directory]::CreateDirectory($package)
    Copy-Item -LiteralPath $msi.FullName -Destination (Join-Path $package 'agent-template-core.msi')
    Copy-Item -LiteralPath $catalog -Destination (Join-Path $tree 'windows-package-catalog-v2.json')
    [IO.File]::WriteAllText((Join-Path $site 'core-pin'),(Get-FileHash -LiteralPath $catalog).Hash.ToLowerInvariant())
    [IO.File]::WriteAllText((Join-Path $site 'publisher'),$signer.Subject)
    [IO.File]::WriteAllText((Join-Path $site 'thumbprint'),$signer.Thumbprint)
    . "$PSScriptRoot/Invoke-CoreUpgradeScenario.ps1"
    $setup = (Invoke-CorePortalPhp -Arguments @("$repo/portal/tests/fixtures/direct_msi_package.php",$site)) | ConvertFrom-Json
    $instruction = $setup.instruction
    $fixtureKey = $setup.fixture_key
    if ($fixtureKey -notmatch '\A[0-9a-f]{64}\z' -or !$instruction -or !$setup.share) { throw 'Missing synthetic fixture credential for disclosure checks.' }
    [IO.File]::WriteAllText((Join-Path $root 'fixture-key'),$fixtureKey,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $root 'fixture-share'),$setup.share,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $root 'instruction'),$instruction,[Text.Encoding]::ASCII)
    $link,$mac = $instruction.Split('-')
    $suffix = if ($mac -ceq ('a' * 26)) { 'b' } else { 'a' }
    $refreshCode = $link + '-' + ($suffix * 26)
    [IO.File]::WriteAllText((Join-Path $root 'refresh-code'),$refreshCode,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $root 'phase'),'setup',[Text.Encoding]::ASCII)
    $php = & php -r 'echo PHP_BINARY;'
    if ($LASTEXITCODE -or !$php) { throw 'PHP_BINARY unavailable.' }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $listener.Start()
    try { $phpPort = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    [IO.File]::WriteAllText((Join-Path $root 'php-port'),[string]$phpPort)
    $extensions = Join-Path (Split-Path $php) 'ext'
    $phpServer = Start-Process $php -ArgumentList @('-n','-d',('"extension_dir={0}"' -f $extensions),'-d','extension=mbstring','-S',"127.0.0.1:$phpPort",'-t',('"{0}/public"' -f $site)) -PassThru -WindowStyle Hidden
    & openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj /CN=localhost -addext 'subjectAltName=IP:127.0.0.1' -keyout (Join-Path $root 'tls-key.pem') -out (Join-Path $root 'tls.pem') 2>$null
    if ($LASTEXITCODE) { throw 'Loopback certificate creation failed.' }
    $tls = Import-Certificate -FilePath (Join-Path $root 'tls.pem') -CertStoreLocation Cert:\LocalMachine\Root
    $portal = Start-Process python -ArgumentList @('-B',('"{0}/direct_msi_test_portal.py"' -f $PSScriptRoot),('"{0}"' -f $root)) -PassThru -WindowStyle Hidden
    Wait-Proof 'loopback TLS' { Test-Path -LiteralPath (Join-Path $root 'port') }
    $port = [int][IO.File]::ReadAllText((Join-Path $root 'port'))
    $origin = "https://127.0.0.1:$port"
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $response = $client.GetAsync("$origin/download.php?t=$($setup.share)",[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    try {
        if ([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentLength -ne $size) { throw 'The actual download route did not serve the built core MSI.' }
        $name = $response.Content.Headers.ContentDisposition.FileName.Trim('"')
        if ($name -cnotmatch ('^Milepost-[A-Za-z0-9-]{1,40}-' + [regex]::Escape($instruction) + '\.msi$')) { throw 'Unsafe or incorrect response filename.' }
        $saved = Join-Path $root $name
        $file = [IO.File]::Open($saved,'CreateNew','Write','None')
        try { $response.Content.CopyToAsync($file).GetAwaiter().GetResult() } finally { $file.Dispose() }
    } finally { $response.Dispose() }
    $signature = Get-AuthenticodeSignature -LiteralPath $saved
    if ((Get-FileHash -LiteralPath $saved).Hash -cne (Get-FileHash -LiteralPath $msi.FullName).Hash -or
        $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne $signer.Thumbprint) { throw 'Saved bytes or Authenticode signer differ from the built core.' }
    Write-Host 'PASS published MSI: HTTP 200, expected length and filename, matching SHA-256 and valid fixture signer.'

    $password = ConvertTo-SecureString ('aA1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $user = New-LocalUser -Name $userName -Password $password
    $usersGroup = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($user.SID.Value -notin @(Get-LocalGroupMember -Group $usersGroup | ForEach-Object { $_.SID.Value })) {
        Add-LocalGroupMember -Group $usersGroup -Member $user
    }
    Add-Type -Path (Join-Path $PSScriptRoot 'DirectMsiRegistryProbe.cs')
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Program (Join-Path $install 'EightWestAgent.exe') -RemoteAddress @('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') -Profile Any | Out-Null
    $ownsFirewall = $true
    foreach ($phase in 'named','suffix','property','empty','refresh') {
        $media = $saved
        if ($phase -ceq 'suffix') {
            $media = Join-Path $root ([IO.Path]::GetFileNameWithoutExtension($name) + ' (1).msi')
            Copy-Item -LiteralPath $saved -Destination $media
            # Exercise the real "first blocked module" result without transferring the optional runtimes.
            $modulesDir = [IO.Directory]::CreateDirectory((Join-Path $install 'modules')).FullName
            $acl = Get-Acl -LiteralPath $modulesDir
            $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
            Set-Acl -LiteralPath $modulesDir -AclObject $acl
        } elseif ($phase -in 'property','empty') {
            $media = Join-Path $root 'Milepost.msi'
            if (!(Test-Path -LiteralPath $media)) { Copy-Item -LiteralPath $saved -Destination $media }
        }
        [IO.File]::WriteAllText((Join-Path $root 'phase'),$phase,[Text.Encoding]::ASCII)
        $log = Join-Path $root "$phase-msi.log"
        $options = @('/i',('"{0}"' -f $media),'/qn',"PORTAL=$origin")
        if ($phase -ceq 'property') { $options += "ENROLLTOKEN=$instruction" }
        try {
            Invoke-TestMsi ($options + @('/l*v',('"{0}"' -f $log)))
            Assert-InstallerReceipt $media $receiptVersion
            if ($phase -ceq 'empty') {
                $expected = 'This installer has no enrollment token. Download it again from the portal, or run msiexec with ENROLLTOKEN=...'
                Wait-Proof 'the local recovery instruction' { (Test-Path -LiteralPath $serviceLog) -and (Select-String -LiteralPath $serviceLog -SimpleMatch $expected -Quiet) }
                $stateFile = Join-Path $vendor 'Agent/state.json'
                if (Test-Path -LiteralPath $stateFile) {
                    $savedState = Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json
                    $bearer = $savedState.PSObject.Properties['AuthToken']
                    if ($bearer -and $bearer.Value) { throw 'Tokenless device stored an enrollment bearer.' }
                }
            } else {
                Wait-Proof 'an authenticated heartbeat and the completion report' {
                    $events = @(Events $phase)
                    @($events | Where-Object event -eq heartbeat).Count -and @($events | Where-Object stage -eq complete).Count
                }
                if ($phase -ceq 'suffix') {
                    Wait-Proof 'RustDesk and module results despite refused stage reports' {
                        $events = @(Events $phase)
                        @($events | Where-Object stage -eq rustdesk_install).Count -and @($events | Where-Object stage -eq module_fetch).Count
                    } 720
                }
                if ($phase -ceq 'refresh') {
                    Wait-Proof 'S5b row 14 two authenticated check-ins after the refused rotation' {
                        $refused = $false
                        $after = 0
                        foreach ($row in (Events $phase)) {
                            if ($row.event -ceq 'refresh_exchange') { $refused = $true }
                            if ($refused -and $row.event -ceq 'heartbeat') { $after++ }
                        }
                        $after -ge 2
                    } 1320 # 60s to offer + 900s spread rounded to a heartbeat + 120s for two post-refusal heartbeats + 240s margin.
                    Assert-RefreshStateAndLogs
                }
            }
            if ($phase -ceq 'empty') {
                Invoke-TestMsi @('/fvomus',('"{0}"' -f $media),'/qn',"PORTAL=$origin",'/norestart')
                Assert-InstallerReceipt $media $receiptVersion
            }
        } catch { Add-TrialFailure $_ }
        finally {
            try { Assert-InstalledRegistry $phase } catch { Add-TrialFailure $_ }
            try { Assert-StandardUserCannotRead } catch { Add-TrialFailure $_ }
            try { Assert-Log $log $phase }
            catch { Add-TrialFailure $_ }
            Uninstall-Trial
        }
        try { Assert-Events $phase }
        catch { Add-TrialFailure $_ }
    }
    Show-InstallObservations
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
    Write-Host 'PASS direct MSI download, five installations, standard-user access, stage reports and credential refresh.'
} finally {
    try { if (@(Products).Count) { Uninstall-Trial } } finally {
        if ($client) { $client.Dispose() }
        foreach ($process in $portal,$phpServer) { if ($process -and !$process.HasExited) { $process.Kill(); $process.WaitForExit() } }
        if ($ownsFirewall) { Remove-NetFirewallRule -Name $rule }
        if ($user) { Remove-LocalUser -SID $user.SID }
        if ($tls) { Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($tls.Thumbprint)" }
        if ($signer) {
            foreach ($location in 'Root','My') {
                $certPath = "Cert:\LocalMachine\$location\$($signer.Thumbprint)"
                if (Test-Path -LiteralPath $certPath) { Remove-Item -LiteralPath $certPath }
            }
        }
    }
}
