# Used by the disposable-machine product fixture after its real TLS portal and firewall are ready.
function Read-FixtureIdentity {
    $saved = Get-Content -Raw -LiteralPath "$state/state.json" | ConvertFrom-Json
    $key = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\8WestIT\Agent').EnrollKey
    if (!$saved.AgentUid) { throw "${Scenario}: persisted device UID present=False." }
    if (!$saved.AuthToken) { throw "${Scenario}: persisted token present=False." }
    if ($saved.TerminalAgentId -ne 73) { throw "${Scenario}: terminal ID=$($saved.TerminalAgentId), expected 73." }
    if ($key -cne $fixtureEnrollment) { throw "${Scenario}: registry enrollment key matches fixture=False." }
    @($saved.AgentUid,$saved.AuthToken,$saved.TerminalAgentId,$key)
}
function Assert-FixtureIdentity([object[]]$Before) {
    $current = @(Read-FixtureIdentity)
    $fields = @('device UID','bearer token','terminal agent ID','registry enrollment key')
    for ($index = 0; $index -lt $fields.Count; $index++) {
        if ($current[$index] -cne $Before[$index]) { throw "$Scenario changed $($fields[$index])." }
    }
}
function Get-VerifiedPredecessor([string]$Path,[string]$ExpectedSha256,
    [ValidateSet('1.28.0.0','1.36.0.0')][string]$ExpectedVersion = '1.28.0.0') {
    $Path = Resolve-FixtureFile $Path "$Scenario signed predecessor"
    $digest = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($digest -ine $ExpectedSha256) { throw "${Scenario}: predecessor [$Path] SHA-256 [$digest], expected [$ExpectedSha256]." }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid') { throw "${Scenario}: predecessor [$Path] signature status [$($sig.Status)]: $($sig.StatusMessage)." }
    if (!$sig.SignerCertificate) { throw "${Scenario}: predecessor [$Path] signer certificate present=False." }
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $repo 'agent/signing/signing-manifest.json') | ConvertFrom-Json
    $publisher = $manifest.signingPolicy.firstPartyPublisherSubjectContains
    $subject = $sig.SignerCertificate.Subject
    if (!$publisher) { throw "${Scenario}: predecessor publisher pin is empty in the signing manifest." }
    if ($subject.IndexOf($publisher,[StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "${Scenario}: predecessor [$Path] signer [$subject], expected publisher [$publisher]."
    }
    $version = Get-FixtureMsiProperty $Path ProductVersion
    if ($version -cne $ExpectedVersion) { throw "${Scenario}: predecessor [$Path] ProductVersion [$version], expected [$ExpectedVersion]." }
    # Modular N installs from adjacent cabinets. Their hashes and lengths are sealed inside this signed MSI.
    $payloads = Get-FixtureMsiProperty $Path MP_PACKAGE_PAYLOADS | ConvertFrom-Json
    foreach ($cab in $payloads) {
        if ($cab.filename -cnotin 'milepost-execution.cab','milepost-remote.cab') { throw "${Scenario}: unexpected predecessor cabinet name [$($cab.filename)]." }
        $cabPath = Resolve-FixtureFile (Join-Path (Split-Path $Path) $cab.filename) "$Scenario predecessor cabinet"
        $cabHash = (Get-FileHash -LiteralPath $cabPath -Algorithm SHA256).Hash
        $cabBytes = (Get-Item -LiteralPath $cabPath).Length
        if ($cabHash -ine $cab.sha256) { throw "${Scenario}: cabinet [$cabPath] SHA-256 [$cabHash], expected [$($cab.sha256)]." }
        if ($cabBytes -ne $cab.bytes) { throw "${Scenario}: cabinet [$cabPath] bytes=$cabBytes, expected $($cab.bytes)." }
    }
    Write-Host "${Scenario}: verified predecessor [$Path], version $version, signer [$subject], SHA-256 $digest."
    $Path
}
function Get-VerifiedSuccessor {
    $msi = Join-Path $root 'signed-core.msi'
    $catalogPath = Join-Path $root 'signed-catalog.json'
    Copy-Item -LiteralPath (Resolve-FixtureFile $SuccessorMsi "$Scenario successor MSI") -Destination $msi
    Copy-Item -LiteralPath (Resolve-FixtureFile $SuccessorCatalog "$Scenario successor catalog") -Destination $catalogPath
    $digest = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    $catalogDigest = (Get-FileHash -LiteralPath $catalogPath -Algorithm SHA256).Hash
    if ($digest -ine $SuccessorSha256) { throw "${Scenario}: successor MSI SHA-256 [$digest], expected [$SuccessorSha256]." }
    if ($catalogDigest -ine $SuccessorCatalogSha256) { throw "${Scenario}: successor catalog SHA-256 [$catalogDigest], expected [$SuccessorCatalogSha256]." }
    $sig = Get-AuthenticodeSignature -LiteralPath $msi
    if ($sig.Status -ne 'Valid') { throw "${Scenario}: successor signature [$($sig.Status)], expected [Valid]. $($sig.StatusMessage)" }
    if (!$sig.SignerCertificate) { throw "${Scenario}: successor signer certificate missing, expected [$SuccessorThumbprint]." }
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $repo 'agent/signing/signing-manifest.json') | ConvertFrom-Json
    $publisher = $manifest.signingPolicy.firstPartyPublisherSubjectContains
    if ([string]::IsNullOrWhiteSpace($publisher)) { throw "${Scenario}: manifest publisher [$publisher], expected a nonempty publisher pin." }
    $subject = $sig.SignerCertificate.Subject
    if ($subject.IndexOf($publisher,[StringComparison]::OrdinalIgnoreCase) -lt 0) { throw "${Scenario}: successor signer [$subject], expected publisher [$publisher]." }
    $thumbprint = $sig.SignerCertificate.Thumbprint
    if ($thumbprint -cne $SuccessorThumbprint) { throw "${Scenario}: successor signer thumbprint [$thumbprint], expected [$SuccessorThumbprint]." }
    $version = Get-FixtureMsiProperty $msi ProductVersion
    if ($version -cne "$coreVersion.0") { throw "${Scenario}: successor ProductVersion [$version], expected [$coreVersion.0]." }

    try { $catalog = Get-Content -Raw -LiteralPath $catalogPath | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "${Scenario}: successor catalog [$catalogPath] could not be parsed [$($_.Exception.Message)], expected valid JSON." }
    $expected = [ordered]@{schema='milepost.windows-packages.v2'; source_clean=$true; source_commit=$SuccessorCommit
        'versions.agent'=$coreVersion; 'packages.core.sha256'=$digest; 'packages.core.bytes'=(Get-Item -LiteralPath $msi).Length
        'packages.core.signature.thumbprint'=$SuccessorThumbprint}
    foreach ($field in $expected.Keys) {
        $value = $catalog
        foreach ($key in $field.Split('.')) {
            if ($null -eq $value -or !$value.PSObject.Properties[$key]) { $value = $null; break }
            $value = $value.$key
        }
        if ($value -is [int]) { $value = [long]$value }
        if ($field -eq 'packages.core.sha256' -and $value -is [string]) { $value = $value.ToUpperInvariant() }
        if (![object]::Equals($value, $expected[$field])) {
            throw "${Scenario}: successor catalog $field [$(ConvertTo-Json -Compress -InputObject $value)], expected [$(ConvertTo-Json -Compress -InputObject $expected[$field])]."
        }
    }
    git -C $repo merge-base --is-ancestor $SuccessorCommit HEAD
    if ($LASTEXITCODE) { throw "${Scenario}: git merge-base exited $LASTEXITCODE, expected [$SuccessorCommit] to be an ancestor of HEAD (exit 0)." }
    $changed = @(git -C $repo diff --no-renames --name-only $SuccessorCommit HEAD -- agent)
    if ($LASTEXITCODE) { throw "${Scenario}: git diff for [$SuccessorCommit] to HEAD exited $LASTEXITCODE, expected 0." }
    $productChanges = @($changed | Where-Object { $_ -cnotlike 'agent/installer/tests/*' -and $_ -cnotlike '*.md' })
    if ($productChanges.Count) { throw "${Scenario}: agent changes since [$SuccessorCommit] outside installer tests and Markdown, expected none: $($productChanges -join ', ')." }
    [pscustomobject]@{Msi=$msi; Catalog=$catalogPath; Sha256=$digest; Thumbprint=$thumbprint; Publisher=$publisher}
}
function New-CoreTestDirective([string]$CatalogPath,[string]$Portal,[string]$Publisher,[string]$Thumbprint) {
    $c = Get-Content -Raw -LiteralPath $CatalogPath | ConvertFrom-Json
    $catalogHash = (Get-FileHash -LiteralPath $CatalogPath).Hash.ToLowerInvariant()
    $p = $c.packages.core
    $package = [ordered]@{ schema=$c.schema; layout='core'; variant='core'; catalog_sha256=$catalogHash
        source_commit=$c.source_commit; features=$c.features; versions=$c.versions; bytes=$p.bytes; modules=$c.modules; payloads=$p.payloads }
    $directive = [ordered]@{ variant='core'; target_version=$c.versions.agent; sha256=$p.sha256
        url="$Portal/api/agent_update.php?catalog=$catalogHash&layout=core&variant=core&module=core"
        authenticode=@{required=$true; expected_publisher=$Publisher; allowed_thumbprints=@($Thumbprint)}
        package=$package }
    $directive
}
function Invoke-CorePortalPhp([string[]]$Arguments,[switch]$ExpectRefusal) {
    $php = Get-Command php.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (!$php) { throw "PHP is not on this Windows runner image ($env:ImageOS $env:ImageVersion)." }
    $binary = & $php.Source -r 'echo PHP_BINARY;'
    if ($LASTEXITCODE -or !$binary) { throw "PHP_BINARY probe returned [$binary], exit $LASTEXITCODE." }
    $extensions = Join-Path (Split-Path $binary) 'ext'
    # The hosted image supplies php_mbstring.dll. Use it independently of which ini was activated on this image.
    if ($ExpectRefusal) {
        $output = @(& $binary -n -d "extension_dir=$extensions" -d extension=mbstring @Arguments)
        $exitCode = $LASTEXITCODE
        if ($exitCode -eq 0 -or $output.Count) { throw "PHP predecessor-thumbprint control exited $exitCode with stdout [$($output -join ' ')], expected nonzero exit and no directive." }
        Write-Host "PHP refused the successor catalog with the predecessor thumbprint (exit $exitCode)."
        return
    }
    & $binary -n -d "extension_dir=$extensions" -d extension=mbstring @Arguments
    if ($LASTEXITCODE) { throw "PHP $($Arguments[0]) exited $LASTEXITCODE." }
}
function New-PortalCoreDirectiveFile([string]$Portal) {
    $catalog = Get-Content -Raw -LiteralPath $catalogPath | ConvertFrom-Json
    $commit = if ($SuccessorMsi) { $SuccessorCommit } else { (& git -C $repo rev-parse HEAD).Trim() }
    if ($catalog.source_commit -cne $commit) { throw "Core catalog commit [$($catalog.source_commit)], expected [$commit]." }
    $tree = Join-Path $root 'portal-publication/installers'
    $packageDir = Join-Path $tree "packages/$commit/core"
    [void][IO.Directory]::CreateDirectory($packageDir)
    Copy-Item -LiteralPath $coreMsi -Destination (Join-Path $packageDir 'agent-template-core.msi')
    Copy-Item -LiteralPath $catalogPath -Destination (Join-Path $tree 'windows-package-catalog-v2.json')
    foreach ($entry in @(@{Name='execution'; Pin=$executionPin; Source=$executionSource},
                         @{Name='computer_use'; Pin=$cuaPin; Source=$cuaSource})) {
        $dir = Join-Path $tree "modules/$($entry.Name)/$($entry.Pin.sha256)"
        [void][IO.Directory]::CreateDirectory($dir)
        Copy-Item -LiteralPath $entry.Source -Destination (Join-Path $dir $entry.Pin.filename)
    }
    $pin = (Get-FileHash -LiteralPath $catalogPath).Hash.ToLowerInvariant()
    $arguments = @("$repo/portal/tests/core_directive_cli.php", $tree, $Portal, '1.28.0')
    if ($SuccessorMsi) {
        if ($predecessorThumbprint -ne $successor.Thumbprint) {
            Invoke-CorePortalPhp -Arguments ($arguments + @($successor.Publisher,$predecessorThumbprint,$pin)) -ExpectRefusal
        }
        $arguments += @($successor.Publisher,$SuccessorThumbprint,$pin)
    } else {
        $arguments += @($signCert.Subject,$signCert.Thumbprint,$pin)
    }
    $text = @(Invoke-CorePortalPhp -Arguments $arguments) -join [Environment]::NewLine
    $wire = $text | ConvertFrom-Json
    if ($SuccessorMsi) {
        $allowed = $wire.authenticode.allowed_thumbprints
        if ($allowed -isnot [array] -or $allowed.Count -ne 1 -or $allowed[0] -cne $SuccessorThumbprint) {
            throw "PHP offered thumbprints [$($allowed -join ', ')], expected only [$SuccessorThumbprint]."
        }
        if ($wire.authenticode.expected_publisher -cne $successor.Publisher) {
            throw "PHP offered publisher [$($wire.authenticode.expected_publisher)], expected [$($successor.Publisher)]."
        }
    }
    if ($wire.package.catalog_sha256 -cne $pin -or $wire.target_version -cne $coreVersion) {
        throw "PHP offered catalog [$($wire.package.catalog_sha256)] version [$($wire.target_version)], expected [$pin] [$coreVersion]."
    }
    $path = Join-Path $root 'php-core-directive.json'
    [IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($false))
    return $path
}
function Get-ManualProcessStatus($Process) {
    if (!$Process) { return 'not started' }
    if ($Process.HasExited) { return "PID $($Process.Id) exit=$($Process.ExitCode)" }
    "PID $($Process.Id) running"
}
function Get-PredecessorReceiptListing {
    $directory = Join-Path $state 'UpdateResults'
    if (!(Test-Path -LiteralPath $directory -PathType Container)) { return "[$directory] missing" }
    $entries = @(foreach ($file in Get-ChildItem -LiteralPath $directory -File -Force) {
        try {
            $raw = [IO.File]::ReadAllText($file.FullName)
            "$($file.Name) ($($file.Length) bytes) text=[$raw]"
        } catch { "$($file.Name) unreadable: $($_.Exception.Message)" }
    })
    if (!$entries.Count) { return "[$directory] empty" }
    $entries -join ', '
}
function Get-PredecessorInstallerExit([string]$CatalogHash) {
    Set-FixtureStep "observe N launch msiexec for catalog $CatalogHash"
    # Observe N's own msiexec client. The Windows Installer service and other installers use different arguments.
    $prefix = Join-Path $cache ("milepost-package-$CatalogHash-")
    $command = '\s/i\s+"' + [regex]::Escape($prefix) + '[0-9a-f]{32}\\download\.msi"\s+/qn\s+/norestart(?:\s|$)'
    $exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        foreach ($candidate in Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" -Property ProcessId,ExecutablePath,CommandLine) {
            if ($candidate.ExecutablePath -ine $exe -or $candidate.CommandLine -notmatch $command) { continue }
            $client = [Diagnostics.Process]::GetProcessById($candidate.ProcessId)
            try {
                $null = $client.Handle
                Set-FixtureStep "wait for N msiexec PID $($client.Id) to exit"
                if (!$client.WaitForExit(720000)) { throw "A7: N's msiexec PID $($client.Id) for catalog [$CatalogHash] still ran after 720 seconds." }
                $exitCode = $client.get_ExitCode()
                Write-Host "A7: N's msiexec PID $($client.Id) for catalog [$CatalogHash] exited $exitCode."
                return $exitCode
            } finally { $client.Dispose() }
        }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt 720)
    throw "A7: no msiexec /i client observed for [$prefix<guid>\download.msi] in 720 seconds."
}
function Assert-PredecessorInstallerResult($ClientExit) {
    if ($ClientExit -isnot [int]) { throw 'A7: Windows returned no integer exit code for the matched msiexec client.' }
    $attempt = Get-Content -Raw -LiteralPath (Join-Path $state 'state.json') | ConvertFrom-Json
    $target = $attempt.LastUpdateAttemptVersion
    if ($target -cne $coreVersion) { throw "A7: N recorded target [$target], expected [$coreVersion]." }
    $at = $attempt.LastUpdateAttemptAtUtc
    # PowerShell 7 can already have converted the round-trip JSON string to DateTime.
    if ($at -isnot [datetime]) { $at = [datetime]::ParseExact($at,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind) }
    if ($at.Kind -ne 'Utc') { throw "A7: N's attempt timestamp [$at] has kind [$($at.Kind)], expected UTC." }
    $directory = Join-Path $state 'UpdateResults'
    $name = "msi-$target-$($at.Ticks).exit"
    $receipt = Join-Path $directory $name
    $unavailable = Select-String -LiteralPath (Join-Path $state 'agent.log') -SimpleMatch 'Updater: installer result storage unavailable; completion will remain unknown.' -Quiet
    if ($ClientExit -ne 0) { throw "A7: N's msiexec client exited $ClientExit, expected 0 (3010 requests a restart)." }
    Wait-Proof "A7 N to finalize [$receipt] or explicitly decline receipt storage" { [IO.File]::Exists($receipt) -or $unavailable } 30
    $files = @(Get-ChildItem -LiteralPath $directory -Filter "msi-$target-*.exit" -File -ErrorAction SilentlyContinue)
    if ($unavailable -and !$files.Count -and ![IO.File]::Exists("$receipt.pending")) {
        Write-Host "A7: N logged unavailable receipt storage; its exact msiexec client exited $ClientExit."
        return
    }
    if ($files.Count -ne 1) { throw "A7: finalized receipt count=$($files.Count), expected one [$name]; found [$(@($files | ForEach-Object Name) -join ', ')]." }
    if ($files[0].Name -cne $name) { throw "A7: finalized receipt [$($files[0].Name)], expected [$name]." }
    if ($files[0].Length -gt 32) { throw "A7: [$name] is $($files[0].Length) bytes, above N's 32-byte receipt limit." }
    $raw = [IO.File]::ReadAllText($receipt)
    if ($raw.Length -eq 0) {
        # Frozen N writes 'echo %MP_INSTALL_EXIT%> "..."'. cmd parses '0>' as stdin redirection.
        # Its empty file alone proves nothing. The exact client's independent exit above must be zero.
        Write-Host "A7: [$name] is empty as written by 1.28.0 for exit 0; Windows reported client exit $ClientExit."
    } else {
        $value = $raw.Trim()
        $code = 0
        if ($value.Length -gt 12 -or $value -cnotmatch '\A-?[0-9]+\z' -or ![int]::TryParse($value,[ref]$code)) { throw "A7: [$name] has invalid decimal exit text [$raw]." }
        if ($code -ne $ClientExit) { throw "A7: [$name] records [$raw], observed client exit $ClientExit." }
        Write-Host "A7: [$name] records exit $code and matches the installer process."
    }
}
function Start-ManualTerminal([string]$Image,[string]$TerminalHome) {
    $start = [Diagnostics.ProcessStartInfo]::new($image,'exec-server --listen stdio -c analytics.enabled=false -c otel.exporter="none" -c otel.trace_exporter="none" -c cli_auth_credentials_store="file"')
    $start.WorkingDirectory = $terminalHome
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.EnvironmentVariables.Clear()
    foreach ($name in 'SystemRoot','WINDIR','ComSpec','PATH','PATHEXT','TEMP','TMP','USERPROFILE','APPDATA','LOCALAPPDATA','ProgramFiles','ProgramData','ALLUSERSPROFILE','SystemDrive','NUMBER_OF_PROCESSORS','PROCESSOR_ARCHITECTURE') {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $start.EnvironmentVariables[$name] = $value }
    }
    $start.EnvironmentVariables['CODEX_HOME'] = $terminalHome
    [Diagnostics.Process]::Start($start)
}
function Initialize-ManualTerminal([Diagnostics.Process]$Runtime,[string]$ExpectedProvider) {
    $replyText = '<no reply>'
    $runtime.StandardInput.WriteLine('{"id":"1","method":"initialize","params":{"clientName":"8West-Westy-v2"}}')
    $runtime.StandardInput.Flush()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $remaining = 20000 - $timer.ElapsedMilliseconds
        if ($remaining -le 0) { throw "initialize timed out after 20 seconds; last reply=[$replyText]" }
        $line = $runtime.StandardOutput.ReadLineAsync()
        if (!$line.Wait([int]$remaining)) { throw "initialize timed out after 20 seconds; last reply=[$replyText]" }
        $replyText = $line.GetAwaiter().GetResult()
        if ($null -eq $replyText) { throw 'terminal closed stdout before replying to initialize' }
        try { $reply = $replyText | ConvertFrom-Json -ErrorAction Stop }
        catch { throw "invalid initialize JSON [$replyText]: $($_.Exception.Message)" }
    } until ($reply.PSObject.Properties['id'])
    if ([string]$reply.id -cne '1') { throw "initialize reply id [$($reply.id)], expected [1]; reply=[$replyText]" }
    $session = [guid]::Empty
    if (!$reply.PSObject.Properties['result']) { throw "initialize reply has no result: [$replyText]" }
    if ($reply.result.environmentInfo.providerId -cne $ExpectedProvider) { throw "initialize provider [$($reply.result.environmentInfo.providerId)], expected [$ExpectedProvider]" }
    if ($reply.result.environmentInfo.platformOs -cne 'windows') { throw "initialize platform [$($reply.result.environmentInfo.platformOs)], expected [windows]" }
    if (!([guid]::TryParse($reply.result.sessionId,[ref]$session))) { throw "initialize session [$($reply.result.sessionId)] is not a GUID" }
    $runtime.StandardInput.WriteLine('{"method":"initialized","params":{}}')
    $runtime.StandardInput.Flush()
    $replyText
}
function Invoke-LiveManualUpgrade {
    Set-FixtureStep 'initialize the live terminal runtime from the store'
    $runtime = $stderrRead = $failure = $null
    $replyText = '<no reply>'
    try {
        # Match the terminal's exec-server transport and handshake (CodexExecutionRuntime.Start).
        $image = Resolve-FixtureFile $executionStore 'A9 execution store image'
        $terminalHome = [IO.Directory]::CreateDirectory((Join-Path $root 'terminal-home')).FullName
        $runtime = Start-ManualTerminal $image $terminalHome
        $stderrRead = $runtime.StandardError.ReadToEndAsync()
        $replyText = Initialize-ManualTerminal $runtime $executionPin.provider_id
        if ($runtime.HasExited) { throw 'store runtime exited after initialization, before the upgrade' }
        if ($runtime.Path -ine $image) { throw "terminal PID $($runtime.Id) image [$($runtime.Path)], expected store path [$image]" }
        Write-Host "A9 Manual initialized the store runtime [$image], PID $($runtime.Id)."
        Msi /i $coreMsi -LogPath (Join-Path $root 'manual-upgrade.log') -LiveRuntime $runtime
    } catch {
        $failure = "$($_.Exception.Message); runtime=$(Get-ManualProcessStatus $runtime); reply=[$replyText]"
        if ($runtime -and !$runtime.HasExited) {
            Write-ModuleFileUsers $executionStore
            Write-ModuleFileUsers $executionBundle
        }
    } finally {
        if ($runtime) {
            try {
                if (!$runtime.HasExited) {
                    $runtime.StandardInput.Close()
                    if (!$runtime.WaitForExit(5000)) { $runtime.Kill(); $runtime.WaitForExit() }
                }
            } finally { $runtime.Dispose() }
        }
    }
    if ($failure) {
        $tail = if ($stderrRead -and $stderrRead.Wait(2000)) { ($stderrRead.Result -split '\r?\n' | Select-Object -Last 12) -join ' ' } else { '<unavailable>' }
        throw "A9 Manual: $failure; runtime stderr tail=[$tail]"
    }
}
function Assert-UpgradeImageBytes([string]$File,$Pin) {
    $file = Resolve-FixtureFile $File "$Scenario pinned image"
    $bytes = (Get-Item -LiteralPath $file).Length
    if ($bytes -ne $Pin.size) { throw "$Scenario [$file] bytes=$bytes, expected $($Pin.size)." }
    $digest = (Get-FileHash -LiteralPath $file).Hash
    if ($digest -ine $Pin.sha256) { throw "$Scenario [$file] SHA-256 [$digest], expected [$($Pin.sha256)]." }
}
function Invoke-CoreUpgradeScenario {
    param([string]$PredecessorMsi,[string]$PredecessorSha256)
    Set-FixtureStep 'prepare the 1.28.0 predecessor'
    . "$repo/agent/Test-MilepostMsi.ps1" -MsiPath $coreMsi -FronteraConsole
    if ($Scenario -ceq 'Updater') {
        $portalBase = "https://127.0.0.1:$port"
        $phpDirectivePath = New-PortalCoreDirectiveFile $portalBase
    }
    # Only the historical predecessor or its Lite setup needs this independent vendor file.
    $fixtureVendor = Join-Path $root 'predecessor-rustdesk.exe'
    if (!$PredecessorMsi -or $Scenario -eq 'Updater') {
        $manifest = Get-Content -Raw "$repo/agent/signing/signing-manifest.json" | ConvertFrom-Json
        $pin = $manifest.artifacts | Where-Object logicalName -eq 'rustdesk-bundled-installer'
        . "$repo/agent/Invoke-MilepostHttpsDownload.ps1"
        $null = Invoke-MilepostHttpsDownload -Url $pin.downloadUrl -OutFile $fixtureVendor -MaximumBytes $pin.pinnedBytes
        $null = & "$repo/agent/Test-RustDeskInstaller.ps1" -Path $fixtureVendor -ExpectedSha256 $pin.pinnedSha256
    }
    if ($PredecessorMsi) {
        $n = if ($SuccessorMsi) { $verifiedPredecessor } else { Get-VerifiedPredecessor $PredecessorMsi $PredecessorSha256 }
        if ($Scenario -eq 'Updater') {
            $media = @(Get-FixtureMsiProperty $n MP_PACKAGE_PAYLOADS | ConvertFrom-Json)
            $cabs = @($media | ForEach-Object { $_.filename })
            if ($cabs.Count -eq 1 -and $cabs[0] -ceq 'milepost-execution.cab') {
                Set-FixtureStep 'prepare existing RustDesk on the signed modular Lite computer'
                $manifest = Get-Content -Raw "$repo/agent/signing/signing-manifest.json" | ConvertFrom-Json
                $pin = $manifest.artifacts | Where-Object logicalName -eq 'rustdesk-bundled-installer'
                $setup = & "$repo/agent/Test-RustDeskInstaller.ps1" -Path $fixtureVendor -ExpectedSha256 $pin.pinnedSha256
                $start = [Diagnostics.ProcessStartInfo]::new($setup.Path, '--silent-install')
                $start.UseShellExecute = $false
                $start.CreateNoWindow = $true
                $process = [Diagnostics.Process]::Start($start)
                try {
                    if (!$process.WaitForExit(180000)) { throw 'A7 signed Lite: RustDesk pre-install was still running after 180s.' }
                    if ($process.ExitCode) { throw "A7 signed Lite: RustDesk pre-install returned $($process.ExitCode), expected 0." }
                } finally { $process.Dispose() }
                Wait-Proof 'signed Lite baseline has the real RustDesk executable and running service' {
                    [IO.File]::Exists($rdInstalled) -and (Get-Service RustDesk -ErrorAction SilentlyContinue | Where-Object Status -eq Running)
                } 60 -Observation { "exe exists=$([IO.File]::Exists($rdInstalled)), service=[$(Get-Service RustDesk -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status)]." }
            }
        }
    } else {
        $rebuilt = & "$PSScriptRoot/New-BundledPredecessor.ps1" -Directory "$root/N" -RustDesk $fixtureVendor -ExecutionCache (Split-Path $executionSource) -CuaCache (Split-Path $cuaSource) -Lite:($Scenario -eq 'Lite')
        $n = Resolve-FixtureFile $rebuilt "$Scenario rebuilt predecessor"
        if ($Scenario -ceq 'Updater') {
            & "$PSScriptRoot/Compare-CoreMsi.ps1" -Predecessor $n -Core $coreMsi
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot/Test-PredecessorCoreDirective.ps1" -CatalogPath $catalogPath -MsiPath $coreMsi -PredecessorExe "$root/N/agent/EightWestAgent/bin/Release/net48/EightWestAgent.exe" -DirectivePath $phpDirectivePath -Portal $portalBase
            if ($LASTEXITCODE) { throw "A7: frozen N validator exited $LASTEXITCODE for core [$coreMsi], catalog [$catalogPath]." }
        }
    }
    $script:cleanupPackages = @((Get-FixtureMsiProperty $n ProductCode),(Get-FixtureMsiProperty $coreMsi ProductCode))
    [IO.File]::WriteAllLines((Join-Path $root 'products.txt'), [string[]]$cleanupPackages)
    $msi = $n
    Set-Phase 'predecessor'
    Install-ProductFixture
    # Cleanup must use the registered code after an agent-owned or partially completed upgrade.
    $script:installed = $false
    Wait-Proof "$Scenario N adopted both modules and polled the terminal" { (Ready predecessor) -and @(Events predecessor | Where-Object kind -eq terminal_poll).Count } -Observation {
        "modules ready=$(Ready predecessor), terminal polls=$(@(Events predecessor | Where-Object kind -eq terminal_poll).Count)."
    }
    Same-File $executionStore $executionBundle
    Same-File $cuaStore $cuaBundle
    $before = @(Read-FixtureIdentity)
    $ids = @((Get-ModuleFileIdentity $executionStore),(Get-ModuleFileIdentity $cuaStore))
    if (@(Events '' | Where-Object kind -eq module).Count) { throw "$Scenario N downloaded a bundled module." }
    if ($Scenario -ceq 'Lite' -and (Test-Path "$install/rustdesk-setup.exe")) { throw 'A10: Lite unexpectedly contains RustDesk setup.' }
    Set-Phase 'upgrade'
    $refusals = -1
    if ($Scenario -eq 'Lite' -or ($Scenario -eq 'Manual' -and !$PredecessorMsi)) {
        $refusals = Get-ReceiptRefusalCount $coreVersion
    }
    if ($Scenario -in 'Updater','BadSeal') {
        Set-FixtureStep 'stage and publish the offered core directive'
        $delivery = Join-Path $root 'update.msi'
        Copy-Item -LiteralPath $coreMsi -Destination $delivery
        $delivery = Resolve-FixtureFile $delivery "$Scenario package delivery"
        if ($Scenario -ceq 'BadSeal') {
            # Start with the unsigned real core. Change one sealed pin, sign, and describe the new outer bytes truthfully.
            $installer = New-Object -ComObject WindowsInstaller.Installer
            $db = $installer.OpenDatabase($delivery,1)
            $pins = @(Get-MpCoreModules); $pins[0].bytes++
            $view = $db.OpenView('UPDATE `Property` SET `Value`=? WHERE `Property`=''MP_PACKAGE_MODULES''')
            $record = $installer.CreateRecord(1)
            try { $record.StringData(1) = ConvertTo-Json -InputObject $pins -Compress; $view.Execute($record); $db.Commit() }
            finally { $view.Close(); foreach ($o in $record,$view,$db,$installer) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } }
            & "$repo/agent/signing/Invoke-MilepostAuthenticode.ps1" -Mode Test -CertificateThumbprint $signCert.Thumbprint -Artifact $delivery
            $c = Get-Content -Raw $catalogPath | ConvertFrom-Json
            $p = $c.packages.core
            $p.sha256 = (Get-FileHash $delivery).Hash.ToLowerInvariant(); $p.bytes = (Get-Item $delivery).Length
            $p.signature = @{status='Valid';signerSubject=$signCert.Subject;thumbprint=$signCert.Thumbprint;digestAlgorithm='SHA256';timestamp=$null}
            $catalogPath = Join-Path $root 'mismatch-catalog.json'
            [IO.File]::WriteAllText($catalogPath,($c | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
            $catalogPath = Resolve-FixtureFile $catalogPath "$Scenario mismatch catalog"
        }
        if ((Get-AuthenticodeSignature $delivery).Status -ne 'Valid') {
            if ($SuccessorMsi) { throw "$Scenario delivery did not verify." }
            throw "$Scenario delivery did not verify with the test certificate."
        }
        $staged = Join-Path $root 'directive.pending'
        if ($Scenario -ceq 'Updater') {
            Copy-Item -LiteralPath $phpDirectivePath -Destination $staged
            $directive = Get-Content -Raw -LiteralPath $staged | ConvertFrom-Json
        } else {
            $directive = New-CoreTestDirective $catalogPath "https://127.0.0.1:$port" $signCert.Subject $signCert.Thumbprint
            [IO.File]::WriteAllText($staged,(ConvertTo-Json $directive -Depth 8),[Text.UTF8Encoding]::new($false))
        }
        [IO.File]::Move($staged,(Join-Path $root 'directive.json'))
        if ($Scenario -ceq 'Updater') { $clientExit = Get-PredecessorInstallerExit $directive.package.catalog_sha256 }
        Wait-Proof "$Scenario N authenticated and requested the real core" { @(Events upgrade | Where-Object kind -eq package).Count }
        if ($Scenario -ceq 'BadSeal') {
            Wait-Proof 'A8 N recorded the verification refusal' {
                (Get-Content -Raw "$state/state.json" | ConvertFrom-Json).LastVerifyFailVersion -ceq $coreVersion
            }
            $afterFailure = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000
            Wait-Proof 'A8 two subsequent healthy N heartbeats' { @(Events upgrade | Where-Object { $_.kind -ceq 'heartbeat' -and $_.version -ceq '1.28.0' -and $_.at -gt $afterFailure }).Count -ge 2 }
            $saved = Get-Content -Raw "$state/state.json" | ConvertFrom-Json
            if ($saved.LastUpdateAttemptVersion -ceq $coreVersion) { throw "A8 BadSeal: refused version [$coreVersion] recorded as an install attempt." }
            $status = (Get-Service EightWestAgent).Status
            if ($status -ne 'Running') { throw "A8 BadSeal: service status [$status], expected Running." }
            $version = ((Get-Item $agentExe).VersionInfo.ProductVersion -split '\+')[0]
            if ($version -cne '1.28.0') { throw "A8 BadSeal: installed version [$version], expected 1.28.0." }
            return
        }
    } elseif ($Scenario -ceq 'Rollback') {
        $wxs = Join-Path $root 'Rollback.wxs'; $rollback = Join-Path $root 'rollback.msi'
        & "$PSScriptRoot/New-ForcedRollbackProduct.ps1" -InputWxs "$repo/agent/installer/Product.wxs" -OutputWxs $wxs
        $bin = "$repo/agent/EightWestAgent/bin/Release/net48"; $westy = "$repo/agent/WestyDesktop/bin/Release/net48"
        $fleet = @(New-MpFleetLayout $env:MP_FRONTERA_INPUT (Join-Path $root 'rollback-fleet') "$bin/EightWestAgent.exe" $coreVersion 'wss://wake.example.test')
        wix build -arch x64 $wxs -ext WixToolset.Util.wixext -d "AgentVersion=$coreVersion.0" -d "WestyBin=$westy" @fleet -b $bin -b "$repo/agent/installer" -o $rollback
        if ($LASTEXITCODE) { throw 'A11: forced rollback build failed.' }
        $rollback = Resolve-FixtureFile $rollback 'A11 forced rollback MSI'
        $null = Set-MpCoreSeal $rollback "$bin/EightWestAgent.exe" "$westy/WestyDesktop.exe"
        & "$repo/agent/Test-MilepostMsi.ps1" -MsiPath $rollback -ExpectedVersion "$coreVersion.0" -FronteraConsole
        $log = Join-Path $root 'rollback.log'
        Msi /i $rollback -LogPath $log -ExpectedExit 1603
        $restored = Get-Item -LiteralPath 'HKLM:\SOFTWARE\8WestIT\Agent'
        try {
            if ($restored.GetValue('ReceiptSource') -or $restored.GetValue('VerifiedInstaller')) {
                throw 'Rollback left receipt data on the pre-fleet Agent.'
            }
        } finally { $restored.Close() }
        if (!(Select-String -LiteralPath $log -Pattern '^Action start .*: ForceRollbackAfterRemove\.\s*$' -Quiet)) {
            throw "A11 Rollback: installer exited 1603 but ForceRollbackAfterRemove start count=0. $(Get-ModuleMsiFailureExcerpt $log (Get-FixtureMsiSecrets))"
        }
        Wait-Proof 'A11 restored N is heartbeating with both modules ready' { Ready upgrade '1.28.0' }
        foreach ($pair in @(@($executionBundle,$executionPin),@($cuaBundle,$cuaPin))) {
            Assert-UpgradeImageBytes $pair[0] $pair[1]
        }
        Assert-FixtureIdentity $before
        $status = (Get-Service EightWestAgent).Status
        if ($status -ne 'Running') { throw "A11 Rollback: restored N service status [$status], expected Running." }
        Test-InstalledRuntimes $executionStore $cuaStore
        return
    } elseif ($Scenario -ceq 'Manual') {
        $partial = $executionStore + '.part'
        $expectedBytes = [guid]::NewGuid().ToByteArray()
        $stream = [IO.File]::Open($partial,'CreateNew','Write','None')
        try { $stream.Write($expectedBytes,0,$expectedBytes.Length) } finally { $stream.Dispose() }
        Set-FixtureOwner $partial ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Invoke-LiveManualUpgrade
        $null = Resolve-FixtureFile $partial 'A9 partial after major upgrade'
        $observed = [Convert]::ToBase64String([IO.File]::ReadAllBytes($partial))
        $expected = [Convert]::ToBase64String($expectedBytes)
        if ($observed -cne $expected) { throw "A9 Manual: [$partial] bytes (base64) [$observed], expected [$expected]." }
    } else { Msi /i $coreMsi }
    Assert-InstallerReceipt $coreMsi $coreVersion $refusals
    Wait-Proof "$Scenario installed core and sent a new-version heartbeat" {
        Ready upgrade $coreVersion
    }
    Assert-FixtureIdentity $before
    $installedVersion = ((Get-Item -LiteralPath $agentExe).VersionInfo.ProductVersion -split '\+')[0]
    $serviceStatus = (Get-Service EightWestAgent).Status
    $enrolls = @(Events '' | Where-Object kind -eq enroll).Count
    $requests = @(Events '' | Where-Object kind -eq module).Count
    if ($installedVersion -cne $coreVersion) { throw "${Scenario}: installed version [$installedVersion], expected [$coreVersion]." }
    if ($serviceStatus -ne 'Running') { throw "${Scenario}: service status [$serviceStatus], expected Running." }
    if ($enrolls -ne 1) { throw "${Scenario}: enrollments=$enrolls, expected one." }
    if ($requests) { throw "${Scenario}: module requests=$requests, expected zero." }
    foreach ($file in $executionBundle,$cuaBundle) {
        if (Test-Path -LiteralPath $file) { throw "$Scenario retained old bundled executable [$file]." }
    }
    if (Test-Path -LiteralPath "$install/rustdesk-setup.exe") { throw 'The fleet upgrade left an installed vendor setup file.' }
    foreach ($path in 'Runtime/LICENSE','Runtime/NOTICE','Cua/CUA-LICENSE.txt','Cua/CUA-NOTICE.txt',
        'Frontera/Frontera.exe','Frontera/Frontera.Console.exe','Frontera/Frontera.Peer.exe',
        'Frontera/ui/index.html','Frontera/ui/main.js','Frontera/ui/style.css','Frontera/frontera-console.cat') {
        if (!(Test-Path -LiteralPath "$install/$path" -PathType Leaf)) { throw "$Scenario missing $path." }
    }
    if ($Scenario -ceq 'Lite') {
        & "$build/bin/EightWestAgent.Tests/release/EightWestAgent.Tests.exe" --core-healthy-rustdesk
        if ($LASTEXITCODE) { throw 'A10: the upgrade did not preserve a healthy Lite-installed RustDesk.' }
    }
    $index=0
    foreach ($pair in @(@($executionStore,$executionPin),@($cuaStore,$cuaPin))) {
        $file,$pin=$pair
        $fileId = Get-ModuleFileIdentity $file
        if ($fileId -ine $ids[$index]) { throw "$Scenario [$file] NTFS ID [$fileId], expected [$($ids[$index])]." }
        Assert-UpgradeImageBytes $file $pin
        $acl=Get-Acl $file
        Write-Host "$Scenario $($pin.filename) owner=$($acl.Owner) SDDL=$($acl.Sddl) file-id=$($ids[$index])"
        $index++
    }
    Test-InstalledRuntimes $executionStore $cuaStore
    if ($Scenario -ceq 'Updater') { Assert-PredecessorInstallerResult $clientExit }
    $proof = if ($Scenario -ceq 'Manual') { 'A9 Manual terminal portion' } else { $Scenario }
    $mediaEvidence = if ($SuccessorMsi) { " Predecessor SHA-256 $PredecessorSha256 signer $predecessorThumbprint; successor SHA-256 $($successor.Sha256) signer $($successor.Thumbprint)." } else { '' }
    Write-Host "$proof passed: core $coreVersion, one enrollment, same token and NTFS identities, both store runtimes verified.$mediaEvidence"
}
