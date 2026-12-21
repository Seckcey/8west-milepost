<#
  Builds and inspects real WiX v5 MSI artifacts.

  This is intentionally not a source-text assertion: the production Product.wxs
  is compiled as x64 and accepted by Test-MilepostMsi.ps1, then the reconstructed
  1.21.0 fixture is compiled as x86 and must be rejected by that same fail-closed
  artifact validator. A CI-only derivative is also inspected to prove its forced
  Type-19 failure is sequenced after early old-product removal.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-MsiSummaryTemplate {
    param([Parameter(Mandatory)][string]$Path)
    $installer = $null
    $database = $null
    $summary = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase((Resolve-Path -LiteralPath $Path).Path, 0)
        $summary = $database.SummaryInformation(0)
        return [string]$summary.Property(7)
    }
    finally {
        foreach ($comObject in @($summary, $database, $installer)) {
            if ($null -ne $comObject -and [Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject)
            }
        }
    }
}

function Get-MsiInstallFolderComponentAttributes {
    param([Parameter(Mandatory)][string]$Path)
    $installer = $null
    $database = $null
    $view = $null
    $record = $null
    $attributes = New-Object 'System.Collections.Generic.List[int]'
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase((Resolve-Path -LiteralPath $Path).Path, 0)
        $view = $database.OpenView(
            "SELECT ``Attributes`` FROM ``Component`` WHERE ``Directory_``='INSTALLFOLDER'")
        $null = $view.Execute()
        while ($null -ne ($record = $view.Fetch())) {
            $attributes.Add([int]$record.IntegerData(1))
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
            $record = $null
        }
        return $attributes.ToArray()
    }
    finally {
        if ($null -ne $view) { try { $null = $view.Close() } catch { } }
        foreach ($comObject in @($record, $view, $database, $installer)) {
            if ($null -ne $comObject -and [Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject)
            }
        }
    }
}

function Get-MsiScalar {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Query
    )
    $installer = $null
    $database = $null
    $view = $null
    $record = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase((Resolve-Path -LiteralPath $Path).Path, 0)
        $view = $database.OpenView($Query)
        $null = $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) { throw "MSI query returned no rows: $Query" }
        return [string]$record.StringData(1)
    }
    finally {
        if ($null -ne $view) { try { $null = $view.Close() } catch { } }
        foreach ($comObject in @($record, $view, $database, $installer)) {
            if ($null -ne $comObject -and [Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject)
            }
        }
    }
}

function Remove-OwnedTestTree {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$AllowedParent
    )
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $fullPath = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $fullParent = [IO.Path]::GetFullPath($AllowedParent).TrimEnd('\')
    if (-not $fullPath.StartsWith($fullParent + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove test path outside the owned temporary parent."
    }
    Remove-Item -LiteralPath $fullPath -Recurse -Force
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\..')).Path
$productWxs = Join-Path $repoRoot 'agent\installer\Product.wxs'
$legacyWxs = Join-Path $PSScriptRoot 'Legacy1210X86.wxs'
$rollbackSeam = Join-Path $PSScriptRoot 'New-ForcedRollbackProduct.ps1'
$validator = Join-Path $repoRoot 'agent\Test-MilepostMsi.ps1'
$agentProject = Join-Path $repoRoot 'agent\EightWestAgent\EightWestAgent.csproj'
$agentBin = Join-Path $repoRoot 'agent\EightWestAgent\bin\Release\net48'

$versionNode = Select-Xml -LiteralPath $agentProject -XPath '/Project/PropertyGroup/Version' |
    Select-Object -First 1
if ($null -eq $versionNode -or [string]::IsNullOrWhiteSpace($versionNode.Node.InnerText)) {
    throw 'Could not determine the agent version from EightWestAgent.csproj.'
}
$msiVersion = $versionNode.Node.InnerText.Trim()
if (($msiVersion -split '\.').Count -eq 3) { $msiVersion += '.0' }

. "$PSScriptRoot/../Test-FronteraHelperTakeover.ps1"
foreach ($v in 'absent','0.1.26','0.1.27','0.1.27.0','0.1.28','1.0.0','unknown','') {
    if ((Test-FronteraHelperVersion $v) -ne ($v -in 'absent','0.1.26','0.1.27','0.1.27.0')) {
        throw "Unexpected helper eligibility for [$v]."
    }
}
$wix = Get-Command wix -ErrorAction Stop
$wixVersion = (& $wix.Source --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $wixVersion -notmatch '^5\.0\.2(?:\+|$)') {
    throw "WiX 5.0.2 is required; received '$wixVersion'."
}

$tempParent = if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    [IO.Path]::GetTempPath()
} else {
    $env:RUNNER_TEMP
}
$testRoot = Join-Path $tempParent ('milepost-msi-architecture-' + [guid]::NewGuid().ToString('N'))
$bindDir = Join-Path $testRoot 'bind'
$x64Msi = Join-Path $testRoot 'milepost-actual-x64.msi'
$guardedX86Msi = Join-Path $testRoot 'milepost-product-x86-must-not-exist.msi'
$x86Msi = Join-Path $testRoot 'milepost-deliberate-x86.msi'
$rollbackMsi = Join-Path $testRoot 'milepost-forced-rollback-x64.msi'
$rollbackWxs = Join-Path $testRoot 'Product.ForcedRollback.wxs'

try {
    New-Item -ItemType Directory -Path $bindDir -Force | Out-Null

    & dotnet build $agentProject -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw "Agent build failed with exit code $LASTEXITCODE." }
    $westyBin = Join-Path $repoRoot 'agent\WestyDesktop\bin\Release\net48'
    & dotnet build (Join-Path $repoRoot 'agent\WestyDesktop\WestyDesktop.csproj') -c Release --nologo
    if ($LASTEXITCODE -ne 0) { throw 'Westy companion build failed.' }
    . (Join-Path $repoRoot 'agent/installer/CorePackage.ps1')
    $runtimeBin = Join-Path $repoRoot 'agent/EndpointRuntime/upstream'
    $cuaBin = Join-Path $repoRoot 'agent/CuaRuntime/upstream'

    foreach ($name in @('EightWestAgent.exe', 'SharpSnmpLib.dll')) {
        $source = Join-Path $agentBin $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Agent build output is missing $name."
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $bindDir $name)
    }
    # Only Legacy1210X86.wxs consumes this inert file in the negative control.
    Copy-Item -LiteralPath (Join-Path $agentBin 'EightWestAgent.exe') -Destination (Join-Path $bindDir 'rustdesk-setup.exe')
    $fleet = @(New-MpFleetLayout $env:MP_FRONTERA_INPUT (Join-Path $bindDir 'frontera') (Join-Path $bindDir 'EightWestAgent.exe') ([version]$msiVersion).ToString(3) 'wss://wake.example.test')

    & $wix.Source build -arch x64 $productWxs -ext WixToolset.Util.wixext `
        '-d' "AgentVersion=$msiVersion" '-d' "WestyBin=$westyBin" @fleet -b $bindDir -o $x64Msi
    if ($LASTEXITCODE -ne 0) { throw "Production x64 MSI build failed with exit code $LASTEXITCODE." }

    $null = Set-MpCoreSeal -MsiPath $x64Msi -AgentExe (Join-Path $bindDir 'EightWestAgent.exe') -CompanionExe (Join-Path $westyBin 'WestyDesktop.exe')
    & $validator -MsiPath $x64Msi -ExpectedVersion $msiVersion -FronteraConsole
    if ($LASTEXITCODE -ne 0) { throw "The actual x64 MSI validator exited $LASTEXITCODE." }
    & (Join-Path $PSScriptRoot 'Test-WestyIcon.ps1') -MsiPath $x64Msi `
        -ExePath (Join-Path $westyBin 'WestyDesktop.exe')
    $extracted = Join-Path $testRoot 'extracted-runtime'
    & $wix.Source msi decompile $x64Msi -x $extracted -o (Join-Path $testRoot 'payload.wxs')
    if ($LASTEXITCODE -ne 0) { throw 'Read-only MSI extraction failed.' }
    foreach ($entry in @{CodexRuntimeLicense='LICENSE';CodexRuntimeNotice='NOTICE'}.GetEnumerator()) {
        $packaged = @(Get-ChildItem -LiteralPath $extracted -Recurse -File | Where-Object { $_.Name -ceq $entry.Key -or $_.Name -ceq $entry.Value })
        if ($packaged.Count -ne 1 -or (Get-FileHash $packaged[0].FullName -Algorithm SHA256).Hash -cne
            (Get-FileHash (Join-Path $runtimeBin $entry.Value) -Algorithm SHA256).Hash) { throw 'Extracted runtime or notice differs from pinned input.' }
    }

    foreach ($entry in @{CuaRuntimeLicense='CUA-LICENSE.txt';CuaRuntimeNotice='CUA-NOTICE.txt'}.GetEnumerator()) {
        $packaged = @(Get-ChildItem -LiteralPath $extracted -Recurse -File | Where-Object { $_.Name -ceq $entry.Key -or $_.Name -ceq $entry.Value })
        if ($packaged.Count -ne 1 -or (Get-FileHash $packaged[0].FullName -Algorithm SHA256).Hash -cne
            (Get-FileHash (Join-Path $cuaBin $entry.Value) -Algorithm SHA256).Hash) { throw 'Extracted Cua binary/license differs from pinned input.' }
    }

    # Mutate only test-owned copies of the compiled MSI. Each used to be possible
    # despite the old component-count check. These tests never install a package.
    $mutations = @(
        @("DELETE FROM ``FeatureComponents`` WHERE ``Component_``='cmpWestyDesktop'", 'exact file, unconditional keypath'),
        @("DELETE FROM ``File`` WHERE ``File``='WestyWebViewLoader'", 'exactly 21 files'),
        @("UPDATE ``Component`` SET ``Condition``='0' WHERE ``Component``='cmpWestyDesktop'", 'exact file, unconditional keypath'),
        @("UPDATE ``Feature`` SET ``Level``=0 WHERE ``Feature``='MainFeature'", 'selected for a local default install'),
        @("UPDATE ``Shortcut`` SET ``Arguments``='--background' WHERE ``Shortcut``='WestyStartMenu'", 'Start menu shortcut'),
        @("DELETE FROM ``Registry`` WHERE ``Name``='8WestWesty'", 'ordinary Explorer Run entry'),
        @("DELETE FROM ``FeatureComponents`` WHERE ``Component_``='cmpCuaLicense'", 'exact file, unconditional keypath'),
        @("UPDATE ``File`` SET ``FileName``='cua-driver.exe' WHERE ``File``='CuaRuntimeNotice'", 'exact file'),
        @("DELETE FROM ``FeatureComponents`` WHERE ``Component_``='cmpCodexLicense'", 'exact file, unconditional keypath'),
        @("UPDATE ``File`` SET ``FileName``='codex.exe' WHERE ``File``='CodexRuntimeNotice'", 'exact file'),
        @("UPDATE ``Directory`` SET ``DefaultDir``='Elsewhere' WHERE ``Directory``='RUNTIMEFOLDER'", 'folder name changed')
    )
    for ($mutationIndex = 0; $mutationIndex -lt $mutations.Count; $mutationIndex++) {
        $mutant = Join-Path $testRoot "missing-companion-$mutationIndex.msi"
        Copy-Item -LiteralPath $x64Msi -Destination $mutant
        $mutationInstaller = New-Object -ComObject WindowsInstaller.Installer
        $mutationDb = $null; $mutationView = $null
        try {
            $mutationDb = $mutationInstaller.OpenDatabase((Resolve-Path -LiteralPath $mutant -ErrorAction Stop).Path, 1)
            $mutationView = $mutationDb.OpenView($mutations[$mutationIndex][0])
            $null = $mutationView.Execute(); $mutationDb.Commit()
        } finally {
            if ($null -ne $mutationView) { $mutationView.Close() }
            foreach ($item in @($mutationView, $mutationDb, $mutationInstaller)) {
                if ($null -ne $item -and [Runtime.InteropServices.Marshal]::IsComObject($item)) {
                    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item)
                }
            }
        }
        $rejected = $false
        try { & $validator -MsiPath $mutant -ExpectedVersion $msiVersion -FronteraConsole }
        catch {
            if ($_.Exception.Message -notmatch [regex]::Escape($mutations[$mutationIndex][1])) { throw }
            $rejected = $true
        }
        if (-not $rejected) { throw "Companion package negative control $mutationIndex was accepted." }
    }
    Write-Host "PASS: $($mutations.Count) compiled-MSI negative controls refuse missing, disabled or undiscoverable Westy and runtime components."

    # Inspect the compiled tables, not just Product.wxs: destructive legacy cleanup
    # is authorized only by an elevated commit custom action. The MSI-owned pending
    # value is invalid as a version and is therefore fail-closed before commit.
    $commitType = [int](Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action``='MarkInstallCommitted'")
    $commitSource = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Source`` FROM ``CustomAction`` WHERE ``Action``='MarkInstallCommitted'"
    $commitTarget = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Target`` FROM ``CustomAction`` WHERE ``Action``='MarkInstallCommitted'"
    $commitSequence = [int](Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='MarkInstallCommitted'")
    $commitCondition = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='MarkInstallCommitted'"
    $finalizeSequence = [int](Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallFinalize'")
    $pendingMarker = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Value`` FROM ``Registry`` WHERE ``Name``='InstallCommitVersion'"
    $portalDefaultProperty = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='PORTALDEFAULTEDFORLEGACYFILE'"
    $portalDefaultRegistry = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Value`` FROM ``Registry`` WHERE ``Name``='PortalDefaultedForLegacyFile'"
    $portalDefaultCondition = Get-MsiScalar -Path $x64Msi -Query `
        "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='MarkPortalDefaultedForLegacyFile'"
    if (($commitType -band 512) -eq 0 -or ($commitType -band 1024) -eq 0 -or
        ($commitType -band 2048) -eq 0 -or ($commitType -band 64) -eq 0 -or
        ($commitType -band 128) -ne 0 -or $commitSource -cne 'EightWestAgentExe' -or
        $commitTarget -cne '--mark-install-committed' -or
        $commitSequence -ge $finalizeSequence -or
        $commitCondition -cne 'NOT (REMOVE~="ALL")' -or $pendingMarker -cne 'pending') {
        throw 'The MSI commit marker is not fail-closed, elevated, and transaction-bound.'
    }
    if ($portalDefaultProperty -cne '0' -or
        $portalDefaultRegistry -cne '[PORTALDEFAULTEDFORLEGACYFILE]' -or
        $portalDefaultCondition -cne
            'NOT EXISTINGPORTAL32 AND NOT EXISTINGPORTAL64 AND PORTAL = "https://support.8westit.com"') {
        throw 'The compiled MSI cannot distinguish a newly defaulted portal from prior canonical state.'
    }

    # Product.wxs itself must refuse an x86 build before an artifact exists. The
    # post-build validator below remains a separate negative control over a real
    # Intel MSI reconstructed from the field package.
    $guardOutput = (& $wix.Source build -arch x86 $productWxs -ext WixToolset.Util.wixext `
        '-d' "AgentVersion=$msiVersion" '-d' "WestyBin=$westyBin" @fleet -b $bindDir -o $guardedX86Msi 2>&1 |
        Out-String)
    $guardExit = $LASTEXITCODE
    if ($guardExit -eq 0 -or (Test-Path -LiteralPath $guardedX86Msi)) {
        throw 'Product.wxs emitted an x86 MSI instead of failing at preprocessing.'
    }
    if ($guardOutput -notmatch 'must be built with WiX -arch x64') {
        throw 'Product.wxs rejected x86 without the expected fail-closed architecture diagnostic.'
    }

    & $wix.Source build -arch x86 $legacyWxs -b $bindDir -o $x86Msi
    if ($LASTEXITCODE -ne 0) { throw "Deliberate x86 MSI build failed with exit code $LASTEXITCODE." }
    $x86Template = Get-MsiSummaryTemplate -Path $x86Msi
    if ($x86Template -notmatch '^Intel(?:;|$)') {
        throw "The deliberate negative-control MSI was not actually x86 (Template='$x86Template')."
    }
    $legacyAttributes = @(Get-MsiInstallFolderComponentAttributes -Path $x86Msi)
    if ($legacyAttributes.Count -ne 4 -or
        @($legacyAttributes | Where-Object { ($_ -band 256) -eq 0 }).Count -ne 0) {
        throw 'The x86 negative control no longer reconstructs the four always64 field components.'
    }

    $wasRejected = $false
    try {
        & $validator -MsiPath $x86Msi -ExpectedVersion '1.21.0.0'
    }
    catch {
        if ($_.Exception.Message -notmatch 'not an x64 MSI') { throw }
        $wasRejected = $true
    }
    if (-not $wasRejected) {
        throw 'The fail-closed MSI validator accepted a genuine x86 artifact.'
    }

    $productSourceHash = (Get-FileHash -LiteralPath $productWxs -Algorithm SHA256).Hash
    & $rollbackSeam -InputWxs $productWxs -OutputWxs $rollbackWxs
    if ((Get-FileHash -LiteralPath $productWxs -Algorithm SHA256).Hash -cne $productSourceHash) {
        throw 'The CI rollback seam modified production Product.wxs.'
    }
    & $wix.Source build -arch x64 $rollbackWxs `
        -ext WixToolset.Util.wixext '-d' "AgentVersion=$msiVersion" `
        '-d' "WestyBin=$westyBin" @fleet -b $bindDir -o $rollbackMsi
    if ($LASTEXITCODE -ne 0) { throw "Rollback-probe MSI build failed with exit code $LASTEXITCODE." }
    $null = Set-MpCoreSeal -MsiPath $rollbackMsi -AgentExe (Join-Path $bindDir 'EightWestAgent.exe') -CompanionExe (Join-Path $westyBin 'WestyDesktop.exe')
    & $validator -MsiPath $rollbackMsi -ExpectedVersion $msiVersion -FronteraConsole

    $removeSequence = [int](Get-MsiScalar -Path $rollbackMsi -Query `
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveExistingProducts'")
    $failureSequence = [int](Get-MsiScalar -Path $rollbackMsi -Query `
        "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='ForceRollbackAfterRemove'")
    $failureType = [int](Get-MsiScalar -Path $rollbackMsi -Query `
        "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action``='ForceRollbackAfterRemove'")
    $failureCondition = Get-MsiScalar -Path $rollbackMsi -Query `
        "SELECT ``Condition`` FROM ``InstallExecuteSequence`` WHERE ``Action``='ForceRollbackAfterRemove'"
    if ($failureSequence -le $removeSequence -or $failureType -ne 19 -or
        $failureCondition -cne 'WIX_UPGRADE_DETECTED' -or
        (Get-FileHash -LiteralPath $x64Msi -Algorithm SHA256).Hash -ceq
            (Get-FileHash -LiteralPath $rollbackMsi -Algorithm SHA256).Hash) {
        throw 'The rollback probe is not a conditioned Type-19 failure after RemoveExistingProducts.'
    }

    Write-Host "PASS: actual production MSI is x64, canonical, and version $msiVersion."
    Write-Host 'PASS: compiled MSI cleanup marker is pending until an elevated commit custom action succeeds.'
    Write-Host 'PASS: Product.wxs refused x86 during WiX preprocessing and emitted no package.'
    Write-Host "PASS: actual x86 negative control (Template='$x86Template', always64 components) was rejected."
    Write-Host "PASS: x64 rollback probe is a Type-19 failure after RemoveExistingProducts."
}
finally {
    # Test-MilepostMsi.ps1 opens the MSI through Windows Installer COM. Force
    # finalization before deleting the ephemeral files in this same pwsh process.
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
    [GC]::Collect()
    Remove-OwnedTestTree -Path $testRoot -AllowedParent $tempParent
}
