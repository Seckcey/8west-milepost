# Core MSI metadata is written to an unsigned database before the installer signature.
function Get-MpCoreModules {
    foreach ($definition in @(@('execution','EndpointRuntime'), @('computer_use','CuaRuntime'))) {
        $pin = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "../$($definition[1])/runtime.json") | ConvertFrom-Json
        [ordered]@{ name=$definition[0]; version=$pin.release; bytes=[long]$pin.size; sha256=$pin.sha256 }
    }
}

function Test-MpCoreIncludedFeatures($Value) {
    $expected = @('agent','companion','remote')
    if ($Value -isnot [array] -or $Value.Count -ne $expected.Count) { return $false }
    for ($i = 0; $i -lt $expected.Count; $i++) {
        if ($Value[$i] -isnot [string] -or $Value[$i] -cne $expected[$i]) { return $false }
    }
    return $true
}

# The console build and the recovery use different Windows upgrade identities.
function Assert-MpFronteraVersion([string]$Agent, [string]$Companion, [string]$Helper, [bool]$Console) {
    if ($Console) {
        if ($Agent -cne '1.40.0' -or $Companion -cne '0.1.43' -or $Helper -cne '0.1.26') { throw 'Mismatched FC03 component versions.' }
    } elseif ($Agent -cne '1.40.1' -or $Companion -cne '0.1.44' -or $Helper) {
        throw 'Mismatched recovery component versions.'
    }
}

# The file that names the programs of a connection that follows the Windows screen. The Agent accepts exactly this content, see
# FronteraConsoleInstallation.cs. The verifier is the reviewed library in the Frontera helper's own package.
function Get-MpFronteraConsoleManifest([string]$Agent, [string]$Peer, [string]$Helper) {
    $parts = $Agent, $Peer, $Helper, '4f96977e9c67334742c683410b3a361258219f0d3084a5e0bc10fba96cf23a0d'
    if (@($parts | Sort-Object -Unique).Count -ne 4) { throw 'The four component digests must differ.' }
    foreach ($digest in $parts) { if ($digest -eq ('0' * 64) -or $digest -cnotmatch '\A[a-f0-9]{64}\z') { throw 'The Frontera component manifest needs lowercase SHA-256 digests.' } }
    return (@'
{
  "contract": "frontera-console-components-v1",
  "payload": "frontera_console_v3",
  "components": {
    "agent": { "file": "EightWestAgent.exe", "sha256": "{agent}" },
    "peer": { "file": "Frontera.Peer.exe", "sha256": "{peer}" },
    "helper": { "file": "Frontera.Console.exe", "sha256": "{helper}" },
    "verifier": { "file": "BouncyCastle.Cryptography.dll", "sha256": "4f96977e9c67334742c683410b3a361258219f0d3084a5e0bc10fba96cf23a0d" }
  },
  "protocols": {
    "tunnel": "frontera-staff-tunnel-v2",
    "peer_link": "FPL1",
    "peer_control": "FPC1",
    "helper_control": "FHC1",
    "records": "FC03"
  }
}
'@).Replace("`r`n", "`n").Replace('{agent}', $Agent).Replace('{peer}', $Peer).Replace('{helper}', $Helper) + "`n"
}

# Writes the manifest and its catalog next to the two programs. For a signed package, sign all programs first, call this, and then
# sign the catalog. Returns the digest by which Milepost knows this candidate.
function New-MpFronteraConsoleManifest([string]$AgentExe, [string]$ConsoleDirectory) {
    $ConsoleDirectory = (Resolve-Path -LiteralPath $ConsoleDirectory).Path
    $manifest = Join-Path $ConsoleDirectory 'frontera-console.json'
    $catalog = Join-Path $ConsoleDirectory 'frontera-console.cat'
    if ((Test-Path -LiteralPath $manifest) -or (Test-Path -LiteralPath $catalog)) { throw 'This folder already holds a Frontera component manifest.' }
    $digests = @($AgentExe, (Join-Path $ConsoleDirectory 'Frontera.Peer.exe'), (Join-Path $ConsoleDirectory 'Frontera.Console.exe') |
        ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() })
    # A catalog covers every file in a folder, so it is made from a folder with only the manifest.
    $alone = Join-Path $ConsoleDirectory ('manifest-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $alone
    try {
        $source = Join-Path $alone 'frontera-console.json'
        [IO.File]::WriteAllText($source, (Get-MpFronteraConsoleManifest -Agent $digests[0] -Peer $digests[1] -Helper $digests[2]), [Text.UTF8Encoding]::new($false))
        $null = New-FileCatalog -Path $alone -CatalogFilePath $catalog -CatalogVersion 2.0 -ErrorAction Stop
        Move-Item -LiteralPath $source -Destination $manifest
    } finally { Remove-Item -LiteralPath $alone -Recurse -Force }
    return (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-MpSharpSnmpPublisher([string]$Path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or $null -eq $sig.TimeStamperCertificate -or
        $sig.SignerCertificate.Subject -cne 'CN=Yang Li, O=Yang Li, L=Toronto, S=Ontario, C=CA') {
        throw "SharpSnmpLib.dll requires the valid timestamped Yang Li signature (status $($sig.Status))."
    }
}

function Get-MpPackageSourceHash([string]$RepoRoot) {
  $sourceInventory = @(& git -C $repoRoot ls-files agent portal/lib portal/public portal/resources | ForEach-Object {
    $path = Join-Path $repoRoot $_
    if (Test-Path -LiteralPath $path -PathType Leaf) { $_ + ' ' + (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
  }) -join "`n"
  $hasher = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($sourceInventory)))).Replace('-','').ToLowerInvariant() } finally { $hasher.Dispose() }
}

function Set-MpCoreSeal {
    param([string]$MsiPath, [string]$AgentExe, [string]$CompanionExe,
          [string]$SourceCommit, [string]$InventoryHash)
    if ($null -ne (Get-AuthenticodeSignature -LiteralPath $MsiPath).SignerCertificate) { throw 'Refusing to mutate an already signed MSI.' }
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    if (!$SourceCommit) { $SourceCommit = (& git -C $repo rev-parse HEAD).Trim() }
    if (!$InventoryHash) { $InventoryHash = Get-MpPackageSourceHash $repo }
    if ($SourceCommit -cnotmatch '\A[a-f0-9]{40}\z' -or $InventoryHash -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Invalid core source identity.' }
    $agent = ((Get-Item -LiteralPath $AgentExe).VersionInfo.ProductVersion -split '\+')[0]
    $companion = ((Get-Item -LiteralPath $CompanionExe).VersionInfo.ProductVersion -split '\+')[0]
    $versions = [ordered]@{ agent=$agent; msi="$agent.0"; companion=$companion }
    $features = [ordered]@{ included=@('agent','companion','remote')
        agent_exe_sha256=(Get-FileHash -LiteralPath $AgentExe).Hash.ToLowerInvariant()
        companion_exe_sha256=(Get-FileHash -LiteralPath $CompanionExe).Hash.ToLowerInvariant()
        source_inventory_sha256=$InventoryHash }
    $modules = @(Get-MpCoreModules)
    $properties = [ordered]@{
        MP_PACKAGE_PAYLOADS = '[]'
        MP_PACKAGE_SOURCE = $SourceCommit
        MP_PACKAGE_FEATURES = (ConvertTo-Json -InputObject $features -Compress -Depth 5)
        MP_PACKAGE_VERSIONS = (ConvertTo-Json -InputObject $versions -Compress)
        MP_PACKAGE_MODULES = (ConvertTo-Json -InputObject $modules -Compress -Depth 4)
    }
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $db = $null
  try {
    $db = $installer.OpenDatabase((Resolve-Path -LiteralPath $MsiPath).Path, 1)
    foreach ($key in $properties.Keys) {
      $view = $null; $record = $null
      try {
        $view = $db.OpenView('INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)')
        $record = $installer.CreateRecord(2)
        $record.StringData(1) = $key; $record.StringData(2) = $properties[$key]
        $null = $view.Execute($record)
      } finally {
        if ($view) { $null = $view.Close() }
        foreach ($item in @($record,$view)) { if ($item) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) } }
      }
    }
    $null = $db.Commit()
  } finally {
    foreach ($item in @($db,$installer)) { if ($item) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) } }
  }
    [ordered]@{ versions=$versions; features=$features; modules=$modules }
}
