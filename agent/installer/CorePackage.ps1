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

# The file that names the programs of a connection that follows the Windows screen. The Agent accepts exactly this content, see
# FronteraConsoleInstallation.cs. The signed manifest covers the desktop helper, UI and console together.
function Assert-MpFleetInputs([string]$Version, [string]$Wake, [string]$Console) {
    if ($Wake -cnotmatch '\Awss://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}(?::[1-9][0-9]{0,4})?\z' -or
        !$Wake -or ([uri]$Wake).Authority -cne $Wake.Substring(6)) { throw 'Supply the exact approved WSS authority, without a path.' }
    if (($Version -eq '1.40.3') -ne [string]::IsNullOrEmpty($Console)) { throw 'Only the numbered recovery omits the Windows screen.' }
    if ($Console -and (Get-Item -LiteralPath (Join-Path $Console 'Frontera.Console.exe')).VersionInfo.ProductVersion -cne '0.1.27') {
        throw 'Expected Frontera console 0.1.27.'
    }
}

# The input directory belongs to the reviewed native build. Copy only the fixed inventory.
# Pin the approved bytes again after copying. The vendor verifier is never signed here.
function New-MpFleetLayout {
    param([string]$InputRoot, [string]$Destination, [string]$Agent, [string]$Version, [string]$Wake,
          [hashtable]$Approved, [switch]$Signed)
    $console = $Version -ne '1.40.3'
    $folder = if ($console) { $InputRoot } else { '' }
    Assert-MpFleetInputs $Version $Wake $folder
    $files = @('Frontera.exe','BouncyCastle.Cryptography.dll','ui/index.html','ui/main.js','ui/style.css')
    if ($console) { $files += 'Frontera.Console.exe','Frontera.Peer.exe','libsodium-LICENSE.txt' }
    if ($Signed -and (!$Approved -or $Approved.Count -ne $files.Count)) { throw 'Supply the reviewed native input hashes.' }
    if (Test-Path -LiteralPath $Destination) { throw 'Use a clean Frontera staging directory.' }
    $null = New-Item -ItemType Directory -Path (Join-Path $Destination 'ui') -Force
    foreach ($file in $files) {
        $path = Join-Path $Destination $file
        Copy-Item -LiteralPath (Join-Path $InputRoot $file) -Destination $path -ErrorAction Stop
        if (!$Signed) { continue }
        if ($Approved[$file] -cnotmatch '\A[a-f0-9]{64}\z' -or (Get-FileHash -LiteralPath $path).Hash -ine $Approved[$file]) {
            throw "Unexpected reviewed input $file."
        }
        if ($file.EndsWith('.exe')) {
            $sig = Get-AuthenticodeSignature -LiteralPath $path
            if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
                $sig.SignerCertificate.Subject -cne (Get-AuthenticodeSignature -LiteralPath $Agent).SignerCertificate.Subject) {
                throw "Unverified Frontera publisher on $file."
            }
        }
    }
    $null = Get-MpDesktopDigests $Destination
    $flags = @('-d', "FronteraDesktopBin=$Destination", '-d', "FronteraWakeTarget=$Wake")
    if ($console) {
        $null = New-MpFronteraConsoleManifest $Agent $Destination $Destination
        $flags += '-d', "FronteraConsoleBin=$Destination"
    }
    return $flags
}

function Get-MpDesktopDigests([string]$Directory) {
    $result = @{}
    foreach ($part in @('desktop','Frontera.exe'), @('index','ui/index.html'), @('main','ui/main.js'), @('style','ui/style.css')) {
        $result[$part[0]] = (Get-FileHash -LiteralPath (Join-Path $Directory $part[1]) -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    }
    Assert-MpVerifier (Join-Path $Directory 'BouncyCastle.Cryptography.dll')
    return $result
}

function Assert-MpVerifier([string]$File) {
    $actual = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actual -ine '4f96977e9c67334742c683410b3a361258219f0d3084a5e0bc10fba96cf23a0d') {
        throw 'The desktop verifier differs from the reviewed provider.'
    }
}

function Get-MpFronteraConsoleManifest([string]$Agent, [string]$Peer, [string]$Helper, [hashtable]$Desktop) {
    foreach ($name in 'desktop','index','main','style') {
        if (!$Desktop -or $Desktop[$name] -cnotmatch '\A[a-f0-9]{64}\z') { throw "Missing desktop digest for $name." }
    }
    foreach ($digest in $Agent, $Peer, $Helper) { if ($digest -cnotmatch '\A[a-f0-9]{64}\z') { throw 'The Frontera component manifest needs lowercase SHA-256 digests.' } }
    return (@'
{
  "contract": "frontera-console-components-v2",
  "payload": "frontera_console_v2",
  "components": {
    "agent": { "file": "EightWestAgent.exe", "sha256": "{agent}" },
    "peer": { "file": "Frontera.Peer.exe", "sha256": "{peer}" },
    "helper": { "file": "Frontera.Console.exe", "sha256": "{helper}" },
    "desktop": { "file": "Frontera.exe", "sha256": "{desktop}" },
    "index": { "file": "ui/index.html", "sha256": "{index}" },
    "main": { "file": "ui/main.js", "sha256": "{main}" },
    "style": { "file": "ui/style.css", "sha256": "{style}" },
    "verifier": { "file": "BouncyCastle.Cryptography.dll", "sha256": "4f96977e9c67334742c683410b3a361258219f0d3084a5e0bc10fba96cf23a0d" }
  },
  "protocols": {
    "tunnel": "frontera-staff-tunnel-v2",
    "peer_link": "FPL1",
    "peer_control": "FPC1",
    "helper_control": "FHC1",
    "records": "FC02"
  }
}
'@).Replace("`r`n", "`n").Replace('{agent}', $Agent).Replace('{peer}', $Peer).Replace('{helper}', $Helper).Replace('{desktop}', $Desktop.desktop).Replace('{index}', $Desktop.index).Replace('{main}', $Desktop.main).Replace('{style}', $Desktop.style) + "`n"
}

# Writes the manifest and its catalog next to the two programs. For a signed package, sign all programs first, call this, and then
# sign the catalog. Returns the digest by which Milepost knows this candidate.
function New-MpFronteraConsoleManifest([string]$AgentExe, [string]$ConsoleDirectory, [string]$DesktopDirectory) {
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
        [IO.File]::WriteAllText($source, (Get-MpFronteraConsoleManifest -Agent $digests[0] -Peer $digests[1] -Helper $digests[2] -Desktop (Get-MpDesktopDigests $DesktopDirectory)), [Text.UTF8Encoding]::new($false))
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
