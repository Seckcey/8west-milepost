# The production workflow independently verifies the checkout and the production signatures.
[CmdletBinding()]
param([Parameter(Mandatory)]$Catalog, [Parameter(Mandatory)][string]$MsiPath,
      [Parameter(Mandatory)][string]$ExpectedCommit, [Parameter(Mandatory)][string]$ExpectedVersion,
      [Parameter(Mandatory)][string]$AgentExe, [Parameter(Mandatory)][string]$CompanionExe,
      [Parameter(Mandatory)][string]$InventoryHash)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$withConsole = $ExpectedVersion -notin '1.40.3','1.40.3.0'
. "$PSScriptRoot/../Test-MilepostMsi.ps1" -MsiPath $MsiPath -ExpectedVersion $ExpectedVersion -FronteraConsole:$withConsole
function Assert-Fields($Object,[string[]]$Names) {
    if ($Object -isnot [pscustomobject] -or (Compare-Object -CaseSensitive $Names @($Object.PSObject.Properties.Name))) { throw 'REFUSED: unexpected catalog fields.' }
}
Assert-Fields $Catalog @('schema','source_commit','source_clean','versions','features','modules','packages')
if ($Catalog.schema -cne 'milepost.windows-packages.v2' -or $Catalog.source_clean -isnot [bool] -or !$Catalog.source_clean -or
    $ExpectedCommit -cnotmatch '\A[a-f0-9]{40}\z' -or $Catalog.source_commit -cne $ExpectedCommit) { throw 'REFUSED: catalog schema or clean source.' }
Assert-Fields $Catalog.packages @('core')
$package = $Catalog.packages.core
Assert-Fields $package @('filename','bytes','sha256','payloads','signature')
if ($package.filename -cne 'agent-template-core.msi' -or $package.payloads -isnot [array] -or $package.payloads.Count -ne 0) { throw 'REFUSED: core payloads or filename.' }
if (($package.bytes -isnot [int] -and $package.bytes -isnot [long]) -or $package.bytes -le 0 -or $package.bytes -ge 30000000) { throw 'REFUSED: core size must be below 30,000,000 bytes.' }
if ((Get-Item -LiteralPath $MsiPath).Length -ne $package.bytes -or (Get-FileHash -LiteralPath $MsiPath).Hash.ToLowerInvariant() -cne $package.sha256) { throw 'REFUSED: core bytes or hash differ.' }
Assert-Fields $Catalog.versions @('agent','msi','companion')
Assert-Fields $Catalog.features @('included','agent_exe_sha256','companion_exe_sha256','source_inventory_sha256')
[xml]$companionProject = Get-Content "$PSScriptRoot/../WestyDesktop/WestyDesktop.csproj" -Raw
$companionVersion = ((Get-Item $CompanionExe).VersionInfo.ProductVersion -split '\+')[0]
if ($Catalog.versions.agent -cne $ExpectedVersion -or $Catalog.versions.msi -cne "$ExpectedVersion.0" -or
    ((Get-Item $AgentExe).VersionInfo.ProductVersion -split '\+')[0] -cne $ExpectedVersion -or
    $Catalog.versions.companion -cne $companionVersion -or $companionVersion -cne [string]$companionProject.Project.PropertyGroup.Version) { throw 'REFUSED: catalog versions.' }
if (!(Test-MpCoreIncludedFeatures $Catalog.features.included) -or
    $Catalog.features.agent_exe_sha256 -cne (Get-FileHash $AgentExe).Hash.ToLowerInvariant() -or
    $Catalog.features.companion_exe_sha256 -cne (Get-FileHash $CompanionExe).Hash.ToLowerInvariant() -or
    $Catalog.features.source_inventory_sha256 -cne $InventoryHash) { throw 'REFUSED: core executable or source inventory hashes.' }
$pins = @(Get-MpCoreModules)
if ($Catalog.modules -isnot [array] -or $Catalog.modules.Count -ne $pins.Count) { throw 'REFUSED: core module count.' }
for ($i=0; $i -lt $pins.Count; $i++) {
    $m = $Catalog.modules[$i]; $pin = $pins[$i]
    Assert-Fields $m @('name','version','bytes','sha256')
    if ($m.name -cne $pin.name -or $m.version -cne $pin.version -or $m.sha256 -cne $pin.sha256 -or
        ($m.bytes -isnot [int] -and $m.bytes -isnot [long]) -or $m.bytes -ne $pin.bytes) { throw "REFUSED: catalog module differs from $($pin.name) pin." }
}
$result = Test-MilepostMsi -Path $MsiPath -Version $ExpectedVersion -FronteraConsole:$withConsole
# The validator independently compares both sealed modules with the same runtime.json pins and checks the empty payload array.
$versions = ConvertFrom-Json $result.Seal.MP_PACKAGE_VERSIONS
$features = ConvertFrom-Json $result.Seal.MP_PACKAGE_FEATURES
if ($result.Seal.MP_PACKAGE_SOURCE -cne $Catalog.source_commit) { throw 'REFUSED: source seal differs from catalog.' }
foreach ($key in 'agent','msi','companion') {
    if ($versions.$key -cne $Catalog.versions.$key) { throw "REFUSED: version seal differs at $key." }
}
foreach ($key in 'agent_exe_sha256','companion_exe_sha256','source_inventory_sha256') {
    if ($features.$key -cne $Catalog.features.$key) { throw "REFUSED: feature seal differs at $key." }
}
Write-Host "Validated v2 catalog and core MSI seal ($($package.bytes) bytes)."
