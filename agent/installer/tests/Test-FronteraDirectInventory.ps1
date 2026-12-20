# Pure version and catalog checks. No service manager, Windows catalog store or installer.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$installer = Split-Path -Parent $PSScriptRoot
$agent = Split-Path -Parent $installer
. "$installer\CorePackage.ps1"
$script:checks = 0
function Assert-Inventory([bool]$Pass, [string]$Reason) {
    if (!$Pass) { throw "Inventory check failed ($Reason)." }
    $script:checks++
}
function Test-RefusedInventory([scriptblock]$Block) {
    $refused = $false
    try { $null = & $Block } catch { $refused = $true }
    Assert-Inventory $refused 'mixed inventory accepted'
}
foreach ($part in @('EightWestAgent','1.40.0'),@('WestyDesktop','0.1.43')) {
    $xml = [xml][IO.File]::ReadAllText("$agent\$($part[0])\$($part[0]).csproj")
    Assert-Inventory ($xml.Project.PropertyGroup.Version -contains $part[1]) 'forward version'
}
Assert-MpFronteraVersion '1.40.0' '0.1.43' '0.1.26' $true
Assert-MpFronteraVersion '1.40.1' '0.1.44' '' $false
foreach ($v in @('1.40.1','0.1.43','0.1.26',$true),@('1.40.0','0.1.44','0.1.26',$true),
    @('1.40.0','0.1.43','0.1.24',$true),@('1.40.0','0.1.43','',$false),@('1.40.1','0.1.44','0.1.26',$false)) {
    Test-RefusedInventory { Assert-MpFronteraVersion @v }
}
$document = Get-MpFronteraConsoleManifest ('1'*64) ('2'*64) ('3'*64) | ConvertFrom-Json
Assert-Inventory ($document.payload -ceq 'frontera_console_v3' -and $document.protocols.records -ceq 'FC03') 'capability'
Assert-Inventory (@($document.components.PSObject.Properties).Count -eq 4) 'components'
foreach ($hash in ('0'*64),('1'*64),('2'*64),('A'*64),('a'*63),$document.components.verifier.sha256) {
    Test-RefusedInventory { Get-MpFronteraConsoleManifest ('1'*64) ('2'*64) $hash }
}
$product = [xml][IO.File]::ReadAllText("$installer\Product.wxs")
$peer = $product.SelectSingleNode("//*[local-name()='Component' and @Id='cmpFronteraPeer']")
Assert-Inventory ($peer.ServiceInstall.Start -ceq 'demand' -and $peer.ServiceInstall.Account -ceq 'NT AUTHORITY\LocalService') 'service account'
$privileges = @($peer.SelectNodes(".//*[local-name()='RequiredPrivilege']"))
Assert-Inventory ($privileges.Count -eq 1 -and $privileges[0].Name -ceq 'SeChangeNotifyPrivilege') 'privileges'
Assert-Inventory ($peer.ServiceControl.Stop -ceq 'both' -and !$peer.ServiceControl.HasAttribute('Start')) 'Stop'
Assert-Inventory ($null -ne $product.SelectSingleNode("//*[local-name()='File' and @Id='FronteraRtcNotices']")) 'notices'
Write-Output "FC03 package inputs passed $script:checks checks"
