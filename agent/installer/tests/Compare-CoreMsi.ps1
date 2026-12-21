[CmdletBinding()]
param([Parameter(Mandatory)][string]$Predecessor, [Parameter(Mandatory)][string]$Core)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../../Test-MilepostMsi.ps1" -MsiPath $Core
. "$PSScriptRoot/ModuleFileEvidence.ps1"
$predecessorVersion = [version]'1.28.0.0'
function Read-Tables([string]$Path, [bool]$IsPredecessor) {
    $Path = Resolve-FixtureFile $Path 'A2 table comparison'
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($Path,0)
    try {
        $version = Get-MpMsiScalar $db "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'"
        if ($IsPredecessor -and $version -cne $predecessorVersion.ToString()) { throw "A2: predecessor [$Path] has ProductVersion [$version], expected $predecessorVersion." }
        $parsed = $null
        if (!$IsPredecessor -and (!([version]::TryParse($version,[ref]$parsed)) -or $parsed -le $predecessorVersion)) {
            throw "A2: core [$Path] has ProductVersion [$version], expected a version above $predecessorVersion."
        }
        foreach ($table in 'Component','Directory','ServiceInstall','ServiceControl','Registry','Upgrade') {
            $removed = @()
            foreach ($row in @(Get-MpMsiRows $db "SELECT * FROM ``$table``")) {
                $v = $row.Values
                if ($IsPredecessor -and $table -ceq 'Component' -and $v[0] -cin 'cmpCodexRuntime','cmpCuaRuntime','cmpRustDeskSetup') { $removed += $v[0]; continue }
                if ($table -ceq 'Upgrade' -and ($IsPredecessor -or $v[6] -cnotin 'MP_LEGACY_HELPER','MP_NEWER_HELPER')) {
                    # WiX generates these bounds from ProductVersion. Check their precise column and actual value.
                    $index = if ($v[6] -ceq 'WIX_UPGRADE_DETECTED') { 2 } elseif ($v[6] -ceq 'WIX_DOWNGRADE_DETECTED') { 1 } else { throw "A2: unexpected Upgrade action $($v[6])." }
                    if ($v[$index] -cne $version) { throw "A2: [$Path] $table $($v[6]) version bound is [$($v[$index])], expected [$version]." }
                    $v[$index] = '<ProductVersion>'
                }
                "$table $(ConvertTo-Json -InputObject $v -Compress)"
            }
            if ($IsPredecessor -and $table -ceq 'Component' -and (Compare-Object -CaseSensitive @('cmpCodexRuntime','cmpCuaRuntime','cmpRustDeskSetup') $removed)) { throw 'A2: missing bundled setup or runtime components in N.' }
        }
    } finally { foreach ($o in $db,$installer) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) } }
}
$expected = @(Read-Tables $Predecessor $true)
foreach ($row in @(
    @('regEnrollToken','2','SOFTWARE\8WestIT\Agent','EnrollToken','[ENROLLTOKEN]','cmpRegConfig'),
    @('regInstallSource','2','SOFTWARE\8WestIT\Agent','InstallSource','[OriginalDatabase]','cmpRegConfig')
)) {
    $expected += "Registry $(ConvertTo-Json -InputObject $row -Compress)"
}
# Exact fleet additions, including component identities, service privileges and takeover bounds.
$additions = @'
Component cmpFronteraHost|{B2CC9718-0C8A-4655-B344-8DEF65C5A6F1}|FRONTERAFOLDER|256||FronteraExe
Component cmpFronteraDll|{BEC469AC-A056-4783-9178-3D7612D330AC}|FRONTERAFOLDER|256||FronteraDll
Component cmpFronteraUiIndex|{C1E602A4-2590-4C33-A8CB-E34A8BE65D2C}|FRONTERAUI|256||FronteraIndex
Component cmpFronteraUiMain|{C5013022-3762-491C-9BBB-1EAAE5A21A3E}|FRONTERAUI|256||FronteraMain
Component cmpFronteraUiStyle|{F9BF5009-94BB-4AD0-87D9-A5C3BD1885B2}|FRONTERAUI|256||FronteraStyle
Component cmpFronteraPeer|{2BB4182F-1878-4AFD-8015-C7C3142964DA}|FRONTERAFOLDER|256||FronteraPeerExe
Component cmpFronteraConsole|{4D0794FA-026F-4BF2-AAFE-D9BCB521B0BF}|FRONTERAFOLDER|256||FronteraConsoleExe
Component cmpFronteraConsoleManifest|{1CE80120-2F2C-4C7F-BB8A-A591B9EF5008}|FRONTERAFOLDER|256||FronteraConsoleManifest
Component cmpFronteraConsoleCatalog|{FE3D3447-5927-4331-86E5-4C86F30A64FE}|FRONTERAFOLDER|256||FronteraConsoleCatalog
Component cmpFronteraSodiumLicense|{FED70815-AF64-46B4-9B85-C2B5FAAB69D0}|FRONTERAFOLDER|256||FronteraSodiumLicense
Directory FRONTERAUI|FRONTERAFOLDER|ui
Directory FRONTERAFOLDER|INSTALLFOLDER|Frontera
ServiceInstall svcFronteraPeer|EightWestFronteraPeer|Milepost Frontera Media|16|3|32769|||NT AUTHORITY\LocalService|||cmpFronteraPeer|Carries the picture of a Frontera connection while Windows is locked or signing in. The Milepost Agent starts it only for that.
ServiceControl svcFronteraPeerControl|EightWestFronteraPeer|162||1|cmpFronteraPeer
Registry regWakeTarget|2|SOFTWARE\8WestIT\Agent|FronteraWakeTarget|wss://wake.example.test|cmpRegConfig
Registry regInstallReceipt|2|SOFTWARE\8WestIT\Agent|VerifiedInstaller|pending|cmpRegConfig
Registry regReceiptSource|2|SOFTWARE\8WestIT\Agent|ReceiptSource|pending|cmpRegConfig
Upgrade {F53D597C-7D26-49FF-ABFE-8F630B069BDB}|0.0.0|0.1.27||768||MP_LEGACY_HELPER
Upgrade {F53D597C-7D26-49FF-ABFE-8F630B069BDB}|0.1.27|||2||MP_NEWER_HELPER
'@

foreach ($line in ($additions -split '\r?\n')) {
    $table, $columns = $line -split ' ', 2
    $expected += "$table $(ConvertTo-Json -InputObject ($columns -split '\|') -Compress)"
}
$actual = @(Read-Tables $Core $false)
$diff = @(Compare-Object -CaseSensitive $expected $actual)
if ($diff.Count) { throw "A2: unexpected MSI table differences: $($diff | Out-String)" }
Write-Host "A2 passed: $($actual.Count) rows across six tables, with the reviewed runtime, intake and fleet changes."
