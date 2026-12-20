<#
  Checks the two unsigned packages that Build-FronteraPilot.ps1 made, and that a package with anything else in it is refused.
  Nothing is installed.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PilotDirectory, [Parameter(Mandatory)][string]$RecoveryDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$agent = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$validator = Join-Path $agent 'Test-MilepostMsi.ps1'
$pilot = Join-Path (Resolve-Path -LiteralPath $PilotDirectory).Path 'agent-template-core.msi'
$recovery = Join-Path (Resolve-Path -LiteralPath $RecoveryDirectory).Path 'agent-template-core.msi'
. $validator -MsiPath $pilot # Only its functions, see its last lines.
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('frontera-pilot-package-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scratch
$script:passed = 0
function Check([bool]$Good, [string]$Name) { if (!$Good) { throw "Pilot package: $Name" }; $script:passed++ }
function Refuse([string]$Pattern, [string]$Name, [scriptblock]$Operation) {
    $message = ''
    try { $null = & $Operation } catch { $message = $_.Exception.Message }
    Check ($message -match $Pattern) "$Name ($message)"
}
function Read-Property([string]$Msi, [string]$Name) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($Msi, 0)
    try { return Get-MpMsiScalar $database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'" }
    finally { foreach ($item in $database, $installer) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) } }
}
function New-Mutant([string]$Sql) {
    $copy = Join-Path $scratch ([guid]::NewGuid().ToString('N') + '.msi')
    Copy-Item -LiteralPath $pilot -Destination $copy
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($copy, 1)
    $view = $database.OpenView($Sql)
    try { $null = $view.Execute(); $null = $view.Close(); $null = $database.Commit() }
    finally { foreach ($item in $view, $database, $installer) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($item) } }
    return $copy
}

try {
    $first = Test-MilepostMsi -Path $pilot -FronteraConsole
    $back = Test-MilepostMsi -Path $recovery
    Check (([version]$first.ProductVersion).ToString(3) -ceq '1.40.0' -and ([version]$back.ProductVersion).ToString(3) -ceq '1.40.1') 'the reserved upgrade pair'
    Check ([version]$back.ProductVersion -gt [version]$first.ProductVersion) 'the way back has the higher version'
    Check (([version]$back.ProductVersion).ToString(3) -cne ([version]$first.ProductVersion).ToString(3)) 'Windows Installer sees that, it ignores the fourth number'
    Check ((Read-Property $pilot 'UpgradeCode') -ceq (Read-Property $recovery 'UpgradeCode')) 'both are the same product to Windows'
    Check ((Read-Property $pilot 'ProductCode') -cne (Read-Property $recovery 'ProductCode')) 'one replaces the other'
    Refuse 'exactly 12 files' 'a pilot is refused wherever an ordinary package is expected' { Test-MilepostMsi -Path $pilot }
    Refuse 'protected agent directory' 'an ordinary package is refused as a pilot' { Test-MilepostMsi -Path $recovery -FronteraConsole }

    # The packaged Agent itself reads the manifest, with the rules that it has on the computer.
    $packaged = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $PilotDirectory 'bind/EightWestAgent.exe')))
    $rules = $packaged.GetType('EightWest.Agent.FronteraConsoleInstallation', $true).GetMethod('TryReadManifest', [Reflection.BindingFlags]'Static,NonPublic')
    function Read-ByAgent([byte[]]$Content) {
        $answer = [object[]]@($Content, $null)
        if (!$rules.Invoke($null, $answer)) { return $null }
        return $answer[1]
    }
    $console = Join-Path $PilotDirectory 'bind/console'
    $written = [IO.File]::ReadAllBytes((Join-Path $console 'frontera-console.json'))
    $named = Read-ByAgent $written
    $digest = { param($path) (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
    Check ($null -ne $named -and $named.Count -eq 4) 'the Agent accepts the manifest'
    Check ($named['agent'] -ceq (& $digest (Join-Path $PilotDirectory 'bind/EightWestAgent.exe')) -and $named['peer'] -ceq (& $digest (Join-Path $console 'Frontera.Peer.exe')) -and
        $named['helper'] -ceq (& $digest (Join-Path $console 'Frontera.Console.exe')) -and $named['verifier'] -cmatch '\A[0-9a-f]{64}\z') 'the Agent reads the digests of the packaged programs'
    $text = [Text.Encoding]::UTF8.GetString($written)
    foreach ($change in @('FC03','FC02'), @('frontera_console_v3','frontera_console_v2'), @('"FPC1"', '"FPC2"'), @('Frontera.Peer.exe', 'frontera_console_peer.exe'), @('"payload"', '"other"')) {
        $other = $text.Replace($change[0], $change[1])
        Check ($other -cne $text -and $null -eq (Read-ByAgent ([Text.Encoding]::UTF8.GetBytes($other)))) "the Agent refuses $($change[1])"
    }

    foreach ($case in @(
        @("UPDATE ``ServiceInstall`` SET ``StartName``='LocalSystem' WHERE ``ServiceInstall``='svcFronteraPeer'", 'LocalService process', 'another account'),
        @("UPDATE ``ServiceInstall`` SET ``StartType``=2 WHERE ``ServiceInstall``='svcFronteraPeer'", 'LocalService process', 'a start together with Windows'),
        @("UPDATE ``ServiceInstall`` SET ``ServiceType``=272 WHERE ``ServiceInstall``='svcFronteraPeer'", 'LocalService process', 'a service that may use the desktop'),
        @("UPDATE ``ServiceInstall`` SET ``Dependencies``='Tcpip[~][~]' WHERE ``ServiceInstall``='svcFronteraPeer'", 'LocalService process', 'a dependency'),
        @("UPDATE ``MsiServiceConfig`` SET ``Argument``='3' WHERE ``Name``='EightWestFronteraPeer'", 'its own service identity', 'an identity that gets no TLS'),
        @('DELETE FROM `MsiServiceConfig`', 'its own service identity', 'no identity of its own'),
        @("UPDATE ``ServiceControl`` SET ``Event``=163 WHERE ``ServiceControl``='svcFronteraPeerControl'", 'never start it', 'a start by the installer'),
        @("UPDATE ``ServiceControl`` SET ``Event``=34 WHERE ``ServiceControl``='svcFronteraPeerControl'", 'stop and remove', 'a service that stays behind'),
        @("INSERT INTO ``Wix4ServiceConfig`` (``ServiceName``, ``Component_``, ``NewService``, ``FirstFailureActionType``, ``SecondFailureActionType``, ``ThirdFailureActionType``) VALUES ('EightWestFronteraPeer', 'cmpFronteraPeer', 1, 'restart', 'restart', 'restart')", 'recovery actions', 'recovery actions for the media service'),
        @("UPDATE ``Directory`` SET ``DefaultDir``='Elsewhere' WHERE ``Directory``='FRONTERAFOLDER'", 'folder name changed', 'another folder'),
        @("UPDATE ``File`` SET ``FileName``='other.exe' WHERE ``File``='FronteraConsoleExe'", 'exact file', 'another file name'),
        @("DELETE FROM ``File`` WHERE ``File``='FronteraConsoleCatalog'", 'exactly 18 files', 'a missing catalog')
    )) { Refuse $case[1] "$($case[2]) is refused" { Test-MilepostMsi -Path (New-Mutant $case[0]) -FronteraConsole } }

    # A program that was changed after the manifest was written.
    $bind = Join-Path $scratch 'bind'
    Copy-Item -LiteralPath (Join-Path $PilotDirectory 'bind') -Destination $bind -Recurse
    [IO.File]::AppendAllText((Join-Path $bind 'console/Frontera.Peer.exe'), 'x')
    $changed = Join-Path $scratch 'changed.msi'
    & wix build -arch x64 (Join-Path $agent 'installer/Product.wxs') -ext WixToolset.Util.wixext -d "AgentVersion=$($first.ProductVersion)" -d "WestyBin=$bind" `
        -d "FronteraConsoleBin=$(Join-Path $bind 'console')" -b $bind -pdbtype none -o $changed | Out-Null
    Check ($LASTEXITCODE -eq 0) 'the changed package builds'
    $null = Set-MpCoreSeal -MsiPath $changed -AgentExe (Join-Path $bind 'EightWestAgent.exe') -CompanionExe (Join-Path $bind 'WestyDesktop.exe')
    Refuse 'does not describe the packaged programs' 'a program that differs from the manifest is refused' { Test-MilepostMsi -Path $changed -FronteraConsole }
    Refuse 'already holds' 'a manifest is never replaced' { New-MpFronteraConsoleManifest -AgentExe (Join-Path $bind 'EightWestAgent.exe') -ConsoleDirectory (Join-Path $bind 'console') }
} finally { Remove-Item -LiteralPath $scratch -Recurse -Force }
Write-Output "PASS $script:passed pilot package checks."
