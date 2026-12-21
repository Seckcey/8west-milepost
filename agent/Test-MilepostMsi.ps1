<#
  Fail-closed validation for a produced Milepost MSI.

  This intentionally inspects the MSI database itself. Source strings such as
  ProgramFiles64Folder or Bitness="always64" are not proof that WiX emitted an
  x64 package; WiX defaults to x86 unless the build selects an architecture.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [string]$ExpectedVersion = '',
    # Recovery keeps the desktop payload but removes the Windows screen service.
    [switch]$FronteraConsole
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'installer/CorePackage.ps1')

function Get-MpMsiRows {
    param(
        [Parameter(Mandatory)]$Database,
        [Parameter(Mandatory)][string]$Query
    )

    $rows = @()
    $view = $Database.OpenView($Query)
    try {
        $null = $view.Execute()
        while ($null -ne ($record = $view.Fetch())) {
            try {
                $values = @()
                for ($i = 1; $i -le $record.FieldCount(); $i++) {
                    $values += [string]$record.StringData($i)
                }
                # Wrap each record so PowerShell never unrolls a one-row/two-column
                # result into two unrelated pipeline strings.
                $rows += [pscustomobject]@{ Values = $values }
            }
            finally {
                if ([Runtime.InteropServices.Marshal]::IsComObject($record)) {
                    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
                }
            }
        }
    }
    finally {
        try { $null = $view.Close() } catch { }
        if ([Runtime.InteropServices.Marshal]::IsComObject($view)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
        }
    }
    return $rows
}

function Get-MpMsiScalar {
    param(
        [Parameter(Mandatory)]$Database,
        [Parameter(Mandatory)][string]$Query
    )
    $rows = @(Get-MpMsiRows -Database $Database -Query $Query)
    if ($rows.Count -ne 1 -or $rows[0].Values.Count -ne 1) {
        throw "Expected exactly one MSI value for query: $Query"
    }
    return [string]$rows[0].Values[0]
}

function Write-MpMsiStream {
    param($Database, [string]$Query, [string]$Destination)
    $view = $Database.OpenView($Query)
    $record = $null
    $output = $null
    try {
        $null = $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record -or $record.FieldCount() -ne 1) { throw 'REFUSED: expected one MSI stream.' }
        $output = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        do {
            # msiReadStreamBytes: one byte per BSTR character. Latin1 preserves
            # exactly those byte values; ANSI translation would corrupt the PE.
            $chunk = [string]$record.ReadStream(1, 65536, 1)
            if ($chunk.Length -gt 0) {
                $bytes = [Text.Encoding]::GetEncoding(28591).GetBytes($chunk)
                $output.Write($bytes, 0, $bytes.Length)
            }
        } while ($chunk.Length -gt 0)
        if ($null -ne $view.Fetch()) { throw 'REFUSED: MSI stream is ambiguous.' }
    }
    finally {
        if ($output) { $output.Dispose() }
        try { $null = $view.Close() } catch { }
        foreach ($item in @($record,$view)) {
            if ($null -ne $item -and [Runtime.InteropServices.Marshal]::IsComObject($item)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item)
            }
        }
    }
}

function Test-MpCompanionHelperBytes {
    param($Database, $Features)
    $taskRoot = Join-Path ([IO.Path]::GetTempPath()) ('MilepostHelperProof-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $taskRoot
    $companion = Join-Path $taskRoot 'WestyDesktopExe'
    $helper = Join-Path $taskRoot 'helper.exe'
    $cab = Join-Path $taskRoot 'payload.cab'
    $agent = Join-Path $taskRoot 'EightWestAgentExe'
    try {
        Write-MpMsiStream -Database $Database -Query "SELECT ``Data`` FROM ``Binary`` WHERE ``Name``='CompanionUpdateHelper'" -Destination $helper
        Write-MpMsiStream -Database $Database -Query "SELECT ``Data`` FROM ``_Streams`` WHERE ``Name``='core.cab'" -Destination $cab
        & (Join-Path $env:SystemRoot 'System32\expand.exe') '-F:EightWestAgentExe' $cab $taskRoot | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $agent -PathType Leaf)) { throw 'REFUSED: cannot extract exact Agent cabinet member for helper provenance.' }
        & (Join-Path $env:SystemRoot 'System32\expand.exe') '-F:WestyDesktopExe' $cab $taskRoot | Out-Null
        if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $agent).Hash.ToLowerInvariant() -cne $Features.agent_exe_sha256 -or
            (Get-FileHash -LiteralPath $companion).Hash.ToLowerInvariant() -cne $Features.companion_exe_sha256) { throw 'REFUSED: packaged executable hashes differ from the core seal.' }
        if ((Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash) {
            throw 'REFUSED: lifecycle Binary helper differs from the packaged Agent executable.'
        }
    }
    finally {
        # Three exact proof files; never install the MSI or recursively remove a
        # computed folder. Unexpected contents remain visible as a failure.
        foreach ($file in @($helper,$cab,$agent,$companion)) { if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file } }
        [IO.Directory]::Delete($taskRoot, $false)
    }
}

# The manifest names the digest of every part. Read all of them back out of the package and compare.
function Test-MpFronteraConsoleBytes {
    param($Database)
    $taskRoot = Join-Path ([IO.Path]::GetTempPath()) ('MilepostConsoleProof-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $taskRoot, (Join-Path $taskRoot 'manifest')
    $cab = Join-Path $taskRoot 'payload.cab'
    try {
        Write-MpMsiStream -Database $Database -Query "SELECT ``Data`` FROM ``_Streams`` WHERE ``Name``='core.cab'" -Destination $cab
        foreach ($name in 'EightWestAgentExe','FronteraPeerExe','FronteraConsoleExe','FronteraConsoleManifest','FronteraConsoleCatalog','FronteraSodiumLicense','FronteraDll','FronteraExe','FronteraIndex','FronteraMain','FronteraStyle') {
            & (Join-Path $env:SystemRoot 'System32\expand.exe') "-F:$name" $cab $taskRoot | Out-Null
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $taskRoot $name) -PathType Leaf)) { throw "REFUSED: cannot extract $name." }
        }
        $manifest = Join-Path $taskRoot 'manifest\frontera-console.json'
        Move-Item -LiteralPath (Join-Path $taskRoot 'FronteraConsoleManifest') -Destination $manifest
        $digests = @{}
        foreach ($part in @('agent','EightWestAgentExe'), @('peer','FronteraPeerExe'), @('helper','FronteraConsoleExe')) {
            $digests[$part[0]] = (Get-FileHash -LiteralPath (Join-Path $taskRoot $part[1]) -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $desktop = @{}
        foreach ($part in @('desktop','FronteraExe'), @('index','FronteraIndex'), @('main','FronteraMain'), @('style','FronteraStyle')) {
            $desktop[$part[0]] = (Get-FileHash -LiteralPath (Join-Path $taskRoot $part[1]) -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        Assert-MpVerifier (Join-Path $taskRoot 'FronteraDll')
        $expected = Get-MpFronteraConsoleManifest -Agent $digests.agent -Peer $digests.peer -Helper $digests.helper -Desktop $desktop
        if ([IO.File]::ReadAllText($manifest) -cne $expected -or (Get-Item -LiteralPath $manifest).Length -ne $expected.Length) {
            throw 'REFUSED: the Frontera component manifest does not describe the packaged programs.'
        }
        $catalog = Join-Path $taskRoot 'frontera-console.cat'
        Move-Item -LiteralPath (Join-Path $taskRoot 'FronteraConsoleCatalog') -Destination $catalog
        $vouched = Test-FileCatalog -CatalogFilePath $catalog -Path (Split-Path $manifest) -Detailed
        if ([string]$vouched.Status -cne 'Valid' -or [string]$vouched.HashAlgorithm -cne 'SHA256' -or $vouched.CatalogItems.Count -ne 1) {
            throw 'REFUSED: the catalog does not vouch for exactly this component manifest.'
        }
        if ([IO.File]::ReadAllText((Join-Path $taskRoot 'FronteraSodiumLicense')) -notmatch 'ISC License[\s\S]+Frank Denis') { throw 'REFUSED: the libsodium license is missing.' }
    }
    finally { Remove-Item -LiteralPath $taskRoot -Recurse -Force }
}

function Test-MpFronteraConsoleService {
    param($Database)
    $service = @(Get-MpMsiRows $Database 'SELECT `Name`,`ServiceType`,`StartType`,`ErrorControl`,`LoadOrderGroup`,`Dependencies`,`StartName`,`Password`,`Arguments`,`Component_` FROM `ServiceInstall` WHERE `ServiceInstall`=''svcFronteraPeer''')
    # 32769: normal error control, and the installation fails without the service.
    if ($service.Count -ne 1 -or ($service[0].Values -join '|') -cne 'EightWestFronteraPeer|16|3|32769|||NT AUTHORITY\LocalService|||cmpFronteraPeer') {
        throw 'REFUSED: the Frontera media service must be its own on-demand LocalService process without dependencies or arguments.'
    }
    # On install and on reinstall (5), the kind of service identity (5) is one of its own (1). Windows gives no TLS to a restricted one.
    # And it gets exactly the one privilege (6) that every process has.
    $sid = @(Get-MpMsiRows $Database 'SELECT `Name`,`Event`,`ConfigType`,`Argument`,`Component_` FROM `MsiServiceConfig`')
    $sid = @($sid | ForEach-Object { $_.Values -join '|' } | Sort-Object)
    if (($sid -join ';') -cne 'EightWestFronteraPeer|5|5|1|cmpFronteraPeer;EightWestFronteraPeer|5|6|SeChangeNotifyPrivilege|cmpFronteraPeer') { throw 'REFUSED: the Frontera media service needs its own service identity.' }
    # 162: stop on install and on uninstall, remove on uninstall. Never start.
    $control = @(Get-MpMsiRows $Database 'SELECT `Name`,`Event`,`Arguments`,`Wait`,`Component_` FROM `ServiceControl` WHERE `ServiceControl`=''svcFronteraPeerControl''')
    if ($control.Count -ne 1 -or ($control[0].Values -join '|') -cne 'EightWestFronteraPeer|162||1|cmpFronteraPeer') { throw 'REFUSED: the installer must stop and remove the Frontera media service and never start it.' }
    $recovery = @(Get-MpMsiRows $Database 'SELECT `ServiceName` FROM `Wix4ServiceConfig`')
    if ($recovery.Count -ne 1 -or $recovery[0].Values[0] -cne 'EightWestAgent') { throw 'REFUSED: only the Agent itself has recovery actions.' }
    if (@(Get-MpMsiRows $Database 'SELECT `Name` FROM `_Tables` WHERE `Name`=''MsiServiceConfigFailureActions''').Count -ne 0) { throw 'REFUSED: no service may get recovery actions from this table.' }
    $rights = @(Get-MpMsiRows $Database 'SELECT `Table` FROM `MsiLockPermissionsEx`')
    if ($rights.Count -ne 1 -or $rights[0].Values[0] -cne 'Registry') { throw 'REFUSED: the Frontera folder keeps the rights that it inherits.' }
}

function Test-MilepostMsi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Version = '',
        [switch]$FronteraConsole
    )

    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    if ([IO.Path]::GetExtension($resolved) -ine '.msi') {
        throw "Milepost package validation requires an .msi file: $resolved"
    }

    $installer = $null
    $database = $null
    $summary = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($resolved, 0)
        $summary = $database.SummaryInformation(0)
        $template = [string]$summary.Property(7)
        if ($template -notmatch '^x64(?:;|$)') {
            throw "REFUSED: $resolved is not an x64 MSI (SummaryInformation Template='$template')."
        }

        $productVersion = Get-MpMsiScalar -Database $database `
            -Query "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'"
        if (-not [string]::IsNullOrWhiteSpace($Version)) {
            $want = $Version.Trim()
            if (($want -split '\.').Count -eq 3) { $want += '.0' }
            if ($productVersion -cne $want) {
                throw "REFUSED: MSI ProductVersion '$productVersion' does not equal expected '$want'."
            }
        }

        # A same-version repair or change of product code uses the existing major-upgrade rules, inside the transaction.
        # MSI ignores the fourth version component. Reject lower first-three versions as before.
        $upgrade = @(Get-MpMsiRows -Database $database -Query 'SELECT `VersionMin`,`VersionMax`,`Attributes`,`ActionProperty` FROM `Upgrade`')
        $replace = @($upgrade | Where-Object { $_.Values[3] -ceq 'WIX_UPGRADE_DETECTED' })
        $newer = @($upgrade | Where-Object { $_.Values[3] -ceq 'WIX_DOWNGRADE_DETECTED' })
        if ($replace.Count -ne 1 -or $replace[0].Values[1] -cne $productVersion -or
            ([int]$replace[0].Values[2] -band 512) -eq 0 -or ([int]$replace[0].Values[2] -band 2) -ne 0 -or
            $newer.Count -ne 1 -or $newer[0].Values[0] -cne $productVersion -or
            ([int]$newer[0].Values[2] -band 256) -ne 0 -or ([int]$newer[0].Values[2] -band 2) -eq 0) {
            throw 'REFUSED: MSI must replace same-version media and detect strictly newer products.'
        }
        $initialize = [int](Get-MpMsiScalar -Database $database -Query "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='InstallInitialize'")
        $remove = [int](Get-MpMsiScalar -Database $database -Query "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='RemoveExistingProducts'")
        $process = [int](Get-MpMsiScalar -Database $database -Query "SELECT ``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action``='ProcessComponents'")
        if ($remove -le $initialize -or $remove -ge $process) { throw 'REFUSED: old-product removal must remain inside the new install transaction before component changes.' }
        $sequenceRows = @(Get-MpMsiRows -Database $database -Query 'SELECT `Action`,`Condition`,`Sequence` FROM `InstallExecuteSequence`')
        $sequenceByName = @{}
        foreach ($row in $sequenceRows) {
            if ($sequenceByName.ContainsKey($row.Values[0])) { throw 'REFUSED: duplicate installer action.' }
            $sequenceByName[$row.Values[0]] = $row
        }
        $orderedActions = @('CloseCompanionBeforeCost','CostInitialize','FileCost','CostFinalize','InstallValidate',
            'InstallInitialize','CheckRemoteMaintenance','CloseCompanionBeforeMaintenance','InstallExecute','RemoveExistingProducts',
            'ProcessComponents','StopServices','DeleteServices','RemoveFiles','InstallFiles','WriteRegistryValues',
            'StageReceiptSource','StartServices','ConfirmAgentStart','MarkInstallCommitted','InstallFinalize')
        $previousSequence = -1
        $uninstallOnly = 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'
        $propertyAction = 'SetMpModuleStorePath'
        $removeAction = 'Wix4RemoveFoldersEx_X64'
        if (-not $sequenceByName.ContainsKey($propertyAction) -or -not $sequenceByName.ContainsKey($removeAction) -or
            $sequenceByName[$propertyAction].Values[1] -cne $uninstallOnly -or
            [int]$sequenceByName[$propertyAction].Values[2] -ge [int]$sequenceByName[$removeAction].Values[2] -or
            [int]$sequenceByName[$removeAction].Values[2] -ge [int]$sequenceByName['CostInitialize'].Values[2]) {
            throw 'REFUSED: fixed module store removal must be prepared only for uninstall, before costing.'
        }
        $setter = @(Get-MpMsiRows -Database $database -Query "SELECT ``Type``,``Source``,``Target`` FROM ``CustomAction`` WHERE ``Action``='SetMpModuleStorePath'")
        if ($setter.Count -ne 1 -or [int]$setter[0].Values[0] -ne 51 -or $setter[0].Values[1] -cne 'MpModuleStorePath' -or
            $setter[0].Values[2] -cne '[ProgramFiles64Folder]8 West IT\Agent\modules\') {
            throw 'REFUSED: module removal needs the private property and exact Program Files path.'
        }
        $removals = @(Get-MpMsiRows -Database $database -Query 'SELECT * FROM `Wix4RemoveFolderEx`')
        if ($removals.Count -ne 1 -or $removals[0].Values[1] -cne 'cmpAgentExe' -or
            $removals[0].Values[2] -cne 'MpModuleStorePath' -or [int]$removals[0].Values[3] -ne 2 -or
            $removals[0].Values[4] -cne $uninstallOnly) { throw 'REFUSED: expected exactly one uninstall-only module store row.' }
        $emptyFolders = @(Get-MpMsiRows -Database $database -Query 'SELECT `Directory_` FROM `CreateFolder` WHERE `Component_`=''cmpAgentExe''')
        if ($emptyFolders.Count -ne 2 -or (Compare-Object @('INSTALLFOLDER','CompanyDir') @($emptyFolders | ForEach-Object { $_.Values[0] })) -or
            [int]$sequenceByName['RemoveFolders'].Values[2] -le [int]$sequenceByName['RemoveFiles'].Values[2]) {
            throw 'REFUSED: expected empty install and vendor folder removal after file removal.'
        }
        foreach ($action in $orderedActions) {
            if (-not $sequenceByName.ContainsKey($action)) { throw "REFUSED: missing lifecycle sequence action $action." }
            $number = [int]$sequenceByName[$action].Values[2]
            if ($number -le $previousSequence) { throw 'REFUSED: Companion exit must actually execute before old-product/service/file changes.' }
            $previousSequence = $number
        }
        if ($sequenceByName.CloseCompanionBeforeMaintenance.Values[1] -cne 'NOT UPGRADINGPRODUCTCODE' -or
            $sequenceByName.CloseCompanionBeforeCost.Values[1] -cne 'NOT UPGRADINGPRODUCTCODE') {
            throw 'REFUSED: nested old-product uninstall must skip the lifecycle close action.'
        }

        $directories = @(Get-MpMsiRows -Database $database `
            -Query 'SELECT `Directory`,`Directory_Parent`,`DefaultDir` FROM `Directory`')
        $parents = @{}
        foreach ($row in $directories) {
            $parents[[string]$row.Values[0]] = [string]$row.Values[1]
        }
        if (-not $parents.ContainsKey('INSTALLFOLDER')) {
            throw 'REFUSED: MSI has no INSTALLFOLDER directory.'
        }
        $cursor = 'INSTALLFOLDER'
        $seen = @{}
        $usesProgramFiles64 = $false
        while (-not [string]::IsNullOrWhiteSpace($cursor) -and -not $seen.ContainsKey($cursor)) {
            $seen[$cursor] = $true
            if ($cursor -eq 'ProgramFilesFolder' -or $cursor -eq 'ProgramFiles6432Folder') {
                throw "REFUSED: INSTALLFOLDER resolves through non-canonical $cursor."
            }
            if ($cursor -eq 'ProgramFiles64Folder') { $usesProgramFiles64 = $true; break }
            if (-not $parents.ContainsKey($cursor)) { break }
            $cursor = [string]$parents[$cursor]
        }
        if (-not $usesProgramFiles64) {
            throw 'REFUSED: INSTALLFOLDER does not resolve through ProgramFiles64Folder.'
        }

        $components = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Component``,``Attributes`` FROM ``Component`` WHERE ``Directory_``='INSTALLFOLDER'")
        if ($components.Count -lt 1) { throw 'REFUSED: MSI has no INSTALLFOLDER components.' }
        foreach ($row in $components) {
            $attributes = [int]$row.Values[1]
            if (($attributes -band 256) -eq 0) {
                throw "REFUSED: component '$($row.Values[0])' is not marked 64-bit (Attributes=$attributes)."
            }
        }

        if ($parents['WESTYFOLDER'] -ne 'INSTALLFOLDER') {
            throw 'REFUSED: Westy must be installed below the protected agent directory.'
        }
        $westyComponents = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Component``,``Attributes`` FROM ``Component`` WHERE ``Directory_``='WESTYFOLDER'")
        if ($westyComponents.Count -ne 5) { throw 'REFUSED: incomplete Westy executable/runtime components.' }
        foreach ($row in $westyComponents) {
            if (([int]$row.Values[1] -band 256) -eq 0) { throw 'REFUSED: a Westy component is not 64-bit.' }
        }
        $takeover = @(Get-MpMsiRows $database "SELECT ``UpgradeCode``,``VersionMax``,``Attributes`` FROM ``Upgrade`` WHERE ``ActionProperty``='MP_LEGACY_HELPER'")
        if ($takeover.Count -ne 1 -or $takeover[0].Values[0] -ine '{F53D597C-7D26-49FF-ABFE-8F630B069BDB}' -or
            $takeover[0].Values[1] -cne '0.1.27' -or ([int]$takeover[0].Values[2] -band 514) -ne 512) { throw 'REFUSED: helper takeover missing.' }
        $guard = @(Get-MpMsiRows $database "SELECT ``Type``,``Source``,``Target`` FROM ``CustomAction`` WHERE ``Action``='CheckRemoteMaintenance'")
        if ($guard.Count -ne 1 -or ($guard[0].Values -join '|') -cne '3074|CompanionUpdateHelper|--check-remote-maintenance' -or
            (Get-MpMsiScalar $database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='REBOOT'") -cne 'ReallySuppress') { throw 'REFUSED: unsafe maintenance.' }
        if ($parents['FRONTERAFOLDER'] -cne 'INSTALLFOLDER' -or $parents['FRONTERAUI'] -cne 'FRONTERAFOLDER') { throw 'REFUSED: wrong Frontera directories.' }
        $coreFiles = [ordered]@{
            cmpAgentExe = @('EightWestAgentExe','EightWestAgent.exe')
            cmpFronteraHost = @('FronteraExe','Frontera.exe')
            cmpFronteraDll = @('FronteraDll','BouncyCastle.Cryptography.dll')
            cmpFronteraUiIndex = @('FronteraIndex','index.html')
            cmpFronteraUiMain = @('FronteraMain','main.js')
            cmpFronteraUiStyle = @('FronteraStyle','style.css')
            cmpSharpSnmpLib = @('SharpSnmpLibDll','SharpSnmpLib.dll')
            cmpWestyDesktop = @('WestyDesktopExe', 'WestyDesktop.exe')
            cmpWestyConfig = @('WestyDesktopConfig', 'WestyDesktop.exe.config')
            cmpWestyWebViewCore = @('WestyWebViewCore', 'Microsoft.Web.WebView2.Core.dll')
            cmpWestyWebViewForms = @('WestyWebViewForms', 'Microsoft.Web.WebView2.WinForms.dll')
            cmpWestyWebViewLoader = @('WestyWebViewLoader', 'WebView2Loader.dll')
            cmpCodexLicense = @('CodexRuntimeLicense', 'LICENSE')
            cmpCodexNotice = @('CodexRuntimeNotice', 'NOTICE')
            cmpCuaLicense = @('CuaRuntimeLicense', 'CUA-LICENSE.txt')
            cmpCuaNotice = @('CuaRuntimeNotice', 'CUA-NOTICE.txt')
        }
        if ($FronteraConsole) {
            $coreFiles.cmpFronteraPeer = @('FronteraPeerExe', 'Frontera.Peer.exe')
            $coreFiles.cmpFronteraConsole = @('FronteraConsoleExe', 'Frontera.Console.exe')
            $coreFiles.cmpFronteraConsoleManifest = @('FronteraConsoleManifest', 'frontera-console.json')
            $coreFiles.cmpFronteraConsoleCatalog = @('FronteraConsoleCatalog', 'frontera-console.cat')
            $coreFiles.cmpFronteraSodiumLicense = @('FronteraSodiumLicense', 'libsodium-LICENSE.txt')
            if ($parents['FRONTERAFOLDER'] -cne 'INSTALLFOLDER') { throw 'REFUSED: Frontera must use the protected agent directory.' }
            $fronteraDirectory = Get-MpMsiScalar -Database $database -Query "SELECT ``DefaultDir`` FROM ``Directory`` WHERE ``Directory``='FRONTERAFOLDER'"
            if (($fronteraDirectory -split '\|')[-1] -cne 'Frontera') { throw 'REFUSED: Frontera folder name changed.' }
            $fronteraComponents = @(Get-MpMsiRows -Database $database -Query "SELECT ``Component``,``Attributes`` FROM ``Component`` WHERE ``Directory_``='FRONTERAFOLDER'")
            foreach ($row in $fronteraComponents) { if (([int]$row.Values[1] -band 256) -eq 0) { throw 'REFUSED: a Frontera component is not x64.' } }
        }
        if ($parents['RUNTIMEFOLDER'] -cne 'INSTALLFOLDER') { throw 'REFUSED: execution runtime must use the protected agent directory.' }
        $runtimeComponents = @(Get-MpMsiRows -Database $database -Query "SELECT ``Component``,``Attributes`` FROM ``Component`` WHERE ``Directory_``='RUNTIMEFOLDER'")
        if ($runtimeComponents.Count -ne 2) { throw 'REFUSED: incomplete pinned execution runtime or license files.' }
        if (Compare-Object @($runtimeComponents | ForEach-Object { $_.Values[0] } | Sort-Object) @('cmpCodexLicense','cmpCodexNotice')) {
            throw 'REFUSED: unexpected execution runtime components.'
        }
        $runtimeDirectory = Get-MpMsiScalar -Database $database -Query "SELECT ``DefaultDir`` FROM ``Directory`` WHERE ``Directory``='RUNTIMEFOLDER'"
        if (($runtimeDirectory -split '\|')[-1] -cne 'Runtime') { throw 'REFUSED: execution runtime folder name changed.' }
        foreach ($row in $runtimeComponents) {
            if (([int]$row.Values[1] -band 256) -eq 0) { throw 'REFUSED: runtime component is not x64.' }
        }
        if ($parents['CUAFOLDER'] -cne 'INSTALLFOLDER') { throw 'REFUSED: Cua must use the protected agent directory.' }
        $cuaComponents = @(Get-MpMsiRows -Database $database -Query "SELECT ``Component``,``Attributes`` FROM ``Component`` WHERE ``Directory_``='CUAFOLDER'")
        if ($cuaComponents.Count -ne 2 -or (Compare-Object @($cuaComponents | ForEach-Object { $_.Values[0] } | Sort-Object) @('cmpCuaLicense','cmpCuaNotice'))) { throw 'REFUSED: Cua payload or license inventory changed.' }
        $cuaDirectory = Get-MpMsiScalar -Database $database -Query "SELECT ``DefaultDir`` FROM ``Directory`` WHERE ``Directory``='CUAFOLDER'"
        if (($cuaDirectory -split '\|')[-1] -cne 'Cua') { throw 'REFUSED: Cua folder name changed.' }
        foreach ($row in $cuaComponents) { if (([int]$row.Values[1] -band 256) -eq 0) { throw 'REFUSED: Cua component is not x64.' } }
        # Component count alone does not prove that the installable feature owns
        # each file. Check the real keypaths, conditions and feature membership.
        $feature = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Level``,``Attributes`` FROM ``Feature`` WHERE ``Feature``='MainFeature'")
        if ($feature.Count -ne 1 -or $feature[0].Values[0] -ne '1' -or $feature[0].Values[1] -ne '0') {
            throw 'REFUSED: the Agent and Westy feature must be selected for a local default install.'
        }
        $fileRows = @(Get-MpMsiRows $database 'SELECT `File`,`FileName` FROM `File`')
        $allComponents = @(Get-MpMsiRows $database 'SELECT `Component`,`Directory_` FROM `Component`')
        $expectedComponents = @($coreFiles.Keys) + 'cmpRegConfig'
        if ($fileRows.Count -ne $coreFiles.Count -or $allComponents.Count -ne $expectedComponents.Count -or
            (Compare-Object -CaseSensitive $expectedComponents @($allComponents | ForEach-Object { $_.Values[0] }))) {
            throw "REFUSED: core requires exactly $($coreFiles.Count) files and the $($expectedComponents.Count) specified components."
        }
        $services = @(Get-MpMsiRows $database 'SELECT `Name` FROM `ServiceInstall`' | ForEach-Object { $_.Values[0] } | Sort-Object)
        $expectedServices = if ($FronteraConsole) { 'EightWestAgent|EightWestFronteraPeer' } else { 'EightWestAgent' }
        if (($services -join '|') -cne $expectedServices) { throw 'REFUSED: the package installs other services than expected.' }
        if ($FronteraConsole) { Test-MpFronteraConsoleService -Database $database }
        foreach ($row in $allComponents) {
            $expectedDirectory = switch -Regex ($row.Values[0]) {
                '^cmpWesty' { 'WESTYFOLDER' }
                '^cmpCodex' { 'RUNTIMEFOLDER' }
                '^cmpCua'   { 'CUAFOLDER' }
                '^cmpFronteraUi' { 'FRONTERAUI' }
                '^cmpFrontera(?!Ui)' { 'FRONTERAFOLDER' }
                default     { 'INSTALLFOLDER' }
            }
            if ($row.Values[1] -cne $expectedDirectory) { throw "REFUSED: wrong directory for $($row.Values[0])." }
        }
        if (@(Get-MpMsiRows $database 'SELECT `Feature` FROM `Feature`').Count -ne 1 -or
            (Get-MpMsiScalar $database "SELECT ``Feature_`` FROM ``FeatureComponents`` WHERE ``Component_``='cmpRegConfig'") -cne 'MainFeature') {
            throw 'REFUSED: core must have one feature containing the registry configuration.'
        }
        foreach ($component in $coreFiles.Keys) {
            $expected = $coreFiles[$component]
            $file = @(Get-MpMsiRows -Database $database `
                -Query "SELECT ``File``,``FileName`` FROM ``File`` WHERE ``Component_``='$component'")
            $member = @(Get-MpMsiRows -Database $database `
                -Query "SELECT ``Feature_`` FROM ``FeatureComponents`` WHERE ``Component_``='$component'")
            $keypath = @(Get-MpMsiRows -Database $database `
                -Query "SELECT ``Condition``,``KeyPath`` FROM ``Component`` WHERE ``Component``='$component'")
            if ($file.Count -ne 1 -or $file[0].Values[0] -cne $expected[0] -or
                ($file[0].Values[1] -split '\|')[-1] -cne $expected[1] -or
                $member.Count -ne 1 -or $member[0].Values[0] -cne 'MainFeature' -or
                $keypath.Count -ne 1 -or $keypath[0].Values[0] -ne '' -or $keypath[0].Values[1] -cne $expected[0]) {
                throw "REFUSED: Core payload $component must have its exact file, unconditional keypath and MainFeature membership."
            }
        }
        $stage = @(Get-MpMsiRows $database "SELECT ``Type``,``Source``,``Target`` FROM ``CustomAction`` WHERE ``Action``='StageReceiptSource'")
        if ($stage.Count -ne 1 -or ($stage[0].Values -join '|') -cne '3074|CompanionUpdateHelper|--stage-receipt-source' -or
            $sequenceByName.StageReceiptSource.Values[1] -cne 'NOT (REMOVE~="ALL") AND NOT UPGRADINGPRODUCTCODE') {
            throw 'REFUSED: installer must stage the private receipt source before service startup.'
        }
        foreach ($entry in @(@('EnrollToken','[ENROLLTOKEN]'), @('InstallSource','[OriginalDatabase]'),
                @('ReceiptSource','pending'), @('VerifiedInstaller','pending'))) {
            $name, $expectedValue = $entry
            $intakeRows = @(Get-MpMsiRows $database "SELECT ``Root``,``Key``,``Value``,``Component_`` FROM ``Registry`` WHERE ``Name``='$name'")
            if ($intakeRows.Count -ne 1 -or $intakeRows[0].Values[0] -cne '2' -or
                $intakeRows[0].Values[1] -cne 'SOFTWARE\8WestIT\Agent' -or $intakeRows[0].Values[2] -cne $expectedValue -or
                $intakeRows[0].Values[3] -cne 'cmpRegConfig') { throw "REFUSED: unexpected $name registry row." }
        }
        foreach ($property in 'SecureCustomProperties','MsiHiddenProperties') {
            $list = Get-MpMsiScalar $database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$property'"
            if (($list -split ';') -cnotcontains 'ENROLLTOKEN') { throw "REFUSED: ENROLLTOKEN must appear in $property." }
        }
        $run = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Root``,``Key``,``Name``,``Value`` FROM ``Registry`` WHERE ``Component_``='cmpWestyDesktop'")
        if ($run.Count -ne 1 -or $run[0].Values[0] -ne '2' -or
            $run[0].Values[1] -ne 'Software\Microsoft\Windows\CurrentVersion\Run' -or
            $run[0].Values[2] -ne '8WestWesty' -or $run[0].Values[3] -ne '"[#WestyDesktopExe]" --background') {
            throw 'REFUSED: Westy logon startup must use the ordinary Explorer Run entry.'
        }
        $shortcut = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Directory_``,``Component_``,``Target``,``Arguments``,``WkDir`` FROM ``Shortcut`` WHERE ``Shortcut``='WestyStartMenu'")
        if ($shortcut.Count -ne 1 -or ($shortcut[0].Values -join '|') -cne
            'ProgramMenuFolder|cmpWestyDesktop|MainFeature|--show|WESTYFOLDER') {
            throw 'REFUSED: the Westy Start menu shortcut must visibly open the packaged companion.'
        }
        $westyServices = @(Get-MpMsiRows -Database $database `
            -Query "SELECT ``Name`` FROM ``ServiceInstall`` WHERE ``Component_``='cmpWestyDesktop'")
        if ($westyServices.Count -ne 0) { throw 'REFUSED: Westy must not be a Windows service.' }

        $customActions = @(Get-MpMsiRows -Database $database `
            -Query 'SELECT `Action`,`Source`,`Target` FROM `CustomAction`')
        $closeAction = @(Get-MpMsiRows -Database $database -Query "SELECT ``Type``,``Source``,``Target`` FROM ``CustomAction`` WHERE ``Action``='CloseCompanionBeforeMaintenance'")
        $preCostAction = @(Get-MpMsiRows -Database $database -Query "SELECT ``Type``,``Source``,``Target`` FROM ``CustomAction`` WHERE ``Action``='CloseCompanionBeforeCost'")
        if ($preCostAction.Count -ne 1 -or ($preCostAction[0].Values -join '|') -cne '2|CompanionUpdateHelper|--close-companion-before-cost') {
            throw 'REFUSED: pre-cost exit must be a checked synchronous immediate Binary EXE using the actual caller.'
        }
        if ($closeAction.Count -ne 1 -or ($closeAction[0].Values -join '|') -cne '3074|CompanionUpdateHelper|--close-companion-for-update') {
            throw 'REFUSED: lifecycle close must be a checked synchronous deferred non-impersonating incoming Binary EXE.'
        }
        $flatActions = (($customActions | ForEach-Object { $_.Values -join '|' }) -join "`n")
        if ($flatActions -match '_X86') {
            throw 'REFUSED: MSI contains an x86 WiX custom action/helper.'
        }
        if ($flatActions -match 'CodexRuntime|codex\.exe|exec-server|CuaRuntime|cua-driver\.exe') { throw 'REFUSED: installer cannot launch or modify the execution runtime.' }
        if ($flatActions -notmatch 'Wix4ExecServiceConfig_X64') {
            throw 'REFUSED: MSI does not contain the expected x64 WiX service-config action.'
        }

        $media = @(Get-MpMsiRows $database 'SELECT `DiskId`,`LastSequence`,`Cabinet` FROM `Media`')
        if ($media.Count -ne 1 -or ($media[0].Values -join '|') -cne "1|$($coreFiles.Count)|#core.cab") { throw 'REFUSED: expected one embedded core cabinet.' }
        $length = (Get-Item -LiteralPath $resolved).Length
        # Every bridge and both releases must fit the oldest supported core limit.
        if ($length -ge 30000000) { throw "REFUSED: core MSI is $length bytes, limit is under 30,000,000." }
        $seal = @{}
        foreach ($name in 'MP_PACKAGE_SOURCE','MP_PACKAGE_LAYOUT','MP_PACKAGE_FEATURES','MP_PACKAGE_VERSIONS','MP_PACKAGE_MODULES','MP_PACKAGE_PAYLOADS','MSIFASTINSTALL') {
            $seal[$name] = Get-MpMsiScalar $database "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$name'"
        }
        if ($seal.MP_PACKAGE_LAYOUT -cne 'core-v2' -or $seal.MSIFASTINSTALL -cne '7' -or $seal.MP_PACKAGE_SOURCE -cnotmatch '\A[a-f0-9]{40}\z') { throw 'REFUSED: core layout, source or fast-install property.' }
        if ($seal.MP_PACKAGE_PAYLOADS -notmatch '\A\s*\[\s*\]\s*\z') { throw 'REFUSED: core payloads must be an empty array.' }
        $modules = (ConvertFrom-Json ('{"pins":' + $seal.MP_PACKAGE_MODULES + '}')).pins
        $pins = @(Get-MpCoreModules)
        if ($modules -isnot [array] -or $modules.Count -ne 2) { throw 'REFUSED: core needs both module pins.' }
        for ($i=0; $i -lt $pins.Count; $i++) {
            $m = $modules[$i]; $pin = $pins[$i]
            if ((Compare-Object -CaseSensitive @($pin.Keys) @($m.PSObject.Properties.Name)) -or
                $m.name -cne $pin.name -or $m.version -cne $pin.version -or $m.sha256 -cne $pin.sha256 -or
                ($m.bytes -isnot [int] -and $m.bytes -isnot [long]) -or $m.bytes -ne $pin.bytes) { throw "REFUSED: module pin differs for $($pin.name)." }
        }
        $versions = ConvertFrom-Json $seal.MP_PACKAGE_VERSIONS
        $features = ConvertFrom-Json $seal.MP_PACKAGE_FEATURES
        if ((Compare-Object -CaseSensitive @('agent','msi','companion') @($versions.PSObject.Properties.Name)) -or
            $versions.agent -cnotmatch '\A\d+\.\d+\.\d+\z' -or $versions.companion -cnotmatch '\A\d+\.\d+\.\d+\z' -or
            $versions.msi -cne $productVersion -or $versions.msi -cne ($versions.agent + '.0')) { throw 'REFUSED: core version seal.' }
        if ((Compare-Object -CaseSensitive @('included','agent_exe_sha256','companion_exe_sha256','source_inventory_sha256') @($features.PSObject.Properties.Name)) -or
            !(Test-MpCoreIncludedFeatures $features.included)) { throw 'REFUSED: core feature seal.' }
        foreach ($field in 'agent_exe_sha256','companion_exe_sha256','source_inventory_sha256') {
            if ($features.$field -isnot [string] -or $features.$field -cnotmatch '\A[a-f0-9]{64}\z') { throw "REFUSED: invalid sealed $field." }
        }
        Test-MpCompanionHelperBytes -Database $database -Features $features
        if ($FronteraConsole) { Test-MpFronteraConsoleBytes -Database $database }
        return [pscustomobject]@{
            Path = $resolved
            Architecture = 'x64'
            Template = $template
            ProductVersion = $productVersion
            InstallRoot = 'ProgramFiles64Folder'
            Seal = $seal
            ComponentsChecked = $components.Count
        }
    }
    finally {
        foreach ($comObject in @($summary, $database, $installer)) {
            if ($null -ne $comObject -and [Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject)
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result = Test-MilepostMsi -Path $MsiPath -Version $ExpectedVersion -FronteraConsole:$FronteraConsole
    Write-Host ("Milepost MSI validated: {0} architecture={1} version={2} root={3} components={4}" -f `
        $result.Path, $result.Architecture, $result.ProductVersion, $result.InstallRoot, $result.ComponentsChecked) `
        -ForegroundColor Green
}
