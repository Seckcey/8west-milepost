[CmdletBinding()]
param([string]$MainRoot, [string]$CandidateRoot, [string]$OutputDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-PrivateArtifactProof($Receipt, $Signature, [string]$Sha256, [long]$Size,
    [string]$CandidateSha, [string]$Filename) {
    if ($Receipt.mode -cne 'Production' -or $Receipt.signingProvider -cne 'ArtifactSigning' -or
        $Receipt.allVerified -isnot [bool] -or $Receipt.allVerified -ne $true -or $Receipt.buildCommitSha -cne $CandidateSha -or
        @($Receipt.artifacts).Count -ne 1) { throw 'Artifact signing receipt is not the approved production proof.' }
    $a = $Receipt.artifacts[0]
    if ($Signature.Status -cne 'Valid' -or !$Signature.TimestampPresent -or
        $Signature.Publisher -cne '8 West Ventures, LLC' -or
        $a.filename -cne $Filename -or $a.sha256.ToLowerInvariant() -cne $Sha256.ToLowerInvariant() -or
        $a.fileSizeBytes -ne $Size -or $a.certificateThumbprint -cne $Signature.Thumbprint -or
        $a.signingProvider -cne 'ArtifactSigning' -or $a.signatureDigestAlgorithm -cne 'SHA256' -or
        $a.verificationResult -cne 'verified' -or
        [string]::IsNullOrWhiteSpace($a.timestampTimeUtc) -or
        $a.timestampAuthority -cne 'http://timestamp.acs.microsoft.com') { throw 'Actual artifact and signature evidence disagree.' }
    $null = [DateTimeOffset]::Parse($a.timestampTimeUtc)
}

function Assert-PrivatePeerSigners([string]$Agent, [string]$Companion) {
    if ($Agent -cnotmatch '^[A-F0-9]{40}$' -or $Agent -cne $Companion) { throw 'Native peers must have exactly the same trusted signer.' }
}

function Assert-PrivateNoticeProof($Proof) {
    # Closed raw-byte pairs: original Git LF blobs or their exact Windows CRLF checkout.
    # Never normalize actual input or combine independently permitted representations.
    $lfNotices = $Proof.licenseBytes -eq 10926 -and $Proof.noticeBytes -eq 242 -and
        $Proof.licenseSha256 -ceq 'd17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc' -and
        $Proof.noticeSha256 -ceq '9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915'
    $crlfNotices = $Proof.licenseBytes -eq 11127 -and $Proof.noticeBytes -eq 248 -and
        $Proof.licenseSha256 -ceq 'aa5e89edcbbd01fc3fb188a527d8bdc0da5812305cab220c84348c14ea427288' -and
        $Proof.noticeSha256 -ceq '3c505dc54be731583470ef3584e5cb96d60df7add3e7e36294cf4dea8316a5cb'
    if (!$lfNotices -and !$crlfNotices) {
        throw 'Actual upstream notices differ from the exact trusted main byte pairs.'
    }
}

function Get-PrivateNoticeProof([string]$License, [string]$Notice) {
    $proof = [pscustomobject]@{
        licenseSha256=(Get-FileHash -LiteralPath $License -Algorithm SHA256).Hash.ToLowerInvariant()
        noticeSha256=(Get-FileHash -LiteralPath $Notice -Algorithm SHA256).Hash.ToLowerInvariant()
        licenseBytes=(Get-Item -LiteralPath $License).Length;noticeBytes=(Get-Item -LiteralPath $Notice).Length
    }
    Assert-PrivateNoticeProof $proof
    return $proof
}

function Assert-PrivateIconPins([string]$IconSha256, [string]$AvatarSha256) {
    if ($IconSha256 -cne '453899ae368467c6576144ce9c5693e307d95769ce127877a0f3faa0214c5fff' -or
        $AvatarSha256 -cne '5aa937b51bf74a8b468f951cc813423377a80f821c02837fab1ab2d43681a422') { throw 'Reviewed icon source changed.' }
}

function Get-PrivateMsiRows($Database, [string]$Query) {
    $view = $Database.OpenView($Query)
    try {
        $null = $view.Execute()
        while ($null -ne ($record = $view.Fetch())) {
            try {
                $values = @()
                for ($i=1; $i -le $record.FieldCount(); $i++) { $values += [string]$record.StringData($i) }
                [pscustomobject]@{Values=$values}
            } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
        }
    } finally {
        try { $null = $view.Close() } catch { }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

function Get-PrivateMsiModel([string]$Msi) {
    $installer=$null; $database=$null; $summary=$null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database = $installer.OpenDatabase($Msi, 0) # read-only database; never an install/session
        $summary = $database.SummaryInformation(0)
        [pscustomobject]@{
            WordCount=[string]$summary.Property(15)
            Media=@(Get-PrivateMsiRows $database 'SELECT `DiskId`,`LastSequence`,`Cabinet`,`VolumeLabel`,`Source` FROM `Media` ORDER BY `DiskId`')
            Files=@(Get-PrivateMsiRows $database 'SELECT `File`,`FileName`,`FileSize`,`Sequence`,`Attributes` FROM `File` ORDER BY `Sequence`')
            Tables=@(Get-PrivateMsiRows $database 'SELECT `Name` FROM `_Tables`' | ForEach-Object { $_.Values[0] })
            Streams=@(Get-PrivateMsiRows $database 'SELECT `Name` FROM `_Streams`')
        }
    } finally {
        foreach ($item in @($summary,$database,$installer)) {
            if ($null -ne $item -and [Runtime.InteropServices.Marshal]::IsComObject($item)) {
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($item)
            }
        }
    }
}

function Assert-PrivateExactNames($Actual, $Expected) {
    if (@($Actual).Count -ne @($Expected).Count) { throw 'Core MSI payload inventory changed.' }
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Expected) {
        if ($name -isnot [string] -or !$names.Add($name)) { throw 'Ambiguous expected MSI inventory.' }
    }
    foreach ($name in $Actual) {
        if ($name -isnot [string] -or !$names.Remove($name)) { throw 'Core MSI payload inventory changed.' }
    }
}

function Assert-PrivateMsiModel($Model, [System.Collections.IDictionary]$BuildFiles) {
    # Measured from the core MSI, including persistent tables with zero rows.
    $tables = @('Property','Upgrade','LaunchCondition','Media','RegLocator','AppSearch','Signature','CustomAction','Binary','Feature','Icon',
        'Directory','File','CreateFolder','Wix4RemoveFolderEx','RemoveFile','Wix4ServiceConfig','ServiceInstall','ServiceControl','Component',
        'MsiLockPermissionsEx','Registry','Shortcut','FeatureComponents','AdminUISequence','AdminExecuteSequence','AdvtExecuteSequence',
        'InstallUISequence','InstallExecuteSequence','MsiFileHash','_Validation')
    $order=@('EightWestAgentExe','SharpSnmpLibDll','RustDeskSetup','CuaRuntimeLicense','CuaRuntimeNotice',
        'CodexRuntimeLicense','CodexRuntimeNotice','WestyWebViewCore','WestyWebViewForms','WestyWebViewLoader','WestyDesktopExe','WestyDesktopConfig')
    if ($BuildFiles.Contains('FronteraExe')) {
        # Retain the exact old order for the frozen acceptance policy. A fleet bind
        # also has a closed inventory, with contiguous WiX-assigned file sequences.
        $names = @($order | Where-Object { $_ -cne 'RustDeskSetup' }) + @(
            'FronteraExe','FronteraDll','FronteraIndex','FronteraMain','FronteraStyle')
        if ($BuildFiles.Contains('FronteraPeerExe')) {
            $tables += 'MsiServiceConfig'
            $names += 'FronteraConsoleExe','FronteraPeerExe','FronteraConsoleManifest','FronteraConsoleCatalog','FronteraSodiumLicense'
        }
        $order = @($Model.Files | ForEach-Object { $_.Values[0] })
        Assert-PrivateExactNames $order $names
    }
    Assert-PrivateExactNames $Model.Tables $tables
    if ($Model.WordCount -cne '2' -or @($Model.Files).Count -ne $order.Count) { throw 'Core MSI table inventory changed.' }
    Assert-PrivateExactNames @($BuildFiles.Keys) $order
    if (@($Model.Media).Count -ne 1 -or $Model.Media[0].Values.Count -ne 5 -or ($Model.Media[0].Values -join '|') -cne "1|$($order.Count)|#core.cab||") {
        throw 'Core MSI embedded media changed.'
    }
    for ($i=0; $i -lt $order.Count; $i++) {
        $values=@($Model.Files[$i].Values); $built=$BuildFiles[$order[$i]]
        if ($values.Count -ne 5 -or ![string]::Equals($values[0],$order[$i],[StringComparison]::Ordinal) -or
            @($values[1] -split '\|').Count -gt 2 -or ![string]::Equals(($values[1] -split '\|')[-1],$built.Name,[StringComparison]::Ordinal) -or
            ![string]::Equals($values[2],([long]$built.Length).ToString([Globalization.CultureInfo]::InvariantCulture),[StringComparison]::Ordinal) -or
            ![string]::Equals($values[3],($i+1).ToString(),[StringComparison]::Ordinal) -or ![string]::Equals($values[4],'512',[StringComparison]::Ordinal)) { throw 'Core MSI File row changed.' }
    }
    $streams=@($Model.Streams | ForEach-Object {
        if (@($_.Values).Count -ne 1) { throw 'MSI stream row changed.' }; $_.Values[0]
    })
    $expected=@('core.cab','Binary.CompanionUpdateHelper','Icon.WestyDesktop.exe','Binary.Wix4UtilCA_X64',([string][char]5+'SummaryInformation'))
    # Windows Installer's two signature streams are metadata, not cabinet payload.
    # Actual Authenticode/receipt proof is mandatory before this helper in the production body.
    if ($streams.Count -eq 7) { $expected += @(([string][char]5+'DigitalSignature'),([string][char]5+'MsiDigitalSignatureEx')) }
    Assert-PrivateExactNames $streams $expected
}

function ConvertFrom-PrivateArchiveList([string[]]$Lines, [string]$Type) {
    $split=@(for ($i=0; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -ceq '----------') { $i } })
    if ($split.Count -ne 1 -or $split[0] -lt 1) { throw 'Archive listing shape changed.' }
    $types=@($Lines[0..($split[0]-1)] | Where-Object { $_ -cmatch '^Type = ' })
    if ($types.Count -ne 1 -or $types[0] -cne ('Type = '+$Type)) { throw 'Unexpected archive type.' }
    if ($Type -ceq 'Cab') {
        $header=$Lines[0..($split[0]-1)]
        if (@($header | Where-Object { $_ -cmatch '^Volumes = ' }).Count -ne 1 -or
            @($header | Where-Object { $_ -ceq 'Volumes = 1' }).Count -ne 1 -or
            @($header | Where-Object { $_ -cmatch '^Volume Index = ' }).Count -ne 1 -or
            @($header | Where-Object { $_ -ceq 'Volume Index = 0' }).Count -ne 1) { throw 'Spanning cabinet refused.' }
    }
    $body=($Lines[($split[0]+1)..($Lines.Count-1)] -join "`n").Trim([char[]]@([char]10,[char]13))
    if (!$body) { throw 'Empty archive inventory.' }
    foreach ($block in ($body -split '\n\s*\n')) {
        $fields=@{}
        foreach ($line in ($block -split '\n')) {
            if ($line -cnotmatch '\A([^=\r\n]+) = ([^\r\n]*)\z' -or $fields.ContainsKey($Matches[1])) { throw 'Ambiguous archive entry.' }
            $fields[$Matches[1]]=$Matches[2]
        }
        if (!$fields.ContainsKey('Path') -or !$fields.ContainsKey('Size') -or $fields.Size -cnotmatch '\A(?:0|[1-9][0-9]{0,9})\z') {
            throw 'Archive file metadata missing.'
        }
        [pscustomobject]@{Name=$fields.Path;Length=[long]$fields.Size;Attributes=$fields['Attributes'];Folder=$fields['Folder']}
    }
}

function Assert-PrivateArchiveFiles($Rows, [System.Collections.IDictionary]$Expected, [bool]$Cabinet) {
    Assert-PrivateExactNames @($Rows.Name) @($Expected.Keys)
    foreach ($row in $Rows) {
        if ($row.Name -match '[\\/:\x00-\x1f]' -or $row.Name -in @('.','..') -or
            ($null -ne $Expected[$row.Name] -and $row.Length -ne $Expected[$row.Name]) -or
            ($null -ne $row.Folder -and $row.Folder -cne '-') -or
            ($Cabinet -and $row.Attributes -cne 'A')) { throw 'Ambiguous or nested MSI payload.' }
    }
}

function Assert-PrivateRegularFile([string]$Path) {
    $file=Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'MSI payload must be a regular file.' }
    for ($parent=$file.Directory; $null -ne $parent; $parent=$parent.Parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'MSI payload parent is a reparse point.' }
    }
    return $file
}

function Assert-PrivateExtractedFiles([string]$Directory, [System.Collections.IDictionary]$Expected) {
    $entries=@(Get-ChildItem -LiteralPath $Directory -Force -Recurse)
    Assert-PrivateExactNames @($entries.Name) @($Expected.Keys)
    foreach ($entry in $entries) {
        $file=Assert-PrivateRegularFile $entry.FullName
        if ($file.DirectoryName -cne $Directory -or $file.Length -ne $Expected[$file.Name]) { throw 'Ambiguous or nested MSI payload.' }
    }
    return $entries
}

function Get-PrivateMsiPayload([string]$Msi, [System.Collections.IDictionary]$Payload, [string]$SevenZip, [string]$Destination) {
    $msiFile=Assert-PrivateRegularFile $Msi; $null=Assert-PrivateRegularFile $SevenZip
    $before=(Get-FileHash -LiteralPath $Msi -Algorithm SHA256).Hash
    $buildFiles=@{}
    foreach ($entry in $Payload.GetEnumerator()) { $buildFiles[$entry.Key]=Assert-PrivateRegularFile $entry.Value }
    $model=Get-PrivateMsiModel $Msi
    Assert-PrivateMsiModel $model $buildFiles
    $listing=@(& $SevenZip l -slt $Msi)
    if ($LASTEXITCODE -ne 0) { throw 'MSI listing failed.' }
    $outer=@(ConvertFrom-PrivateArchiveList $listing 'Compound')
    $outerNames=@('!Icon','!File','!Media','!Binary','!_Columns','!_Tables','!Feature','!Registry','!Shortcut','!Upgrade',
        '!Property','!RegLocator','!Directory','!Component','!AppSearch','!_StringData','!_StringPool','!_Validation',
        '!MsiFileHash','!CustomAction','!ServiceControl','!ServiceInstall','!LaunchCondition','!AdminUISequence',
        '!CreateFolder','!Wix4RemoveFolderEx','!MsiLockPermissionsEx','!FeatureComponents','!Wix4ServiceConfig','!InstallUISequence','!AdminExecuteSequence','!AdvtExecuteSequence','!InstallExecuteSequence')
    if ($Payload.Contains('FronteraPeerExe')) { $outerNames += '!MsiServiceConfig' }
    $outerNames += @($model.Streams | ForEach-Object { $_.Values[0].Replace([string][char]5,'[5]') })
    $outerExpected=@{}; foreach ($name in $outerNames) { $outerExpected[$name]=$null }
    Assert-PrivateArchiveFiles $outer $outerExpected $false
    if (Test-Path -LiteralPath $Destination) { throw 'MSI extraction directory must be new.' }
    $Destination=[IO.Path]::GetFullPath($Destination)
    $null=New-Item -ItemType Directory -Path $Destination
    $cabRoot=Join-Path $Destination 'cabinets'
    # Select only the single embedded cabinet. Outer tables/signatures are never product files.
    & $SevenZip x $Msi 'core.cab' "-o$cabRoot" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'MSI cabinet extraction failed.' }
    $cabExpected=@{}
    foreach ($name in @('core.cab')) {
        $cab=@($outer | Where-Object Name -CEQ $name)
        if ($cab.Count -ne 1 -or $cab[0].Length -le 0 -or $cab[0].Length -gt $msiFile.Length) { throw 'MSI cabinet size changed.' }
        $cabExpected[$name]=$cab[0].Length
    }
    $null=Assert-PrivateExtractedFiles $cabRoot $cabExpected
    $result=@(); $previous=0
    foreach ($media in $model.Media) {
        $name=$media.Values[2].Substring(1); $last=[int]$media.Values[1]
        $expected=@{}
        foreach ($row in $model.Files) {
            $sequence=[int]$row.Values[3]
            if ($sequence -gt $previous -and $sequence -le $last) { $expected[$row.Values[0]]=[long]$row.Values[2] }
        }
        $cabPath=Join-Path $cabRoot $name
        $listing=@(& $SevenZip l -slt $cabPath)
        if ($LASTEXITCODE -ne 0) { throw 'Cabinet listing failed.' }
        $inner=@(ConvertFrom-PrivateArchiveList $listing 'Cab')
        Assert-PrivateArchiveFiles $inner $expected $true # refuse unsafe/extra names before extracting
        $directory=Join-Path $Destination $name
        & $SevenZip x $cabPath "-o$directory" -y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cabinet payload extraction failed.' }
        $result += @(Assert-PrivateExtractedFiles $directory $expected)
        $previous=$last
    }
    if ($result.Count -ne $Payload.Count) { throw 'Core MSI payload inventory changed.' }
    Assert-PrivateExactNames @($result.Name) @($Payload.Keys)
    if ((Get-FileHash -LiteralPath $Msi -Algorithm SHA256).Hash -cne $before) { throw 'MSI changed during extraction.' }
    return $result
}

function Get-PrivateCoreBuildFiles([string]$CandidateRoot) {
    [ordered]@{
        EightWestAgentExe = (Join-Path $CandidateRoot 'agent/EightWestAgent/bin/Release/net48/EightWestAgent.exe')
        SharpSnmpLibDll = (Join-Path $CandidateRoot 'agent/EightWestAgent/bin/Release/net48/SharpSnmpLib.dll')
        RustDeskSetup = (Join-Path $CandidateRoot 'agent/installer/rustdesk-setup.exe')
        WestyDesktopExe = (Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/WestyDesktop.exe')
        WestyDesktopConfig = (Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/WestyDesktop.exe.config')
        WestyWebViewCore = (Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/Microsoft.Web.WebView2.Core.dll')
        WestyWebViewForms = (Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/Microsoft.Web.WebView2.WinForms.dll')
        WestyWebViewLoader = (Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/runtimes/win-x64/native/WebView2Loader.dll')
        CuaRuntimeLicense = (Join-Path $CandidateRoot 'agent/CuaRuntime/upstream/CUA-LICENSE.txt')
        CuaRuntimeNotice = (Join-Path $CandidateRoot 'agent/CuaRuntime/upstream/CUA-NOTICE.txt')
        CodexRuntimeLicense = (Join-Path $CandidateRoot 'agent/EndpointRuntime/upstream/LICENSE')
        CodexRuntimeNotice = (Join-Path $CandidateRoot 'agent/EndpointRuntime/upstream/NOTICE')
    }
}

function Get-FleetCoreBuildFiles([string]$CandidateRoot, [string]$FronteraRoot, [switch]$Recovery) {
    $files = Get-PrivateCoreBuildFiles $CandidateRoot
    $files.Remove('RustDeskSetup')
    $inventory = [ordered]@{
        FronteraExe='Frontera.exe'; FronteraDll='BouncyCastle.Cryptography.dll'
        FronteraIndex='ui/index.html'; FronteraMain='ui/main.js'; FronteraStyle='ui/style.css'
    }
    if (!$Recovery) {
        $inventory.FronteraPeerExe='Frontera.Peer.exe'
        $inventory.FronteraConsoleExe='Frontera.Console.exe'
        $inventory.FronteraConsoleManifest='frontera-console.json'
        $inventory.FronteraConsoleCatalog='frontera-console.cat'
        $inventory.FronteraSodiumLicense='libsodium-LICENSE.txt'
    }
    foreach ($entry in $inventory.GetEnumerator()) { $files[$entry.Key] = Join-Path $FronteraRoot $entry.Value }
    return $files
}

function Get-PrivatePackagedProof([System.Collections.IDictionary]$Payload, $Extracted) {
    if (@($Extracted).Count -ne $Payload.Count) { throw 'Core MSI payload inventory changed.' }
    Assert-PrivateExactNames @($Extracted.Name) @($Payload.Keys)
    foreach ($entry in $Payload.GetEnumerator()) {
        $packaged = @($Extracted | Where-Object Name -CEQ $entry.Key)
        if ($packaged.Count -ne 1) { throw 'Ambiguous or nested MSI payload.' }
        $null=Assert-PrivateRegularFile $entry.Value
        $null=Assert-PrivateRegularFile $packaged[0].FullName
        $hash = (Get-FileHash -LiteralPath $entry.Value -Algorithm SHA256).Hash
        if ($hash -cne (Get-FileHash -LiteralPath $packaged[0].FullName -Algorithm SHA256).Hash) { throw 'Packaged bytes differ from verified build.' }
        [ordered]@{fileId=$entry.Key;filename=[IO.Path]::GetFileName($entry.Value);sha256=$hash.ToLowerInvariant()}
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    if (!$MainRoot -or !$CandidateRoot -or !$OutputDirectory) { throw 'Pinned source and private output paths are required.' }
    . (Join-Path $MainRoot 'agent/signing/Test-PrivateAcceptanceCandidate.ps1') -MainRoot $MainRoot -CandidateRoot $CandidateRoot
    $policy = Invoke-PrivateAcceptanceAdmission $MainRoot $CandidateRoot
    if (Test-Path -LiteralPath $OutputDirectory) { throw 'Private output must be new and empty.' }
    $agent = Join-Path $CandidateRoot 'agent/EightWestAgent/bin/Release/net48/EightWestAgent.exe'
    $westy = Join-Path $CandidateRoot 'agent/WestyDesktop/bin/Release/net48/WestyDesktop.exe'
    $templates = Join-Path $CandidateRoot 'agent/dist/templates'
    $msi = Join-Path $templates 'agent-template-core.msi'
    $expectedMsi = @('agent-template-core.msi', "agent-template-core-v$($policy.agentVersion).msi")
    if (Compare-Object @((Get-ChildItem -LiteralPath $templates -Filter '*.msi').Name | Sort-Object) @($expectedMsi | Sort-Object)) {
        throw 'Unexpected or missing installer variant.'
    }
    if ((Get-FileHash $msi).Hash -cne (Get-FileHash (Join-Path $templates $expectedMsi[1])).Hash) { throw 'Versioned copy differs.' }
    $expectedProducts = @($policy.agentVersion, $policy.companionVersion)
    $native = @($agent,$westy)
    for ($i = 0; $i -lt 2; $i++) {
        if ((Get-Item -LiteralPath $native[$i]).VersionInfo.ProductVersion -cne "$($expectedProducts[$i])+$($policy.candidateCommit)") {
            throw 'Built native product/source version does not match the exact candidate.'
        }
    }
    & (Join-Path $CandidateRoot 'agent/Test-MilepostMsi.ps1') -MsiPath $msi -ExpectedVersion $policy.msiVersion
    & (Join-Path $CandidateRoot 'agent/signing/Invoke-MilepostAuthenticode.ps1') -Mode Verify -Artifact @($agent,$westy,$msi)
    if ($LASTEXITCODE -ne 0) { throw 'Independent signature verification failed.' }
    $receiptNames = @('receipt-agent-exe.json','receipt-westy-exe.json','receipt-agent-template-core.json')
    $proofs = @()
    $thumbprints = @()
    $files = @($agent,$westy,$msi)
    for ($i = 0; $i -lt $files.Count; $i++) {
        $file = Get-Item -LiteralPath $files[$i]
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Artifact cannot be a reparse point.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
        $actual = [pscustomobject]@{
            Status = [string]$signature.Status
            TimestampPresent = $null -ne $signature.TimeStamperCertificate
            Publisher = $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
            Thumbprint = $signature.SignerCertificate.Thumbprint
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $receiptPath = Join-Path $CandidateRoot "agent/dist/receipts/$($receiptNames[$i])"
        $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        Assert-PrivateArtifactProof $receipt $actual $hash $file.Length $policy.candidateCommit $file.Name
        $thumbprints += $actual.Thumbprint
        $proofs += [ordered]@{filename=$file.Name;sha256=$hash;bytes=$file.Length;signature=$actual;receipt=$receipt}
    }
    Assert-PrivatePeerSigners $thumbprints[0] $thumbprints[1]

    # Read/extract only: never execute Windows Installer on this job or an endpoint.
    $payload = Get-PrivateCoreBuildFiles $CandidateRoot
    $extract = Join-Path $env:RUNNER_TEMP ('private-msi-extract-' + [Guid]::NewGuid().ToString('N'))
    $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
    if (!(Test-Path -LiteralPath $sevenZip)) { throw 'Read-only MSI extractor unavailable.' }
    $extracted = @(Get-PrivateMsiPayload $msi $payload $sevenZip $extract)
    $payloadProof = @(Get-PrivatePackagedProof $payload $extracted)
    & (Join-Path $CandidateRoot 'agent/Test-RustDeskInstaller.ps1') -Path $payload.RustDeskSetup `
        -ExpectedSha256 'F0053229FA2A2459C8B86F326C3E7423018A72F010F9758DC21BE171B112D1B2' | Out-Null
    # Trusted main measures actual files itself, independently of the candidate helper.
    $noticeProof = Get-PrivateNoticeProof $payload.CodexRuntimeLicense $payload.CodexRuntimeNotice
    Assert-PrivateIconPins (Get-FileHash -LiteralPath (Join-Path $CandidateRoot 'agent/WestyDesktop/westy.ico')).Hash.ToLowerInvariant() `
        (Get-FileHash -LiteralPath (Join-Path $CandidateRoot 'portal/public/assets/img/westy-avatar.png')).Hash.ToLowerInvariant()
    & (Join-Path $CandidateRoot 'agent/installer/tests/Test-WestyIcon.ps1') -MsiPath $msi -ExePath $westy
    $null = Invoke-PrivateAcceptanceAdmission $MainRoot $CandidateRoot
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
    Copy-Item -LiteralPath $msi -Destination $OutputDirectory
    foreach ($name in $receiptNames) { Copy-Item -LiteralPath (Join-Path $CandidateRoot "agent/dist/receipts/$name") -Destination $OutputDirectory }
    foreach ($entry in $payload.GetEnumerator()) { Copy-Item -LiteralPath $entry.Value -Destination $OutputDirectory }
    Copy-Item -LiteralPath (Join-Path $env:RUNNER_TEMP 'private-candidate-source.tar') -Destination $OutputDirectory
    Copy-Item -LiteralPath (Join-Path $env:RUNNER_TEMP 'private-candidate-full-source.tar') -Destination $OutputDirectory
    $record = [ordered]@{
        kind='milepost-private-acceptance-artifact';targetComputer='8WV-FRANKIE';variant='core'
        shippingRelease=$false;installationAuthorized=$false;repositoryPrivate=$true
        candidateCommit=$policy.candidateCommit;baseCommit=$policy.baseCommit;workflowMainCommit=$env:GITHUB_SHA
        runId=$env:GITHUB_RUN_ID;runAttempt=$env:GITHUB_RUN_ATTEMPT
        nativeSourceArchiveSha256=$policy.nativeSourceArchiveSha256;sourceArchiveSha256=$policy.milepost.sourceArchiveSha256
        safeharborSourceCommit=$policy.safeharbor.candidateCommit;authorization=$policy
        artifacts=$proofs;packagedPayload=$payloadProof
        executionNotices=$noticeProof
        tools=[ordered]@{extractor=(Get-Item $sevenZip).VersionInfo.FileVersion;dotnet=([string](& dotnet --version));wix=([string](& wix --version))}
    }
    $record | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'private-acceptance-receipt.json') -Encoding utf8
    Write-Host 'Private core artifact verified; nothing installed or published.'
}
