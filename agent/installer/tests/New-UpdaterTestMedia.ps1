# Called only by the disposable Windows runner fixture.
function FileHash([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }

function New-TestSigner([string]$Label) {
    $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Milepost CI $Label" -HashAlgorithm SHA256 @signerParameters
    $public = Join-Path $root "$Label.cer"
    $null = Export-Certificate -Cert $certificate -FilePath $public
    $null = Import-Certificate -FilePath $public -CertStoreLocation Cert:\LocalMachine\Root
    return $certificate
}

function Sign-Fixture([string]$Path, $Certificate) {
    & $signTool sign /fd SHA256 /sha1 $Certificate.Thumbprint $Path
    if ($LASTEXITCODE) { throw "Signing $([IO.Path]::GetFileName($Path)) returned $LASTEXITCODE." }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne $Certificate.Thumbprint) {
        throw "Signature status for $([IO.Path]::GetFileName($Path)) was $($signature.Status), expected Valid and the fixture signer."
    }
}

function New-UpdaterCoreDirective([IO.FileInfo]$File, $Seal, [string]$Source, $ClaimedSigner) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File.FullName
    $leaf = $signature.SignerCertificate
    $signing = [ordered]@{ status=[string]$signature.Status; signerSubject=''; thumbprint=''; digestAlgorithm=''; timestamp=$null }
    if ($leaf) {
        $signing.signerSubject = $leaf.Subject
        $signing.thumbprint = $leaf.Thumbprint
        $signing.digestAlgorithm = 'SHA256'
    }
    $entry = [ordered]@{ filename=$File.Name; bytes=$File.Length; sha256=FileHash $File.FullName; payloads=@(); signature=$signing }
    # These version overrides are for the runner only.
    $catalog = [ordered]@{ schema='milepost.windows-packages.v2'; source_commit=$Source; source_clean=$false
        versions=$Seal.versions; features=$Seal.features; modules=$Seal.modules; packages=@{core=$entry} }
    $catalogPath = Join-Path $File.DirectoryName 'windows-package-catalog.json'
    [IO.File]::WriteAllText($catalogPath, ($catalog | ConvertTo-Json -Depth 9), [Text.UTF8Encoding]::new($false))
    # The loopback server adds its origin once Windows assigns its port.
    New-CoreTestDirective $catalogPath '' $ClaimedSigner.Subject $ClaimedSigner.Thumbprint
}

function Build-HistoricalAgent([string]$Revision, [string]$Label, [string]$Expected) {
    $archive = Join-Path $root "$Label.zip"
    $sourceDir = Join-Path $root "src-$Label"
    & git -C $repo archive --format=zip -o $archive $Revision
    if ($LASTEXITCODE) { throw "Cannot build $Expected. git archive $Revision returned $LASTEXITCODE." }
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $sourceDir)
    $bin = Join-Path $root $Label
    & dotnet build (Join-Path $sourceDir 'agent/EightWestAgent/EightWestAgent.csproj') -c Release -o $bin --nologo
    if ($LASTEXITCODE) { throw "Cannot build agent $Expected from $Revision. dotnet build returned $LASTEXITCODE. See compiler output above." }
    $actual = [Reflection.AssemblyName]::GetAssemblyName((Join-Path $bin 'EightWestAgent.exe')).Version.ToString(3)
    if ($actual -cne $Expected) { throw "Archive $Revision produced $actual, expected $Expected." }
}

function Build-MsiDependencies([string]$AgentDir, [string]$Label) {
    $execution = & (Join-Path $AgentDir 'EndpointRuntime/Fetch-Runtime.ps1') -Destination (Join-Path $root "runtime-$Label")
    $cua = & (Join-Path $AgentDir 'CuaRuntime/Fetch-Runtime.ps1') -Destination (Join-Path $root "cua-$Label")
    $westy = Join-Path $root "westy-$Label"
    & dotnet build (Join-Path $AgentDir 'WestyDesktop/WestyDesktop.csproj') -c Release -o $westy --nologo | Out-Host
    if ($LASTEXITCODE) { throw "Companion build for $Label returned $LASTEXITCODE." }
    $companion = Join-Path $westy 'WestyDesktop.exe'
    Sign-Fixture $companion $goodSigner | Out-Host
    return @{ Execution=$execution; Cua=$cua; Westy=$westy; Companion=$companion }
}

function Build-ParkMedia {
    Build-HistoricalAgent 'a357b0e9~1' 'Park' '1.24.0'
    $parkProduct = Join-Path $root 'src-Park/agent/installer/Product.wxs'
    & wix build -arch x64 $parkProduct -ext WixToolset.Util.wixext -b (Join-Path $root 'Park') -intermediateFolder (Join-Path $root 'wix-Park') -o (Join-Path $root 'Park.msi')
    $script:parkMsiBuilt = $LASTEXITCODE -eq 0
    if (!$parkMsiBuilt) { Write-Host "P8 archived 1.24.0 MSI build returned $LASTEXITCODE. Testing its compiled console executable." }
}

function Build-OldUpdaterMedia {
    Build-HistoricalAgent 'bc82f05d' 'N' '1.28.0'
    $nRoot = Join-Path $root 'src-N/agent'
    $n = Build-MsiDependencies $nRoot 'N'
    Sign-Fixture (Join-Path $root 'N/EightWestAgent.exe') $goodSigner
    & wix build -arch x64 (Join-Path $nRoot 'installer/Product.wxs') -ext WixToolset.Util.wixext -d 'AgentVersion=1.28.0.0' -d "RuntimeBin=$(Split-Path $n.Execution)" `
        -d "CuaBin=$(Split-Path $n.Cua)" -d "WestyBin=$($n.Westy)" -b (Join-Path $root 'N') -intermediateFolder (Join-Path $root 'wix-N') -o (Join-Path $root 'N.msi')
    if ($LASTEXITCODE) { throw "P0 1.28.0 MSI build from bc82f05d returned $LASTEXITCODE." }
    Sign-Fixture (Join-Path $root 'N.msi') $goodSigner
}

function Build-UpdaterMedia {
    if ($Group -eq 'park') {
        Build-ParkMedia
        [IO.File]::WriteAllText((Join-Path $root 'media.json'), '{}')
        return
    }
    . (Join-Path $repo 'agent/installer/CorePackage.ps1')
    . (Join-Path $PSScriptRoot 'Invoke-CoreUpgradeScenario.ps1')
    . (Join-Path $repo 'agent/Invoke-MilepostHttpsDownload.ps1')
    $product = Join-Path $repo 'agent/installer/Product.wxs'
    $rollback = Join-Path $root 'Rollback.wxs'
    if ($Group -eq 'rollback') {
        & (Join-Path $PSScriptRoot 'New-ForcedRollbackProduct.ps1') -InputWxs $product -OutputWxs $rollback -AfterReceiptStaging
    }
    $deps = Build-MsiDependencies (Join-Path $repo 'agent') 'S6'
    $manifest = Get-Content -Raw (Join-Path $repo 'agent/signing/signing-manifest.json') | ConvertFrom-Json
    $rustDesk = $manifest.artifacts | Where-Object logicalName -eq 'rustdesk-bundled-installer'
    $setup = Join-Path $root 'rustdesk-setup.exe'
    $null = Invoke-MilepostHttpsDownload -Url $rustDesk.downloadUrl -OutFile $setup
    $null = & (Join-Path $repo 'agent/Test-RustDeskInstaller.ps1') -Path $setup -ExpectedSha256 $rustDesk.pinnedSha256
    $project = Join-Path $repo 'agent/EightWestAgent/EightWestAgent.csproj'
    foreach ($pair in @(@('B',$versionB), @('C',$versionC))) {
        $output = Join-Path $root $pair[0]
        dotnet build $project -c Release -o $output "-p:Version=$($pair[1])" --nologo
        if ($LASTEXITCODE) { throw "Agent $($pair[1]) build returned $LASTEXITCODE." }
        $exe = Join-Path $output 'EightWestAgent.exe'
        $actual = [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString(3)
        if ($actual -cne $pair[1]) { throw "Built $actual, expected $($pair[1])." }
        Sign-Fixture $exe $goodSigner
        Assert-MpSharpSnmpPublisher (Join-Path $output 'SharpSnmpLib.dll')
    }

    $source = (git -C $repo rev-parse HEAD).Trim()
    if ($source -cnotmatch '^[0-9a-f]{40}$') { throw 'Missing source commit.' }
    $inventoryHash = Get-MpPackageSourceHash $repo
    if (!$env:MP_FRONTERA_INPUT) { throw 'Supply the approved test desktop and console directory in MP_FRONTERA_INPUT.' }
    $media = @{ module_files=@{ execution=$deps.Execution; computer_use=$deps.Cua; rustdesk=$setup } }
    $kinds = @('baseline')
    if ($Group -in 'chain','direct','refusals') { $kinds += 'good' }
    if ($Group -eq 'rollback') { $kinds += 'rollback' }
    foreach ($kind in $kinds) {
        $version = if ($kind -eq 'baseline') { $versionB } else { $versionC }
        $bin = Join-Path $root $(if ($kind -eq 'baseline') { 'B' } else { 'C' })
        $wxs = if ($kind -eq 'rollback') { $rollback } else { $product }
        $directory = [IO.Directory]::CreateDirectory((Join-Path $root $kind))
        $msi = Join-Path $directory.FullName 'agent-template-core.msi'
        $fleet = Join-Path $root "frontera-$kind"
        $defines = @(New-MpFleetLayout -InputRoot $env:MP_FRONTERA_INPUT -Destination $fleet -Agent (Join-Path $bin 'EightWestAgent.exe') -Version $version -Wake 'wss://wake.example.test')
        Sign-Fixture (Join-Path $fleet 'frontera-console.cat') $goodSigner
        & wix build -arch x64 $wxs -ext WixToolset.Util.wixext -d "AgentVersion=$version.0" -d "WestyBin=$($deps.Westy)" `
            @defines -b $bin -b $root -intermediateFolder (Join-Path $root "wix-$kind") -o $msi
        if ($LASTEXITCODE) { throw "WiX build for $kind returned $LASTEXITCODE." }
        $seal = Set-MpCoreSeal $msi (Join-Path $bin 'EightWestAgent.exe') $deps.Companion $source $inventoryHash
        & (Join-Path $repo 'agent/Test-MilepostMsi.ps1') -MsiPath $msi -ExpectedVersion "$version.0" -FronteraConsole
        $signatureTrials = $kind -eq 'good' -and $Group -eq 'refusals'
        if ($signatureTrials) {
            foreach ($variant in 'unsigned','other') {
                $copy = [IO.Directory]::CreateDirectory((Join-Path $root $variant))
                Copy-Item -LiteralPath $msi -Destination $copy.FullName
            }
            Sign-Fixture (Join-Path $root 'other/agent-template-core.msi') $otherSigner
            if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $root 'unsigned/agent-template-core.msi')).Status -ne 'NotSigned') { throw 'Unsigned fixture has a signature.' }
        }
        Sign-Fixture $msi $goodSigner
        & (Join-Path $repo 'agent/Test-MilepostMsi.ps1') -MsiPath $msi -ExpectedVersion "$version.0" -FronteraConsole
        $variants = if ($signatureTrials) { 'good','unsigned','other' } else { $kind }
        foreach ($variant in $variants) {
            $relative = "$variant/agent-template-core.msi"
            $file = Get-Item -LiteralPath (Join-Path $root $relative)
            $claimed = if ($variant -eq 'other') { $otherSigner } else { $goodSigner }
            $media[$variant] = @{ file=$relative; legacy_target=$legacyVersion
                directive=(New-UpdaterCoreDirective $file $seal $source $claimed) }
        }
    }
    [IO.File]::WriteAllText((Join-Path $root 'media.json'), ($media | ConvertTo-Json -Depth 9 -Compress))
}
