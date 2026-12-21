<#
  Build the immutable Milepost core MSI, its versioned copy and v2 package catalog.
  Production requires receipts and timestamping. Signing never authorizes rollout.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$FronteraDirectory,
  [Parameter(Mandatory)][string]$FronteraWakeTarget,
  [hashtable]$FronteraSha256,
  [string]$Configuration = "Release",
  [ValidateSet('None', 'Test', 'Production')] [string]$SigningMode = 'None',
  [ValidateSet('CertificateStore', 'ArtifactSigning')] [string]$Provider = 'CertificateStore',
  [string]$CertificateThumbprint,
  [string]$TimestampUrl,
  [string]$ArtifactSigningMetadataPath,
  # ArtifactSigning Production: the Azure Artifact Signing SignTool dlib (no credential - OIDC is ambient).
  [string]$TrustedSigningDlibPath,
  # Production: directory receiving one signing receipt per artifact (mandatory in Production).
  [string]$ReceiptDir,
  [string]$BuildCommitSha = ''
)

$ErrorActionPreference = "Stop"
if (Test-Path "$env:USERPROFILE\.dotnet\tools") { $env:Path += ";$env:USERPROFILE\.dotnet\tools" }
$root    = Split-Path -Parent $MyInvocation.MyCommand.Path
$proj    = Join-Path $root "EightWestAgent\EightWestAgent.csproj"
$wxs     = Join-Path $root "installer\Product.wxs"
$binDir  = Join-Path $root "EightWestAgent\bin\$Configuration\net48"
$instDir = Join-Path $root "installer"
$outDir  = Join-Path $root "dist\templates"
$signer  = Join-Path $root "signing\Invoke-MilepostAuthenticode.ps1"
$validator = Join-Path $root "Test-MilepostMsi.ps1"
# 64-char placeholder - MUST stay identical to PLACEHOLDER in portal/public/download.php.
$placeholder = "8WESTIT-ENROLLKEY-PLACEHOLDER-" + ("0" * (64 - "8WESTIT-ENROLLKEY-PLACEHOLDER-".Length))
if ($placeholder.Length -ne 64) { throw "Placeholder must be 64 chars (is $($placeholder.Length))." }

# -- Production signing (approved signing sprint, 2026-07-19): allowed, fail-closed, IMMUTABLE-DELIVERY
#    ONLY. A production-signed template must NEVER be served through the byte-patched legacy path
#    (portal/public/download.php mutates the ENROLLKEY placeholder, which would break the signature).
#    Signed templates ship only via the Phase 1D immutable delivery ('msiexec ENROLLKEY=<64-hex-key>');
#    flipping installer_delivery.mode is a separate, founder-gated release. The wider-rollout gate stays
#    CLOSED regardless of signing. Receipts are mandatory so every Production run leaves evidence.
if ($SigningMode -eq 'Production') {
  if ([string]::IsNullOrWhiteSpace($ReceiptDir)) { throw "SigningMode Production requires -ReceiptDir (signing receipts are mandatory)." }
  New-Item -ItemType Directory -Force -Path $ReceiptDir | Out-Null
  Write-Host "==> PRODUCTION signing build. Output templates are for the IMMUTABLE delivery path only -" -ForegroundColor Yellow
  Write-Host "    never for the byte-patched legacy path. The wider-rollout gate stays CLOSED." -ForegroundColor Yellow
}

$signing = $SigningMode -ne 'None'
. (Join-Path $instDir 'CorePackage.ps1')

foreach ($cmd in @("dotnet", "wix")) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
    throw "'$cmd' not found. Run setup-build-tools first (wix: dotnet tool install --global wix --version 5.0.2)."
  }
}
if ($signing -and $Provider -eq 'CertificateStore' -and [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
  throw "SigningMode $SigningMode with CertificateStore requires -CertificateThumbprint."
}
if ($signing -and $Provider -eq 'ArtifactSigning' -and [string]::IsNullOrWhiteSpace($ArtifactSigningMetadataPath)) {
  throw "SigningMode $SigningMode with ArtifactSigning requires -ArtifactSigningMetadataPath."
}

# One place builds the signer's argument set, so every call site passes the same fail-closed surface.
# ($sargs, not $args: $args is a PowerShell automatic variable and must not be assigned.)
function Invoke-MilepostSigner([string]$ArtifactPath, [string]$ReceiptName) {
  $sargs = @{ Mode = $SigningMode; Provider = $Provider; Artifact = $ArtifactPath }
  if ($CertificateThumbprint)       { $sargs.CertificateThumbprint = $CertificateThumbprint }
  if ($TimestampUrl)                { $sargs.TimestampUrl = $TimestampUrl }
  if ($ArtifactSigningMetadataPath) { $sargs.ArtifactSigningMetadataPath = $ArtifactSigningMetadataPath }
  if ($TrustedSigningDlibPath)      { $sargs.TrustedSigningDlibPath = $TrustedSigningDlibPath }
  if ($BuildCommitSha)              { $sargs.BuildCommitSha = $BuildCommitSha }
  if ($ReceiptDir)                  { $sargs.ReceiptPath = (Join-Path $ReceiptDir $ReceiptName) }
  & $signer @sargs
  if ($LASTEXITCODE -ne 0) { throw "Signing $ArtifactPath failed." }
}

# A receipt identifies the exact source and the native binaries, not provider behavior or customer
# acceptance. Dirty development builds produce measurements only; runtime rejects their catalog.
$repoRoot = Split-Path -Parent $root
$actualHead = (& git -C $repoRoot rev-parse HEAD).Trim()
$packageSource = if ($BuildCommitSha) { $BuildCommitSha } else { $actualHead }
if ($packageSource -cnotmatch '^[a-f0-9]{40}$' -or $packageSource -cne $actualHead) { throw 'Package source must be this exact checkout HEAD.' }
$sourceClean = @(& git -C $repoRoot status --porcelain --untracked-files=normal).Count -eq 0
if ($signing -and -not $sourceClean) { throw 'Signed customer packages require a clean reviewed source checkout.' }
$inventoryHash = Get-MpPackageSourceHash $repoRoot

Write-Host "==> Building agent ($Configuration)" -ForegroundColor Cyan
dotnet build $proj -c $Configuration --nologo
if ($LASTEXITCODE -ne 0) { throw 'Agent build failed.' }
$westyBin = Join-Path $root "WestyDesktop\bin\$Configuration\net48"
dotnet build (Join-Path $root 'WestyDesktop\WestyDesktop.csproj') -c $Configuration --nologo
if ($LASTEXITCODE -ne 0) { throw 'Westy desktop build failed.' }
$agentExe = Join-Path $binDir "EightWestAgent.exe"
if (-not (Test-Path $agentExe)) { throw "Agent build output missing." }

# MSI package version = the REAL agent version (4-part). Load-bearing since 2026-08-01: without
# it every build shipped Version=1.8.0.0 with a fresh ProductCode, so MajorUpgrade never matched
# and Add/Remove Programs stacked a new "Milepost Agent" entry on every auto-update. With the
# version stamped, the next update sweeps every stale entry in one major-upgrade pass.
$ver = (Get-Item $agentExe).VersionInfo.ProductVersion
$ver = (($ver -split '\+')[0]).Trim()
$msiVer = $ver
if (($msiVer -split '\.').Count -eq 3) { $msiVer += '.0' }
if ($msiVer -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw "Agent version '$ver' cannot be stamped into the MSI (need numeric x.y.z[.w])." }

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

# -- STEP: sign the first-party executable BEFORE packaging (so the MSI packages the signed exe). --
if ($signing) {
  Write-Host "==> [$SigningMode] Signing EightWestAgent.exe before packaging" -ForegroundColor Cyan
  Invoke-MilepostSigner -ArtifactPath $agentExe -ReceiptName 'receipt-agent-exe.json'
  Invoke-MilepostSigner -ArtifactPath (Join-Path $westyBin 'WestyDesktop.exe') -ReceiptName 'receipt-westy-exe.json'
}

Assert-MpSharpSnmpPublisher (Join-Path $binDir 'SharpSnmpLib.dll')
$fleet = Join-Path $root 'dist/frontera'
$withConsole = $ver -ne '1.40.3'
$flags = @(New-MpFleetLayout -InputRoot $FronteraDirectory -Destination $fleet -Agent $agentExe -Version $ver -Wake $FronteraWakeTarget `
    -Approved $FronteraSha256 -Signed:($SigningMode -eq 'Production'))
if ($withConsole -and $signing) {
  Invoke-MilepostSigner -ArtifactPath (Join-Path $fleet 'frontera-console.cat') -ReceiptName 'receipt-frontera-catalog.json'
}
$packageRoot = Join-Path $root ('dist/packages/' + $packageSource)
$destination = Join-Path $packageRoot 'core'
if (Test-Path -LiteralPath $destination) { throw 'Core archive already exists for this source.' }
$msi = Join-Path $outDir 'agent-template-core.msi'
wix build -arch x64 $wxs -ext WixToolset.Util.wixext "-d" "EnrollDefault=$placeholder" "-d" "AgentVersion=$msiVer" "-d" "WestyBin=$westyBin" @flags -b $binDir -b $instDir -o $msi
if ($LASTEXITCODE -ne 0) { throw "Core WiX build failed (exit $LASTEXITCODE)." }
$seal = Set-MpCoreSeal -MsiPath $msi -AgentExe $agentExe -CompanionExe (Join-Path $westyBin 'WestyDesktop.exe') -SourceCommit $packageSource -InventoryHash $inventoryHash
& $validator -MsiPath $msi -ExpectedVersion $msiVer -FronteraConsole:$withConsole
$bytes = [IO.File]::ReadAllText($msi, [Text.Encoding]::GetEncoding(28591))
if ($bytes.IndexOf($placeholder) -lt 0) { throw 'Enrollment placeholder missing before signing.' }
if ($signing) {
  Invoke-MilepostSigner -ArtifactPath $msi -ReceiptName 'receipt-agent-template-core.json'
  & $signer -Mode Verify -Artifact $msi
  if ($LASTEXITCODE -ne 0) { throw 'Core MSI signature verification failed.' }
  & $validator -MsiPath $msi -ExpectedVersion $msiVer -FronteraConsole:$withConsole
}
$file = Get-Item -LiteralPath $msi
if ($file.Length -ge 30000000) { throw "Core MSI must be below 30,000,000 bytes (got $($file.Length))." }
$signature = Get-AuthenticodeSignature -LiteralPath $msi
$entry = [ordered]@{ filename=$file.Name; bytes=[long]$file.Length; sha256=(Get-FileHash -LiteralPath $msi).Hash.ToLowerInvariant()
  payloads=@(); signature=[ordered]@{ status=[string]$signature.Status
    signerSubject=$(if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '' })
    thumbprint=$(if ($signature.SignerCertificate) { $signature.SignerCertificate.Thumbprint } else { '' })
    digestAlgorithm=$(if ($signing) { 'SHA256' } else { '' }); timestamp=$(if ($signature.TimeStamperCertificate) { 'rfc3161' } else { $null }) } }
$catalog = [ordered]@{ schema='milepost.windows-packages.v2'; source_commit=$packageSource; source_clean=$false
  versions=$seal.versions; features=$seal.features; modules=$seal.modules; packages=[ordered]@{core=$entry} }
# Do not bless source that changed while the build was running. Native signing receipts alone
# cannot establish that the completed media came from one unchanged reviewed source inventory.
$unchanged = ((& git -C $repoRoot rev-parse HEAD).Trim() -ceq $packageSource) -and
  (@(& git -C $repoRoot status --porcelain --untracked-files=normal).Count -eq 0) -and
  ((Get-MpPackageSourceHash $repoRoot) -ceq $inventoryHash)
$catalog.source_clean = $sourceClean -and $unchanged
if ($signing -and -not $catalog.source_clean) { throw 'Source changed during the signed build; no publishable package catalog will be emitted.' }
New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
Copy-Item -LiteralPath $msi -Destination $destination
Copy-Item -LiteralPath $msi -Destination (Join-Path $outDir "agent-template-core-v$ver.msi") -Force
$catalogPath = Join-Path $packageRoot 'windows-package-catalog.json'
[IO.File]::WriteAllText($catalogPath, ($catalog | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
Write-Host "Core MSI: $($file.Length) bytes. Catalog: $catalogPath (clean source: $($catalog.source_clean))."
