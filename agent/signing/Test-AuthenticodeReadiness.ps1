<#
  Test-AuthenticodeReadiness.ps1 - end-to-end Authenticode readiness proof using a DISPOSABLE self-signed
  certificate. This is the ONLY signing operation Phase 1C runs in CI.

  It proves the pipeline works WITHOUT a production certificate: build the real Release EightWestAgent.exe,
  sign + verify it, build the core MSI, confirm the signed exe is the one packaged, sign + verify the MSI,
  write a credential-free receipt, then prove that byte-patching the enrollment placeholder into a copy of
  the signed MSI BREAKS Authenticode verification while the original still verifies.

  A self-signed test certificate creates NO public trust and is NOT production signing. Nothing is
  uploaded. Everything - temp files, the test certificate (from BOTH the My and Root stores), the receipt,
  and the generated MSI - is removed in a finally block, even on failure.

  Test mode omits network (RFC 3161) timestamping because the certificate is disposable. Production signing
  still requires timestamping (enforced by Invoke-MilepostAuthenticode.ps1).
#>
[CmdletBinding()]
param([string]$Configuration = 'Release', [Parameter(Mandatory)][string]$FronteraDirectory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') { throw 'Authenticode readiness runs on Windows only.' }

$signingDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$agentDir   = Split-Path -Parent $signingDir
$repoRoot   = Split-Path -Parent $agentDir
$invoke     = Join-Path $signingDir 'Invoke-MilepostAuthenticode.ps1'
$proj       = Join-Path $agentDir 'EightWestAgent\EightWestAgent.csproj'
$wxs        = Join-Path $agentDir 'installer\Product.wxs'
$binDir     = Join-Path $agentDir "EightWestAgent\bin\$Configuration\net48"
$westyBin   = Join-Path $agentDir "WestyDesktop\bin\$Configuration\net48"
$instDir    = Join-Path $agentDir 'installer'

$work       = Join-Path ([System.IO.Path]::GetTempPath()) ("mp-authenticode-readiness-" + [guid]::NewGuid().ToString('N'))
$cert       = $null
$rootAdded  = $false
$myAdded    = $false

# The shared policy module (Get-SignatureDigest) so this proof can assert the ACTUAL parsed digest evidence.
Import-Module (Join-Path $PSScriptRoot 'MilepostSigningPolicy.psm1') -Force

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "    OK: $m" -ForegroundColor Green }

function Resolve-SignToolPath {
  $roots = @((Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'), (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')) |
    Where-Object { $_ -and (Test-Path $_) }
  foreach ($r in $roots) {
    $c = Get-ChildItem -Path (Join-Path $r '*\x64\signtool.exe') -ErrorAction SilentlyContinue |
      Sort-Object FullName -Descending | Select-Object -First 1
    if ($c) { return $c.FullName }
  }
  $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($onPath) { return $onPath.Source }
  throw 'SignTool not found'
}

# 64-char placeholder - MUST match build-templates.ps1 / download.php / Product.wxs EnrollDefault.
$placeholder = '8WESTIT-ENROLLKEY-PLACEHOLDER-0000000000000000000000000000000000'
if ($placeholder.Length -ne 64) { throw "placeholder must be 64 chars (is $($placeholder.Length))" }
$fakeKey = ('a1b2c3d4' * 8)  # a plausible-looking but FAKE 64-hex enrollment key
if ($fakeKey.Length -ne 64) { throw 'fake key must be 64 chars' }

try {
  New-Item -ItemType Directory -Force -Path $work | Out-Null

  # 1. Ephemeral, NON-EXPORTABLE self-signed code-signing certificate in LocalMachine\My. It is placed in
  #    the LOCAL MACHINE store on purpose: it exercises the /sm signtool path (a LocalMachine\My cert is
  #    invisible to signtool without /sm). Creating in LocalMachine\My needs admin; CI runners are elevated.
  Step 'Creating ephemeral self-signed code-signing certificate (non-exportable, LocalMachine\My -> exercises /sm)'
  $cert = New-SelfSignedCertificate -Type CodeSigningCert `
    -Subject 'CN=Milepost Authenticode Readiness TEST (self-signed, no public trust)' `
    -CertStoreLocation 'Cert:\LocalMachine\My' -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(1)
  $myAdded = $true
  $tp = $cert.Thumbprint
  $hasEku = [bool]($cert.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.3' })
  if (-not $hasEku -or -not $cert.HasPrivateKey) { throw 'ephemeral cert lacks Code Signing EKU or private key' }
  Ok "thumbprint $tp (LocalMachine\My; never exported; private-key material is never printed)"

  # 2. Temporarily trust ONLY this test cert so 'signtool verify /pa' accepts its self-signed chain.
  #    Use the LOCAL MACHINE Root store, not CurrentUser\Root: adding a root to CurrentUser\Root raises
  #    an interactive "install this certificate?" consent dialog that blocks forever on a headless CI
  #    runner. Adding to LocalMachine\Root is an elevated-admin operation with NO consent dialog (CI runs
  #    as admin). If this throws locally, the script is not elevated - re-run it as Administrator.
  try {
    $rootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
    $rootStore.Open('ReadWrite'); $rootStore.Add($cert); $rootStore.Close(); $rootAdded = $true
  } catch {
    throw ("Could not add the test certificate to LocalMachine\Root ($($_.Exception.Message)). " +
           "Run this script elevated (as Administrator); CI runners are already elevated.")
  }

  # 3. Build the REAL Release service executable.
  Step 'Building Release EightWestAgent.exe'
  & dotnet build $proj -c $Configuration --nologo
  if ($LASTEXITCODE -ne 0) { throw "dotnet build failed (exit $LASTEXITCODE)" }
  $exe = Join-Path $binDir 'EightWestAgent.exe'
  if (-not (Test-Path $exe)) { throw 'EightWestAgent.exe not produced' }
  & dotnet build (Join-Path $agentDir 'WestyDesktop\WestyDesktop.csproj') -c $Configuration --nologo
  if ($LASTEXITCODE -ne 0) { throw 'Westy companion build failed' }
  $westyExe = Join-Path $westyBin 'WestyDesktop.exe'
  . (Join-Path $instDir 'CorePackage.ps1')
  Assert-MpSharpSnmpPublisher (Join-Path $binDir 'SharpSnmpLib.dll')
  # 4. Sign + verify the actual service executable (BEFORE packaging).
  Step 'Signing + verifying EightWestAgent.exe'
  & $invoke -Mode Test -Provider CertificateStore -CertificateThumbprint $tp -Artifact $exe
  if ($LASTEXITCODE -ne 0) { throw 'exe signing/verification failed' }
  $signedExeHash = (Get-FileHash $exe -Algorithm SHA256).Hash
  & $invoke -Mode Test -Provider CertificateStore -CertificateThumbprint $tp -Artifact $westyExe
  if ($LASTEXITCODE -ne 0) { throw 'Westy companion signing failed' }
  $signedWestyHash = (Get-FileHash $westyExe -Algorithm SHA256).Hash
  Ok "exe signed + verified (SHA-256 $signedExeHash)"

  # 5. Bind the reviewed test files and sign the component catalog with the disposable certificate.
  $version = ((Get-Item $exe).VersionInfo.ProductVersion -split '\+')[0]
  $fleet = Join-Path $work 'frontera'
  $flags = @(New-MpFleetLayout -InputRoot $FronteraDirectory -Destination $fleet -Agent $exe -Version $version -Wake 'wss://wake.example.test')
  & $invoke -Mode Test -Provider CertificateStore -CertificateThumbprint $tp -Artifact (Join-Path $fleet 'frontera-console.cat')
  if ($LASTEXITCODE) { throw 'Test catalog signing failed.' }
  Step 'Building core MSI (packages the signed exe)'
  $coreMsi = Join-Path $work 'agent-template-core.msi'
  & wix build -arch x64 $wxs -ext WixToolset.Util.wixext "-d" "EnrollDefault=$placeholder" "-d" "WestyBin=$westyBin" "-d" "AgentVersion=$version.0" @flags -b "$binDir" -b "$instDir" -o $coreMsi
  if ($LASTEXITCODE -ne 0) { throw "wix build (core) failed (exit $LASTEXITCODE)" }
  if (-not (Test-Path $coreMsi)) { throw 'core MSI not produced' }
  $null = Set-MpCoreSeal -MsiPath $coreMsi -AgentExe $exe -CompanionExe $westyExe
  & (Join-Path $agentDir 'Test-MilepostMsi.ps1') -MsiPath $coreMsi -FronteraConsole
  if ($LASTEXITCODE -ne 0) { throw 'core MSI architecture/package validation failed' }

  # 6. Confirm the exe packaged in the MSI IS the signed one (admin-extract, compare SHA-256).
  Step 'Confirming the packaged executable is the signed executable'
  $extract = Join-Path $work 'extract'
  & msiexec /a "$coreMsi" /qn TARGETDIR="$extract" | Out-Null
  $packagedExe = Get-ChildItem $extract -Recurse -Filter 'EightWestAgent.exe' | Select-Object -First 1
  if (-not $packagedExe) { throw 'could not find EightWestAgent.exe inside the MSI' }
  $packagedHash = (Get-FileHash $packagedExe.FullName -Algorithm SHA256).Hash
  if ($packagedHash -ne $signedExeHash) { throw "packaged exe hash ($packagedHash) != signed exe hash ($signedExeHash)" }
  Ok 'packaged exe == signed exe'
  $packagedWesty = Get-ChildItem $extract -Recurse -Filter 'WestyDesktop.exe' | Select-Object -First 1
  if (-not $packagedWesty -or (Get-FileHash $packagedWesty.FullName -Algorithm SHA256).Hash -ne $signedWestyHash) {
    throw 'Packaged Westy companion does not match its signed executable'
  }
  foreach ($set in @(@('Runtime','EndpointRuntime','LICENSE','NOTICE'),@('Cua','CuaRuntime','CUA-LICENSE.txt','CUA-NOTICE.txt'))) {
    foreach ($notice in $set[2..3]) {
      $files = @(Get-ChildItem -LiteralPath $extract -Recurse -Filter $notice | Where-Object { $_.Directory.Name -ceq $set[0] })
      if ($files.Count -ne 1 -or (Get-FileHash $files[0].FullName).Hash -cne (Get-FileHash "$agentDir/$($set[1])/upstream/$notice").Hash) { throw "Core notice differs: $notice." }
    }
  }
  & "$signingDir/Test-CorePeInventory.ps1" -Path $coreMsi -FronteraConsole
  $unsigned = Join-Path $work 'unsigned-control.msi'
  Copy-Item -LiteralPath $coreMsi -Destination $unsigned
  & (Join-Path $agentDir 'installer/tests/Test-WestyIcon.ps1') -MsiPath $coreMsi -ExePath $westyExe

  # 7. Sign + verify the core MSI and write a receipt.
  Step 'Signing + verifying the core MSI, writing a receipt'
  $receipt = Join-Path $work 'signing-receipt.json'
  $commit = (& git -C $repoRoot rev-parse HEAD 2>$null); if (-not $commit) { $commit = '0000000' }
  & $invoke -Mode Test -Provider CertificateStore -CertificateThumbprint $tp -Artifact $coreMsi -ReceiptPath $receipt -BuildCommitSha $commit
  if ($LASTEXITCODE -ne 0) { throw 'MSI signing/verification failed' }

  # Exercise the trusted private-acceptance reader on the test-signed package and two independent database mutations.
  Import-Module Pester -MinimumVersion 5.0 -ErrorAction Stop
  $suite = New-PesterContainer -Path "$signingDir/CorePrivateModel.Tests.ps1" -Data @{
    SignedMsi=$coreMsi; UnsignedMsi=$unsigned; RepoRoot=$repoRoot; Thumbprint=$tp; FronteraRoot=$fleet
  }
  $result = Invoke-Pester -Container $suite -PassThru -Output Detailed
  if ($result.FailedCount -or $result.PassedCount -ne 3) { throw 'A14: the three real-package Pester cases did not pass.' }

  # 8. Confirm both signatures verify. Pass the two artifacts as ONE array (comma), otherwise the second
  #    bare value spills onto the next positional parameter (-Provider) and fails ValidateSet.
  $null = & $invoke -Mode Verify -Artifact $exe, $westyExe, $coreMsi 2>&1 | Out-String
  Ok 'exe + MSI both verify'

  # 8b. Assert the ACTUAL digest evidence is SHA256, parsed from REAL signtool output by the SAME parser the
  #     signing tool uses (Get-SignatureDigest). This proves the parser recognizes real SignTool output -
  #     not a hard-coded default.
  $signtool = Resolve-SignToolPath
  foreach ($art in @($exe, $coreMsi)) {
    $raw = & $signtool verify /pa /all /v $art 2>&1 | Out-String
    $parsed = Get-SignatureDigest $raw
    if ($parsed -ne 'SHA256') { throw "digest evidence for $art parsed as '$parsed', expected SHA256" }
  }
  Ok 'digest evidence parses as SHA256 from real signtool output (exe + MSI)'

  # 8c. Emit + validate the RELEASE ARTIFACT EVIDENCE file in the EXACT schema the portal consumes
  #     (kind + schemaVersion + per-variant filename/size/SHA-256 + signature evidence). The signing
  #     manifest authorizes the classification (first-party installer filename); the evidence file carries
  #     the release-specific size/SHA/signature that runtime delivery verifies against. This is additive,
  #     does NOT weaken any Phase 1C rule, is ephemeral (temp dir, cleaned up), and carries no secret.
  #     Only the core MSI produces an evidence record.
  Step 'Emitting + validating the immutable-delivery artifact evidence (portal schema, manifest-anchored)'
  $manifestObj = Get-Content (Join-Path $signingDir 'signing-manifest.json') -Raw | ConvertFrom-Json
  $coreEntry = $manifestObj.artifacts | Where-Object {
    $_.party -eq 'first-party' -and $_.type -eq 'msi' -and (Split-Path -Leaf $_.pathTemplate) -eq 'agent-template-core.msi'
  } | Select-Object -First 1
  if (-not $coreEntry) { throw 'signing manifest has no first-party agent-template-core.msi installer entry' }

  $sig = Get-AuthenticodeSignature -LiteralPath $coreMsi
  $tsStatus = 'none'
  $record = [ordered]@{
    variant   = 'core'
    filename  = Split-Path -Leaf $coreMsi
    sizeBytes = [int]((Get-Item -LiteralPath $coreMsi).Length)
    sha256    = ((Get-FileHash -LiteralPath $coreMsi -Algorithm SHA256).Hash.ToLowerInvariant())
    signature = [ordered]@{
      status          = [string]$sig.Status
      signerSubject   = [string]$sig.SignerCertificate.Subject
      thumbprint      = [string]$sig.SignerCertificate.Thumbprint
      digestAlgorithm = 'SHA256'
      timestamp       = $tsStatus
    }
  }
  $evidence = [ordered]@{
    kind           = 'milepost-immutable-artifact-evidence'
    schemaVersion  = '1.0.0'
    generatedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    artifacts      = @($record)
  }
  # Validate the exact rules the portal enforces (id_validate_evidence_record / id_read_artifact_evidence).
  if ($record.filename -ne (Split-Path -Leaf $coreEntry.pathTemplate)) { throw 'evidence filename does not match the manifest entry' }
  if ($record.sizeBytes -le 0) { throw 'evidence size is not positive' }
  if ($record.sha256 -notmatch '^[a-f0-9]{64}$') { throw 'evidence SHA-256 is malformed' }
  if ($record.signature.thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'evidence signer thumbprint is malformed' }
  foreach ($k in @('status', 'signerSubject', 'thumbprint', 'digestAlgorithm', 'timestamp')) {
    if (-not $record.signature.Contains($k)) { throw "evidence signature is missing '$k'" }
  }
  $evidencePath = Join-Path $work 'immutable-artifact-evidence.json'
  ($evidence | ConvertTo-Json -Depth 6) | Set-Content -Path $evidencePath -Encoding UTF8
  $rrjson = Get-Content $evidencePath -Raw
  foreach ($needle in @('password', 'privatekey', 'pfx', 'BEGIN PRIVATE KEY', 'enrollkey', 'client_secret')) {
    if ($rrjson -match [regex]::Escape($needle)) { throw "evidence record contains forbidden material: $needle" }
  }
  Ok 'artifact evidence matches the portal schema, is manifest-anchored, and is secret-free'

  # 9. Receipt sanity: exists, parses, and carries NO secret material.
  Step 'Validating the receipt'
  if (-not (Test-Path $receipt)) { throw 'receipt not written' }
  $rjson = Get-Content $receipt -Raw
  $null = $rjson | ConvertFrom-Json
  foreach ($needle in @('password', 'privatekey', 'pfx', 'BEGIN PRIVATE KEY', 'client_secret', 'clientsecret', 'accesstoken')) {
    if ($rjson -match [regex]::Escape($needle)) { throw "receipt contains forbidden material: $needle" }
  }
  Ok 'receipt has no secret material'

  # 10. MUTATION PROOF: byte-patch the enrollment placeholder into a disposable copy; verification MUST fail.
  Step 'Proving that byte-patching the signed MSI invalidates the signature'
  $mutated = Join-Path $work 'mutated.msi'
  Copy-Item $coreMsi $mutated -Force
  $enc = [System.Text.Encoding]::GetEncoding(28591) # latin1, byte-safe
  $text = [System.IO.File]::ReadAllText($mutated, $enc)
  $pos = $text.IndexOf($placeholder)
  if ($pos -lt 0) { throw 'placeholder not found in signed MSI copy' }
  $patched = $text.Substring(0, $pos) + $fakeKey + $text.Substring($pos + $placeholder.Length)
  [System.IO.File]::WriteAllText($mutated, $patched, $enc)

  $mutationBroke = $false
  try { & $invoke -Mode Verify -Artifact $mutated | Out-Null } catch { $mutationBroke = $true }
  if (-not $mutationBroke) { throw 'byte-patched MSI still verified - Authenticode incompatibility NOT demonstrated (unexpected)' }
  Ok 'byte-patched MSI FAILS verification (as required)'

  # 11. The ORIGINAL signed MSI still verifies.
  & $invoke -Mode Verify -Artifact $coreMsi | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'original signed MSI no longer verifies' }
  Ok 'original signed MSI still verifies'

  Write-Host ""
  Write-Host "==> AUTHENTICODE READINESS PASSED (self-signed test cert; NOT production signing; nothing uploaded)." -ForegroundColor Green
}
finally {
  # Cleanup runs even on failure. Store removal uses the X509Store API throughout - Remove-Item on a
  # Cert:\...\Root path triggers an interactive UI prompt and fails/hangs non-interactively, and the
  # LocalMachine stores are handled the same way for consistency.
  Step 'Cleanup'
  if ($cert) {
    $removeFrom = @()
    if ($myAdded)   { $removeFrom += 'My' }
    if ($rootAdded) { $removeFrom += 'Root' }
    foreach ($storeName in $removeFrom) {
      try {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
        $st.Open('ReadWrite')
        foreach ($c in @($st.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })) { $st.Remove($c) }
        $st.Close()
      } catch { Write-Host "    (LocalMachine\$storeName cleanup warning: $($_.Exception.Message))" -ForegroundColor Yellow }
    }
  }
  if (Test-Path $work) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
  Ok 'temp files, test certificate (LocalMachine\My + LocalMachine\Root), receipt, and generated MSI removed'
}
