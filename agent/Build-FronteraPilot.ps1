<#
  Builds the private Frontera pilot, or the package that goes back from it, unsigned and outside the repository.

  The pilot:     ./Build-FronteraPilot.ps1 -OutputDirectory D:\out\pilot -RustDeskInstaller <file> -ConsoleDirectory <folder>
                 The folder holds Frontera.Peer.exe, Frontera.Console.exe, Frontera-RTC-NOTICES.txt and libsodium-LICENSE.txt from Frontera's native build.
  The way back:  ./New-FronteraRecoverySource.ps1 -OutputDirectory D:\out\recovery-source
                 ./Build-FronteraPilot.ps1 -OutputDirectory D:\out\recovery -RustDeskInstaller <file> -SourceRoot D:\out\recovery-source

  Nothing is signed, installed or published. `inputs` holds the files that are signed next, see docs/frontera/SIGNING.md.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$OutputDirectory,
  # The pinned RustDesk installer, see signing/signing-manifest.json. This script downloads nothing.
  [Parameter(Mandatory)][string]$RustDeskInstaller,
  [string]$ConsoleDirectory,
  [string]$SourceRoot
)
$ErrorActionPreference = 'Stop'
if (!$SourceRoot) { $SourceRoot = Split-Path -Parent $PSScriptRoot }
$SourceRoot = (Resolve-Path -LiteralPath $SourceRoot).Path.TrimEnd('\')
$out = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
foreach ($tree in $SourceRoot, (Split-Path -Parent $PSScriptRoot)) {
  if (($out + '\').StartsWith($tree + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Build outside the repository.' }
}
if (Test-Path -LiteralPath $out) { throw 'The output folder already exists.' }
if (@(& git -C $SourceRoot status --porcelain --untracked-files=normal).Count -ne 0) { throw 'Commit first. The programs carry the commit that they were built from.' }
$commit = (& git -C $SourceRoot rev-parse HEAD).Trim()
$agent = Join-Path $SourceRoot 'agent'

$null = New-Item -ItemType Directory -Path $out, "$out\inputs\Westy", "$out\bind\runtimes\win-x64\native"
$pin = (Get-Content -LiteralPath "$agent\signing\signing-manifest.json" -Raw | ConvertFrom-Json).artifacts | Where-Object logicalName -eq 'rustdesk-bundled-installer'
Copy-Item -LiteralPath $RustDeskInstaller -Destination "$out\bind\rustdesk-setup.exe"
$null = & "$agent\Test-RustDeskInstaller.ps1" -Path "$out\bind\rustdesk-setup.exe" -ExpectedSha256 $pin.pinnedSha256

foreach ($project in 'EightWestAgent', 'WestyDesktop') {
  & dotnet build "$agent\$project\$project.csproj" -c Release --nologo --verbosity quiet | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$project did not build." }
}
$agentBin = "$agent\EightWestAgent\bin\Release\net48"; $westyBin = "$agent\WestyDesktop\bin\Release\net48"
# `inputs` has the layout that Frontera's Build-FronteraCoreCandidate.ps1 reads. `bind` is only for the package made here.
foreach ($file in 'EightWestAgent.exe', 'SharpSnmpLib.dll') {
  Copy-Item -LiteralPath "$agentBin\$file" -Destination "$out\inputs"
  Copy-Item -LiteralPath "$agentBin\$file" -Destination "$out\bind"
}
foreach ($file in 'WestyDesktop.exe', 'WestyDesktop.exe.config', 'Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll') {
  Copy-Item -LiteralPath "$westyBin\$file" -Destination "$out\inputs\Westy"
  Copy-Item -LiteralPath "$westyBin\$file" -Destination "$out\bind"
}
$loader = 'runtimes\win-x64\native\WebView2Loader.dll'
Copy-Item -LiteralPath "$westyBin\$loader" -Destination "$out\inputs\Westy"
Copy-Item -LiteralPath "$westyBin\$loader" -Destination "$out\bind\$loader"

. "$agent\installer\CorePackage.ps1"
Assert-MpSharpSnmpPublisher "$out\bind\SharpSnmpLib.dll"
$version = ((Get-Item -LiteralPath "$out\bind\EightWestAgent.exe").VersionInfo.ProductVersion -split '\+')[0]
$defines = @('-d', "AgentVersion=$version.0", '-d', "WestyBin=$out\bind")
$check = @{ ExpectedVersion = "$version.0" }
$candidate = $null
$companion = ((Get-Item -LiteralPath "$out\bind\WestyDesktop.exe").VersionInfo.ProductVersion -split '\+')[0]
# Use this checkout's rules even when building the older accepted recovery code.
. "$PSScriptRoot\installer\CorePackage.ps1"
if ($ConsoleDirectory) {
  $helper = (Get-Item -LiteralPath (Join-Path $ConsoleDirectory 'Frontera.Console.exe')).VersionInfo.ProductVersion
  Assert-MpFronteraVersion $version $companion $helper $true
} elseif ($commit -cne '7437e772b40e556651220b9d52059dfbd369d81a') {
  Assert-MpFronteraVersion $version $companion '' $false
}
. "$agent\installer\CorePackage.ps1"
if ($ConsoleDirectory) {
  $null = New-Item -ItemType Directory -Path "$out\inputs\console", "$out\bind\console"
  foreach ($file in 'Frontera.Peer.exe', 'Frontera.Console.exe', 'libsodium-LICENSE.txt', 'Frontera-RTC-NOTICES.txt') {
    Copy-Item -LiteralPath (Join-Path $ConsoleDirectory $file) -Destination "$out\inputs\console"
    Copy-Item -LiteralPath (Join-Path $ConsoleDirectory $file) -Destination "$out\bind\console"
  }
  # Only for this unsigned package. The real manifest is made from the signed programs.
  $candidate = New-MpFronteraConsoleManifest -AgentExe "$out\bind\EightWestAgent.exe" -ConsoleDirectory "$out\bind\console"
  $defines += '-d', "FronteraConsoleBin=$out\bind\console"
  $check.FronteraConsole = $true
}
$msi = "$out\agent-template-core.msi"
& wix build -arch x64 "$agent\installer\Product.wxs" -ext WixToolset.Util.wixext @defines -b "$out\bind" -intermediatefolder "$out\wix" -pdbtype none -o $msi | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'The installer did not build.' }
if ((Get-Item -LiteralPath $msi).Length -ge 30000000) { throw 'The pilot and recovery must each be under 30,000,000 bytes.' }
$null = Set-MpCoreSeal -MsiPath $msi -AgentExe "$out\bind\EightWestAgent.exe" -CompanionExe "$out\bind\WestyDesktop.exe"
$null = & "$agent\Test-MilepostMsi.ps1" -MsiPath $msi @check
[pscustomobject]@{
  msi = $msi; msi_sha256 = (Get-FileHash -LiteralPath $msi).Hash.ToLowerInvariant(); bytes = (Get-Item -LiteralPath $msi).Length
  version = "$version.0"; commit = $commit; inventory_sha256 = Get-MpPackageSourceHash $SourceRoot
  with_console_programs = [bool]$ConsoleDirectory; unsigned_candidate_sha256 = $candidate; signed = $false
}
