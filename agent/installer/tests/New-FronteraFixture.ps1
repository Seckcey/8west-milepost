# CI-only stand-ins for Windows installer and upgrade tests. No network or service
# behavior in the test executables. Production requires the signed native archive.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$dest = Join-Path ([IO.Path]::GetTempPath()) ('frontera-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path "$dest/ui" -Force
. "$PSScriptRoot/../../Invoke-MilepostHttpsDownload.ps1"
. "$PSScriptRoot/../CorePackage.ps1"
$package = 'bouncycastle.cryptography'
$version = '2.7.0'
$null = Invoke-MilepostHttpsDownload -Url "https://api.nuget.org/v3-flatcontainer/$package/$version/$package.$version.nupkg" -OutFile "$dest/provider.zip" -MaximumBytes 30000000
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead("$dest/provider.zip")
try {
    $entry = $zip.GetEntry('lib/net461/BouncyCastle.Cryptography.dll')
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, "$dest/BouncyCastle.Cryptography.dll")
} finally { $zip.Dispose() }
Assert-MpVerifier "$dest/BouncyCastle.Cryptography.dll"
$code = '[assembly:System.Reflection.AssemblyInformationalVersion("0.1.27")] class Fixture { static int Main() { return 1; } }'
[IO.File]::WriteAllText("$dest/fixture.cs", $code)
foreach ($name in 'Frontera','Frontera.Peer','Frontera.Console') {
    & "$env:WINDIR/Microsoft.NET/Framework64/v4.0.30319/csc.exe" /nologo /target:winexe /platform:x64 "/out:$dest/$name.exe" "$dest/fixture.cs"
    if ($LASTEXITCODE) { throw 'Could not build inert installer test files.' }
}
foreach ($name in 'ui/index.html','ui/main.js','ui/style.css','libsodium-LICENSE.txt') {
    [IO.File]::WriteAllText("$dest/$name", "Installer fixture $name")
}
Assert-MpFleetInputs '1.40.2' 'wss://wake.example.test' $dest
if ($env:GITHUB_ENV) { "MP_FRONTERA_INPUT=$dest" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8 }
return $dest
